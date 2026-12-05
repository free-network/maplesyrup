//! River side: room state, deltas, and subscriptions over the Freenet node's websocket API.
//!
//! Reads and writes go through riverctl's `ApiClient` (it owns contract-generation resolution).
//! It is never handed a signing key: its storage dir only ever holds the pointer floor.
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use freenet_scaffold::ComposableState;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse, HostResponse, WebApi};
use river_core::room_state::ban::{AuthorizedUserBan, UserBan};
use river_core::room_state::content::DecodedContent;
use river_core::room_state::direct_messages::{advance_recipient_purges, compose_direct_message, open_direct_message, DirectMessagesDelta, PurgeToken};
use river_core::room_state::dm_body::{decode_body, DirectMessageBody};
use river_core::room_state::member::{AuthorizedMember, Member, MemberId, MembersDelta};
use river_core::room_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use river_core::room_state::message::{AuthorizedMessageV1, MessageId, MessageV1, RoomMessageBody};
use river_core::room_state::privacy::{PrivacyMode, SealedBytes};
use river_core::room_state::{ChatRoomParametersV1, ChatRoomStateV1, ChatRoomStateV1Delta};
use riverctl::api::{ApiClient, Invitation};
use riverctl::pointer::KeyIntent;
use river_core::room_state::secret::{build_rotation_encrypted_secrets, AuthorizedSecretVersionRecord, SecretVersionRecordV1, SecretsDelta};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

pub fn vk_str(vk: &VerifyingKey) -> String {
    bs58::encode(vk.as_bytes()).into_string()
}

pub fn parse_vk(s: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = bs58::decode(s)
        .into_vec()?
        .try_into()
        .map_err(|_| anyhow!("verifying key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&bytes)?)
}

pub fn msg_id_str(id: &MessageId) -> String {
    id.0 .0.to_string()
}

pub fn parse_msg_id(s: &str) -> Result<MessageId> {
    Ok(MessageId(freenet_scaffold::util::FastHash(s.parse()?)))
}

pub fn decode_invitation(s: &str) -> Result<Invitation> {
    let bytes = bs58::decode(s.trim()).into_vec().context("invitation is not base58")?;
    ciborium::de::from_reader(&bytes[..]).context("invitation is not a River invitation")
}

pub fn encode_invitation(inv: &Invitation) -> Result<String> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(inv, &mut buf)?;
    Ok(bs58::encode(buf).into_string())
}

pub fn encode_chain(chain: &[AuthorizedMember]) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(chain, &mut buf)?;
    Ok(buf)
}

pub fn decode_chain(bytes: &[u8]) -> Result<Vec<AuthorizedMember>> {
    Ok(ciborium::de::from_reader(bytes)?)
}

/// An `AuthorizedMember` for `member_vk`, signed by `inviter`.
pub fn member_signed_by(owner: &VerifyingKey, inviter: &SigningKey, member_vk: VerifyingKey) -> AuthorizedMember {
    let member = Member { owner_member_id: (*owner).into(), member_vk, invited_by: inviter.verifying_key().into() };
    AuthorizedMember::new(member, inviter)
}

/// A fresh invitation issued by `inviter`, carrying a private room's secrets.
pub fn new_invitation(owner: &VerifyingKey, inviter: &SigningKey, secrets: &Secrets) -> Invitation {
    let invitee_signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let invitee = member_signed_by(owner, inviter, invitee_signing_key.verifying_key());
    Invitation { room: *owner, invitee_signing_key, invitee, room_secrets: riverctl::private_room::collect_invitation_secrets(secrets) }
}

/// A private room's symmetric secrets by version (empty for public rooms).
pub type Secrets = HashMap<u32, [u8; 32]>;

/// What it takes to read and seal a private room: a member key the owner addresses secrets to,
/// plus the secrets an invitation carried (versions the owner has not addressed to it yet).
#[derive(Clone)]
pub struct RoomAccess {
    pub member_key: SigningKey,
    pub invitation_secrets: Secrets,
}

impl RoomAccess {
    pub fn secrets(&self, state: &ChatRoomStateV1) -> Secrets {
        riverctl::private_room::collect_secrets_for_room(state, &self.member_key, &self.invitation_secrets)
    }
}

pub fn encode_secrets(secrets: &Secrets) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&riverctl::private_room::collect_invitation_secrets(secrets), &mut buf)?;
    Ok(buf)
}

pub fn decode_secrets(bytes: &[u8]) -> Result<Secrets> {
    let v: Vec<(u32, [u8; 32])> = ciborium::de::from_reader(bytes)?;
    Ok(v.into_iter().collect())
}

/// A public or sealed field as text; sealed ones need the secret of their version.
fn unseal_text(field: &SealedBytes, secrets: &Secrets) -> Option<String> {
    match field {
        SealedBytes::Public { .. } => Some(field.to_string_lossy()),
        _ => river_core::ecies::unseal_bytes_with_secrets(field, secrets).ok().map(|b| String::from_utf8_lossy(&b).into_owned()),
    }
}

/// Seal a field for the room: as is in public rooms, under the current secret in private ones.
fn seal_text(state: &ChatRoomStateV1, secrets: &Secrets, text: &str) -> Result<SealedBytes> {
    riverctl::private_room::seal_field_for_room(state, secrets, text.as_bytes()).map_err(|e| anyhow!(e))
}

/// Seal a message body built in the public form, for a private room.
fn seal_body(state: &ChatRoomStateV1, secrets: &Secrets, body: RoomMessageBody) -> Result<RoomMessageBody> {
    if !is_private(state) {
        return Ok(body);
    }
    let RoomMessageBody::Public { content_type, content_version, data } = body else { return Ok(body) };
    let version = state.secrets.current_version;
    let secret = secrets.get(&version).ok_or_else(|| anyhow!("the bridge does not have this private room's current secret (v{version}) yet"))?;
    let (ciphertext, nonce) = river_core::ecies::encrypt_with_symmetric_key(secret, &data);
    Ok(RoomMessageBody::private(content_type, content_version, ciphertext, nonce, version))
}

/// The public form of a body, decrypting a private one. `None` without the secret.
fn unseal_body(body: &RoomMessageBody, secrets: &Secrets) -> Option<RoomMessageBody> {
    match body {
        RoomMessageBody::Public { .. } => Some(body.clone()),
        RoomMessageBody::Private { content_type, content_version, ciphertext, nonce, secret_version } => {
            let data = river_core::ecies::decrypt_with_symmetric_key(secrets.get(secret_version)?, ciphertext, nonce).ok()?;
            Some(RoomMessageBody::Public { content_type: *content_type, content_version: *content_version, data })
        }
    }
}

pub fn is_private(state: &ChatRoomStateV1) -> bool {
    state.configuration.configuration.privacy_mode == PrivacyMode::Private
}

pub fn room_name(state: &ChatRoomStateV1, secrets: &Secrets) -> String {
    unseal_text(&state.configuration.configuration.display.name, secrets).unwrap_or_else(|| "(private River room)".into())
}

/// Verifying key of a member id, the owner included.
pub fn member_vk(state: &ChatRoomStateV1, owner: &VerifyingKey, id: MemberId) -> Option<VerifyingKey> {
    if MemberId::from(owner) == id {
        return Some(*owner);
    }
    state.members.members.iter().find(|m| m.member.id() == id).map(|m| m.member.member_vk)
}

/// Whether member `id` is the room's owner or one of the owner's deputies: River's admins.
pub fn is_admin_id(state: &ChatRoomStateV1, owner: &VerifyingKey, id: MemberId) -> bool {
    let owner_id = MemberId::from(owner);
    id == owner_id || state.member_info.deputies_of(owner_id).contains(&id)
}

pub fn is_admin(state: &ChatRoomStateV1, owner: &VerifyingKey, vk: &VerifyingKey) -> bool {
    is_admin_id(state, owner, MemberId::from(vk))
}

/// Whether the owner or a deputy issued `inv`: only they may hand their room to the bridge.
pub fn issued_by_admin(state: &ChatRoomStateV1, inv: &Invitation) -> bool {
    is_admin_id(state, &inv.room, inv.invitee.member.invited_by)
}

pub fn is_banned(state: &ChatRoomStateV1, vk: &VerifyingKey) -> bool {
    let id = MemberId::from(vk);
    state.bans.0.iter().any(|b| b.ban.banned_user == id)
}

pub fn nickname(state: &ChatRoomStateV1, id: MemberId, secrets: &Secrets) -> Option<String> {
    state
        .member_info
        .member_info
        .iter()
        .filter(|i| i.member_info.member_id == id)
        .max_by_key(|i| i.member_info.version)
        .and_then(|i| unseal_text(&i.member_info.preferred_nickname, secrets))
}

/// Who is acting in River, plus the membership records that must be present for the act to land.
pub struct Author {
    pub key: SigningKey,
    /// Members to (re-)add if River pruned them: invite chain first, the author last.
    pub chain: Vec<AuthorizedMember>,
    pub nickname: String,
    /// How to read and seal the room (secrets matter only in private rooms).
    pub access: RoomAccess,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    Text(String),
    Reply { text: String, target: String },
    Edit { target: String, text: String },
    Delete { target: String },
    React { target: String, emoji: String },
    Unreact { target: String, emoji: String },
    Join,
    /// A private-room message the bridge has no secret for.
    Sealed,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct RoomItem {
    pub id: String,
    pub author: VerifyingKey,
    pub time: SystemTime,
    pub content: Content,
}

#[derive(Debug, Clone)]
pub struct DmItem {
    /// `dm:<purge token hex>`
    pub id: String,
    pub sender: VerifyingKey,
    pub recipient: VerifyingKey,
    pub time: SystemTime,
    msg: river_core::room_state::direct_messages::AuthorizedDirectMessage,
}

/// A decrypted River DM.
#[derive(Debug, Clone, PartialEq)]
pub enum DmBody {
    Text(String),
    /// An invitation to another River room (`room` = its owner key, base58); `invitation` is
    /// the base58 form `link` takes.
    Invite { room: String, invitation: String, message: Option<String> },
}

impl DmItem {
    /// Decrypt with the recipient's key.
    pub fn open(&self, recipient: &SigningKey) -> Result<DmBody> {
        let bytes = open_direct_message(recipient, &self.msg).map_err(|e| anyhow!("decrypting DM: {e}"))?;
        Ok(match decode_body(&bytes).map_err(|e| anyhow!("decoding DM: {e}"))? {
            DirectMessageBody::Text { text } => DmBody::Text(text),
            DirectMessageBody::Invite(p) => {
                let inv: Invitation = ciborium::de::from_reader(&p.invitation_payload[..]).context("DM carries an undecodable River invitation")?;
                // Same check riverctl makes: the advertised room must be the one the credential is for.
                if inv.room != p.room_owner_vk {
                    bail!("malformed invitation DM: it advertises a different room than the invitation it carries");
                }
                DmBody::Invite { room: vk_str(&inv.room), invitation: encode_invitation(&inv)?, message: p.personal_message.clone() }
            }
        })
    }

    /// The token the recipient signs to purge this DM.
    pub fn purge_token(&self) -> PurgeToken {
        self.msg.purge_token()
    }
}

/// `dm:<hex>` id → purge token.
pub fn parse_dm_id(id: &str) -> Result<PurgeToken> {
    let hex = id.strip_prefix("dm:").ok_or_else(|| anyhow!("{id} is not a DM id"))?;
    let bytes = data_encoding::HEXLOWER.decode(hex.as_bytes())?;
    Ok(PurgeToken(bytes.try_into().map_err(|_| anyhow!("{id}: purge token must be 16 bytes"))?))
}

fn content_of(body: &RoomMessageBody, secrets: &Secrets) -> Content {
    let Some(body) = unseal_body(body, secrets) else { return Content::Sealed };
    match body.decode_content() {
        Some(DecodedContent::Text(t)) => Content::Text(t.text),
        Some(DecodedContent::Reply(r)) => Content::Reply { text: r.text, target: msg_id_str(&r.target_message_id) },
        Some(DecodedContent::Event(_)) => Content::Join,
        Some(DecodedContent::Action(a)) => {
            use river_core::room_state::content::*;
            let target = msg_id_str(&a.target);
            match a.action_type {
                ACTION_TYPE_EDIT => match a.edit_payload() {
                    Some(p) => Content::Edit { target, text: p.new_text },
                    None => Content::Unknown,
                },
                ACTION_TYPE_DELETE => Content::Delete { target },
                ACTION_TYPE_REACTION => match a.reaction_payload() {
                    Some(p) => Content::React { target, emoji: p.emoji },
                    None => Content::Unknown,
                },
                ACTION_TYPE_REMOVE_REACTION => match a.reaction_payload() {
                    Some(p) => Content::Unreact { target, emoji: p.emoji },
                    None => Content::Unknown,
                },
                _ => Content::Unknown,
            }
        }
        _ => Content::Unknown,
    }
}

/// All messages in the state, oldest first, decrypted with `secrets` in private rooms.
pub fn room_items(state: &ChatRoomStateV1, owner: &VerifyingKey, secrets: &Secrets) -> Vec<RoomItem> {
    let mut msgs: Vec<&AuthorizedMessageV1> = state.recent_messages.messages.iter().collect();
    msgs.sort_by_key(|m| m.order_key());
    msgs.into_iter()
        .filter_map(|m| {
            Some(RoomItem {
                id: msg_id_str(&m.id()),
                author: member_vk(state, owner, m.message.author)?,
                time: m.message.time.into(),
                content: content_of(&m.message.content, secrets),
            })
        })
        .collect()
}

pub fn dm_items(state: &ChatRoomStateV1, owner: &VerifyingKey) -> Vec<DmItem> {
    let mut out: Vec<DmItem> = state
        .direct_messages
        .messages
        .iter()
        .filter_map(|m| {
            Some(DmItem {
                id: format!("dm:{}", data_encoding::HEXLOWER.encode(&m.purge_token().0)),
                sender: member_vk(state, owner, m.message.sender)?,
                recipient: member_vk(state, owner, m.message.recipient)?,
                time: UNIX_EPOCH + Duration::from_secs(m.message.timestamp),
                msg: m.clone(),
            })
        })
        .collect();
    out.sort_by_key(|d| d.time);
    out
}

pub struct River {
    api: ApiClient,
    node_url: String,
    data_dir: PathBuf,
}

impl River {
    pub async fn connect(node_url: &str, data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("riverctl");
        create_private_dir_all(&dir)?;
        let api = ApiClient::new(node_url, Default::default(), Some(path_str(&dir)?))
            .await
            .with_context(|| format!("connecting to Freenet node at {node_url}"))?;
        Ok(Self { api, node_url: node_url.into(), data_dir: data_dir.into() })
    }

    pub async fn state(&self, owner: &VerifyingKey) -> Result<ChatRoomStateV1> {
        self.api.get_room(owner, false).await
    }

    /// Create a room owned by a fresh key; returns that key.
    pub async fn create_room(&self, name: &str, nickname: &str, private: bool) -> Result<SigningKey> {
        // ponytail: riverctl's create_room is the only way to PUT the bundled contract WASM, and it
        // stores the new owner key in its storage dir. Use a private throwaway dir, take the key, delete it.
        let scratch = self.data_dir.join(format!("create-{}", rand::random::<u64>()));
        create_private_dir(&scratch)?;
        let result = async {
            let api = ApiClient::new(&self.node_url, Default::default(), Some(path_str(&scratch)?)).await?;
            let (owner, _) = api.create_room(name.into(), nickname.into(), private).await?;
            let (key, _, _) = api.storage().get_room(&owner)?.ok_or_else(|| anyhow!("created room missing from scratch storage"))?;
            Ok::<_, anyhow::Error>(key)
        }
        .await;
        std::fs::remove_dir_all(&scratch).with_context(|| format!("removing {}", scratch.display()))?;
        result
    }

    /// Join with an invitation. Returns the membership chain to keep (invite chain, then us).
    pub async fn join(&self, inv: &Invitation, nickname: &str) -> Result<Vec<AuthorizedMember>> {
        let owner = inv.room;
        let state = self.state(&owner).await?;
        let params = ChatRoomParametersV1 { owner };
        let mut chain = state.members.get_invite_chain(&inv.invitee, &params).unwrap_or_default();
        chain.reverse(); // get_invite_chain walks towards the owner; add from the owner side down
        chain.push(inv.invitee.clone());
        let access = RoomAccess { member_key: inv.invitee_signing_key.clone(), invitation_secrets: inv.room_secrets.iter().copied().collect() };
        let author = Author { key: inv.invitee_signing_key.clone(), chain: chain.clone(), nickname: nickname.into(), access };
        self.post(&owner, &author, RoomMessageBody::join_event()).await?;
        Ok(chain)
    }

    /// Membership + member_info needed so `author` is a member with a nickname. Fails, instead of
    /// letting River drop the write, when the author is banned or the room is full.
    fn membership_delta(state: &ChatRoomStateV1, owner: &VerifyingKey, author: &Author) -> Result<ChatRoomStateV1Delta> {
        if is_banned(state, &author.key.verifying_key()) {
            bail!("{} is banned in this River room", author.nickname);
        }
        let present = |id: MemberId| id == MemberId::from(owner) || state.members.members.iter().any(|m| m.member.id() == id);
        let missing: Vec<AuthorizedMember> = author.chain.iter().filter(|m| !present(m.member.id())).cloned().collect();
        let max = state.configuration.configuration.max_members;
        if !missing.is_empty() && state.members.members.len() + missing.len() > max {
            bail!("the River room is full ({max} members)");
        }
        let id = MemberId::from(&author.key.verifying_key());
        let secrets = author.access.secrets(state);
        let info = if !state.member_info.member_info.iter().any(|i| i.member_info.member_id == id) {
            let info = MemberInfo { member_id: id, version: 0, preferred_nickname: seal_text(state, &secrets, &author.nickname)?, deputies: vec![] };
            Some(vec![AuthorizedMemberInfo::new_with_member_key(info, &author.key)])
        } else {
            None
        };
        Ok(ChatRoomStateV1Delta {
            members: (!missing.is_empty()).then(|| MembersDelta::new(missing)),
            member_info: info,
            ..Default::default()
        })
    }

    /// Re-add `author`'s membership records if River pruned them.
    pub async fn ensure_member(&self, owner: &VerifyingKey, author: &Author) -> Result<()> {
        let state = self.state(owner).await?;
        let delta = Self::membership_delta(&state, owner, author)?;
        if delta.members.is_none() && delta.member_info.is_none() {
            return Ok(());
        }
        self.apply(owner, &state, delta).await?;
        Ok(())
    }

    /// Validate the delta locally the way the contract will, then send it.
    async fn apply(&self, owner: &VerifyingKey, state: &ChatRoomStateV1, delta: ChatRoomStateV1Delta) -> Result<ChatRoomStateV1> {
        let params = ChatRoomParametersV1 { owner: *owner };
        let mut local = state.clone();
        local.apply_delta(state, &params, &Some(delta.clone())).map_err(|e| anyhow!("River rejected the update locally: {e:?}"))?;
        self.api.send_state_delta(owner, &delta).await?;
        Ok(local)
    }

    /// Post a room message as `author`; returns the River message id.
    pub async fn post(&self, owner: &VerifyingKey, author: &Author, body: RoomMessageBody) -> Result<String> {
        let state = self.state(owner).await?;
        let msg = MessageV1 {
            room_owner: MemberId::from(owner),
            author: MemberId::from(&author.key.verifying_key()),
            content: seal_body(&state, &author.access.secrets(&state), body)?,
            time: riverctl::signed_time::now().into(),
        };
        let msg = AuthorizedMessageV1::new(msg, &author.key);
        let id = msg.id();
        let mut delta = Self::membership_delta(&state, owner, author)?;
        delta.recent_messages = Some(vec![msg]);
        let after = self.apply(owner, &state, delta).await?;
        if !after.recent_messages.messages.iter().any(|m| m.id() == id) {
            bail!("River dropped the message (author not allowed to post?)");
        }
        Ok(msg_id_str(&id))
    }

    pub async fn set_nickname(&self, owner: &VerifyingKey, author: &Author) -> Result<()> {
        let state = self.state(owner).await?;
        let id = MemberId::from(&author.key.verifying_key());
        let version = state
            .member_info
            .member_info
            .iter()
            .filter(|i| i.member_info.member_id == id)
            .map(|i| i.member_info.version + 1)
            .max()
            .unwrap_or(0);
        let info = MemberInfo { member_id: id, version, preferred_nickname: seal_text(&state, &author.access.secrets(&state), &author.nickname)?, deputies: vec![] };
        let mut delta = Self::membership_delta(&state, owner, author)?;
        delta.member_info = Some(vec![AuthorizedMemberInfo::new_with_member_key(info, &author.key)]);
        self.apply(owner, &state, delta).await?;
        Ok(())
    }

    /// Send an end-to-end encrypted River DM; returns its `dm:` id.
    pub async fn send_dm(&self, owner: &VerifyingKey, author: &Author, recipient: &VerifyingKey, text: &str) -> Result<String> {
        let state = self.state(owner).await?;
        if member_vk(&state, owner, MemberId::from(recipient)).is_none() {
            bail!("DM recipient is no longer a member of the River room");
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        // Text DMs use the legacy raw-UTF-8 wire shape, like riverctl.
        let auth = compose_direct_message(&author.key, recipient, owner, now, now, text.as_bytes()).map_err(|e| anyhow!("composing DM: {e}"))?;
        let id = format!("dm:{}", data_encoding::HEXLOWER.encode(&auth.purge_token().0));
        let mut delta = Self::membership_delta(&state, owner, author)?;
        delta.direct_messages = Some(DirectMessagesDelta { new_messages: vec![auth.clone()], advanced_purges: vec![] });
        let after = self.apply(owner, &state, delta).await?;
        if !after.direct_messages.messages.iter().any(|m| m.sender_signature == auth.sender_signature) {
            bail!("River dropped the DM");
        }
        Ok(id)
    }

    /// Delete DMs addressed to `recipient` (River lets only the recipient purge).
    pub async fn purge_dms(&self, owner: &VerifyingKey, recipient: &Author, tokens: Vec<PurgeToken>) -> Result<()> {
        let state = self.state(owner).await?;
        let id = MemberId::from(&recipient.key.verifying_key());
        let previous = state.direct_messages.purges.iter().find(|p| p.recipient_id == id);
        let envelope = advance_recipient_purges(&recipient.key, owner, previous, tokens.iter().copied()).map_err(|e| anyhow!("signing DM purge: {e}"))?;
        let mut delta = Self::membership_delta(&state, owner, recipient)?;
        delta.direct_messages = Some(DirectMessagesDelta { new_messages: vec![], advanced_purges: vec![envelope] });
        let after = self.apply(owner, &state, delta).await?;
        if after.direct_messages.messages.iter().any(|m| tokens.contains(&m.purge_token())) {
            bail!("River kept the purged DM");
        }
        Ok(())
    }

    /// The owner's duty in a private room: address the current secret to every member who lacks
    /// it, or with `rotate` move to a fresh secret for the current members (after a ban, so banned
    /// members cannot read what follows). No-op for public rooms or when nothing is missing.
    pub async fn distribute_secrets(&self, owner: &VerifyingKey, owner_author: &Author, rotate: bool) -> Result<bool> {
        let state = self.state(owner).await?;
        if !is_private(&state) {
            return Ok(false);
        }
        let key = &owner_author.key;
        if key.verifying_key() != *owner {
            bail!("only the room owner distributes secrets");
        }
        let mut members: Vec<(MemberId, VerifyingKey)> = state.members.members.iter().filter(|m| !is_banned(&state, &m.member.member_vk)).map(|m| (m.member.id(), m.member.member_vk)).collect();
        members.push((MemberId::from(owner), *owner));
        let current = state.secrets.current_version;
        let (version, secret, record) = if rotate {
            let version = current + 1;
            let record = SecretVersionRecordV1 { version, cipher_spec: river_core::room_state::privacy::RoomCipherSpec::Aes256Gcm, created_at: riverctl::signed_time::now().into() };
            (version, river_core::ecies::generate_room_secret(), Some(AuthorizedSecretVersionRecord::new(record, key)))
        } else {
            let secret = *owner_author.access.secrets(&state).get(&current).ok_or_else(|| anyhow!("owner lacks the room secret v{current}"))?;
            (current, secret, None)
        };
        let blobs = build_rotation_encrypted_secrets(key, owner, MemberId::from(owner), version, &secret, &members, &state.secrets.encrypted_secrets).map_err(|e| anyhow!(e))?;
        if blobs.is_empty() && record.is_none() {
            return Ok(false);
        }
        let mut delta = Self::membership_delta(&state, owner, owner_author)?;
        delta.secrets = Some(SecretsDelta { current_version: record.as_ref().map(|_| version), new_versions: record.into_iter().collect(), new_encrypted_secrets: blobs });
        let after = self.apply(owner, &state, delta).await?;
        if rotate && after.secrets.current_version != version {
            bail!("River did not accept the new room secret");
        }
        Ok(true)
    }

    /// Ban `target` as `banner` (who must sit above it in the invite tree). Returns false if the
    /// target was never a River member, so there is nothing to ban.
    pub async fn ban(&self, owner: &VerifyingKey, banner: &Author, target: &VerifyingKey) -> Result<bool> {
        let state = self.state(owner).await?;
        if is_banned(&state, target) {
            return Ok(true);
        }
        if member_vk(&state, owner, MemberId::from(target)).is_none() {
            return Ok(false);
        }
        let ban = UserBan { owner_member_id: MemberId::from(owner), banned_at: riverctl::signed_time::now().into(), banned_user: MemberId::from(target) };
        let mut delta = Self::membership_delta(&state, owner, banner)?;
        delta.bans = Some(vec![AuthorizedUserBan::new(ban, MemberId::from(&banner.key.verifying_key()), &banner.key)]);
        let after = self.apply(owner, &state, delta).await?;
        if !is_banned(&after, target) {
            bail!("River did not accept the ban");
        }
        Ok(true)
    }

    /// Watch one room: sends `owner` on `tx` on every update notification. Reconnects forever.
    pub async fn watch(&self, owner: VerifyingKey, tx: mpsc::UnboundedSender<VerifyingKey>) -> Result<tokio::task::JoinHandle<()>> {
        let url = self.node_url.clone();
        let instance = *self.api.contract_key_for(&owner, KeyIntent::Read).await?.id();
        // ponytail: one websocket per room, since WebApi::recv is not cancel-safe and cannot share a
        // select! with new subscriptions. Fine for tens of rooms; multiplex if it ever needs hundreds.
        Ok(tokio::spawn(async move {
            loop {
                if let Err(e) = watch_once(&url, instance, &owner, &tx).await {
                    tracing::warn!("River subscription for {} dropped: {e:#}; reconnecting", vk_str(&owner));
                }
                // An update may have been missed while disconnected; a closed channel means shutdown.
                if tx.send(owner).is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }))
    }
}

async fn watch_once(
    url: &str,
    instance: freenet_stdlib::prelude::ContractInstanceId,
    owner: &VerifyingKey,
    tx: &mpsc::UnboundedSender<VerifyingKey>,
) -> Result<()> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let mut api = WebApi::start(ws);
    api.send(ClientRequest::ContractOp(ContractRequest::Subscribe { key: instance, summary: None })).await?;
    loop {
        match api.recv().await? {
            HostResponse::ContractResponse(ContractResponse::UpdateNotification { .. }) => {
                if tx.send(*owner).is_err() {
                    return Ok(());
                }
            }
            HostResponse::ContractResponse(ContractResponse::SubscribeResponse { subscribed, .. }) => {
                if !subscribed {
                    bail!("node refused the subscription");
                }
            }
            other => tracing::debug!("ignoring {other:?}"),
        }
    }
}

fn path_str(p: &Path) -> Result<&str> {
    p.to_str().ok_or_else(|| anyhow!("path {} is not UTF-8", p.display()))
}

/// Create `p` (and missing parents) readable by the owner only.
pub fn create_private_dir_all(p: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p).with_context(|| format!("creating {}", p.display()))
}

fn create_private_dir(p: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p).with_context(|| format!("creating {}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use river_core::room_state::dm_body::{encode_body, InvitePayload};

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    /// Owner key 1 with members 2 and 3 (invited by the owner).
    fn room() -> (SigningKey, ChatRoomStateV1) {
        let owner = key(1);
        let mut st = ChatRoomStateV1::default();
        for n in [2, 3] {
            st.members.members.push(member_signed_by(&owner.verifying_key(), &owner, key(n).verifying_key()));
        }
        (owner, st)
    }

    fn post(st: &mut ChatRoomStateV1, owner: &VerifyingKey, by: &SigningKey, secs: u64, body: RoomMessageBody) -> MessageId {
        let msg = MessageV1 { room_owner: owner.into(), author: (&by.verifying_key()).into(), content: body, time: (UNIX_EPOCH + Duration::from_secs(secs)).into() };
        let m = AuthorizedMessageV1::new(msg, by);
        let id = m.id();
        st.recent_messages.messages.push(m);
        id
    }

    #[test]
    fn room_items_decode_every_action_oldest_first() {
        let (owner_sk, mut st) = room();
        let owner = owner_sk.verifying_key();
        let a = key(2);
        let first = post(&mut st, &owner, &a, 20, RoomMessageBody::public("hi".into()));
        post(&mut st, &owner, &owner_sk, 10, RoomMessageBody::join_event());
        post(&mut st, &owner, &a, 30, RoomMessageBody::reply("re".into(), first.clone(), String::new(), String::new()));
        post(&mut st, &owner, &a, 40, RoomMessageBody::edit(first.clone(), "hello".into()));
        post(&mut st, &owner, &a, 50, RoomMessageBody::reaction(first.clone(), "👍".into()));
        post(&mut st, &owner, &a, 60, RoomMessageBody::remove_reaction(first.clone(), "👍".into()));
        post(&mut st, &owner, &a, 70, RoomMessageBody::delete(first.clone()));
        let t = msg_id_str(&first);
        let items = room_items(&st, &owner, &Secrets::new());
        let contents: Vec<Content> = items.iter().map(|i| i.content.clone()).collect();
        assert_eq!(
            contents,
            vec![
                Content::Join,
                Content::Text("hi".into()),
                Content::Reply { text: "re".into(), target: t.clone() },
                Content::Edit { target: t.clone(), text: "hello".into() },
                Content::React { target: t.clone(), emoji: "👍".into() },
                Content::Unreact { target: t.clone(), emoji: "👍".into() },
                Content::Delete { target: t.clone() },
            ]
        );
        assert_eq!(items[0].author, owner);
        assert_eq!(items[1].author, a.verifying_key());
        assert_eq!(items[1].id, t);
        assert_eq!(parse_msg_id(&t).unwrap(), first);
        // Authors that are no longer members are skipped, not misattributed.
        post(&mut st, &owner, &key(9), 80, RoomMessageBody::public("ghost".into()));
        assert_eq!(room_items(&st, &owner, &Secrets::new()).len(), 7);
    }

    #[test]
    fn dm_items_open_text_and_invitations() {
        let (owner_sk, mut st) = room();
        let owner = owner_sk.verifying_key();
        let (a, b) = (key(2), key(3));
        st.direct_messages.messages.push(compose_direct_message(&a, &b.verifying_key(), &owner, 100, 100, b"psst").unwrap());
        let other = key(5);
        let inv = new_invitation(&other.verifying_key(), &other, &Secrets::new());
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&inv, &mut payload).unwrap();
        let body = encode_body(&DirectMessageBody::Invite(Box::new(InvitePayload { room_owner_vk: other.verifying_key(), invitation_payload: payload.clone(), personal_message: Some("join us".into()) }))).unwrap();
        st.direct_messages.messages.push(compose_direct_message(&a, &b.verifying_key(), &owner, 200, 200, &body).unwrap());
        // An invitation whose advertised room disagrees with its credential is refused.
        let bad = encode_body(&DirectMessageBody::Invite(Box::new(InvitePayload { room_owner_vk: owner, invitation_payload: payload, personal_message: None }))).unwrap();
        st.direct_messages.messages.push(compose_direct_message(&a, &b.verifying_key(), &owner, 300, 300, &bad).unwrap());

        let dms = dm_items(&st, &owner);
        assert_eq!(dms.len(), 3);
        assert!(dms.iter().all(|d| d.sender == a.verifying_key() && d.recipient == b.verifying_key()));
        assert_eq!(dms[0].open(&b).unwrap(), DmBody::Text("psst".into()));
        match dms[1].open(&b).unwrap() {
            DmBody::Invite { room, invitation, message } => {
                assert_eq!(room, vk_str(&other.verifying_key()));
                assert_eq!(decode_invitation(&invitation).unwrap().room, other.verifying_key());
                assert_eq!(message.as_deref(), Some("join us"));
            }
            other => panic!("{other:?}"),
        }
        assert!(dms[2].open(&b).is_err());
        assert!(dms[0].open(&a).is_err(), "only the recipient can decrypt");
        assert_eq!(parse_dm_id(&dms[0].id).unwrap(), dms[0].purge_token());
    }

    #[test]
    fn private_rooms_seal_and_unseal() {
        let (owner_sk, mut st) = room();
        let owner = owner_sk.verifying_key();
        st.configuration.configuration.privacy_mode = PrivacyMode::Private;
        let secrets: Secrets = [(0, [7u8; 32])].into_iter().collect();
        let sealed = seal_body(&st, &secrets, RoomMessageBody::public("psst".into())).unwrap();
        assert!(matches!(sealed, RoomMessageBody::Private { .. }));
        let msg = MessageV1 { room_owner: (&owner).into(), author: (&key(2).verifying_key()).into(), content: sealed, time: SystemTime::now().into() };
        st.recent_messages.messages.push(AuthorizedMessageV1::new(msg, &key(2)));
        assert_eq!(room_items(&st, &owner, &secrets)[0].content, Content::Text("psst".into()));
        assert_eq!(room_items(&st, &owner, &Secrets::new())[0].content, Content::Sealed, "no secret, no plaintext");
        let nick = seal_text(&st, &secrets, "bob [matrix]").unwrap();
        assert!(nick.is_private());
        assert_eq!(unseal_text(&nick, &secrets).as_deref(), Some("bob [matrix]"));
        assert!(seal_body(&st, &Secrets::new(), RoomMessageBody::public("x".into())).is_err(), "never send plaintext into a private room");
        // Public rooms are untouched.
        st.configuration.configuration.privacy_mode = PrivacyMode::Public;
        assert!(matches!(seal_body(&st, &secrets, RoomMessageBody::public("x".into())).unwrap(), RoomMessageBody::Public { .. }));
    }

    #[test]
    fn membership_delta_refuses_banned_authors_and_full_rooms() {
        let (owner_sk, mut st) = room();
        let owner = owner_sk.verifying_key();
        let newcomer = key(4);
        let access = RoomAccess { member_key: owner_sk.clone(), invitation_secrets: Secrets::new() };
        let author = |k: &SigningKey| Author { key: k.clone(), chain: vec![member_signed_by(&owner, &owner_sk, k.verifying_key())], nickname: "n".into(), access: access.clone() };

        let d = River::membership_delta(&st, &owner, &author(&newcomer)).unwrap();
        assert_eq!(d.members.map(|m| m.added().len()), Some(1));
        assert!(d.member_info.is_some(), "a nickname comes with the first write");
        let present = River::membership_delta(&st, &owner, &author(&key(2))).unwrap();
        assert!(present.members.is_none());

        st.configuration.configuration.max_members = 2;
        assert!(River::membership_delta(&st, &owner, &author(&newcomer)).unwrap_err().to_string().contains("full"));
        assert!(River::membership_delta(&st, &owner, &author(&key(2))).is_ok(), "existing members can still write");

        let ban = UserBan { owner_member_id: (&owner).into(), banned_at: SystemTime::now().into(), banned_user: (&key(2).verifying_key()).into() };
        st.bans.0.push(AuthorizedUserBan::new(ban, (&owner).into(), &owner_sk));
        assert!(is_banned(&st, &key(2).verifying_key()));
        assert!(River::membership_delta(&st, &owner, &author(&key(2))).unwrap_err().to_string().contains("banned"));
    }
}
