//! The Radica side of the bridge (DESIGN §14): linking groups, and their entries to Matrix.
use super::*;
use crate::db::RadicaPortal;
use crate::link::{LinkTarget, RadicaInvite};
use crate::radica::crypto::{self as rc, RoomKey};
use crate::radica::log::{self as rlog, ChatMessage, Contract, LogState};
use crate::radica::net::Node;
use crate::radica::room::{self as rroom, Item, Room};

mod dm;

const BRIDGE_KEY_META: &str = "radica_bridge_key";

/// Radica plumbing the bridge holds: the node, and one watcher per group.
pub(super) struct RadicaSide {
    pub node: Node,
    pub tx: mpsc::UnboundedSender<String>,
    pub watchers: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl Drop for RadicaSide {
    fn drop(&mut self) {
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
        }
    }
}

/// What a sync of one group knows while it bridges entries.
struct SyncCtx<'a> {
    room: &'a Room,
    keys: &'a [RoomKey],
    people: &'a [format::RadicaPerson],
    /// Message id → sender.
    senders: &'a HashMap<&'a str, String>,
}

fn now_ms() -> u64 {
    millis(SystemTime::now())
}

impl Bridge {
    fn room_log(&self, room_id: &str) -> Contract {
        Contract::log(&format!("room/{room_id}"), &self.cfg.radica.app_path)
    }

    /// The installation's Radica bridge key (what a group's owner adds with "Add Matrix bridge"), made on first use.
    pub(super) async fn radica_bridge_key(&self) -> Result<SigningKey> {
        let fresh = hex::encode(self.mk.seal_key("radica|bridge", &SigningKey::generate(&mut rand::rngs::OsRng)));
        let stored = self.db.init_meta(BRIDGE_KEY_META, &fresh).await?;
        self.mk.open_key("radica|bridge", &hex::decode(stored)?)
    }

    fn radica_member(&self, p: &RadicaPortal) -> Result<SigningKey> {
        self.mk.open_key(&format!("radica_portals|{}|member", p.room_id), &p.member_key)
    }

    async fn radica_state(&self, room_id: &str) -> Result<LogState> {
        match self.radica.node.get(&self.room_log(room_id)).await? {
            Some(bytes) => LogState::parse(&bytes),
            None => bail!("the Freenet node cannot find Radica group {room_id} (is the Radica app path {} right?)", self.cfg.radica.app_path),
        }
    }

    /// Sign `body` as `key` and add it to the group's log.
    async fn radica_append(&self, room_id: &str, key: &SigningKey, body: &serde_json::Value) -> Result<rlog::Entry> {
        let c = self.room_log(room_id);
        let e = rlog::sign(key, &c.params, &format!("room/{room_id}"), body, now_ms())?;
        self.radica.node.append(&c, &e).await?;
        Ok(e)
    }

    /// Keep a room key; every key the bridge ever held stays, since messages do not say which key sealed them.
    async fn remember_room_key(&self, room_id: &str, key: &RoomKey) -> Result<()> {
        let id = blake3::hash(key).to_hex().to_string();
        let sealed = self.mk.seal(&format!("radica_room_keys|{room_id}|{id}"), key);
        self.db.add_radica_room_key(room_id, &id, &sealed, now_ms() as i64).await?;
        Ok(())
    }

    /// The group's keys the bridge holds, the current one (if the member still has a copy) first.
    async fn radica_keys(&self, p: &RadicaPortal, room: &Room) -> Result<Vec<RoomKey>> {
        let current = room.open_key(&self.radica_member(p)?);
        if let Some(k) = &current {
            self.remember_room_key(&p.room_id, k).await?;
        }
        let mut keys = Vec::new();
        for (id, sealed) in self.db.radica_room_keys(&p.room_id).await? {
            let k: RoomKey = self.mk.open(&format!("radica_room_keys|{}|{id}", p.room_id), &sealed)?.as_slice().try_into().map_err(|_| anyhow!("stored room key is not 32 bytes"))?;
            keys.push(k);
        }
        keys.sort_by_key(|k| Some(*k) != current);
        Ok(keys)
    }

    /// Post a message in the group as the bridge's member.
    async fn radica_say(&self, p: &RadicaPortal, text: &str) -> Result<()> {
        let member = self.radica_member(p)?;
        let st = self.radica_state(&p.room_id).await?;
        let room = rroom::fold(&st.ordered(), &p.room_id).ok_or_else(|| anyhow!("Radica group {} has no descriptor", p.room_id))?;
        let key = room.open_key(&member).ok_or_else(|| anyhow!("the bridge no longer holds the key of Radica group {}", p.room_id))?;
        let m = ChatMessage::new(&member, &p.room_id, &key, text, None, now_ms());
        let e = self.radica_append(&p.room_id, &member, &json!({"type": "chat", "message": m})).await?;
        self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
        Ok(())
    }

    /// `link` with a Radica invite link or group id.
    pub(super) async fn radica_link(&self, target: LinkTarget, created_by: &str, to: Target<'_>) -> Result<String> {
        let (room_id, invite) = match target {
            LinkTarget::RadicaInvite(i) => (i.room.clone(), Some(i)),
            LinkTarget::RadicaRoom(id) => (id, None),
            LinkTarget::River(_) => bail!("internal error: a River invitation reached the Radica link"),
        };
        let old = self.db.radica_portal(&room_id).await?;
        if let Some(m) = old.as_ref().and_then(|p| p.matrix_room.as_ref()) {
            bail!("that Radica group is already bridged to {}", self.matrix_link(&rid(m)?).await);
        }
        let st = self.radica_state(&room_id).await?;
        let room = rroom::fold(&st.ordered(), &room_id).ok_or_else(|| anyhow!("Radica group {room_id} has no descriptor on this node yet"))?;
        let bridge_key = self.radica_bridge_key().await?;
        let bridge_pk = rc::pub_hex(&bridge_key.verifying_key());
        // Added with "Add Matrix bridge": the bridge key reads it, and Radica shows the group as bridged.
        let (member, via, key) = if let Some(k) = room.bridges.contains_key(&bridge_pk).then(|| room.open_key(&bridge_key)).flatten() {
            (bridge_key, "bridge", k)
        } else if let Some(RadicaInvite { key, .. }) = &invite {
            let key = rc::parse_room_key(key)?;
            if rc::open_text(&key, &room.name_encrypted).is_none() {
                bail!("that invite link's key does not open the group (the key changed since the link was made): ask for a new link");
            }
            // Its own member key: a key that joined by link can never become the group's bridge member.
            let member = match old.as_ref().filter(|p| p.via == "link") {
                Some(p) => self.radica_member(p)?,
                None => SigningKey::generate(&mut rand::rngs::OsRng),
            };
            let pk = rc::pub_hex(&member.verifying_key());
            if !room.members.contains(&pk) {
                self.radica_append(&room_id, &member, &rroom::join_body(&member, &room_id, &key)).await.context("joining the Radica group")?;
            }
            (member, "link", key)
        } else {
            bail!(
                "the bridge is not a member of that Radica group. Its owner or a moderator can add it: in Radica, open the group, Info → Add Matrix bridge, and paste {bridge_pk}. Or send the group's invite link."
            );
        };
        let name = rc::open_text(&key, &room.name_encrypted).unwrap_or_else(|| room_id.clone());
        let matrix_room = self
            .create_portal(
                PortalSpec {
                    protocol: ("radica", "Radica (Freenet)"),
                    state_key: format!("net.freenet.radica://radica/{room_id}"),
                    channel: room_id.clone(),
                    topic: format!("Bridged from Radica {} {name}", if room.is_channel { "channel" } else { "group" }),
                    // Radica groups are end-to-end encrypted: so is their Matrix side.
                    private: Some("Radica groups are end-to-end encrypted: bridge them into an encrypted Matrix room (turn on encryption here, or link without --here)"),
                    alias_prefix: self.cfg.radica.puppet_prefix.clone(),
                    alias_fallback: room_id[room_id.len() - 8..].to_string(),
                    alias_suffix: room_id[room_id.len() - 6..].to_string(),
                    name: name.clone(),
                },
                to,
            )
            .await?;
        let p = RadicaPortal {
            room_id: room_id.clone(),
            matrix_room: Some(matrix_room.to_string()),
            member_key: self.mk.seal_key(&format!("radica_portals|{room_id}|member"), &member),
            via: via.into(),
            created_by: created_by.into(),
            last_entry_at: None,
        };
        self.db.upsert_radica_portal(&p).await?;
        self.remember_room_key(&room_id, &key).await?;
        // What the group holds now stays in Radica (no backfill); the join above too.
        let st = self.radica_state(&room_id).await.unwrap_or(st);
        self.radica_start(&p, &st).await?;
        let link = self.matrix_link(&matrix_room).await;
        if let Err(e) = self.radica_say(&p, &format!("This group is now bridged to Matrix by maplesyrup: {link}. Messages here are copied to that Matrix room and back.")).await {
            tracing::warn!("announcing the bridge in Radica group {room_id}: {e:#}");
        }
        let what = if room.is_channel { "channel" } else { "group" };
        let mut msg = format!("Linked Radica {what} \"{name}\" to {link}.");
        if room.is_channel {
            msg.push_str(" Only the channel's owner and moderators post in it: a Matrix user's messages reach it once the owner makes their Radica identity (\"name [matrix]\") a moderator.");
        }
        Ok(msg)
    }

    /// `create --radica`: a new group whose creator is a key of the bridge, bridged to a new (or this) Matrix room.
    /// Being the creator, the bridge can rename it, remove people (rotating the key) and invite by link.
    pub(super) async fn radica_create(&self, name: &str, sender: &UserId, to: Target<'_>) -> Result<String> {
        use ed25519_dalek::Signer;
        let member = SigningKey::generate(&mut rand::rngs::OsRng);
        let me = rc::pub_hex(&member.verifying_key());
        let mut rnd = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
        let now = now_ms();
        let room_id = format!("privroom_{now}_{}", hex::encode(rnd));
        let key = rc::new_room_key();
        let sig = hex::encode(member.sign(format!("{room_id}:{me}:{now}").as_bytes()).to_bytes());
        let room = json!({
            "id": room_id, "creator": me, "creator_enc_pub": me, "name_encrypted": rc::seal_text(&key, name), "members": [me],
            "encrypted_keys": {&me: rc::seal_key(&member, &member.verifying_key(), &key)}, "created_at": now, "sig": sig,
        });
        self.radica_append(&room_id, &member, &json!({"type": "private_room", "room": room})).await.context("creating the Radica group")?;
        let matrix_room = self
            .create_portal(
                PortalSpec {
                    protocol: ("radica", "Radica (Freenet)"),
                    state_key: format!("net.freenet.radica://radica/{room_id}"),
                    channel: room_id.clone(),
                    topic: format!("Bridged from Radica group {name}"),
                    private: Some("Radica groups are end-to-end encrypted: bridge them into an encrypted Matrix room (turn on encryption here, or create without --here)"),
                    alias_prefix: self.cfg.radica.puppet_prefix.clone(),
                    alias_fallback: room_id[room_id.len() - 8..].to_string(),
                    alias_suffix: room_id[room_id.len() - 6..].to_string(),
                    name: name.into(),
                },
                to,
            )
            .await?;
        let p = RadicaPortal {
            room_id: room_id.clone(),
            matrix_room: Some(matrix_room.to_string()),
            member_key: self.mk.seal_key(&format!("radica_portals|{room_id}|member"), &member),
            via: "owner".into(),
            created_by: sender.to_string(),
            last_entry_at: None,
        };
        self.db.upsert_radica_portal(&p).await?;
        self.remember_room_key(&room_id, &key).await?;
        self.radica_start(&p, &self.radica_state(&room_id).await?).await?;
        Ok(format!("Created Radica group \"{name}\" bridged to {}. Invite link (anyone holding it can join and read the group):\n{}", self.matrix_link(&matrix_room).await, self.radica_invite_link(&p).await?))
    }

    /// An invite link to a bridged group, as Radica builds them (`buildPrivateRoomInviteLink`), on the default node.
    async fn radica_invite_link(&self, p: &RadicaPortal) -> Result<String> {
        let room = self.radica_room(&p.room_id).await?;
        let key = room.open_key(&self.radica_member(p)?).ok_or_else(|| anyhow!("the bridge no longer holds the group's key"))?;
        let name = rc::open_text(&key, &room.name_encrypted).unwrap_or_default();
        let mut q = form_urlencoded::Serializer::new(String::new());
        q.append_pair("join_room", &p.room_id).append_pair("name", &name).append_pair("key", &hex::encode(key)).append_pair("creator", &room.creator);
        if room.is_channel {
            q.append_pair("chan", "1");
        }
        Ok(format!("http://127.0.0.1:7509{}#{}", self.cfg.radica.app_path, q.finish()))
    }

    pub(super) async fn radica_invite(&self, p: &RadicaPortal) -> Result<String> {
        Ok(format!("Radica invite link (anyone holding it can join and read the group):\n{}", self.radica_invite_link(p).await?))
    }

    /// Stop bridging: the puppets leave the Matrix room; the bridge's member and the personas stay in the group, so
    /// linking it again reuses them.
    pub(super) async fn radica_unlink(&self, p: &RadicaPortal) -> Result<String> {
        let room = self.radica_room(&p.room_id).await?;
        let matrix_room = rid(p.matrix_room.as_deref().unwrap_or_default())?;
        for pk in room.members.iter().chain([&room.creator]) {
            let mxid = self.radica_puppet_mxid(pk)?;
            if self.db.radica_puppet(mxid.as_str()).await?.is_some() && self.db.is_seen(&p.room_id, &format!("member:{pk}")).await? {
                self.db.forget_seen(&p.room_id, &format!("member:{pk}")).await?;
                if let Err(e) = self.mx.leave(&mxid, &matrix_room, Some("unlinked")).await {
                    tracing::warn!("{mxid} leaving {matrix_room}: {e:#}");
                }
            }
        }
        self.db.unlink_radica_portal(&p.room_id, now_ms() as i64).await?;
        if let Some(h) = self.radica.watchers.lock().unwrap().remove(&p.room_id) {
            h.abort();
        }
        Ok("Unlinked. Messages are no longer bridged. The bridge stays in the Radica group; linking it again reuses its membership.".into())
    }

    /// `nick` in a Radica portal: the Matrix user's Radica name (one for all groups), kept until they set another.
    pub(super) async fn radica_nick(&self, user: &UserId, name: &str) -> Result<String> {
        let name = format::clip(name.trim(), 100);
        if name.is_empty() {
            bail!("usage: nick <name>");
        }
        let key = self.radica_persona(user).await?;
        let c = Contract::feed(&key.verifying_key(), &self.cfg.radica.app_path);
        self.radica.node.put(&c, crate::radica::profile::state(&key, &name, "", now_ms())).await?;
        self.db.set_radica_persona_profile(user.as_str(), &name).await?;
        Ok(format!("Your Radica name is now \"{name}\"."))
    }

    /// The Radica part of `status`.
    pub(super) async fn radica_status(&self, all: bool, sender: &UserId) -> Result<String> {
        let portals = self.db.radica_portals().await?;
        let mut out = format!("\nRadica groups: {}", portals.len());
        let now = now_ms() as i64;
        for p in portals.iter().filter(|p| all || p.created_by == sender.as_str()) {
            let name = match self.radica_room(&p.room_id).await {
                Ok(r) => self.radica_keys(p, &r).await?.iter().find_map(|k| rc::open_text(k, &r.name_encrypted)).unwrap_or_default(),
                Err(e) => format!("(unreachable: {e:#})"),
            };
            let last = p.last_entry_at.map_or("nothing yet".into(), |t| format!("last entry {} ago", ago(now - t)));
            let sub = if self.radica.watchers.lock().unwrap().contains_key(&p.room_id) { "" } else { ", NOT subscribed" };
            out.push_str(&format!("\n- {name} ({}) ↔ {}: {last}{sub}", p.room_id, p.matrix_room.as_deref().unwrap_or_default()));
        }
        Ok(out)
    }

    async fn radica_start(&self, p: &RadicaPortal, st: &LogState) -> Result<()> {
        let ordered = st.ordered();
        for e in &ordered {
            self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
        }
        if let Some(last) = ordered.last() {
            self.db.set_radica_last_entry_at(&p.room_id, last.ts as i64).await?;
        }
        self.radica_watch(&p.room_id);
        Ok(())
    }

    pub(super) fn radica_watch(&self, room_id: &str) {
        let h = self.radica.node.watch(&self.room_log(room_id), room_id.to_string(), self.radica.tx.clone());
        if let Some(old) = self.radica.watchers.lock().unwrap().insert(room_id.to_string(), h) {
            old.abort();
        }
    }

    /// The Matrix puppet of a Radica person: `@<radica prefix><base32 key>`.
    pub(super) fn radica_puppet_mxid(&self, pk: &str) -> Result<OwnedUserId> {
        let vk = rc::parse_pub(pk)?;
        Ok(UserId::parse(format!("@{}:{}", format::puppet_localpart(&self.cfg.radica.puppet_prefix, &vk), self.cfg.matrix.server_name))?)
    }

    /// A Radica person's profile (their feed contract): display name and avatar data URI, if they published one.
    async fn radica_profile(&self, pk: &str) -> Option<(String, String)> {
        let vk = rc::parse_pub(pk).ok()?;
        let bytes = self.radica.node.get(&Contract::feed(&vk, &self.cfg.radica.app_path)).await.ok()??;
        crate::radica::profile::read(&bytes)
    }

    /// Bring a puppet's name and avatar up to date with the person's Radica profile.
    async fn radica_refresh_puppet(&self, pk: &str) -> Result<()> {
        let mxid = self.radica_puppet_mxid(pk)?;
        let (name, avatar) = self.radica_profile(pk).await.unwrap_or_default();
        let display = format!("{} (Radica)", if name.is_empty() { pk[..8].to_string() } else { format::clip(&name, 100) });
        let old = self.db.radica_puppet(mxid.as_str()).await?;
        if old.as_ref().map(|o| &o.displayname) != Some(&display) {
            self.mx.set_displayname(&mxid, &display).await?;
        }
        let avatar_id = (!avatar.is_empty()).then(|| blake3::hash(avatar.as_bytes()).to_hex().to_string());
        let mut stored_avatar = old.as_ref().and_then(|o| o.avatar.clone());
        if avatar_id.is_some() && avatar_id != stored_avatar {
            match self.upload_data_uri(&mxid, &avatar).await {
                Ok(mxc) => {
                    self.mx.set_avatar(&mxid, &mxc).await?;
                    stored_avatar = avatar_id;
                }
                Err(e) => tracing::debug!("Radica avatar of {pk}: {e:#}"),
            }
        }
        self.db.upsert_radica_puppet(&crate::db::RadicaPuppet { mxid: mxid.to_string(), pubkey: pk.into(), displayname: display, avatar: stored_avatar }).await
    }

    /// Upload a `data:image/…;base64,…` picture (Radica avatars) to the media repo.
    async fn upload_data_uri(&self, as_user: &UserId, uri: &str) -> Result<ruma::OwnedMxcUri> {
        use base64::Engine;
        let (head, data) = uri.strip_prefix("data:").and_then(|r| r.split_once(',')).ok_or_else(|| anyhow!("not a data URI"))?;
        let mime = head.strip_suffix(";base64").filter(|m| m.starts_with("image/")).ok_or_else(|| anyhow!("not a base64 image"))?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(data.trim())?;
        self.mx.upload(as_user, bytes, mime, None).await
    }

    /// The puppet of `pk`, registered, named and joined to `room`.
    async fn radica_puppet(&self, pk: &str, p: &RadicaPortal, room: &RoomId) -> Result<OwnedUserId> {
        let mxid = self.radica_puppet_mxid(pk)?;
        if self.db.radica_puppet(mxid.as_str()).await?.is_none() {
            self.mx.register(&mxid).await?;
            self.radica_refresh_puppet(pk).await?;
        }
        if self.db.mark_seen(&p.room_id, &format!("member:{pk}")).await? {
            self.mx.invite_and_join(&self.bot, room, &mxid).await?;
        }
        Ok(mxid)
    }

    /// Everyone in the group and who stands for them in Matrix, for mentions.
    async fn radica_people(&self, p: &RadicaPortal, room: &Room) -> Result<Vec<format::RadicaPerson>> {
        let member = rc::pub_hex(&self.radica_member(p)?.verifying_key());
        let mut people = Vec::new();
        for pk in room.members.iter().chain([&room.creator]) {
            if *pk == member || people.iter().any(|x: &format::RadicaPerson| x.key == *pk) {
                continue;
            }
            people.push(match self.db.radica_persona_by_pubkey(pk).await? {
                Some(persona) => {
                    let user = uid(&persona.matrix_user)?;
                    let name = persona.profile.as_deref().and_then(|n| n.strip_suffix(MATRIX_SUFFIX)).map(String::from).unwrap_or_else(|| user.localpart().to_string());
                    format::RadicaPerson { key: pk.clone(), matrix: user, matrix_name: name }
                }
                None => {
                    let mxid = self.radica_puppet_mxid(pk)?;
                    let name = self.db.radica_puppet(mxid.as_str()).await?.map(|x| x.displayname).unwrap_or_else(|| format!("{} (Radica)", &pk[..8]));
                    format::RadicaPerson { key: pk.clone(), matrix: mxid, matrix_name: name }
                }
            });
        }
        Ok(people)
    }

    /// Whether `pk` writes for the bridge in this group (its member key, or a Matrix user's persona).
    async fn radica_ours(&self, p: &RadicaPortal, pk: &str) -> Result<bool> {
        Ok(rc::pub_hex(&self.radica_member(p)?.verifying_key()) == pk || self.db.radica_persona_by_pubkey(pk).await?.is_some())
    }

    /// New entries of a group, to Matrix.
    pub(super) async fn radica_sync(&self, room_id: &str) -> Result<()> {
        let Some(p) = self.db.radica_portal(room_id).await? else { return Ok(()) };
        let Some(matrix_room) = p.matrix_room.as_deref().map(rid).transpose()? else { return Ok(()) };
        let st = self.radica_state(room_id).await?;
        let ordered = st.ordered();
        let Some(room) = rroom::fold(&ordered, room_id) else { return Ok(()) };
        let keys = self.radica_keys(&p, &room).await?;
        let people = self.radica_people(&p, &room).await?;
        let items = rroom::items(&ordered, room_id);
        // Who sent each message: edits count only from the sender, deletes from the sender or an admin.
        let senders: HashMap<&str, String> = items.iter().filter_map(|(_, i)| match i {
            Item::Chat(m) => Some((m.id.as_str(), m.sender.to_ascii_lowercase())),
            _ => None,
        }).collect();
        let ctx = SyncCtx { room: &room, keys: &keys, people: &people, senders: &senders };
        for (e, item) in &items {
            let seen_id = format!("{}:{}", e.author, e.id);
            if self.db.is_seen(room_id, &seen_id).await? {
                continue;
            }
            if !self.radica_ours(&p, &e.author).await? {
                if let Err(err) = self.radica_item_to_matrix(&p, &matrix_room, e, item, &ctx).await {
                    tracing::error!("bridging Radica entry {seen_id} of {room_id} to Matrix: {err:#}");
                }
            }
            self.db.mark_seen(room_id, &seen_id).await?;
            self.db.set_radica_last_entry_at(room_id, e.ts as i64).await?;
        }
        // The bridge may have been removed (an unlinked portal stops here).
        if self.db.radica_portal(room_id).await?.and_then(|p| p.matrix_room).is_some() {
            self.radica_sync_meta(&p, &matrix_room, &ctx).await?;
        }
        Ok(())
    }

    async fn radica_item_to_matrix(&self, p: &RadicaPortal, room: &RoomId, e: &rlog::Entry, item: &Item, cx: &SyncCtx<'_>) -> Result<()> {
        let ts = Some(e.ts);
        let author = e.author.to_ascii_lowercase();
        let first_event = |id: String| async move { anyhow::Ok(self.db.matrix_events(&p.room_id, &id).await?.into_iter().next().map(|(ev, _)| ev)) };
        match item {
            // A channel shows only its owner's and moderators' posts (`nativeRooms.ts`); Radica hides the rest.
            Item::Chat(_) if cx.room.is_channel && !cx.room.is_admin(&author) => {}
            Item::Chat(m) => {
                let puppet = self.radica_puppet(&author, p, room).await?;
                let Some(text) = m.open(cx.keys) else {
                    tracing::warn!("Radica message {} of {} in {} opens with none of the {} room keys the bridge holds", m.id, m.sender, p.room_id, cx.keys.len());
                    let text = "(a Radica message the bridge cannot decrypt: it does not hold the room key it was sealed with)";
                    self.send_content(&puppet, room, &RoomMessageEventContent::notice_plain(text), ts).await?;
                    return Ok(());
                };
                // Attachments first, then the caption; all of them stand for the one Radica message.
                let (tokens, caption) = crate::radica::media::parse(&text);
                let mut contents = Vec::new();
                for t in &tokens {
                    contents.push(self.radica_media_content(&puppet, room, t).await);
                }
                if !caption.is_empty() || tokens.is_empty() {
                    contents.push(format::radica_to_matrix(&caption, cx.people));
                }
                let reply = match &m.reply_to {
                    Some(target) => first_event(target.clone()).await?,
                    None => None,
                };
                for (i, mut content) in contents.into_iter().enumerate() {
                    if let (0, Some(ev)) = (i, &reply) {
                        content.relates_to = Some(Relation::Reply(Reply::new(InReplyTo::new(eid(ev)?))));
                    }
                    let ev = self.send_content(&puppet, room, &content, ts).await?;
                    self.db.insert_message(ev.as_str(), room.as_str(), &p.room_id, &m.id, i as i64).await?;
                }
            }
            Item::Edit { message, text } => {
                if cx.senders.get(message.as_str()) != Some(&author) {
                    return Ok(()); // only the sender edits
                }
                let Some(tev) = first_event(message.clone()).await? else { return Ok(()) };
                let Some(plain) = cx.keys.iter().find_map(|k| rc::open_text(k, text)) else { return Ok(()) };
                let puppet = self.radica_puppet(&author, p, room).await?;
                let content = format::radica_to_matrix(&plain, cx.people).make_replacement(ReplacementMetadata::new(eid(&tev)?, None));
                self.send_content(&puppet, room, &content, ts).await?;
            }
            Item::Delete { message } => {
                let sender = cx.senders.get(message.as_str());
                if sender != Some(&author) && !cx.room.is_admin(&author) {
                    return Ok(());
                }
                for (ev, r) in self.db.matrix_events(&p.room_id, message).await? {
                    self.mx.redact(&self.bot, &rid(&r)?, &eid(&ev)?, "deleted in Radica").await?;
                }
            }
            Item::React { message, emoji, on: true } => {
                let Some(tev) = first_event(message.clone()).await? else { return Ok(()) };
                if !self.db.reactions_of(&p.room_id, message, &author).await?.iter().any(|r| &r.emoji == emoji) {
                    let puppet = self.radica_puppet(&author, p, room).await?;
                    let ev = self.send_content(&puppet, room, &ReactionEventContent::new(Annotation::new(eid(&tev)?, emoji.clone())), ts).await?;
                    self.db.insert_reaction(&Reaction { matrix_event: ev.to_string(), room_owner: p.room_id.clone(), target: message.clone(), emoji: emoji.clone(), river_vk: author }).await?;
                }
            }
            Item::React { message, emoji, on: false } => {
                for r in self.db.reactions_of(&p.room_id, message, &author).await? {
                    if &r.emoji == emoji {
                        let puppet = self.radica_puppet(&author, p, room).await?;
                        self.mx.redact(&puppet, room, &eid(&r.matrix_event)?, "reaction removed in Radica").await?;
                        self.db.delete_reaction(&r.matrix_event, &p.room_id).await?;
                    }
                }
            }
            Item::Join if !self.radica_ours(p, &author).await? => {
                self.radica_puppet(&author, p, room).await?;
            }
            Item::Leave => {
                let mxid = self.radica_puppet_mxid(&author)?;
                if self.db.radica_puppet(mxid.as_str()).await?.is_some() {
                    self.db.forget_seen(&p.room_id, &format!("member:{author}")).await?;
                    self.mx.leave(&mxid, room, Some("left the Radica group")).await?;
                }
            }
            Item::Kick { target } if !cx.room.members.contains(target) && cx.room.is_admin(&author) => {
                if *target == rc::pub_hex(&self.radica_member(p)?.verifying_key()) {
                    self.notice(room, "The bridge was removed from the Radica group, so this room is no longer bridged.").await;
                    self.db.unlink_radica_portal(&p.room_id, now_ms() as i64).await?;
                    return Ok(());
                }
                if let Some(persona) = self.db.radica_persona_by_pubkey(target).await? {
                    self.mx.kick(&self.bot, room, &uid(&persona.matrix_user)?, "removed from the Radica group").await?;
                } else if self.db.radica_puppet(self.radica_puppet_mxid(target)?.as_str()).await?.is_some() {
                    self.db.forget_seen(&p.room_id, &format!("member:{target}")).await?;
                    self.mx.kick(&self.bot, room, &self.radica_puppet_mxid(target)?, "removed from the Radica group").await?;
                }
            }
            Item::RoomChanged | Item::Join | Item::Kick { .. } => {}
        }
        Ok(())
    }

    /// Name, topic, avatar and pin of the Matrix room follow the group (each set once per value).
    async fn radica_sync_meta(&self, p: &RadicaPortal, room: &RoomId, cx: &SyncCtx<'_>) -> Result<()> {
        let open = |sealed: &str| cx.keys.iter().find_map(|k| rc::open_text(k, sealed));
        let changed = |what: &str, v: &str| {
            let id = format!("meta:{what}:{}", blake3::hash(v.as_bytes()).to_hex());
            async move { self.db.mark_seen(&p.room_id, &id).await }
        };
        if let Some(name) = open(&cx.room.name_encrypted) {
            if changed("name", &name).await? {
                self.mx.set_state(&self.bot, room, "m.room.name", "", &json!({"name": name})).await?;
            }
        }
        let topic = cx.room.description.as_deref().and_then(open).unwrap_or_default();
        if changed("topic", &topic).await? {
            self.mx.set_state(&self.bot, room, "m.room.topic", "", &json!({"topic": topic})).await?;
        }
        let avatar = cx.room.avatar_url.clone().unwrap_or_default();
        if changed("avatar", &avatar).await? {
            let url = match avatar.is_empty() {
                true => None,
                false => self.upload_data_uri(&self.bot, &avatar).await.map_err(|e| tracing::debug!("group avatar: {e:#}")).ok(),
            };
            self.mx.set_state(&self.bot, room, "m.room.avatar", "", &json!(url.map(|u| json!({"url": u})).unwrap_or(json!({})))).await?;
        }
        let pin = cx.room.pinned.clone().unwrap_or_default();
        if changed("pin", &pin).await? {
            let events: Vec<String> = match pin.is_empty() {
                true => Vec::new(),
                false => self.db.matrix_events(&p.room_id, &pin).await?.into_iter().take(1).map(|(e, _)| e).collect(),
            };
            self.mx.set_state(&self.bot, room, "m.room.pinned_events", "", &json!({"pinned": events})).await?;
        }
        Ok(())
    }

    /// Remove `target` from the group and rotate its key (the bridge's member must be the group's creator or a
    /// moderator): everyone else gets the new key, sealed to their encryption key (`privateRooms.ts` kick).
    async fn radica_kick(&self, p: &RadicaPortal, room: &Room, target: &str) -> Result<()> {
        let member = self.radica_member(p)?;
        let me = rc::pub_hex(&member.verifying_key());
        let keys = self.radica_keys(p, room).await?;
        let new_key = rc::new_room_key();
        let mut sealed = serde_json::Map::new();
        for m in room.members.iter().filter(|m| *m != target) {
            let enc = match self.radica_profile_enc(m).await {
                Some(e) => e,
                None => rc::parse_pub(m)?,
            };
            sealed.insert(m.clone(), json!(rc::seal_key(&member, &enc, &new_key)));
        }
        let name = keys.iter().find_map(|k| rc::open_text(k, &room.name_encrypted)).unwrap_or_default();
        let mut body = json!({"type": "room_kick", "roomId": p.room_id, "target": target, "name_encrypted": rc::seal_text(&new_key, &name), "encrypted_keys": sealed});
        if let Some(desc) = room.description.as_deref().and_then(|d| keys.iter().find_map(|k| rc::open_text(k, d))) {
            body["description_encrypted"] = json!(rc::seal_text(&new_key, &desc));
        }
        if room.creator != me {
            body["keys_enc_pub"] = json!(me);
        }
        let e = self.radica_append(&p.room_id, &member, &body).await?;
        self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
        self.remember_room_key(&p.room_id, &new_key).await
    }

    /// The key a person's profile says to seal to (`enc_pub`), if they published one.
    async fn radica_profile_enc(&self, pk: &str) -> Option<VerifyingKey> {
        let vk = rc::parse_pub(pk).ok()?;
        let bytes = self.radica.node.get(&Contract::feed(&vk, &self.cfg.radica.app_path)).await.ok()??;
        let v: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        rc::parse_pub(v["profile"]["enc_pub"].as_str()?).ok()
    }

    /// A Matrix member event in a Radica portal: kicks and bans remove the person's persona from the group (when
    /// the bridge may), leaving takes the persona out, a rename renames the persona.
    pub(super) async fn radica_member_event(&self, p: &RadicaPortal, m: &OriginalRoomMemberEvent) -> Result<()> {
        let (sender, target) = (&m.sender, &m.state_key);
        let Some(persona) = self.db.radica_persona(target.as_str()).await? else { return Ok(()) };
        let room = self.radica_room(&p.room_id).await?;
        if !room.members.contains(&persona.pubkey) {
            return Ok(());
        }
        match m.content.membership {
            MembershipState::Ban | MembershipState::Leave if sender != target => {
                let matrix_room = rid(p.matrix_room.as_deref().unwrap_or_default())?;
                if !room.is_admin(&rc::pub_hex(&self.radica_member(p)?.verifying_key())) {
                    self.notice(&matrix_room, &format!("{target} was removed here, but only the Radica group's owner and moderators can remove people from it, so they stay in the group.")).await;
                    return Ok(());
                }
                match self.radica_kick(p, &room, &persona.pubkey).await {
                    Ok(()) => self.notice(&matrix_room, &format!("{target} was removed from the Radica group too, and its key was changed.")).await,
                    Err(e) => self.notice(&matrix_room, &format!("{target} was removed here, but removing them from the Radica group failed: {e:#}")).await,
                }
                Ok(())
            }
            MembershipState::Leave => {
                let key = self.mk.open_key(&format!("radica_personas|{target}"), &persona.signing_key)?;
                let e = self.radica_append(&p.room_id, &key, &json!({"type": "room_leave", "roomId": p.room_id})).await?;
                self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await.map(drop)
            }
            // A display name change: the persona's profile follows.
            MembershipState::Join if sender == target => self.radica_persona(target).await.map(drop),
            _ => Ok(()),
        }
    }

    /// The Matrix room's name or topic changed: the group follows, if the bridge's member may change them (name:
    /// the creator, by republishing the descriptor; topic: creator or moderator, `room_info`).
    pub(super) async fn radica_state_event(&self, p: &RadicaPortal, ev: &AnyStateEvent) -> Result<()> {
        let member = self.radica_member(p)?;
        let me = rc::pub_hex(&member.verifying_key());
        let room = self.radica_room(&p.room_id).await?;
        let Some(key) = room.open_key(&member) else { return Ok(()) };
        let (body, what, value) = match ev {
            AnyStateEvent::RoomName(StateEvent::Original(n)) if room.creator == me => {
                let mut r = room.clone();
                r.name_encrypted = rc::seal_text(&key, &n.content.name);
                (json!({"type": "private_room", "room": r}), "name", n.content.name.clone())
            }
            AnyStateEvent::RoomTopic(StateEvent::Original(t)) if room.is_admin(&me) => {
                let topic = t.content.topic.clone();
                let enc = if topic.is_empty() { String::new() } else { rc::seal_text(&key, &format::clip(&topic, 500)) };
                (json!({"type": "room_info", "roomId": p.room_id, "id": format!("{}", now_ms()), "description_encrypted": enc}), "topic", topic)
            }
            _ => return Ok(()),
        };
        // Our own change coming back from Radica must not bounce.
        self.db.mark_seen(&p.room_id, &format!("meta:{what}:{}", blake3::hash(value.as_bytes()).to_hex())).await?;
        let e = self.radica_append(&p.room_id, &member, &body).await?;
        self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await.map(drop)
    }

    /// A Radica attachment as a Matrix message from `puppet`: fetched from Freenet, decrypted, and uploaded
    /// (encrypted again in encrypted rooms). A notice when it cannot be fetched.
    async fn radica_media_content(&self, puppet: &UserId, room: &RoomId, t: &crate::radica::media::Token) -> RoomMessageEventContent {
        use crate::radica::media::Kind;
        use ruma::events::room::message::{AudioInfo, AudioMessageEventContent, FileInfo, FileMessageEventContent, ImageMessageEventContent, VideoInfo, VideoMessageEventContent};
        use ruma::events::room::ImageInfo;
        let res = async {
            let Some(bytes) = crate::radica::media::fetch(&self.radica.node, &t.hash, &t.key).await? else { return anyhow::Ok(None) };
            let size = ruma::UInt::try_from(bytes.len() as u64).ok();
            let secs = |d: f64| std::time::Duration::from_millis((d * 1000.0) as u64);
            let name = match &t.kind {
                Kind::Img { .. } => format!("image.{}", t.mime.rsplit('/').next().unwrap_or("bin")),
                Kind::Audio { voice: true, .. } => "voice message".into(),
                Kind::Audio { .. } => format!("audio.{}", t.mime.rsplit('/').next().unwrap_or("bin")),
                Kind::File { name, .. } => name.clone(),
                Kind::Vnote { .. } => "video message.mp4".into(),
            };
            let source = self.matrix_media_source(puppet, room, bytes, &t.mime, &name).await?;
            let msgtype = match &t.kind {
                Kind::Img { width, height } => {
                    let mut info = ImageInfo::new();
                    (info.mimetype, info.size) = (Some(t.mime.clone()), size);
                    if *width > 0 && *height > 0 {
                        (info.width, info.height) = (Some((*width).into()), Some((*height).into()));
                    }
                    let mut c = ImageMessageEventContent::new(name, source);
                    c.info = Some(Box::new(info));
                    MessageType::Image(c)
                }
                Kind::Audio { voice, duration, waveform } => {
                    let mut info = AudioInfo::new();
                    (info.mimetype, info.size, info.duration) = (Some(t.mime.clone()), size, Some(secs(*duration)));
                    let mut c = AudioMessageEventContent::new(name, source);
                    c.info = Some(Box::new(info));
                    if *voice {
                        // MSC3245 voice message: clients draw it with its waveform (levels 0–1024).
                        let mut audio = ruma::events::room::message::UnstableAudioDetailsContentBlock::new(secs(*duration), Vec::new());
                        audio.waveform = waveform.iter().map(|v| ruma::events::room::message::UnstableAmplitude::new(u16::from(*v) * 1024 / 15)).collect();
                        c.audio = Some(audio);
                        c.voice = Some(ruma::events::room::message::UnstableVoiceContentBlock::new());
                    }
                    MessageType::Audio(c)
                }
                Kind::File { .. } => {
                    let mut info = FileInfo::new();
                    (info.mimetype, info.size) = (Some(t.mime.clone()), size);
                    let mut c = FileMessageEventContent::new(name, source);
                    c.info = Some(Box::new(info));
                    MessageType::File(c)
                }
                Kind::Vnote { duration, poster } => {
                    let mut info = VideoInfo::new();
                    (info.mimetype, info.size, info.duration) = (Some(t.mime.clone()), size, Some(secs(*duration)));
                    // The poster frame (a JPEG sealed with the same key) is the video's thumbnail.
                    if let Some(poster) = poster {
                        if let Some(jpeg) = crate::radica::media::fetch(&self.radica.node, poster, &t.key).await? {
                            let mut thumb = ruma::events::room::ThumbnailInfo::new();
                            (thumb.mimetype, thumb.size) = (Some("image/jpeg".into()), ruma::UInt::try_from(jpeg.len() as u64).ok());
                            info.thumbnail_source = Some(self.matrix_media_source(puppet, room, jpeg, "image/jpeg", "poster.jpg").await?);
                            info.thumbnail_info = Some(Box::new(thumb));
                        }
                    }
                    let mut c = VideoMessageEventContent::new(name, source);
                    c.info = Some(Box::new(info));
                    MessageType::Video(c)
                }
            };
            Ok(Some(RoomMessageEventContent::new(msgtype)))
        };
        match res.await {
            Ok(Some(c)) => c,
            Ok(None) => RoomMessageEventContent::notice_plain("(a Radica attachment the bridge could not fetch from Freenet)"),
            Err(e) => {
                tracing::warn!("bridging Radica attachment {}: {e:#}", t.hash);
                RoomMessageEventContent::notice_plain("(a Radica attachment the bridge could not bridge)")
            }
        }
    }

    /// Upload a file for a message in `room`: encrypted (an `EncryptedFile`) when the room is.
    async fn matrix_media_source(&self, as_user: &UserId, room: &RoomId, bytes: Vec<u8>, mime: &str, name: &str) -> Result<MediaSource> {
        if !self.is_encrypted(as_user, room).await? {
            return Ok(MediaSource::Plain(self.mx.upload(as_user, bytes, mime, Some(name)).await?));
        }
        use std::io::Read;
        let mut reader = std::io::Cursor::new(bytes);
        let mut enc = matrix_sdk_crypto::AttachmentEncryptor::new(&mut reader);
        let mut ciphertext = Vec::new();
        enc.read_to_end(&mut ciphertext)?;
        let info = enc.finish();
        let url = self.mx.upload(as_user, ciphertext, "application/octet-stream", None).await?;
        Ok(MediaSource::Encrypted(Box::new(ruma::events::room::EncryptedFile::new(url, info.encryption_info, info.hashes))))
    }

    /// The bytes of a Matrix file (decrypted, for files from encrypted rooms).
    async fn matrix_media_bytes(&self, source: &MediaSource) -> Result<Vec<u8>> {
        use std::io::Read;
        let mxc = match source {
            MediaSource::Plain(m) => m,
            MediaSource::Encrypted(f) => &f.url,
        };
        let (server, id) = mxc.parts()?;
        let file = self.mx.download(&self.bot, server.as_str(), id).await?.file;
        Ok(match source {
            MediaSource::Plain(_) => file,
            MediaSource::Encrypted(f) => {
                let mut reader = std::io::Cursor::new(file);
                let mut plain = Vec::new();
                matrix_sdk_crypto::AttachmentDecryptor::new(&mut reader, (**f).clone().into()).map_err(|e| anyhow!("{e}"))?.read_to_end(&mut plain)?;
                plain
            }
        })
    }

    /// A Matrix file as Radica media: published to Freenet, as the token for the message text. `None` when the
    /// operator keeps that kind out of Radica (`[radica] media`): the message then carries a link.
    async fn radica_media_from_matrix(&self, msgtype: &MessageType) -> Result<Option<String>> {
        use crate::config::RadicaMedia;
        use crate::radica::media::{Kind, Token, AUDIO_MIMES, IMAGE_MIMES, MAX_FILE};
        let Some((source, mimetype)) = format::media(msgtype) else { return Ok(None) };
        let is_image = matches!(msgtype, MessageType::Image(_));
        match self.cfg.radica.media {
            RadicaMedia::Off => return Ok(None),
            RadicaMedia::Files if is_image => return Ok(None),
            _ => {}
        }
        let mime = mimetype.unwrap_or("application/octet-stream").to_ascii_lowercase();
        let bytes = self.matrix_media_bytes(source).await?;
        if bytes.len() > MAX_FILE {
            return Ok(None);
        }
        let as_file = |name: &str| Kind::File { size: bytes.len() as u64, name: name.to_string() };
        let kind = match msgtype {
            MessageType::Image(c) if IMAGE_MIMES.contains(&mime.as_str()) => {
                let info = c.info.as_deref();
                Kind::Img { width: info.and_then(|i| i.width).map_or(0, |w| u64::from(w) as u32), height: info.and_then(|i| i.height).map_or(0, |h| u64::from(h) as u32) }
            }
            MessageType::Audio(c) if AUDIO_MIMES.contains(&mime.as_str()) => Kind::Audio {
                voice: c.voice.is_some(),
                duration: c.info.as_deref().and_then(|i| i.duration).or(c.audio.as_ref().map(|a| a.duration)).map_or(0.0, |d| d.as_secs_f64()),
                waveform: c.audio.as_ref().map(|a| waveform_levels(&a.waveform)).unwrap_or_default(),
            },
            MessageType::Image(c) => as_file(c.filename.as_deref().unwrap_or(&c.body)),
            MessageType::Audio(c) => as_file(c.filename.as_deref().unwrap_or(&c.body)),
            MessageType::Video(c) => as_file(c.filename.as_deref().unwrap_or(&c.body)),
            MessageType::File(c) => as_file(c.filename.as_deref().unwrap_or(&c.body)),
            _ => return Ok(None),
        };
        let mime = if mime.bytes().all(|b| b.is_ascii_alphanumeric() || b"/+.-".contains(&b)) { mime } else { "application/octet-stream".into() };
        let (hash, key) = crate::radica::media::publish(&self.radica.node, &bytes).await?;
        Ok(Some(Token { kind, mime, hash, key }.encode()))
    }

    // ---- Matrix → Radica

    /// A Matrix user's Radica persona (one for all groups), made on first use. Its profile follows their Matrix
    /// display name.
    pub(super) async fn radica_persona(&self, user: &UserId) -> Result<SigningKey> {
        let aad = format!("radica_personas|{user}");
        let (key, published) = match self.db.radica_persona(user.as_str()).await? {
            Some(p) => (self.mk.open_key(&aad, &p.signing_key)?, p.profile),
            None => {
                let key = SigningKey::generate(&mut rand::rngs::OsRng);
                self.db
                    .insert_radica_persona(&crate::db::RadicaPersona { matrix_user: user.to_string(), pubkey: rc::pub_hex(&key.verifying_key()), signing_key: self.mk.seal_key(&aad, &key), profile: None })
                    .await?;
                // Its inbox exists from the start, so the bridge can subscribe to it before anyone writes there.
                let pk = rc::pub_hex(&key.verifying_key());
                let inbox = Contract::log(&format!("inbox/{pk}"), &self.cfg.radica.app_path);
                self.radica.node.put(&inbox, br#"{"entries":{}}"#.to_vec()).await.context("creating a Radica inbox")?;
                self.radica_watch_inbox(&pk);
                (key, None)
            }
        };
        // A River person relayed through a room bridged to both keeps their puppet's name ("… (River)").
        let relayed = self.puppet_network(user).is_some();
        let name = match relayed {
            true => format::clip(&self.sender_name(user).await, 100),
            false => format!("{}{MATRIX_SUFFIX}", format::clip(&self.sender_name(user).await, 100 - MATRIX_SUFFIX.len())),
        };
        // A name set with `nick` (no automatic suffix) stays.
        let custom = !relayed && published.as_deref().is_some_and(|p| !p.ends_with(MATRIX_SUFFIX));
        if !custom && published.as_deref() != Some(name.as_str()) {
            let c = Contract::feed(&key.verifying_key(), &self.cfg.radica.app_path);
            self.radica.node.put(&c, crate::radica::profile::state(&key, &name, "", now_ms())).await.context("publishing a Radica profile")?;
            self.db.set_radica_persona_profile(user.as_str(), &name).await?;
        }
        Ok(key)
    }

    /// A Matrix user's persona, a member of the group: it joins with the current room key the first time.
    async fn radica_member_persona(&self, p: &RadicaPortal, room: &Room, user: &UserId) -> Result<(SigningKey, RoomKey)> {
        let persona = self.radica_persona(user).await?;
        let key = room.open_key(&self.radica_member(p)?).ok_or_else(|| anyhow!("the bridge no longer holds the key of Radica group {}", p.room_id))?;
        let pk = rc::pub_hex(&persona.verifying_key());
        if !room.members.contains(&pk) {
            let e = self.radica_append(&p.room_id, &persona, &rroom::join_body(&persona, &p.room_id, &key)).await.context("joining the Radica group")?;
            self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
        }
        Ok((persona, key))
    }

    async fn radica_room(&self, room_id: &str) -> Result<Room> {
        let st = self.radica_state(room_id).await?;
        rroom::fold(&st.ordered(), room_id).ok_or_else(|| anyhow!("Radica group {room_id} has no descriptor"))
    }

    /// A Matrix event in a Radica portal.
    pub(super) async fn radica_from_matrix(&self, p: &RadicaPortal, sender: &UserId, ev: &AnyMessageLikeEvent) -> Result<()> {
        match ev {
            AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(m)) => match &m.content.relates_to {
                Some(Relation::Replacement(r)) => self.radica_edit_from_matrix(p, sender, &r.event_id, &r.new_content.msgtype).await,
                _ => self.radica_message_from_matrix(p, sender, m).await,
            },
            AnyMessageLikeEvent::Reaction(MessageLikeEvent::Original(r)) => {
                let Annotation { event_id: target_ev, key, .. } = &r.content.relates_to;
                let Some((_, target)) = self.db.radica_message(target_ev.as_str()).await? else { return Ok(()) };
                // Radica takes 16 reactions; Matrix clients often drop the emoji variation selector.
                let Some(emoji) = rroom::REACTIONS.iter().find(|e| e.trim_end_matches('\u{fe0f}') == key.trim_end_matches('\u{fe0f}')) else {
                    if self.warned.lock().unwrap().insert((r.room_id.to_string(), "radica-reactions".into())) {
                        self.notice(&r.room_id, &format!("Radica only has these reactions, so others are not sent: {}", rroom::REACTIONS.join(" "))).await;
                    }
                    return Ok(());
                };
                let room = self.radica_room(&p.room_id).await?;
                let (persona, _) = self.radica_member_persona(p, &room, sender).await?;
                let e = self.radica_append(&p.room_id, &persona, &json!({"type": "chat_react", "roomId": p.room_id, "messageId": target, "emoji": emoji, "on": true})).await?;
                self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
                self.db.insert_reaction(&Reaction { matrix_event: r.event_id.to_string(), room_owner: p.room_id.clone(), target, emoji: emoji.to_string(), river_vk: e.author }).await
            }
            AnyMessageLikeEvent::RoomRedaction(RoomRedactionEvent::Original(r)) => {
                let Some(redacts) = r.redacts.as_ref().or(r.content.redacts.as_ref()) else { return Ok(()) };
                let persona = self.radica_persona(sender).await?;
                let pk = rc::pub_hex(&persona.verifying_key());
                if let Some(rc_) = self.db.reaction(redacts.as_str(), &p.room_id).await? {
                    if rc_.river_vk != pk {
                        return Ok(()); // someone else's reaction: Radica has no moderator removal of reactions
                    }
                    let e = self.radica_append(&p.room_id, &persona, &json!({"type": "chat_react", "roomId": p.room_id, "messageId": rc_.target, "emoji": rc_.emoji, "on": false})).await?;
                    self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
                    return self.db.delete_reaction(redacts.as_str(), &p.room_id).await;
                }
                // Radica lets the sender (or a group admin, which a persona is not) delete a message.
                for (_, id) in self.db.river_parts(redacts.as_str(), &p.room_id).await? {
                    let e = self.radica_append(&p.room_id, &persona, &json!({"type": "chat_delete", "roomId": p.room_id, "messageId": id})).await?;
                    self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn radica_edit_from_matrix(&self, p: &RadicaPortal, sender: &UserId, target: &EventId, new: &MessageType) -> Result<()> {
        let parts = self.db.river_parts(target.as_str(), &p.room_id).await?;
        let Some((_, first)) = parts.first() else { return Ok(()) };
        self.remember_media(new).await?;
        let room = self.radica_room(&p.room_id).await?;
        let people = self.radica_people(p, &room).await?;
        let pill = |u: &UserId| people.iter().find(|x| x.matrix == u).map(|x| format!("@{}", x.key));
        let Some(text) = format::matrix_to_river(new, false, &self.sender_name(sender).await, &pill, &|s| self.media_link(s)) else { return Ok(()) };
        let (persona, key) = self.radica_member_persona(p, &room, sender).await?;
        // ponytail: the whole new text replaces the first part; later parts of a long message stay.
        let e = self.radica_append(&p.room_id, &persona, &json!({"type": "chat_edit", "roomId": p.room_id, "messageId": first, "text": rc::seal_text(&key, &text)})).await?;
        self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
        Ok(())
    }

    async fn radica_message_from_matrix(&self, p: &RadicaPortal, sender: &UserId, m: &OriginalRoomMessageEvent) -> Result<()> {
        let reply_ev = match &m.content.relates_to {
            Some(Relation::Reply(r)) => Some(&r.in_reply_to.event_id),
            _ => None,
        };
        self.remember_media(&m.content.msgtype).await?;
        let room = self.radica_room(&p.room_id).await?;
        let people = self.radica_people(p, &room).await?;
        let pill = |u: &UserId| people.iter().find(|x| x.matrix == u).map(|x| format!("@{}", x.key));
        let token = match self.radica_media_from_matrix(&m.content.msgtype).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("sending a Matrix file to Radica: {e:#}; sending a link instead");
                None
            }
        };
        let text = match (token, &m.content.msgtype) {
            // A caption (MSC2530: a body that is not the file name) goes after the attachment.
            (Some(t), mt) => match media_caption(mt) {
                Some(c) => format!("{t}\n{c}"),
                None => t,
            },
            (None, _) => match format::matrix_to_river(&m.content.msgtype, reply_ev.is_some(), &self.sender_name(sender).await, &pill, &|s| self.media_link(s)) {
                Some(t) => t,
                None => return Ok(()),
            },
        };
        if room.is_channel && !room.is_admin(&rc::pub_hex(&self.radica_persona(sender).await?.verifying_key())) {
            self.notice(&m.room_id, "Only the channel's owner and moderators can post in a Radica broadcast channel; that message was not sent.").await;
            return Ok(());
        }
        let (persona, key) = self.radica_member_persona(p, &room, sender).await?;
        let reply_to = match reply_ev {
            Some(e) => self.db.radica_message(e.as_str()).await?.map(|(_, id)| id),
            None => None,
        };
        for (i, part) in split_radica(&text).into_iter().enumerate() {
            let msg = ChatMessage::new(&persona, &p.room_id, &key, &part, if i == 0 { reply_to.clone() } else { None }, now_ms());
            let e = self.radica_append(&p.room_id, &persona, &json!({"type": "chat", "message": msg})).await?;
            self.db.mark_seen(&p.room_id, &format!("{}:{}", e.author, e.id)).await?;
            self.db.insert_message(m.event_id.as_str(), m.room_id.as_str(), &p.room_id, &msg.id, i as i64).await?;
        }
        Ok(())
    }
}

/// The caption of a Matrix file message: its body, when the file name is given apart (MSC2530).
fn media_caption(mt: &MessageType) -> Option<String> {
    let (body, filename) = match mt {
        MessageType::Image(c) => (&c.body, &c.filename),
        MessageType::Audio(c) => (&c.body, &c.filename),
        MessageType::Video(c) => (&c.body, &c.filename),
        MessageType::File(c) => (&c.body, &c.filename),
        _ => return None,
    };
    filename.as_ref().filter(|f| *f != body).map(|_| body.clone())
}

/// MSC1767 waveform amplitudes (0–1024) as Radica's 0–15 levels, at most 32.
fn waveform_levels(w: &[ruma::events::room::message::UnstableAmplitude]) -> Vec<u8> {
    if w.is_empty() {
        return Vec::new();
    }
    let step = w.len().div_ceil(28);
    w.chunks(step).take(32).map(|c| (c.iter().map(|a| u64::from(a.get())).max().unwrap_or(0) * 15 / 1024).min(15) as u8).collect()
}

/// Text cut to fit Radica's 64 KiB entry: sealed text is hex (twice the bytes) inside a JSON message.
fn split_radica(text: &str) -> Vec<String> {
    const MAX: usize = 30_000;
    let mut parts = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        let part = format::clip(rest, MAX);
        let cut = match part.len() < rest.len() { true => part.rfind(char::is_whitespace).filter(|w| *w > MAX / 2).unwrap_or(part.len()), false => part.len() };
        parts.push(rest[..cut].trim_end().to_string());
        rest = rest[cut..].trim_start();
    }
    parts
}
