//! Bridge core: routes Matrix events to River and River updates to Matrix.
//!
//! ponytail: one task handles every event in order (no per-room queues). Simple and race-free;
//! split into per-portal queues if a busy deployment needs the throughput.
use crate::commands::{self, Command};
use crate::config::{Config, Level};
use crate::crypto::MasterKey;
use crate::db::{Db, DmPortal, MatrixPuppet, Portal, Reaction, RiverPuppet};
use crate::format;
use crate::matrix::{self, Matrix};
use crate::e2ee::{Crypto, Decrypted};
use crate::river::{self, Author, Content, DmBody, DmItem, River, RoomItem};
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use river_core::room_state::message::RoomMessageBody;
use river_core::room_state::member::MemberId;
use river_core::room_state::ChatRoomStateV1;
use ruma::api::client::room::create_room::v3::{Request as CreateRoom, RoomPreset};
use ruma::api::client::room::create_room::RoomPowerLevelsContentOverride;
use ruma::events::reaction::ReactionEventContent;
use ruma::events::relation::{Annotation, InReplyTo, Reply};
use ruma::events::room::member::{MembershipState, OriginalRoomMemberEvent};
use ruma::events::room::MediaSource;
use ruma::events::room::message::{MessageType, OriginalRoomMessageEvent, Relation, ReplacementMetadata, RoomMessageEventContent};
use ruma::events::room::redaction::RoomRedactionEvent;
use ruma::events::{AnyMessageLikeEvent, AnyStateEvent, AnyTimelineEvent, MessageLikeEvent, MessageLikeEventContent, StateEvent};
use ruma::serde::Raw;
use ruma::{EventId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub const BRIDGE_NICK: &str = "maplesyrup bridge";
/// Ends the River nickname the bridge gives a Matrix user.
const MATRIX_SUFFIX: &str = " [matrix]";
const CRYPTO_KEY_CONTEXT: &str = "maplesyrup 2026-12 matrix crypto stores";
/// How long an encrypted event waits for its room key before the room is told it was lost.
const KEY_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
const MEDIA_KEY_CONTEXT: &str = "maplesyrup 2026-12 media link signatures";
const KIND_RIVER: &str = "river";
/// Room for the reply envelope (target id, CBOR framing) inside River's message limit.
const REPLY_OVERHEAD: usize = 64;

pub struct Bridge {
    cfg: Config,
    db: Db,
    mk: Arc<MasterKey>,
    /// Signs media links (see `matrix::media_link`).
    media_key: std::sync::Arc<zeroize::Zeroizing<[u8; 32]>>,
    river: River,
    mx: Matrix,
    bot: OwnedUserId,
    river_tx: mpsc::UnboundedSender<VerifyingKey>,
    watchers: Mutex<HashMap<String, JoinHandle<()>>>,
    /// (room, user) pairs already told they may not use the bridge.
    warned: Mutex<HashSet<(String, String)>>,
    crypto: Crypto,
    /// Whether rooms are end-to-end encrypted, as learned (encryption cannot be turned off).
    encrypted: Mutex<HashMap<OwnedRoomId, bool>>,
    /// Encrypted events whose room key has not arrived yet.
    pending: Mutex<Vec<(std::time::Instant, matrix::Incoming)>>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
        }
    }
}

/// A started bridge, running on its own thread. Dropping it stops the bridge.
pub struct Running {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    done: tokio::sync::oneshot::Receiver<Result<()>>,
}

impl Running {
    /// Run until the bridge fails.
    pub async fn wait(mut self) -> Result<()> {
        (&mut self.done).await.unwrap_or_else(|_| bail!("bridge thread died"))
    }

    /// Stop and wait until everything (sockets, database) is released.
    pub async fn stop(mut self) {
        self.stop.take();
        let _ = (&mut self.done).await;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.take();
    }
}

// Database rows keep Matrix ids as text; these turn them back into ruma ids.
fn rid(s: &str) -> Result<OwnedRoomId> {
    RoomId::parse(s).with_context(|| format!("stored room id {s}"))
}
fn uid(s: &str) -> Result<OwnedUserId> {
    UserId::parse(s).with_context(|| format!("stored user id {s}"))
}
fn eid(s: &str) -> Result<OwnedEventId> {
    EventId::parse(s).with_context(|| format!("stored event id {s}"))
}

/// Initial state that makes a new room end-to-end encrypted (Megolm).
fn encryption_state() -> Result<Raw<ruma::events::AnyInitialStateEvent>> {
    Ok(Raw::new(&json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}}))?.cast_unchecked())
}

/// Rough human duration for `status`.
fn ago(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..60 => format!("{s}s"),
        60..3600 => format!("{}m", s / 60),
        3600..86400 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86400),
    }
}

fn millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub async fn run(cfg: Config) -> Result<()> {
    start(cfg).await?.wait().await
}

/// Start the bridge on a dedicated thread with a single-threaded runtime: riverctl's futures are
/// not `Send`, so the core loop cannot live on a multi-threaded runtime.
pub async fn start(cfg: Config) -> Result<Running> {
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<()>>();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Result<()>>();
    std::thread::Builder::new().name("maplesyrup".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                let _ = ready_tx.send(Err(e.into()));
                return;
            }
        };
        let res = rt.block_on(async move {
            let parts = match setup(cfg).await {
                Ok(p) => {
                    let _ = ready_tx.send(Ok(()));
                    p
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return Ok(());
                }
            };
            tokio::select! {
                r = core_loop(parts) => r,
                _ = stop_rx => Ok(()),
            }
        });
        let _ = done_tx.send(res);
    })?;
    ready_rx.await.map_err(|_| anyhow!("bridge thread died during startup"))??;
    Ok(Running { stop: Some(stop_tx), done: done_rx })
}

struct Parts {
    bridge: Bridge,
    mx_rx: mpsc::UnboundedReceiver<matrix::Incoming>,
    keys_rx: mpsc::UnboundedReceiver<OwnedRoomId>,
    river_rx: mpsc::UnboundedReceiver<VerifyingKey>,
    server: JoinHandle<Result<()>>,
}

async fn setup(cfg: Config) -> Result<Parts> {
    let mk = Arc::new(MasterKey::load(&cfg.keys.source)?);
    let db = Db::connect(&cfg.database).await?;
    db.check_master_key(&mk).await?;
    river::create_private_dir_all(&cfg.data_dir)?;
    let river = River::connect(&cfg.river.node_url, &cfg.data_dir).await?;
    let mx = Matrix::connect(&cfg.matrix.homeserver_url, &cfg.matrix.as_token).await.context("reaching the homeserver")?;

    let listener = tokio::net::TcpListener::bind(&cfg.matrix.listen).await.with_context(|| format!("binding {}", cfg.matrix.listen))?;
    let (mx_tx, mx_rx) = mpsc::unbounded_channel::<matrix::Incoming>();
    let (keys_tx, keys_rx) = mpsc::unbounded_channel::<OwnedRoomId>();
    let (river_tx, river_rx) = mpsc::unbounded_channel::<VerifyingKey>();
    let bot = UserId::parse(cfg.bot_mxid()).context("bot user id")?;
    let media_key = std::sync::Arc::new(mk.derive(MEDIA_KEY_CONTEXT));
    let server = tokio::spawn(matrix::serve(
        listener,
        matrix::AsState {
            hs_token: cfg.matrix.hs_token.clone(),
            db: db.clone(),
            tx: mx_tx,
            user_prefix: cfg.matrix.puppet_prefix.clone(),
            mx: mx.clone(),
            bot: bot.clone(),
            media_key: media_key.clone(),
            mk: mk.clone(),
        },
    ));

    mx.register(&bot).await.context("registering the bridge bot (is the appservice registered?)")?;
    mx.set_displayname(&bot, BRIDGE_NICK).await?;
    let crypto = Crypto::new(mx.clone(), cfg.data_dir.join("crypto"), mk.derive(CRYPTO_KEY_CONTEXT), keys_tx);
    crypto.prepare(&bot).await?;
    crypto.resume(&cfg.matrix.server_name).await?;

    let bridge = Bridge {
        cfg,
        db,
        mk,
        media_key,
        river,
        mx,
        bot,
        river_tx,
        watchers: Mutex::default(),
        warned: Mutex::default(),
        crypto,
        encrypted: Mutex::default(),
        pending: Mutex::default(),
    };
    for p in bridge.db.portals().await? {
        let owner = river::parse_vk(&p.room_owner)?;
        bridge.watch(owner).await?;
        // Catch up on whatever happened while we were down.
        let _ = bridge.river_tx.send(owner);
    }
    tracing::info!("maplesyrup running as {}", bridge.bot);
    Ok(Parts { bridge, mx_rx, keys_rx, river_rx, server })
}

async fn core_loop(parts: Parts) -> Result<()> {
    let Parts { bridge, mut mx_rx, mut keys_rx, mut river_rx, mut server } = parts;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
    loop {
        tokio::select! {
            r = &mut server => {
                r.map_err(|e| anyhow!("appservice server panicked: {e}"))??;
                bail!("appservice server stopped");
            }
            ev = mx_rx.recv() => {
                let Some((ev, raw)) = ev else { bail!("appservice server stopped") };
                bridge.incoming(&ev, &raw).await;
            }
            room = keys_rx.recv() => {
                let Some(room) = room else { bail!("encryption stopped") };
                bridge.retry_pending(&room).await;
            }
            _ = tick.tick() => bridge.expire_pending().await,
            owner = river_rx.recv() => {
                let Some(owner) = owner else { bail!("River watchers stopped") };
                // Coalesce queued notifications for the same rooms.
                let mut owners = vec![owner];
                while let Ok(o) = river_rx.try_recv() {
                    if !owners.contains(&o) { owners.push(o) }
                }
                for o in owners {
                    if let Err(e) = bridge.sync_room(&o).await {
                        tracing::error!("syncing River room {}: {e:#}", river::vk_str(&o));
                    }
                }
            }
        }
    }
}

impl Bridge {
    async fn watch(&self, owner: VerifyingKey) -> Result<()> {
        let handle = self.river.watch(owner, self.river_tx.clone()).await?;
        if let Some(old) = self.watchers.lock().unwrap().insert(river::vk_str(&owner), handle) {
            old.abort();
        }
        Ok(())
    }

    fn unwatch(&self, owner: &str) {
        if let Some(h) = self.watchers.lock().unwrap().remove(owner) {
            h.abort();
        }
    }

    fn is_ours(&self, user: &UserId) -> bool {
        *user == *self.bot || (user.localpart().starts_with(&self.cfg.matrix.puppet_prefix) && user.server_name() == self.cfg.matrix.server_name.as_str())
    }

    fn level(&self, user: &UserId) -> Option<Level> {
        self.cfg.level(user.as_str())
    }

    /// The Matrix puppet user of a River member.
    fn puppet_mxid(&self, vk: &VerifyingKey) -> Result<OwnedUserId> {
        Ok(UserId::parse(format!("@{}:{}", format::puppet_localpart(&self.cfg.matrix.puppet_prefix, vk), self.cfg.matrix.server_name))?)
    }

    /// Post a notice: as the bot, or in a DM portal (where the bot is not a member) as the River
    /// member's puppet.
    async fn notice(&self, room: &RoomId, text: &str) {
        let sender = match self.db.dm_by_room(room.as_str()).await {
            Ok(Some(d)) => river::parse_vk(&d.river_vk).and_then(|vk| self.puppet_mxid(&vk)),
            Ok(None) => Ok(self.bot.clone()),
            Err(e) => Err(e),
        };
        let res = match sender {
            Ok(sender) => self.send_content(&sender, room, &RoomMessageEventContent::notice_plain(text), None).await.map(drop),
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            tracing::error!("sending notice to {room}: {e:#}");
        }
    }

    // ---- keys and authors

    fn bridge_key(&self, p: &Portal) -> Result<SigningKey> {
        self.mk.open_key(&format!("portals|{}|bridge", p.room_owner), &p.bridge_key)
    }

    fn bridge_author(&self, p: &Portal) -> Result<Author> {
        Ok(Author { key: self.bridge_key(p)?, chain: river::decode_chain(&p.bridge_chain)?, nickname: BRIDGE_NICK.into(), access: self.access(p)? })
    }

    /// How the bridge reads and seals a portal's River room: the bridge member's key (owners address
    /// private-room secrets to it) plus the secrets its invitation carried.
    fn access(&self, p: &Portal) -> Result<river::RoomAccess> {
        let invitation_secrets = match &p.invitation_secrets {
            Some(sealed) => river::decode_secrets(&self.mk.open(&format!("portals|{}|invitation_secrets", p.room_owner), sealed)?)?,
            None => river::Secrets::new(),
        };
        Ok(river::RoomAccess { member_key: self.bridge_key(p)?, invitation_secrets })
    }

    fn puppet_aad(owner: &str, user: &str) -> String {
        format!("river_puppets|{owner}|{user}")
    }

    fn author_from(&self, p: &Portal, rp: &RiverPuppet) -> Result<Author> {
        let owner = river::parse_vk(&p.room_owner)?;
        let key = self.mk.open_key(&Self::puppet_aad(&p.room_owner, &rp.matrix_user), &rp.signing_key)?;
        let mut chain = river::decode_chain(&p.bridge_chain)?;
        chain.push(river::member_signed_by(&owner, &self.bridge_key(p)?, key.verifying_key()));
        Ok(Author { key, chain, nickname: rp.nickname.clone(), access: self.access(p)? })
    }

    /// The River sockpuppet of a Matrix user in a portal, created on first use.
    async fn puppet_author(&self, p: &Portal, user: &UserId) -> Result<Author> {
        if let Some(rp) = self.db.river_puppet(&p.room_owner, user.as_str()).await? {
            return self.author_from(p, &rp);
        }
        let state = self.river.state(&river::parse_vk(&p.room_owner)?).await?;
        let name = self.mx.displayname(&self.bot, user).await?.unwrap_or_else(|| user.localpart().to_string());
        let nickname = Self::matrix_nickname(&name, state.configuration.configuration.max_nickname_size);
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let rp = RiverPuppet {
            room_owner: p.room_owner.clone(),
            matrix_user: user.to_string(),
            river_vk: river::vk_str(&key.verifying_key()),
            signing_key: self.mk.seal_key(&Self::puppet_aad(&p.room_owner, user.as_str()), &key),
            nickname,
        };
        self.db.insert_river_puppet(&rp).await?;
        self.author_from(p, &rp)
    }

    /// The River nickname of a Matrix user who has not chosen one with `nick`.
    fn matrix_nickname(name: &str, max: usize) -> String {
        format!("{}{MATRIX_SUFFIX}", format::clip(name, max.saturating_sub(MATRIX_SUFFIX.len())))
    }

    /// A Matrix user renamed themselves in a portal: their River nickname follows, unless they
    /// chose one with `nick`. ponytail: "chose one" means it lacks the automatic suffix, so a
    /// `nick` ending in " [matrix]" is renamed too.
    async fn matrix_rename(&self, room: &RoomId, user: &UserId, name: Option<&str>) -> Result<()> {
        let Some(p) = self.db.portal_by_matrix_room(room.as_str()).await? else { return Ok(()) };
        let Some(rp) = self.db.river_puppet(&p.room_owner, user.as_str()).await? else { return Ok(()) };
        if !rp.nickname.ends_with(MATRIX_SUFFIX) {
            return Ok(());
        }
        let owner = river::parse_vk(&p.room_owner)?;
        let state = self.river.state(&owner).await?;
        let nick = Self::matrix_nickname(name.unwrap_or(user.localpart()), state.configuration.configuration.max_nickname_size);
        if nick == rp.nickname {
            return Ok(());
        }
        let mut author = self.author_from(&p, &rp)?;
        author.nickname = nick.clone();
        self.river.set_nickname(&owner, &author).await?;
        self.db.set_river_puppet_nickname(&p.room_owner, user.as_str(), &nick).await
    }

    /// The Matrix puppet of a River member, registered, named and joined to the portal.
    async fn matrix_puppet(&self, p: &Portal, state: &ChatRoomStateV1, vk: &VerifyingKey) -> Result<OwnedUserId> {
        let mxid = self.puppet_mxid(vk)?;
        let secrets = self.access(p)?.secrets(state);
        let nick = river::nickname(state, vk.into(), &secrets).unwrap_or_else(|| river::vk_str(vk)[..8].to_string());
        let display = format!("{nick} (River)");
        match self.db.matrix_puppet(mxid.as_str()).await? {
            Some(mp) if mp.displayname == display => {}
            Some(_) => self.mx.set_displayname(&mxid, &display).await?,
            None => {
                self.mx.register(&mxid).await?;
                self.mx.set_displayname(&mxid, &display).await?;
                self.mx.invite_and_join(&self.bot, &rid(&p.matrix_room)?, &mxid).await?;
            }
        }
        self.db
            .upsert_matrix_puppet(&MatrixPuppet { mxid: mxid.to_string(), room_owner: p.room_owner.clone(), river_vk: river::vk_str(vk), displayname: display })
            .await?;
        Ok(mxid)
    }

    // ---- River → Matrix

    async fn sync_room(&self, owner: &VerifyingKey) -> Result<()> {
        let owner_s = river::vk_str(owner);
        let Some(p) = self.db.portal(&owner_s).await? else { return Ok(()) };
        let state = self.river.state(owner).await?;
        let bridge_vk = self.bridge_key(&p)?.verifying_key();
        let puppets: HashMap<String, RiverPuppet> = self.db.river_puppets(&owner_s).await?.into_iter().map(|r| (r.river_vk.clone(), r)).collect();
        let ours = |vk: &VerifyingKey| *vk == bridge_vk || puppets.contains_key(&river::vk_str(vk));

        let secrets = self.access(&p)?.secrets(&state);
        let items = river::room_items(&state, owner, &secrets);
        // River keeps a fixed window of messages. A full window whose oldest message is unseen and
        // newer than anything we saw means messages may have rolled off while we were away.
        let window = state.configuration.configuration.max_recent_messages;
        if let (Some(last), Some(oldest)) = (p.last_river_at, items.first()) {
            if items.len() >= window && millis(oldest.time) as i64 > last && !self.db.is_seen(&owner_s, &oldest.id).await? {
                tracing::warn!("River room {owner_s}: possible gap in message history before {}", oldest.id);
                let text = format!("River keeps only the last {window} messages; some sent while the bridge was not following this room may be missing here.");
                self.notice(&rid(&p.matrix_room)?, &text).await;
            }
        }
        if let Some(newest) = items.last().map(|i| millis(i.time) as i64) {
            if p.last_river_at.is_none_or(|l| newest > l) {
                self.db.set_last_river_at(&owner_s, newest).await?;
            }
        }
        for item in items {
            if self.db.is_seen(&owner_s, &item.id).await? {
                continue;
            }
            if !ours(&item.author) {
                if let Err(e) = self.room_item_to_matrix(&p, &state, &item).await {
                    tracing::error!("bridging River message {} to Matrix: {e:#}", item.id);
                }
            }
            self.db.mark_seen(&owner_s, &item.id).await?;
        }
        for dm in river::dm_items(&state, owner) {
            if self.db.is_seen(&owner_s, &dm.id).await? {
                continue;
            }
            if !ours(&dm.sender) {
                if let Err(e) = self.dm_to_matrix(&p, &state, &dm, bridge_vk, &puppets).await {
                    tracing::error!("bridging River DM {} to Matrix: {e:#}", dm.id);
                }
            }
            self.db.mark_seen(&owner_s, &dm.id).await?;
        }
        // Nickname changes of River members we already show.
        for mp in self.db.matrix_puppets(&owner_s).await? {
            let vk = river::parse_vk(&mp.river_vk)?;
            if river::nickname(&state, (&vk).into(), &secrets).is_some_and(|n| format!("{n} (River)") != mp.displayname) {
                self.matrix_puppet(&p, &state, &vk).await?;
            }
        }
        let room = rid(&p.matrix_room)?;
        // New River members get their Matrix puppet right away, not only on their first message.
        for m in &state.members.members {
            let vk = m.member.member_vk;
            if !ours(&vk) && !river::is_banned(&state, &vk) && self.db.mark_seen(&owner_s, &format!("member:{}", river::vk_str(&vk))).await? {
                if let Err(e) = self.matrix_puppet(&p, &state, &vk).await {
                    tracing::error!("adding Matrix puppet for new River member {}: {e:#}", river::vk_str(&vk));
                }
            }
        }
        // River bans: kick the Matrix user behind a banned sockpuppet, or the puppet of a banned River member.
        let matrix_puppets = self.db.matrix_puppets(&owner_s).await?;
        for ban in &state.bans.0 {
            let is_target = |vk: &str| river::parse_vk(vk).is_ok_and(|vk| MemberId::from(&vk) == ban.ban.banned_user);
            let (vk, user) = if let Some(rp) = puppets.values().find(|rp| is_target(&rp.river_vk)) {
                (rp.river_vk.clone(), uid(&rp.matrix_user)?)
            } else if let Some(mp) = matrix_puppets.iter().find(|mp| is_target(&mp.river_vk)) {
                (mp.river_vk.clone(), uid(&mp.mxid)?)
            } else {
                continue;
            };
            if self.db.mark_seen(&owner_s, &format!("ban:{vk}")).await? {
                if let Err(e) = self.mx.kick(&self.bot, &room, &user, "banned in the River room").await {
                    tracing::warn!("kicking {user} after a River ban: {e:#}");
                }
            }
        }
        // A private room the bridge owns: address the secret to new members, and rotate it after a
        // ban so the banned member cannot read on (River's client does this for its owners).
        if river::decode_chain(&p.bridge_chain)?.is_empty() && river::is_private(&state) {
            let mut rotate = false;
            for ban in &state.bans.0 {
                rotate |= self.db.mark_seen(&owner_s, &format!("rotate:{}", ban.ban.banned_user)).await?;
            }
            if let Err(e) = self.river.distribute_secrets(owner, &self.bridge_author(&p)?, rotate).await {
                tracing::error!("distributing the secret of private River room {owner_s}: {e:#}");
            }
        }
        Ok(())
    }

    async fn room_item_to_matrix(&self, p: &Portal, state: &ChatRoomStateV1, item: &RoomItem) -> Result<()> {
        let room = &rid(&p.matrix_room)?;
        let owner = &p.room_owner;
        let ts = Some(millis(item.time));
        let first_event = |id: String| async move {
            match self.db.matrix_events(owner, &id).await?.into_iter().next() {
                Some((e, _)) => Ok::<_, anyhow::Error>(Some(eid(&e)?)),
                None => Ok(None),
            }
        };
        let puppet = self.matrix_puppet(p, state, &item.author).await?;
        match &item.content {
            Content::Text(text) => {
                let ev = self.send_content(&puppet, room, &format::river_to_matrix(text), ts).await?;
                self.db.insert_message(ev.as_str(), room.as_str(), owner, &item.id, 0).await?;
            }
            Content::Reply { text, target } => {
                let mut content = format::river_to_matrix(text);
                if let Some(tev) = first_event(target.clone()).await? {
                    content.relates_to = Some(Relation::Reply(Reply::new(InReplyTo::new(tev))));
                }
                let ev = self.send_content(&puppet, room, &content, ts).await?;
                self.db.insert_message(ev.as_str(), room.as_str(), owner, &item.id, 0).await?;
            }
            Content::Edit { target, text } => {
                let Some(tev) = first_event(target.clone()).await? else {
                    tracing::warn!("River edit of unbridged message {target}; dropped");
                    return Ok(());
                };
                let content = format::river_to_matrix(text).make_replacement(ReplacementMetadata::new(tev, None));
                self.send_content(&puppet, room, &content, ts).await?;
            }
            Content::Delete { target } => {
                for (ev, r) in self.db.matrix_events(owner, target).await? {
                    self.mx.redact(&self.bot, &rid(&r)?, &eid(&ev)?, "deleted in River").await?;
                }
            }
            Content::React { target, emoji } => {
                let Some(tev) = first_event(target.clone()).await? else {
                    tracing::warn!("River reaction to unbridged message {target}; dropped");
                    return Ok(());
                };
                let ev = self.send_content(&puppet, room, &ReactionEventContent::new(Annotation::new(tev, emoji.clone())), ts).await?;
                self.db
                    .insert_reaction(&Reaction { matrix_event: ev.to_string(), room_owner: owner.clone(), target: target.clone(), emoji: emoji.clone(), river_vk: river::vk_str(&item.author) })
                    .await?;
            }
            Content::Unreact { target, emoji } => {
                for r in self.db.reactions_of(owner, target, &river::vk_str(&item.author)).await? {
                    if &r.emoji == emoji {
                        self.mx.redact(&puppet, room, &eid(&r.matrix_event)?, "reaction removed in River").await?;
                        self.db.delete_reaction(&r.matrix_event).await?;
                    }
                }
            }
            // Say so rather than drop it: the room would otherwise silently miss a message.
            Content::Sealed => {
                let text = "(a private River message the bridge cannot decrypt: it does not have that version of the room secret)";
                self.send_content(&puppet, room, &RoomMessageEventContent::notice_plain(text), ts).await?;
            }
            Content::Join | Content::Unknown => {}
        }
        Ok(())
    }

    async fn dm_to_matrix(&self, p: &Portal, state: &ChatRoomStateV1, dm: &DmItem, bridge_vk: VerifyingKey, puppets: &HashMap<String, RiverPuppet>) -> Result<()> {
        let owner = river::parse_vk(&p.room_owner)?;
        if dm.recipient == bridge_vk {
            let text = "This is the maplesyrup Matrix bridge. To reach a Matrix user, send a DM to their \"[matrix]\" member.";
            self.river.send_dm(&owner, &self.bridge_author(p)?, &dm.sender, text).await?;
            return Ok(());
        }
        let Some(rp) = puppets.get(&river::vk_str(&dm.recipient)) else {
            return Ok(()); // between two River members
        };
        let key = self.mk.open_key(&Self::puppet_aad(&p.room_owner, &rp.matrix_user), &rp.signing_key)?;
        let content = match dm.open(&key)? {
            DmBody::Text(text) => format::river_to_matrix(&text),
            DmBody::Invite { room, invitation, message } => {
                let mut text = format!("Invitation to the River room {room}");
                if let Some(m) = message {
                    text.push_str(&format!(": {m}"));
                }
                text.push_str(&format!("\nTo bridge it, send this to {}:\nlink {invitation}", self.bot));
                RoomMessageEventContent::notice_plain(text)
            }
        };
        let sender = river::vk_str(&dm.sender);
        let puppet = self.matrix_puppet(p, state, &dm.sender).await?;
        let room = match self.db.dm_by_pair(&p.room_owner, &sender, &rp.matrix_user).await? {
            Some(d) => rid(&d.matrix_room)?,
            None => {
                let mut req = CreateRoom::new();
                req.is_direct = true;
                req.preset = Some(RoomPreset::TrustedPrivateChat);
                req.invite = vec![uid(&rp.matrix_user)?];
                // A DM is as private as its portal, or more.
                let encrypt = self.cfg.encryption.default || self.is_encrypted(&self.bot, &rid(&p.matrix_room)?).await?;
                if encrypt {
                    // The puppet's device must exist before the user's client encrypts to it.
                    self.crypto.prepare(&puppet).await?;
                    req.initial_state.push(encryption_state()?);
                }
                let room = self.mx.create_room(&puppet, req).await?;
                self.encrypted.lock().unwrap().insert(room.clone(), encrypt);
                self.db.insert_dm(&DmPortal { matrix_room: room.to_string(), room_owner: p.room_owner.clone(), river_vk: sender, matrix_user: rp.matrix_user.clone() }).await?;
                room
            }
        };
        let ev = self.send_content(&puppet, &room, &content, Some(millis(dm.time))).await?;
        self.db.insert_message(ev.as_str(), room.as_str(), &p.room_owner, &dm.id, 0).await?;
        Ok(())
    }

    // ---- Matrix → River

    /// Handle one event from the homeserver; failures are logged and, for messages, told to the room.
    async fn incoming(&self, ev: &AnyTimelineEvent, raw: &Raw<AnyTimelineEvent>) {
        if let Err(e) = self.incoming_inner(ev, raw).await {
            tracing::error!("handling Matrix event {}: {e:#}", ev.event_id());
            // Tell the room: a message that silently fails to reach River looks delivered.
            if matches!(ev, AnyTimelineEvent::MessageLike(_)) {
                self.notice(ev.room_id(), &format!("Not delivered to River: {e:#}")).await;
            }
        }
    }

    async fn incoming_inner(&self, ev: &AnyTimelineEvent, raw: &Raw<AnyTimelineEvent>) -> Result<()> {
        let room = ev.room_id();
        match ev {
            AnyTimelineEvent::State(AnyStateEvent::RoomEncryption(_)) => {
                self.encrypted.lock().unwrap().insert(room.to_owned(), true);
                Ok(())
            }
            AnyTimelineEvent::MessageLike(AnyMessageLikeEvent::RoomEncrypted(_)) if !self.is_ours(ev.sender()) => {
                // Decrypt with the keys of a bridge user in the room: the River member's puppet in
                // DM portals, otherwise the bot (portals, and the rooms commands come from: DMs
                // with the bot, a group before `link --here`).
                let decryptor = if let Some(d) = self.db.dm_by_room(room.as_str()).await? {
                    self.puppet_mxid(&river::parse_vk(&d.river_vk)?)?
                } else if self.db.portal_by_matrix_room(room.as_str()).await?.is_some() || self.bot_joined(room).await {
                    self.bot.clone()
                } else {
                    return Ok(());
                };
                self.encrypted.lock().unwrap().insert(room.to_owned(), true);
                match self.crypto.decrypt(&decryptor, room, raw.cast_ref_unchecked()).await? {
                    Decrypted::Event(plain) => self.handle_matrix(&plain.deserialize().context("decrypted event")?).await,
                    Decrypted::MissingKey => {
                        tracing::debug!("{} waits for its room key", ev.event_id());
                        self.pending.lock().unwrap().push((std::time::Instant::now(), (ev.clone(), raw.clone())));
                        Ok(())
                    }
                }
            }
            _ => self.handle_matrix(ev).await,
        }
    }

    /// Whether the bot is joined to `room` (asking fails when it is not).
    async fn bot_joined(&self, room: &RoomId) -> bool {
        self.mx.joined_members(&self.bot, room).await.is_ok_and(|m| m.contains(&self.bot))
    }

    /// Room keys arrived for `room`: try its held-back events again.
    async fn retry_pending(&self, room: &RoomId) {
        let ready: Vec<matrix::Incoming> = {
            let mut pending = self.pending.lock().unwrap();
            let (ready, keep) = pending.drain(..).partition(|(_, (ev, _))| ev.room_id() == room);
            *pending = keep;
            ready.into_iter().map(|(_, e)| e).collect()
        };
        for (ev, raw) in ready {
            self.incoming(&ev, &raw).await;
        }
    }

    /// Give up on events whose keys never came, and say so: silence would look like delivery.
    async fn expire_pending(&self) {
        let expired: Vec<matrix::Incoming> = {
            let mut pending = self.pending.lock().unwrap();
            let (expired, keep) = pending.drain(..).partition(|(t, _)| t.elapsed() > KEY_WAIT);
            *pending = keep;
            expired.into_iter().map(|(_, e)| e).collect()
        };
        for (ev, _) in expired {
            tracing::warn!("{} never became decryptable; dropped", ev.event_id());
            self.notice(ev.room_id(), &format!("A message from {} could not be decrypted by the bridge, so it was not sent to River.", ev.sender())).await;
        }
    }

    /// Whether `room` is encrypted, asking as `as_user` the first time.
    async fn is_encrypted(&self, as_user: &UserId, room: &RoomId) -> Result<bool> {
        if let Some(e) = self.encrypted.lock().unwrap().get(room) {
            return Ok(*e);
        }
        let e = self.mx.room_encrypted(as_user, room).await?;
        self.encrypted.lock().unwrap().insert(room.to_owned(), e);
        Ok(e)
    }

    /// Send an event as `user`, encrypted if the room is.
    async fn send_content<C: MessageLikeEventContent>(&self, user: &UserId, room: &RoomId, content: &C, ts: Option<u64>) -> Result<OwnedEventId> {
        if self.is_encrypted(user, room).await? {
            let raw = Raw::new(content)?.cast_unchecked();
            self.crypto.send(user, room, &content.event_type().to_string(), &raw, ts).await
        } else {
            self.mx.send_event(user, room, content, ts).await
        }
    }

    async fn handle_matrix(&self, ev: &AnyTimelineEvent) -> Result<()> {
        let sender = ev.sender();
        let room = ev.room_id();
        if self.is_ours(sender) {
            return Ok(());
        }
        let ev = match ev {
            AnyTimelineEvent::State(AnyStateEvent::RoomMember(StateEvent::Original(m))) => return self.handle_member(m).await,
            AnyTimelineEvent::State(_) => return Ok(()),
            AnyTimelineEvent::MessageLike(m) => m,
        };
        let message = match ev {
            AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(m)) => Some(m),
            _ => None,
        };
        if let Some(d) = self.db.dm_by_room(room.as_str()).await? {
            return match ev {
                AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(m)) => self.handle_dm_message(m, &d).await,
                AnyMessageLikeEvent::RoomRedaction(RoomRedactionEvent::Original(r)) => match r.redacts.as_ref().or(r.content.redacts.as_ref()) {
                    Some(redacts) => self.handle_dm_redaction(&d, sender, redacts).await,
                    None => Ok(()),
                },
                _ => Ok(()),
            };
        }
        let portal = self.db.portal_by_matrix_room(room.as_str()).await?;
        if let Some(m) = message.filter(|m| !matches!(m.content.relates_to, Some(Relation::Replacement(_)))) {
            let group = match &portal {
                Some(_) => true,
                None => self.mx.joined_members(&self.bot, room).await?.len() > 2,
            };
            match commands::parse(m.content.body(), group) {
                Ok(Some(cmd)) => return self.handle_command(cmd, &m.event_id, sender, room, portal.as_ref()).await,
                Err(text) => {
                    self.notice(room, &text).await;
                    return Ok(());
                }
                Ok(None) => {}
            }
        }
        let Some(p) = portal else { return Ok(()) };
        if self.level(sender).is_none() {
            if self.warned.lock().unwrap().insert((room.to_string(), sender.to_string())) {
                self.notice(room, &format!("{sender} is not allowed to use this bridge; their messages are not sent to River.")).await;
            }
            return Ok(());
        }
        let owner = river::parse_vk(&p.room_owner)?;
        match ev {
            AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(m)) => match &m.content.relates_to {
                Some(Relation::Replacement(r)) => self.edit_to_river(&p, &owner, sender, &r.event_id, &r.new_content.msgtype).await,
                _ => self.message_to_river(&p, &owner, m).await,
            },
            AnyMessageLikeEvent::Reaction(MessageLikeEvent::Original(r)) => {
                let Annotation { event_id: target_ev, key: emoji, .. } = &r.content.relates_to;
                let Some((_, target)) = self.db.river_message(target_ev.as_str()).await? else {
                    tracing::warn!("reaction to unbridged event {target_ev}; dropped");
                    return Ok(());
                };
                let author = self.puppet_author(&p, sender).await?;
                self.river.post(&owner, &author, RoomMessageBody::reaction(river::parse_msg_id(&target)?, emoji.clone())).await?;
                self.db
                    .insert_reaction(&Reaction { matrix_event: r.event_id.to_string(), room_owner: p.room_owner.clone(), target, emoji: emoji.clone(), river_vk: river::vk_str(&author.key.verifying_key()) })
                    .await
            }
            AnyMessageLikeEvent::RoomRedaction(RoomRedactionEvent::Original(r)) => {
                let Some(redacts) = r.redacts.as_ref().or(r.content.redacts.as_ref()) else { return Ok(()) };
                let author = self.puppet_author(&p, sender).await?;
                if let Some(rc) = self.db.reaction(redacts.as_str()).await? {
                    if rc.river_vk != river::vk_str(&author.key.verifying_key()) {
                        return Ok(()); // a moderator removed someone else's reaction; River has no equivalent
                    }
                    self.river.post(&owner, &author, RoomMessageBody::remove_reaction(river::parse_msg_id(&rc.target)?, rc.emoji)).await?;
                    return self.db.delete_reaction(redacts.as_str()).await;
                }
                for (_, id) in self.db.river_parts(redacts.as_str()).await? {
                    self.river.post(&owner, &author, RoomMessageBody::delete(river::parse_msg_id(&id)?)).await?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn sender_name(&self, user: &UserId) -> String {
        match self.mx.displayname(&self.bot, user).await {
            Ok(Some(n)) => n,
            _ => user.to_string(),
        }
    }

    fn max_message(state: &ChatRoomStateV1) -> usize {
        state.configuration.configuration.max_message_size
    }

    /// Link River users can open for an `mxc://` file. `None` without `media_url_base`.
    fn media_link(&self, source: &MediaSource) -> Option<String> {
        let mxc = match source {
            MediaSource::Plain(mxc) => mxc,
            MediaSource::Encrypted(f) => &f.url,
        };
        matrix::media_link(self.cfg.matrix.media_url_base.as_deref()?, &self.media_key, mxc)
    }

    /// Keep the key of a file from an encrypted room (sealed), so its link can serve it decrypted.
    async fn remember_media(&self, msgtype: &MessageType) -> Result<()> {
        if let Some((MediaSource::Encrypted(f), mimetype)) = format::media(msgtype) {
            let sealed = self.mk.seal(&format!("encrypted_media|{}", f.url), &serde_json::to_vec(f)?);
            self.db.insert_encrypted_media(f.url.as_str(), &sealed, mimetype).await?;
        }
        Ok(())
    }

    async fn message_to_river(&self, p: &Portal, owner: &VerifyingKey, m: &OriginalRoomMessageEvent) -> Result<()> {
        let reply_ev = match &m.content.relates_to {
            Some(Relation::Reply(r)) => Some(&r.in_reply_to.event_id),
            _ => None,
        };
        self.remember_media(&m.content.msgtype).await?;
        let Some(text) = format::matrix_to_river(&m.content.msgtype, reply_ev.is_some(), &self.sender_name(&m.sender).await, &|m| self.media_link(m)) else { return Ok(()) };
        let state = self.river.state(owner).await?;
        let max = Self::max_message(&state);
        let reply_to = match reply_ev {
            Some(e) => self.db.river_message(e.as_str()).await?.map(|(_, id)| id),
            None => None,
        };
        let parts = format::split_for_river(&text, if reply_to.is_some() { max.saturating_sub(REPLY_OVERHEAD) } else { max }, river::is_private(&state));
        let author = self.puppet_author(p, &m.sender).await?;
        for (i, part) in parts.into_iter().enumerate() {
            let body = match (&reply_to, i) {
                (Some(target), 0) => RoomMessageBody::reply(part, river::parse_msg_id(target)?, String::new(), String::new()),
                _ => RoomMessageBody::public(part),
            };
            let id = self.river.post(owner, &author, body).await?;
            self.db.insert_message(m.event_id.as_str(), m.room_id.as_str(), &p.room_owner, &id, i as i64).await?;
        }
        Ok(())
    }

    async fn edit_to_river(&self, p: &Portal, owner: &VerifyingKey, sender: &UserId, target_ev: &EventId, new_content: &MessageType) -> Result<()> {
        let old = self.db.river_parts(target_ev.as_str()).await?;
        if old.is_empty() {
            tracing::warn!("edit of unbridged event {target_ev}; dropped");
            return Ok(());
        }
        self.remember_media(new_content).await?;
        let Some(text) = format::matrix_to_river(new_content, false, &self.sender_name(sender).await, &|m| self.media_link(m)) else { return Ok(()) };
        let state = self.river.state(owner).await?;
        // Edits carry the target id; leave the same headroom as replies.
        let new = format::split_for_river(&text, Self::max_message(&state).saturating_sub(REPLY_OVERHEAD), river::is_private(&state));
        let author = self.puppet_author(p, sender).await?;
        let room = self.db.matrix_events(&p.room_owner, &old[0].1).await?.into_iter().next().map(|(_, r)| r).unwrap_or_default();
        for i in 0..old.len().max(new.len()) {
            match (old.get(i), new.get(i)) {
                (Some((_, id)), Some(t)) => {
                    self.river.post(owner, &author, RoomMessageBody::edit(river::parse_msg_id(id)?, t.clone())).await?;
                }
                (None, Some(t)) => {
                    let id = self.river.post(owner, &author, RoomMessageBody::public(t.clone())).await?;
                    self.db.insert_message(target_ev.as_str(), &room, &p.room_owner, &id, i as i64).await?;
                }
                (Some((_, id)), None) => {
                    self.river.post(owner, &author, RoomMessageBody::delete(river::parse_msg_id(id)?)).await?;
                }
                (None, None) => unreachable!(),
            }
        }
        Ok(())
    }

    async fn handle_dm_message(&self, m: &OriginalRoomMessageEvent, d: &DmPortal) -> Result<()> {
        if m.sender.as_str() != d.matrix_user {
            return Ok(());
        }
        let Some(p) = self.db.portal(&d.room_owner).await? else { return Ok(()) };
        let owner = river::parse_vk(&p.room_owner)?;
        let reply = matches!(m.content.relates_to, Some(Relation::Reply(_)));
        self.remember_media(&m.content.msgtype).await?;
        let Some(text) = format::matrix_to_river(&m.content.msgtype, reply, &self.sender_name(&m.sender).await, &|m| self.media_link(m)) else { return Ok(()) };
        let state = self.river.state(&owner).await?;
        let author = self.puppet_author(&p, &m.sender).await?;
        let recipient = river::parse_vk(&d.river_vk)?;
        // DMs are sealed per recipient, not with the room secret.
        for (i, part) in format::split_for_river(&text, Self::max_message(&state), false).into_iter().enumerate() {
            let id = self.river.send_dm(&owner, &author, &recipient, &part).await?;
            self.db.insert_message(m.event_id.as_str(), &d.matrix_room, &p.room_owner, &id, i as i64).await?;
        }
        Ok(())
    }

    /// A redaction in a DM portal. River lets only a DM's recipient delete it: the Matrix user's
    /// sockpuppet can purge what the River side sent them, but cannot unsend its own DMs.
    async fn handle_dm_redaction(&self, d: &DmPortal, sender: &UserId, redacts: &EventId) -> Result<()> {
        if sender.as_str() != d.matrix_user {
            return Ok(());
        }
        let parts = self.db.river_parts(redacts.as_str()).await?;
        if parts.is_empty() {
            return Ok(());
        }
        let Some(p) = self.db.portal(&d.room_owner).await? else { return Ok(()) };
        let owner = river::parse_vk(&p.room_owner)?;
        let author = self.puppet_author(&p, sender).await?;
        let me = author.key.verifying_key();
        let state = self.river.state(&owner).await?;
        let dms = river::dm_items(&state, &owner);
        let mut purge = Vec::new();
        for (_, id) in &parts {
            match dms.iter().find(|m| &m.id == id) {
                Some(m) if m.recipient == me => purge.push(m.purge_token()),
                Some(_) => {
                    self.notice(&rid(&d.matrix_room)?, "River DMs cannot be unsent: only the recipient can delete them. The River side still has this message.").await;
                    return Ok(());
                }
                None => {} // already gone from River
            }
        }
        if !purge.is_empty() {
            self.river.purge_dms(&owner, &author, purge).await?;
        }
        Ok(())
    }

    async fn handle_member(&self, m: &OriginalRoomMemberEvent) -> Result<()> {
        let (sender, room, target) = (&m.sender, &m.room_id, &m.state_key);
        match m.content.membership {
            // A ban, or a kick (someone else making the target leave), bans the River account.
            MembershipState::Ban | MembershipState::Leave if sender != target => {
                if let Some(p) = self.db.portal_by_matrix_room(room.as_str()).await? {
                    let how = if m.content.membership == MembershipState::Ban { "banned" } else { "kicked" };
                    return self.ban_in_river(&p, sender, target, how).await;
                }
                self.dm_left(room, target).await?;
                return Ok(());
            }
            MembershipState::Ban | MembershipState::Leave => {
                self.dm_left(room, target).await?;
                return Ok(());
            }
            MembershipState::Invite => {}
            // A display name change is a join over a join. The homeserver does not always send the
            // previous content, so every join is checked; unchanged names are a no-op.
            MembershipState::Join if sender == target => return self.matrix_rename(room, target, m.content.displayname.as_deref()).await,
            _ => return Ok(()),
        }
        self.handle_invite(sender, room, target).await
    }

    /// A Matrix ban or kick in a portal bans the user's River sockpuppet. River has no temporary
    /// removal and its bans are permanent: rejoining or a Matrix unban does not lift it.
    async fn ban_in_river(&self, p: &Portal, sender: &UserId, target: &UserId, how: &str) -> Result<()> {
        let Some(rp) = self.db.river_puppet(&p.room_owner, target.as_str()).await? else { return Ok(()) };
        let owner = river::parse_vk(&p.room_owner)?;
        let room = rid(&p.matrix_room)?;
        // Mark first so the River ban coming back does not try to kick an already banned user.
        self.db.mark_seen(&p.room_owner, &format!("ban:{}", rp.river_vk)).await?;
        let text = match self.river.ban(&owner, &self.bridge_author(p)?, &river::parse_vk(&rp.river_vk)?).await {
            Ok(true) => format!("{target} was {how} by {sender}; their River account in this room is banned too. River bans are permanent: rejoining here will not let them post to River again."),
            Ok(false) => return Ok(()), // never made it into River
            Err(e) => format!("{target} was {how} here, but banning their River account failed: {e:#}"),
        };
        self.notice(&room, &text).await;
        Ok(())
    }

    /// The Matrix side of a DM portal left: drop the portal.
    async fn dm_left(&self, room: &RoomId, target: &UserId) -> Result<()> {
        if let Some(d) = self.db.dm_by_room(room.as_str()).await? {
            if target.as_str() == d.matrix_user {
                let mxid = self.puppet_mxid(&river::parse_vk(&d.river_vk)?)?;
                self.db.delete_dm(room.as_str()).await?;
                self.mx.leave(&mxid, room, None).await?;
            }
        }
        Ok(())
    }

    async fn handle_invite(&self, sender: &UserId, room: &RoomId, target: &UserId) -> Result<()> {
        if *target == self.bot {
            if self.level(sender).is_some() {
                self.mx.join(&self.bot, room).await?;
                self.notice(room, &format!("Hi! Send `help` for commands (prefix `{}` in group rooms).", commands::PREFIX)).await;
            } else {
                self.mx.leave(&self.bot, room, Some("you are not allowed to use this bridge")).await?;
            }
            return Ok(());
        }
        if !self.is_ours(target) {
            return Ok(());
        }
        // Matrix user starts a DM with a River member's puppet.
        let Some(mp) = self.db.matrix_puppet(target.as_str()).await? else {
            tracing::warn!("invite for unknown puppet {target}; ignoring");
            return Ok(());
        };
        let Some(p) = self.db.portal(&mp.room_owner).await? else { return Ok(()) };
        let refusal = if self.level(sender).is_none() {
            Some("you are not allowed to use this bridge")
        } else if !self.mx.joined_members(&self.bot, &rid(&p.matrix_room)?).await?.iter().any(|u| u == sender) {
            Some("DMs with River members need you to be in the room bridged to their River room")
        } else {
            None
        };
        if let Some(reason) = refusal {
            self.mx.leave(target, room, Some(reason)).await?; // rejects the invite
            return Ok(());
        }
        self.mx.join(target, room).await?;
        // Create the puppet's device after joining: the homeserver tells the room about devices
        // (keys) of its members, not of invitees, so a device made while invited stays unknown to
        // the other side's client and it would not encrypt for it.
        if self.is_encrypted(target, room).await? {
            self.crypto.prepare(target).await?;
        }
        if let Some(old) = self.db.dm_by_pair(&p.room_owner, &mp.river_vk, sender.as_str()).await? {
            self.db.delete_dm(&old.matrix_room).await?;
        }
        self.db.insert_dm(&DmPortal { matrix_room: room.to_string(), room_owner: p.room_owner, river_vk: mp.river_vk, matrix_user: sender.to_string() }).await
    }

    // ---- bot commands

    async fn handle_command(&self, cmd: Command, event: &EventId, sender: &UserId, room: &RoomId, portal: Option<&Portal>) -> Result<()> {
        let Some(level) = self.level(sender) else {
            self.notice(room, "You are not allowed to use this bridge.").await;
            return Ok(());
        };
        let reply = match self.run_command(cmd, event, sender, level, room, portal).await {
            Ok(text) => text,
            Err(e) => format!("Error: {e:#}"),
        };
        self.notice(room, &reply).await;
        Ok(())
    }

    async fn run_command(&self, cmd: Command, event: &EventId, sender: &UserId, level: Level, room: &RoomId, portal: Option<&Portal>) -> Result<String> {
        let need_portal = || portal.ok_or_else(|| anyhow!("this is not a bridged room"));
        match cmd {
            Command::Link { invitation, here } => {
                // The invitation is a bearer secret: take it out of the room history.
                let redacted = match self.mx.redact(&self.bot, room, event, "contains a River invitation").await {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!("redacting the link command {event}: {e:#}");
                        false
                    }
                };
                let inv = river::decode_invitation(&invitation)?;
                let owner_s = river::vk_str(&inv.room);
                if let Some(p) = self.db.portal(&owner_s).await? {
                    bail!("that River room is already bridged to {}", p.matrix_room);
                }
                let mut msg = if let Some(old) = self.db.unlinked_portal(&owner_s).await? {
                    // Linked before: keep the bridge member and everyone's River identity instead of
                    // joining again with the new invitation.
                    self.river.ensure_member(&inv.room, &self.bridge_author(&old)?).await?;
                    let target = self.portal_room(&inv.room, &self.access(&old)?, here, sender, room).await?;
                    self.db.relink_portal(&owner_s, target.as_str(), sender.as_str()).await?;
                    self.start_portal(&inv.room).await?;
                    format!("Linked River room {owner_s} to {target} again, with the bridge's earlier River membership (the invitation was not used).")
                } else {
                    let chain = self.river.join(&inv, BRIDGE_NICK).await?;
                    let access = river::RoomAccess { member_key: inv.invitee_signing_key.clone(), invitation_secrets: inv.room_secrets.iter().copied().collect() };
                    let target = self.portal_room(&inv.room, &access, here, sender, room).await?;
                    self.add_portal(&inv.room, &target, &access, &chain, sender).await?;
                    format!("Linked River room {owner_s} to {target}.")
                };
                if !redacted {
                    msg.push_str(" I could not remove your message: delete it yourself, the invitation in it lets anyone join as the bridge.");
                }
                Ok(msg)
            }
            Command::Create { name, here, private } => {
                let name = name.join(" ");
                let key = self.river.create_room(&name, BRIDGE_NICK, private).await?;
                let owner = key.verifying_key();
                // The owner addresses the room secret to itself, so the key alone reads the room.
                let access = river::RoomAccess { member_key: key.clone(), invitation_secrets: river::Secrets::new() };
                let target = self.portal_room(&owner, &access, here, sender, room).await?;
                self.add_portal(&owner, &target, &access, &[], sender).await?;
                let secrets = access.secrets(&self.river.state(&owner).await?);
                let inv = river::encode_invitation(&river::new_invitation(&owner, &key, &secrets))?;
                let kind = if private { "private River room" } else { "River room" };
                Ok(format!("Created {kind} \"{name}\" bridged to {target}. River invitation:\n{inv}"))
            }
            Command::Invite => {
                let p = need_portal()?;
                let owner = river::parse_vk(&p.room_owner)?;
                let author = self.bridge_author(p)?;
                self.river.ensure_member(&owner, &author).await?;
                let secrets = author.access.secrets(&self.river.state(&owner).await?);
                Ok(format!("River invitation (anyone holding it can join):\n{}", river::encode_invitation(&river::new_invitation(&owner, &author.key, &secrets))?))
            }
            Command::Unlink { ban } => {
                let p = need_portal()?;
                if p.created_by != sender.as_str() && level != Level::Admin {
                    bail!("only {} or a bridge admin can unlink this room", p.created_by);
                }
                // Before unlinking: the bans are signed by the bridge member, which needs the portal.
                let mut banned = 0;
                if ban {
                    let owner = river::parse_vk(&p.room_owner)?;
                    let bridge = self.bridge_author(p)?;
                    for rp in self.db.river_puppets(&p.room_owner).await? {
                        self.db.mark_seen(&p.room_owner, &format!("ban:{}", rp.river_vk)).await?;
                        if self.river.ban(&owner, &bridge, &river::parse_vk(&rp.river_vk)?).await.with_context(|| format!("banning {}'s River account", rp.matrix_user))? {
                            banned += 1;
                        }
                    }
                }
                self.unwatch(&p.room_owner);
                let portal_room = rid(&p.matrix_room)?;
                for mp in self.db.matrix_puppets(&p.room_owner).await? {
                    if let Err(e) = self.mx.leave(&uid(&mp.mxid)?, &portal_room, Some("unlinked")).await {
                        tracing::warn!("{} leaving {}: {e:#}", mp.mxid, p.matrix_room);
                    }
                }
                for d in self.db.dms(&p.room_owner).await? {
                    let mxid = self.puppet_mxid(&river::parse_vk(&d.river_vk)?)?;
                    if let Err(e) = self.mx.leave(&mxid, &rid(&d.matrix_room)?, Some("unlinked")).await {
                        tracing::warn!("{mxid} leaving {}: {e:#}", d.matrix_room);
                    }
                }
                self.db.unlink_portal(&p.room_owner, millis(SystemTime::now()) as i64).await?;
                Ok(if ban {
                    format!("Unlinked. Messages are no longer bridged. Banned {banned} Matrix users' River accounts in the River room.")
                } else {
                    "Unlinked. Messages are no longer bridged. The bridge and its River members stay in the River room; linking it again reuses them (`unlink --ban` bans the Matrix users' River accounts instead).".into()
                })
            }
            Command::List => {
                let lines: Vec<String> = self
                    .db
                    .portals()
                    .await?
                    .into_iter()
                    .filter(|p| level == Level::Admin || p.created_by == sender.as_str())
                    .map(|p| format!("- {} ↔ {} (by {})", p.room_owner, p.matrix_room, p.created_by))
                    .collect();
                Ok(if lines.is_empty() { "No portals.".into() } else { lines.join("\n") })
            }
            Command::Status => {
                let portals = self.db.portals().await?;
                let watching = self.watchers.lock().unwrap().len();
                let mut out = format!("Freenet node: {}\nPortals: {} ({watching} subscribed)", self.cfg.river.node_url, portals.len());
                let now = millis(SystemTime::now()) as i64;
                for p in portals.iter().filter(|p| level == Level::Admin || p.created_by == sender.as_str()) {
                    let name = match self.river.state(&river::parse_vk(&p.room_owner)?).await {
                        Ok(st) => river::room_name(&st, &self.access(p)?.secrets(&st)),
                        Err(e) => format!("(unreachable: {e:#})"),
                    };
                    let last = p.last_river_at.map_or("no River messages yet".into(), |t| format!("last River message {} ago", ago(now - t)));
                    let sub = if self.watchers.lock().unwrap().contains_key(&p.room_owner) { "" } else { ", NOT subscribed" };
                    out.push_str(&format!("\n- {name} ({}) ↔ {}: {last}{sub}", p.room_owner, p.matrix_room));
                }
                Ok(out)
            }
            Command::Nick { name } => {
                let p = need_portal()?;
                let owner = river::parse_vk(&p.room_owner)?;
                let state = self.river.state(&owner).await?;
                let nick = format::clip(&name.join(" "), state.configuration.configuration.max_nickname_size);
                if nick.is_empty() {
                    bail!("usage: nick <name>");
                }
                let mut author = self.puppet_author(p, sender).await?;
                author.nickname = nick.clone();
                self.river.set_nickname(&owner, &author).await?;
                self.db.set_river_puppet_nickname(&p.room_owner, sender.as_str(), &nick).await?;
                Ok(format!("Your River nickname here is now \"{nick}\"."))
            }
        }
    }

    /// The Matrix room for a new portal: this room (`--here`) or a new one with the user invited.
    async fn portal_room(&self, owner: &VerifyingKey, access: &river::RoomAccess, here: bool, sender: &UserId, room: &RoomId) -> Result<OwnedRoomId> {
        let state = self.river.state(owner).await?;
        let name = river::room_name(&state, &access.secrets(&state));
        // A private River room's content may only reach Matrix end-to-end encrypted.
        let private = river::is_private(&state);
        let owner_s = river::vk_str(owner);
        // ponytail: m.bridge (MSC2346) has no ruma type; plain JSON.
        let bridge_info = json!({
            "bridgebot": self.bot,
            "protocol": {"id": "river", "displayname": "River (Freenet)"},
            "channel": {"id": owner_s, "displayname": name},
        });
        let state_key = format!("net.freenet.river://river/{owner_s}");
        if here {
            if self.db.portal_by_matrix_room(room.as_str()).await?.is_some() || self.db.dm_by_room(room.as_str()).await?.is_some() {
                bail!("this room is already bridged");
            }
            if private && !self.is_encrypted(&self.bot, room).await? {
                bail!("that River room is private: bridge it into an end-to-end encrypted Matrix room (turn on encryption here, or link without --here)");
            }
            for kind in ["m.bridge", "uk.half-shot.bridge"] {
                self.mx.set_state(&self.bot, room, kind, &state_key, &bridge_info).await.context("I need power level 50 or more here")?;
            }
            return Ok(room.to_owned());
        }
        let mut req = CreateRoom::new();
        req.name = Some(name);
        req.topic = Some(format!("Bridged from Freenet River room {owner_s}"));
        req.preset = Some(RoomPreset::PrivateChat);
        req.invite = vec![sender.to_owned()];
        for kind in ["m.bridge", "uk.half-shot.bridge"] {
            req.initial_state.push(Raw::new(&json!({"type": kind, "state_key": state_key, "content": bridge_info}))?.cast_unchecked());
        }
        let mut power = RoomPowerLevelsContentOverride::default();
        power.users.insert(self.bot.clone(), 100.into());
        power.users.insert(sender.to_owned(), 50.into());
        req.power_level_content_override = Some(Raw::new(&power)?);
        let encrypt = self.cfg.encryption.default || private;
        if encrypt {
            req.initial_state.push(encryption_state()?);
        }
        let room = self.mx.create_room(&self.bot, req).await?;
        self.encrypted.lock().unwrap().insert(room.clone(), encrypt);
        Ok(room)
    }

    async fn add_portal(&self, owner: &VerifyingKey, matrix_room: &RoomId, access: &river::RoomAccess, chain: &[river_core::room_state::member::AuthorizedMember], sender: &UserId) -> Result<()> {
        let owner_s = river::vk_str(owner);
        let bridge_key = &access.member_key;
        let invitation_secrets = match access.invitation_secrets.is_empty() {
            true => None,
            false => Some(self.mk.seal(&format!("portals|{owner_s}|invitation_secrets"), &river::encode_secrets(&access.invitation_secrets)?)),
        };
        self.db
            .insert_portal(&Portal {
                room_owner: owner_s.clone(),
                kind: KIND_RIVER.into(),
                matrix_room: matrix_room.to_string(),
                bridge_key: self.mk.seal_key(&format!("portals|{owner_s}|bridge"), bridge_key),
                bridge_chain: river::encode_chain(chain)?,
                created_by: sender.to_string(),
                last_river_at: None,
                invitation_secrets,
            })
            .await?;
        self.start_portal(owner).await
    }

    /// Start bridging a (re)linked portal. No backfill: what River holds now stays in River.
    async fn start_portal(&self, owner: &VerifyingKey) -> Result<()> {
        let owner_s = river::vk_str(owner);
        let state = self.river.state(owner).await?;
        let p = self.db.portal(&owner_s).await?.ok_or_else(|| anyhow!("portal {owner_s} vanished"))?;
        let items = river::room_items(&state, owner, &self.access(&p)?.secrets(&state));
        for item in &items {
            self.db.mark_seen(&owner_s, &item.id).await?;
        }
        for dm in river::dm_items(&state, owner) {
            self.db.mark_seen(&owner_s, &dm.id).await?;
        }
        // Like messages, members already there get a puppet when they next speak, not now.
        for m in &state.members.members {
            self.db.mark_seen(&owner_s, &format!("member:{}", river::vk_str(&m.member.member_vk))).await?;
        }
        if let Some(last) = items.last() {
            self.db.set_last_river_at(&owner_s, millis(last.time) as i64).await?;
        }
        self.watch(*owner).await
    }
}
