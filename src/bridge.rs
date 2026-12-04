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
use crate::river::{self, Author, Content, DmItem, River, RoomItem};
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use river_core::room_state::message::RoomMessageBody;
use river_core::room_state::ChatRoomStateV1;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

pub const BRIDGE_NICK: &str = "maplesyrup bridge";
const KIND_RIVER: &str = "river";
/// Room for the reply envelope (target id, CBOR framing) inside River's message limit.
const REPLY_OVERHEAD: usize = 64;

pub struct Bridge {
    cfg: Config,
    db: Db,
    mk: MasterKey,
    river: River,
    mx: Matrix,
    bot: String,
    river_tx: mpsc::UnboundedSender<VerifyingKey>,
    watchers: Mutex<HashMap<String, JoinHandle<()>>>,
    /// (room, user) pairs already told they may not use the bridge.
    warned: Mutex<HashSet<(String, String)>>,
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
    mx_rx: mpsc::UnboundedReceiver<Value>,
    river_rx: mpsc::UnboundedReceiver<VerifyingKey>,
    server: JoinHandle<Result<()>>,
}

async fn setup(cfg: Config) -> Result<Parts> {
    let mk = MasterKey::load(&cfg.keys.source)?;
    let db = Db::connect(&cfg.database).await?;
    db.check_master_key(&mk).await?;
    std::fs::create_dir_all(&cfg.data_dir).with_context(|| format!("creating {}", cfg.data_dir.display()))?;
    let river = River::connect(&cfg.river.node_url, &cfg.data_dir).await?;
    let mx = Matrix::new(&cfg.matrix.homeserver_url, &cfg.matrix.as_token, &cfg.matrix.server_name);

    let listener = tokio::net::TcpListener::bind(&cfg.matrix.listen).await.with_context(|| format!("binding {}", cfg.matrix.listen))?;
    let (mx_tx, mx_rx) = mpsc::unbounded_channel::<Value>();
    let (river_tx, river_rx) = mpsc::unbounded_channel::<VerifyingKey>();
    let server = tokio::spawn(matrix::serve(listener, cfg.matrix.hs_token.clone(), cfg.matrix.puppet_prefix.clone(), db.clone(), mx_tx));

    let bot = cfg.bot_mxid();
    mx.register(&cfg.matrix.bot_localpart).await.context("registering the bridge bot (is the appservice registered?)")?;
    mx.set_displayname(&bot, BRIDGE_NICK).await?;

    let bridge = Bridge { cfg, db, mk, river, mx, bot, river_tx, watchers: Mutex::default(), warned: Mutex::default() };
    for p in bridge.db.portals().await? {
        let owner = river::parse_vk(&p.room_owner)?;
        bridge.watch(owner).await?;
        // Catch up on whatever happened while we were down.
        let _ = bridge.river_tx.send(owner);
    }
    tracing::info!("maplesyrup running as {}", bridge.bot);
    Ok(Parts { bridge, mx_rx, river_rx, server })
}

async fn core_loop(parts: Parts) -> Result<()> {
    let Parts { bridge, mut mx_rx, mut river_rx, mut server } = parts;
    loop {
        tokio::select! {
            r = &mut server => {
                r.map_err(|e| anyhow!("appservice server panicked: {e}"))??;
                bail!("appservice server stopped");
            }
            ev = mx_rx.recv() => {
                let Some(ev) = ev else { bail!("appservice server stopped") };
                if let Err(e) = bridge.handle_matrix(&ev).await {
                    tracing::error!("handling Matrix event {}: {e:#}", ev["event_id"]);
                }
            }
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

    fn is_ours(&self, user: &str) -> bool {
        user == self.bot
            || (user.starts_with(&format!("@{}", self.cfg.matrix.puppet_prefix)) && user.ends_with(&format!(":{}", self.cfg.matrix.server_name)))
    }

    fn level(&self, user: &str) -> Option<Level> {
        self.cfg.level(user)
    }

    async fn notice(&self, room: &str, text: &str) {
        if let Err(e) = self.mx.notice(&self.bot, room, text).await {
            tracing::error!("sending notice to {room}: {e:#}");
        }
    }

    // ---- keys and authors

    fn bridge_key(&self, p: &Portal) -> Result<SigningKey> {
        self.mk.open_key(&format!("portals|{}|bridge", p.room_owner), &p.bridge_key)
    }

    fn bridge_author(&self, p: &Portal) -> Result<Author> {
        Ok(Author { key: self.bridge_key(p)?, chain: river::decode_chain(&p.bridge_chain)?, nickname: BRIDGE_NICK.into() })
    }

    fn puppet_aad(owner: &str, user: &str) -> String {
        format!("river_puppets|{owner}|{user}")
    }

    fn author_from(&self, p: &Portal, rp: &RiverPuppet) -> Result<Author> {
        let owner = river::parse_vk(&p.room_owner)?;
        let key = self.mk.open_key(&Self::puppet_aad(&p.room_owner, &rp.matrix_user), &rp.signing_key)?;
        let mut chain = river::decode_chain(&p.bridge_chain)?;
        chain.push(river::member_signed_by(&owner, &self.bridge_key(p)?, key.verifying_key()));
        Ok(Author { key, chain, nickname: rp.nickname.clone() })
    }

    /// The River sockpuppet of a Matrix user in a portal, created on first use.
    async fn puppet_author(&self, p: &Portal, user: &str) -> Result<Author> {
        if let Some(rp) = self.db.river_puppet(&p.room_owner, user).await? {
            return self.author_from(p, &rp);
        }
        let state = self.river.state(&river::parse_vk(&p.room_owner)?).await?;
        let max = state.configuration.configuration.max_nickname_size;
        let name = self.mx.displayname(&self.bot, user).await?.unwrap_or_else(|| user.trim_start_matches('@').split(':').next().unwrap_or(user).to_string());
        let suffix = " [matrix]";
        let nickname = format!("{}{suffix}", format::clip(&name, max.saturating_sub(suffix.len())));
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        let rp = RiverPuppet {
            room_owner: p.room_owner.clone(),
            matrix_user: user.into(),
            river_vk: river::vk_str(&key.verifying_key()),
            signing_key: self.mk.seal_key(&Self::puppet_aad(&p.room_owner, user), &key),
            nickname,
        };
        self.db.insert_river_puppet(&rp).await?;
        self.author_from(p, &rp)
    }

    /// The Matrix puppet of a River member, registered, named and joined to the portal.
    async fn matrix_puppet(&self, p: &Portal, state: &ChatRoomStateV1, vk: &VerifyingKey) -> Result<String> {
        let lp = format::puppet_localpart(&self.cfg.matrix.puppet_prefix, vk);
        let mxid = format!("@{lp}:{}", self.cfg.matrix.server_name);
        let nick = river::nickname(state, vk.into()).unwrap_or_else(|| river::vk_str(vk)[..8].to_string());
        let display = format!("{nick} (River)");
        match self.db.matrix_puppet(&mxid).await? {
            Some(mp) if mp.displayname == display => {}
            Some(_) => self.mx.set_displayname(&mxid, &display).await?,
            None => {
                self.mx.register(&lp).await?;
                self.mx.set_displayname(&mxid, &display).await?;
                self.mx.invite_and_join(&self.bot, &p.matrix_room, &mxid).await?;
            }
        }
        self.db
            .upsert_matrix_puppet(&MatrixPuppet { mxid: mxid.clone(), room_owner: p.room_owner.clone(), river_vk: river::vk_str(vk), displayname: display })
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

        for item in river::room_items(&state, owner) {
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
            if river::nickname(&state, (&vk).into()).is_some_and(|n| format!("{n} (River)") != mp.displayname) {
                self.matrix_puppet(&p, &state, &vk).await?;
            }
        }
        // River bans of Matrix users' sockpuppets.
        for ban in &state.bans.0 {
            let Some(rp) = puppets.values().find(|rp| river::parse_vk(&rp.river_vk).is_ok_and(|vk| river_core::room_state::member::MemberId::from(&vk) == ban.ban.banned_user)) else {
                continue;
            };
            let id = format!("ban:{}", rp.river_vk);
            if self.db.mark_seen(&owner_s, &id).await? {
                self.mx.kick(&self.bot, &p.matrix_room, &rp.matrix_user, "banned in the River room").await?;
            }
        }
        Ok(())
    }

    async fn room_item_to_matrix(&self, p: &Portal, state: &ChatRoomStateV1, item: &RoomItem) -> Result<()> {
        let room = &p.matrix_room;
        let owner = &p.room_owner;
        let ts = Some(millis(item.time));
        let first_event = |id: String| async move { Ok::<_, anyhow::Error>(self.db.matrix_events(owner, &id).await?.into_iter().next().map(|(e, _)| e)) };
        let puppet = self.matrix_puppet(p, state, &item.author).await?;
        match &item.content {
            Content::Text(text) => {
                let ev = self.mx.send(&puppet, room, "m.room.message", format::river_to_matrix(text), ts).await?;
                self.db.insert_message(&ev, room, owner, &item.id, 0).await?;
            }
            Content::Reply { text, target } => {
                let mut content = format::river_to_matrix(text);
                if let Some(tev) = first_event(target.clone()).await? {
                    content["m.relates_to"] = json!({"m.in_reply_to": {"event_id": tev}});
                }
                let ev = self.mx.send(&puppet, room, "m.room.message", content, ts).await?;
                self.db.insert_message(&ev, room, owner, &item.id, 0).await?;
            }
            Content::Edit { target, text } => {
                let Some(tev) = first_event(target.clone()).await? else {
                    tracing::warn!("River edit of unbridged message {target}; dropped");
                    return Ok(());
                };
                let new = format::river_to_matrix(text);
                let content = json!({"msgtype": "m.text", "body": format!("* {text}"), "m.new_content": new, "m.relates_to": {"rel_type": "m.replace", "event_id": tev}});
                self.mx.send(&puppet, room, "m.room.message", content, ts).await?;
            }
            Content::Delete { target } => {
                for (ev, r) in self.db.matrix_events(owner, target).await? {
                    self.mx.redact(&self.bot, &r, &ev, "deleted in River").await?;
                }
            }
            Content::React { target, emoji } => {
                let Some(tev) = first_event(target.clone()).await? else {
                    tracing::warn!("River reaction to unbridged message {target}; dropped");
                    return Ok(());
                };
                let content = json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": tev, "key": emoji}});
                let ev = self.mx.send(&puppet, room, "m.reaction", content, ts).await?;
                self.db
                    .insert_reaction(&Reaction { matrix_event: ev, room_owner: owner.clone(), target: target.clone(), emoji: emoji.clone(), river_vk: river::vk_str(&item.author) })
                    .await?;
            }
            Content::Unreact { target, emoji } => {
                for r in self.db.reactions_of(owner, target, &river::vk_str(&item.author)).await? {
                    if &r.emoji == emoji {
                        self.mx.redact(&puppet, room, &r.matrix_event, "reaction removed in River").await?;
                        self.db.delete_reaction(&r.matrix_event).await?;
                    }
                }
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
        let text = dm.open(&key)?;
        let sender = river::vk_str(&dm.sender);
        let puppet = self.matrix_puppet(p, state, &dm.sender).await?;
        let room = match self.db.dm_by_pair(&p.room_owner, &sender, &rp.matrix_user).await? {
            Some(d) => d.matrix_room,
            None => {
                let room = self
                    .mx
                    .create_room(&puppet, json!({"is_direct": true, "preset": "trusted_private_chat", "invite": [rp.matrix_user]}))
                    .await?;
                self.db.insert_dm(&DmPortal { matrix_room: room.clone(), room_owner: p.room_owner.clone(), river_vk: sender, matrix_user: rp.matrix_user.clone() }).await?;
                room
            }
        };
        let ev = self.mx.send(&puppet, &room, "m.room.message", format::river_to_matrix(&text), Some(millis(dm.time))).await?;
        self.db.insert_message(&ev, &room, &p.room_owner, &dm.id, 0).await?;
        Ok(())
    }

    // ---- Matrix → River

    async fn handle_matrix(&self, ev: &Value) -> Result<()> {
        let sender = ev["sender"].as_str().unwrap_or_default();
        let room = ev["room_id"].as_str().unwrap_or_default();
        let kind = ev["type"].as_str().unwrap_or_default();
        if self.is_ours(sender) {
            return Ok(());
        }
        if kind == "m.room.member" {
            return self.handle_member(ev, sender, room).await;
        }
        if let Some(d) = self.db.dm_by_room(room).await? {
            return self.handle_dm_event(ev, &d, sender).await;
        }
        let portal = self.db.portal_by_matrix_room(room).await?;
        if kind == "m.room.message" && ev["content"]["m.relates_to"]["rel_type"] != "m.replace" {
            let body = ev["content"]["body"].as_str().unwrap_or_default();
            let group = match &portal {
                Some(_) => true,
                None => self.mx.joined_members(&self.bot, room).await?.len() > 2,
            };
            match commands::parse(body, group) {
                Ok(Some(cmd)) => return self.handle_command(cmd, ev, sender, room, portal.as_ref()).await,
                Err(text) => {
                    self.notice(room, &text).await;
                    return Ok(());
                }
                Ok(None) => {}
            }
        }
        let Some(p) = portal else { return Ok(()) };
        if self.level(sender).is_none() {
            if self.warned.lock().unwrap().insert((room.into(), sender.into())) {
                self.notice(room, &format!("{sender} is not allowed to use this bridge; their messages are not sent to River.")).await;
            }
            return Ok(());
        }
        let owner = river::parse_vk(&p.room_owner)?;
        let event_id = ev["event_id"].as_str().unwrap_or_default();
        let content = &ev["content"];
        match kind {
            "m.room.message" if content["m.relates_to"]["rel_type"] == "m.replace" => self.edit_to_river(&p, &owner, sender, content).await,
            "m.room.message" => self.message_to_river(&p, &owner, sender, room, event_id, content).await,
            "m.reaction" => {
                let rel = &content["m.relates_to"];
                let (Some(target_ev), Some(emoji)) = (rel["event_id"].as_str(), rel["key"].as_str()) else { return Ok(()) };
                let Some((_, target)) = self.db.river_message(target_ev).await? else {
                    tracing::warn!("reaction to unbridged event {target_ev}; dropped");
                    return Ok(());
                };
                let author = self.puppet_author(&p, sender).await?;
                self.river.post(&owner, &author, RoomMessageBody::reaction(river::parse_msg_id(&target)?, emoji.into())).await?;
                self.db
                    .insert_reaction(&Reaction { matrix_event: event_id.into(), room_owner: p.room_owner.clone(), target, emoji: emoji.into(), river_vk: river::vk_str(&author.key.verifying_key()) })
                    .await
            }
            "m.room.redaction" => {
                let Some(redacts) = ev["redacts"].as_str().or(content["redacts"].as_str()) else { return Ok(()) };
                let author = self.puppet_author(&p, sender).await?;
                if let Some(r) = self.db.reaction(redacts).await? {
                    if r.river_vk != river::vk_str(&author.key.verifying_key()) {
                        return Ok(()); // a moderator removed someone else's reaction; River has no equivalent
                    }
                    self.river.post(&owner, &author, RoomMessageBody::remove_reaction(river::parse_msg_id(&r.target)?, r.emoji)).await?;
                    return self.db.delete_reaction(redacts).await;
                }
                for (_, id) in self.db.river_parts(redacts).await? {
                    self.river.post(&owner, &author, RoomMessageBody::delete(river::parse_msg_id(&id)?)).await?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    async fn sender_name(&self, user: &str) -> String {
        match self.mx.displayname(&self.bot, user).await {
            Ok(Some(n)) => n,
            _ => user.to_string(),
        }
    }

    fn max_message(state: &ChatRoomStateV1) -> usize {
        state.configuration.configuration.max_message_size
    }

    fn media_base(&self) -> &str {
        self.cfg.matrix.media_url_base.as_deref().unwrap_or(&self.cfg.matrix.homeserver_url)
    }

    async fn message_to_river(&self, p: &Portal, owner: &VerifyingKey, sender: &str, room: &str, event_id: &str, content: &Value) -> Result<()> {
        let Some(text) = format::matrix_to_river(content, &self.sender_name(sender).await, self.media_base()) else { return Ok(()) };
        let state = self.river.state(owner).await?;
        let max = Self::max_message(&state);
        let reply_to = match content["m.relates_to"]["m.in_reply_to"]["event_id"].as_str() {
            Some(e) => self.db.river_message(e).await?.map(|(_, id)| id),
            None => None,
        };
        let parts = format::split_for_river(&text, if reply_to.is_some() { max.saturating_sub(REPLY_OVERHEAD) } else { max });
        let author = self.puppet_author(p, sender).await?;
        for (i, part) in parts.into_iter().enumerate() {
            let body = match (&reply_to, i) {
                (Some(target), 0) => RoomMessageBody::reply(part, river::parse_msg_id(target)?, String::new(), String::new()),
                _ => RoomMessageBody::public(part),
            };
            let id = self.river.post(owner, &author, body).await?;
            self.db.insert_message(event_id, room, &p.room_owner, &id, i as i64).await?;
        }
        Ok(())
    }

    async fn edit_to_river(&self, p: &Portal, owner: &VerifyingKey, sender: &str, content: &Value) -> Result<()> {
        let Some(target_ev) = content["m.relates_to"]["event_id"].as_str() else { return Ok(()) };
        let old = self.db.river_parts(target_ev).await?;
        if old.is_empty() {
            tracing::warn!("edit of unbridged event {target_ev}; dropped");
            return Ok(());
        }
        let Some(text) = format::matrix_to_river(&content["m.new_content"], &self.sender_name(sender).await, self.media_base()) else { return Ok(()) };
        let state = self.river.state(owner).await?;
        // Edits carry the target id; leave the same headroom as replies.
        let new = format::split_for_river(&text, Self::max_message(&state).saturating_sub(REPLY_OVERHEAD));
        let author = self.puppet_author(p, sender).await?;
        let room = self.db.matrix_events(&p.room_owner, &old[0].1).await?.into_iter().next().map(|(_, r)| r).unwrap_or_default();
        for i in 0..old.len().max(new.len()) {
            match (old.get(i), new.get(i)) {
                (Some((_, id)), Some(t)) => {
                    self.river.post(owner, &author, RoomMessageBody::edit(river::parse_msg_id(id)?, t.clone())).await?;
                }
                (None, Some(t)) => {
                    let id = self.river.post(owner, &author, RoomMessageBody::public(t.clone())).await?;
                    self.db.insert_message(target_ev, &room, &p.room_owner, &id, i as i64).await?;
                }
                (Some((_, id)), None) => {
                    self.river.post(owner, &author, RoomMessageBody::delete(river::parse_msg_id(id)?)).await?;
                }
                (None, None) => unreachable!(),
            }
        }
        Ok(())
    }

    async fn handle_dm_event(&self, ev: &Value, d: &DmPortal, sender: &str) -> Result<()> {
        if sender != d.matrix_user || ev["type"] != "m.room.message" {
            return Ok(());
        }
        let Some(p) = self.db.portal(&d.room_owner).await? else { return Ok(()) };
        let owner = river::parse_vk(&p.room_owner)?;
        let Some(text) = format::matrix_to_river(&ev["content"], &self.sender_name(sender).await, self.media_base()) else { return Ok(()) };
        let state = self.river.state(&owner).await?;
        let author = self.puppet_author(&p, sender).await?;
        let recipient = river::parse_vk(&d.river_vk)?;
        let event_id = ev["event_id"].as_str().unwrap_or_default();
        for (i, part) in format::split_for_river(&text, Self::max_message(&state)).into_iter().enumerate() {
            let id = self.river.send_dm(&owner, &author, &recipient, &part).await?;
            self.db.insert_message(event_id, &d.matrix_room, &p.room_owner, &id, i as i64).await?;
        }
        Ok(())
    }

    async fn handle_member(&self, ev: &Value, sender: &str, room: &str) -> Result<()> {
        let target = ev["state_key"].as_str().unwrap_or_default();
        let membership = ev["content"]["membership"].as_str().unwrap_or_default();
        if membership == "leave" || membership == "ban" {
            // The Matrix side of a DM portal left: drop it.
            if let Some(d) = self.db.dm_by_room(room).await? {
                if target == d.matrix_user {
                    let mxid = format!("@{}:{}", format::puppet_localpart(&self.cfg.matrix.puppet_prefix, &river::parse_vk(&d.river_vk)?), self.cfg.matrix.server_name);
                    self.db.delete_dm(room).await?;
                    self.mx.leave(&mxid, room).await?;
                }
            }
            return Ok(());
        }
        if membership != "invite" {
            return Ok(());
        }
        if target == self.bot {
            if self.level(sender).is_some() {
                self.mx.join(&self.bot, room).await?;
                self.notice(room, &format!("Hi! Send `help` for commands (prefix `{}` in group rooms).", commands::PREFIX)).await;
            } else {
                self.mx.leave(&self.bot, room).await?;
            }
            return Ok(());
        }
        if !self.is_ours(target) {
            return Ok(());
        }
        // Matrix user starts a DM with a River member's puppet.
        let Some(mp) = self.db.matrix_puppet(target).await? else {
            tracing::warn!("invite for unknown puppet {target}; ignoring");
            return Ok(());
        };
        let Some(p) = self.db.portal(&mp.room_owner).await? else { return Ok(()) };
        let allowed = self.level(sender).is_some() && self.mx.joined_members(&self.bot, &p.matrix_room).await?.iter().any(|u| u == sender);
        if !allowed {
            self.mx.leave(target, room).await?; // rejects the invite
            return Ok(());
        }
        self.mx.join(target, room).await?;
        if let Some(old) = self.db.dm_by_pair(&p.room_owner, &mp.river_vk, sender).await? {
            self.db.delete_dm(&old.matrix_room).await?;
        }
        self.db.insert_dm(&DmPortal { matrix_room: room.into(), room_owner: p.room_owner, river_vk: mp.river_vk, matrix_user: sender.into() }).await
    }

    // ---- bot commands

    async fn handle_command(&self, cmd: Command, ev: &Value, sender: &str, room: &str, portal: Option<&Portal>) -> Result<()> {
        let Some(level) = self.level(sender) else {
            self.notice(room, "You are not allowed to use this bridge.").await;
            return Ok(());
        };
        let reply = match self.run_command(cmd, ev, sender, level, room, portal).await {
            Ok(text) => text,
            Err(e) => format!("Error: {e:#}"),
        };
        self.notice(room, &reply).await;
        Ok(())
    }

    async fn run_command(&self, cmd: Command, ev: &Value, sender: &str, level: Level, room: &str, portal: Option<&Portal>) -> Result<String> {
        let need_portal = || portal.ok_or_else(|| anyhow!("this is not a bridged room"));
        match cmd {
            Command::Link { invitation, here } => {
                // The invitation is a bearer secret: take it out of the room history.
                let redacted = match ev["event_id"].as_str() {
                    Some(e) => self.mx.redact(&self.bot, room, e, "contains a River invitation").await.is_ok(),
                    None => false,
                };
                let inv = river::decode_invitation(&invitation)?;
                let owner_s = river::vk_str(&inv.room);
                if let Some(p) = self.db.portal(&owner_s).await? {
                    bail!("that River room is already bridged to {}", p.matrix_room);
                }
                let chain = self.river.join(&inv, BRIDGE_NICK).await?;
                let target = self.portal_room(&inv.room, here, sender, room).await?;
                self.add_portal(&inv.room, &target, &inv.invitee_signing_key, &chain, sender).await?;
                let mut msg = format!("Linked River room {owner_s} to {target}.");
                if !redacted {
                    msg.push_str(" I could not remove your message: delete it yourself, the invitation in it lets anyone join as the bridge.");
                }
                Ok(msg)
            }
            Command::Create { name, here } => {
                let name = name.join(" ");
                let key = self.river.create_room(&name, BRIDGE_NICK).await?;
                let owner = key.verifying_key();
                let target = self.portal_room(&owner, here, sender, room).await?;
                self.add_portal(&owner, &target, &key, &[], sender).await?;
                let inv = river::encode_invitation(&river::new_invitation(&owner, &key))?;
                Ok(format!("Created River room \"{name}\" bridged to {target}. River invitation:\n{inv}"))
            }
            Command::Invite => {
                let p = need_portal()?;
                let owner = river::parse_vk(&p.room_owner)?;
                let author = self.bridge_author(p)?;
                self.river.ensure_member(&owner, &author).await?;
                Ok(format!("River invitation (anyone holding it can join):\n{}", river::encode_invitation(&river::new_invitation(&owner, &author.key))?))
            }
            Command::Unlink => {
                let p = need_portal()?;
                if p.created_by != sender && level != Level::Admin {
                    bail!("only {} or a bridge admin can unlink this room", p.created_by);
                }
                self.unwatch(&p.room_owner);
                for mp in self.db.matrix_puppets(&p.room_owner).await? {
                    if let Err(e) = self.mx.leave(&mp.mxid, &p.matrix_room).await {
                        tracing::warn!("{} leaving {}: {e:#}", mp.mxid, p.matrix_room);
                    }
                }
                for d in self.db.dms(&p.room_owner).await? {
                    let mxid = format!("@{}:{}", format::puppet_localpart(&self.cfg.matrix.puppet_prefix, &river::parse_vk(&d.river_vk)?), self.cfg.matrix.server_name);
                    if let Err(e) = self.mx.leave(&mxid, &d.matrix_room).await {
                        tracing::warn!("{mxid} leaving {}: {e:#}", d.matrix_room);
                    }
                }
                self.db.delete_portal(&p.room_owner).await?;
                Ok("Unlinked. Messages are no longer bridged. River sockpuppets stay members of the River room.".into())
            }
            Command::List => {
                let lines: Vec<String> = self
                    .db
                    .portals()
                    .await?
                    .into_iter()
                    .filter(|p| level == Level::Admin || p.created_by == sender)
                    .map(|p| format!("- {} ↔ {} (by {})", p.room_owner, p.matrix_room, p.created_by))
                    .collect();
                Ok(if lines.is_empty() { "No portals.".into() } else { lines.join("\n") })
            }
            Command::Status => {
                let n = self.db.portals().await?.len();
                let watching = self.watchers.lock().unwrap().len();
                Ok(format!("Freenet node: {}\nPortals: {n} ({watching} subscribed)", self.cfg.river.node_url))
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
                self.db.set_river_puppet_nickname(&p.room_owner, sender, &nick).await?;
                Ok(format!("Your River nickname here is now \"{nick}\"."))
            }
        }
    }

    /// The Matrix room for a new portal: this room (`--here`) or a new one with the user invited.
    async fn portal_room(&self, owner: &VerifyingKey, here: bool, sender: &str, room: &str) -> Result<String> {
        let state = self.river.state(owner).await?;
        let name = river::room_name(&state);
        let owner_s = river::vk_str(owner);
        let bridge_info = json!({
            "bridgebot": self.bot,
            "protocol": {"id": "river", "displayname": "River (Freenet)"},
            "channel": {"id": owner_s, "displayname": name},
        });
        let state_key = format!("net.freenet.river://river/{owner_s}");
        if here {
            if self.db.portal_by_matrix_room(room).await?.is_some() || self.db.dm_by_room(room).await?.is_some() {
                bail!("this room is already bridged");
            }
            for kind in ["m.bridge", "uk.half-shot.bridge"] {
                self.mx.set_state(&self.bot, room, kind, &state_key, bridge_info.clone()).await.context("I need power level 50 or more here")?;
            }
            return Ok(room.into());
        }
        let initial: Vec<Value> = ["m.bridge", "uk.half-shot.bridge"]
            .iter()
            .map(|k| json!({"type": k, "state_key": state_key, "content": bridge_info}))
            .collect();
        self.mx
            .create_room(
                &self.bot,
                json!({
                    "name": name,
                    "topic": format!("Bridged from Freenet River room {owner_s}"),
                    "preset": "private_chat",
                    "invite": [sender],
                    "initial_state": initial,
                    "power_level_content_override": {"users": {self.bot.clone(): 100, sender: 50}},
                }),
            )
            .await
    }

    async fn add_portal(&self, owner: &VerifyingKey, matrix_room: &str, bridge_key: &SigningKey, chain: &[river_core::room_state::member::AuthorizedMember], sender: &str) -> Result<()> {
        let owner_s = river::vk_str(owner);
        self.db
            .insert_portal(&Portal {
                room_owner: owner_s.clone(),
                kind: KIND_RIVER.into(),
                matrix_room: matrix_room.into(),
                bridge_key: self.mk.seal_key(&format!("portals|{owner_s}|bridge"), bridge_key),
                bridge_chain: river::encode_chain(chain)?,
                created_by: sender.into(),
            })
            .await?;
        // No backfill: history from before the link stays in River.
        let state = self.river.state(owner).await?;
        for item in river::room_items(&state, owner) {
            self.db.mark_seen(&owner_s, &item.id).await?;
        }
        for dm in river::dm_items(&state, owner) {
            self.db.mark_seen(&owner_s, &dm.id).await?;
        }
        self.watch(*owner).await
    }
}
