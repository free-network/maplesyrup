//! The Radica side of the bridge (DESIGN §14): linking groups, and their entries to Matrix.
use super::*;
use crate::db::RadicaPortal;
use crate::link::{LinkTarget, RadicaInvite};
use crate::radica::crypto::{self as rc, RoomKey};
use crate::radica::log::{self as rlog, ChatMessage, Contract, LogState};
use crate::radica::net::Node;
use crate::radica::room::{self as rroom, Item, Room};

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
            if room.is_channel {
                bail!("that is a Radica broadcast channel; bridging channels is not built yet");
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
                    topic: format!("Bridged from Radica group {name}"),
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
        Ok(format!("Linked Radica group \"{name}\" to {link}."))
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
    fn radica_puppet_mxid(&self, pk: &str) -> Result<OwnedUserId> {
        let vk = rc::parse_pub(pk)?;
        Ok(UserId::parse(format!("@{}:{}", format::puppet_localpart(&self.cfg.radica.puppet_prefix, &vk), self.cfg.matrix.server_name))?)
    }

    /// A Radica person's display name from their profile (their feed contract), if they published one.
    async fn radica_profile_name(&self, pk: &str) -> Option<String> {
        let vk = rc::parse_pub(pk).ok()?;
        let bytes = self.radica.node.get(&Contract::feed(&vk, &self.cfg.radica.app_path)).await.ok()??;
        let feed: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let name = feed["profile"]["display_name"].as_str()?.trim();
        (!name.is_empty()).then(|| format::clip(name, 100))
    }

    /// The puppet of `pk`, registered, named and joined to `room`.
    async fn radica_puppet(&self, pk: &str, p: &RadicaPortal, room: &RoomId) -> Result<OwnedUserId> {
        let mxid = self.radica_puppet_mxid(pk)?;
        if self.db.radica_puppet(mxid.as_str()).await?.is_none() {
            let name = self.radica_profile_name(pk).await.unwrap_or_else(|| pk[..8].to_string());
            let display = format!("{name} (Radica)");
            self.mx.register(&mxid).await?;
            self.mx.set_displayname(&mxid, &display).await?;
            self.db.upsert_radica_puppet(&crate::db::RadicaPuppet { mxid: mxid.to_string(), pubkey: pk.into(), displayname: display, avatar: None }).await?;
        }
        if self.db.mark_seen(&p.room_id, &format!("member:{pk}")).await? {
            self.mx.invite_and_join(&self.bot, room, &mxid).await?;
        }
        Ok(mxid)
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
        for (e, item) in rroom::items(&ordered, room_id) {
            let seen_id = format!("{}:{}", e.author, e.id);
            if self.db.is_seen(room_id, &seen_id).await? {
                continue;
            }
            if !self.radica_ours(&p, &e.author).await? {
                if let Err(err) = self.radica_item_to_matrix(&p, &matrix_room, e, &item, &keys).await {
                    tracing::error!("bridging Radica entry {seen_id} of {room_id} to Matrix: {err:#}");
                }
            }
            self.db.mark_seen(room_id, &seen_id).await?;
            self.db.set_radica_last_entry_at(room_id, e.ts as i64).await?;
        }
        Ok(())
    }

    async fn radica_item_to_matrix(&self, p: &RadicaPortal, room: &RoomId, e: &rlog::Entry, item: &Item, keys: &[RoomKey]) -> Result<()> {
        let ts = Some(e.ts);
        match item {
            Item::Chat(m) => {
                let puppet = self.radica_puppet(&m.sender.to_ascii_lowercase(), p, room).await?;
                let Some(text) = m.open(keys) else {
                    let text = "(a Radica message the bridge cannot decrypt: it does not hold the room key it was sealed with)";
                    self.send_content(&puppet, room, &RoomMessageEventContent::notice_plain(text), ts).await?;
                    return Ok(());
                };
                let mut content = format::river_to_matrix(&text, &[]);
                if let Some(target) = &m.reply_to {
                    if let Some((ev, _)) = self.db.matrix_events(&p.room_id, target).await?.into_iter().next() {
                        content.relates_to = Some(Relation::Reply(Reply::new(InReplyTo::new(eid(&ev)?))));
                    }
                }
                let ev = self.send_content(&puppet, room, &content, ts).await?;
                self.db.insert_message(ev.as_str(), room.as_str(), &p.room_id, &m.id, 0).await?;
            }
            // Later build steps (DESIGN §14.8).
            _ => {}
        }
        Ok(())
    }
}
