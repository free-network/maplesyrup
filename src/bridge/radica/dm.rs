//! Radica DMs (DESIGN §14.5): a conversation `dm/<low>:<high>` between a Radica person and a Matrix user's persona
//! is a Matrix DM between that person's puppet and the Matrix user. Each persona's `inbox/` says which
//! conversations changed (`dm_ref`).
use super::*;
use crate::db::RadicaDm;

impl Bridge {
    fn inbox_log(&self, pk: &str) -> Contract {
        Contract::log(&format!("inbox/{pk}"), &self.cfg.radica.app_path)
    }

    fn dm_log(&self, room: &str) -> Contract {
        Contract::log(&format!("dm/{room}"), &self.cfg.radica.app_path)
    }

    /// Follow a persona's inbox (tag `inbox:<key>` on the Radica channel).
    pub(in crate::bridge) fn radica_watch_inbox(&self, pk: &str) {
        let tag = format!("inbox:{pk}");
        let h = self.radica.node.watch(&self.inbox_log(pk), tag.clone(), self.radica.tx.clone());
        if let Some(old) = self.radica.watchers.lock().unwrap().insert(tag, h) {
            old.abort();
        }
    }

    async fn log_entries(&self, c: &Contract) -> Result<LogState> {
        Ok(match self.radica.node.get(c).await? {
            Some(b) => LogState::parse(&b)?,
            None => LogState::default(),
        })
    }

    /// A persona's inbox changed: bridge the conversations it points at.
    pub(in crate::bridge) async fn radica_sync_inbox(&self, pk: &str) -> Result<()> {
        let Some(persona) = self.db.radica_persona_by_pubkey(pk).await? else { return Ok(()) };
        let st = self.log_entries(&self.inbox_log(pk)).await?;
        let mut rooms = Vec::new();
        for (e, b) in rroom::bodies(&st.ordered()) {
            let author = e.author.to_ascii_lowercase();
            let Some(room) = b["room"].as_str().filter(|_| b["type"] == "dm_ref" && author != pk) else { continue };
            if room.starts_with("secret_") {
                // A Secret Chat (Double Ratchet, burn timers) cannot be read by a bridge without breaking it.
                if self.db.mark_seen(room, "secret-refused").await? {
                    let key = self.mk.open_key(&format!("radica_personas|{}", persona.matrix_user), &persona.signing_key)?;
                    if let Err(e) = self.radica_send_dm(&key, &author, "Secret Chats cannot cross the bridge to Matrix. Send a normal direct message instead.", None).await {
                        tracing::warn!("refusing a Secret Chat from {author}: {e:#}");
                    }
                }
                continue;
            }
            if room == ChatMessage::dm_room(pk, &author) && !rooms.contains(&room.to_string()) {
                rooms.push(room.to_string());
            }
        }
        for room in rooms {
            let peer = room.split(':').find(|k| *k != pk).unwrap_or_default().to_string();
            if let Err(e) = self.radica_sync_dm(&persona, &room, &peer).await {
                tracing::error!("bridging Radica DM {room}: {e:#}");
            }
        }
        Ok(())
    }

    /// The Matrix DM room for a conversation, made (by the peer's puppet) on its first message.
    async fn radica_dm_room(&self, persona: &crate::db::RadicaPersona, peer: &str, puppet: &UserId) -> Result<OwnedRoomId> {
        if let Some(d) = self.db.radica_dm_by_pair(&persona.matrix_user, peer).await? {
            return rid(&d.matrix_room);
        }
        if self.db.radica_puppet(puppet.as_str()).await?.is_none() {
            self.mx.register(puppet).await?;
            self.radica_refresh_puppet(peer).await?;
        }
        let mut req = CreateRoom::new();
        req.is_direct = true;
        req.preset = Some(RoomPreset::TrustedPrivateChat);
        req.invite = vec![uid(&persona.matrix_user)?];
        // Radica DMs are end-to-end encrypted: so is their Matrix side. The puppet's device must exist first.
        self.crypto.prepare(puppet).await?;
        req.initial_state.push(encryption_state()?);
        let room = self.mx.create_room(puppet, req).await?;
        self.encrypted.lock().unwrap().insert(room.clone(), true);
        self.db.insert_radica_dm(&RadicaDm { matrix_room: room.to_string(), matrix_user: persona.matrix_user.clone(), peer: peer.into() }).await?;
        Ok(room)
    }

    /// New entries of one conversation, from the peer, to Matrix.
    async fn radica_sync_dm(&self, persona: &crate::db::RadicaPersona, conv: &str, peer: &str) -> Result<()> {
        let key = self.mk.open_key(&format!("radica_personas|{}", persona.matrix_user), &persona.signing_key)?;
        let st = self.log_entries(&self.dm_log(conv)).await?;
        let ordered: Vec<&rlog::Entry> = st.ordered().into_iter().filter(|e| e.author.eq_ignore_ascii_case(peer)).collect();
        let puppet = self.radica_puppet_mxid(peer)?;
        let mut senders: HashMap<String, ()> = HashMap::new();
        for (e, b) in rroom::bodies(&ordered) {
            if b["type"] == "chat" {
                if let Some(id) = b["message"]["id"].as_str() {
                    senders.insert(id.to_string(), ());
                }
            }
            let seen_id = format!("{}:{}", e.author, e.id);
            if self.db.is_seen(conv, &seen_id).await? {
                continue;
            }
            let ts = Some(e.ts);
            let res = async {
                match b["type"].as_str().unwrap_or_default() {
                    "chat" => {
                        let m: ChatMessage = serde_json::from_value(b["message"].clone())?;
                        if m.room_id != conv || !m.sender.eq_ignore_ascii_case(peer) || m.recipient.as_deref() != Some(persona.pubkey.as_str()) {
                            return anyhow::Ok(());
                        }
                        let room = self.radica_dm_room(persona, peer, &puppet).await?;
                        let Some(text) = m.open_dm(&key) else {
                            self.send_content(&puppet, &room, &RoomMessageEventContent::notice_plain("(a Radica direct message the bridge cannot decrypt)"), ts).await?;
                            return Ok(());
                        };
                        let (tokens, caption) = crate::radica::media::parse(&text);
                        let mut contents = Vec::new();
                        for t in &tokens {
                            contents.push(self.radica_media_content(&puppet, &room, t).await);
                        }
                        if !caption.is_empty() || tokens.is_empty() {
                            contents.push(format::radica_to_matrix(&caption, &[]));
                        }
                        let reply = match &m.reply_to {
                            Some(t) => self.db.matrix_events(conv, t).await?.into_iter().next().map(|(ev, _)| ev),
                            None => None,
                        };
                        for (i, mut c) in contents.into_iter().enumerate() {
                            if let (0, Some(ev)) = (i, &reply) {
                                c.relates_to = Some(Relation::Reply(Reply::new(InReplyTo::new(eid(ev)?))));
                            }
                            let ev = self.send_content(&puppet, &room, &c, ts).await?;
                            self.db.insert_message(ev.as_str(), room.as_str(), conv, &m.id, i as i64).await?;
                        }
                    }
                    "chat_edit" if b["roomId"] == conv => {
                        let (Some(id), Some(text)) = (b["messageId"].as_str(), b["text"].as_str()) else { return Ok(()) };
                        let Some((tev, room)) = self.db.matrix_events(conv, id).await?.into_iter().next() else { return Ok(()) };
                        let sealer = rc::parse_pub(peer)?;
                        let Some(plain) = rc::open_dm(&key, &sealer, text) else { return Ok(()) };
                        let c = format::radica_to_matrix(&plain, &[]).make_replacement(ReplacementMetadata::new(eid(&tev)?, None));
                        self.send_content(&puppet, &rid(&room)?, &c, ts).await?;
                    }
                    "chat_delete" | "chat_burn" if b["roomId"] == conv => {
                        let Some(id) = b["messageId"].as_str().filter(|id| senders.contains_key(*id)) else { return Ok(()) };
                        for (ev, room) in self.db.matrix_events(conv, id).await? {
                            self.mx.redact(&puppet, &rid(&room)?, &eid(&ev)?, "deleted in Radica").await?;
                        }
                    }
                    "chat_react" if b["roomId"] == conv => {
                        let (Some(id), Some(emoji)) = (b["messageId"].as_str(), b["emoji"].as_str()) else { return Ok(()) };
                        if !rroom::REACTIONS.contains(&emoji) {
                            return Ok(());
                        }
                        if b["on"] == true {
                            let Some((tev, room)) = self.db.matrix_events(conv, id).await?.into_iter().next() else { return Ok(()) };
                            let ev = self.send_content(&puppet, &rid(&room)?, &ReactionEventContent::new(Annotation::new(eid(&tev)?, emoji.into())), ts).await?;
                            self.db.insert_reaction(&Reaction { matrix_event: ev.to_string(), room_owner: conv.into(), target: id.into(), emoji: emoji.into(), river_vk: peer.into() }).await?;
                        } else {
                            for r in self.db.reactions_of(conv, id, peer).await? {
                                if r.emoji == emoji {
                                    if let Some(d) = self.db.radica_dm_by_pair(&persona.matrix_user, peer).await? {
                                        self.mx.redact(&puppet, &rid(&d.matrix_room)?, &eid(&r.matrix_event)?, "reaction removed in Radica").await?;
                                    }
                                    self.db.delete_reaction(&r.matrix_event).await?;
                                }
                            }
                        }
                    }
                    // Read marks: the puppet reads up to the newest of the Matrix user's messages it covers.
                    "chat_read" if b["room"] == conv => {
                        let (Some(upto), Some(d)) = (b["upto"].as_u64(), self.db.radica_dm_by_pair(&persona.matrix_user, peer).await?) else { return Ok(()) };
                        if let Some(ev) = self.radica_dm_read_target(conv, &persona.pubkey, upto).await? {
                            self.mx.read_receipt(&puppet, &rid(&d.matrix_room)?, &eid(&ev)?).await?;
                        }
                    }
                    _ => {}
                }
                Ok(())
            };
            if let Err(err) = res.await {
                tracing::error!("bridging Radica DM entry {seen_id}: {err:#}");
            }
            self.db.mark_seen(conv, &seen_id).await?;
        }
        Ok(())
    }

    /// The Matrix event of the persona's newest message in a conversation at or before `upto` (ms).
    async fn radica_dm_read_target(&self, conv: &str, me: &str, upto: u64) -> Result<Option<String>> {
        let st = self.log_entries(&self.dm_log(conv)).await?;
        let mut best: Option<(u64, String)> = None;
        for (e, b) in rroom::bodies(&st.ordered()) {
            if b["type"] == "chat" && e.author.eq_ignore_ascii_case(me) {
                if let (Some(id), Some(ts)) = (b["message"]["id"].as_str(), b["message"]["timestamp"].as_u64()) {
                    if ts <= upto && best.as_ref().is_none_or(|(t, _)| ts >= *t) {
                        best = Some((ts, id.to_string()));
                    }
                }
            }
        }
        let Some((_, id)) = best else { return Ok(None) };
        Ok(self.db.matrix_events(conv, &id).await?.into_iter().last().map(|(ev, _)| ev))
    }

    /// Append to a conversation as `key`, and point the peer's inbox (and once, our own) at it (`chatAppend`).
    async fn radica_dm_append(&self, key: &SigningKey, peer: &str, body: &serde_json::Value) -> Result<rlog::Entry> {
        let me = rc::pub_hex(&key.verifying_key());
        let conv = ChatMessage::dm_room(&me, peer);
        let c = self.dm_log(&conv);
        let e = rlog::sign(key, &c.params, &format!("dm/{conv}"), body, now_ms())?;
        self.radica.node.append(&c, &e).await?;
        self.db.mark_seen(&conv, &format!("{}:{}", e.author, e.id)).await?;
        let reference = json!({"type": "dm_ref", "room": conv});
        let inbox = self.inbox_log(peer);
        let r = rlog::sign(key, &inbox.params, &format!("inbox/{peer}"), &reference, now_ms())?;
        self.radica.node.append(&inbox, &r).await?;
        if self.db.mark_seen(&conv, "own-dm-ref").await? {
            let mine = self.inbox_log(&me);
            let r = rlog::sign(key, &mine.params, &format!("inbox/{me}"), &reference, now_ms())?;
            self.radica.node.append(&mine, &r).await?;
        }
        Ok(e)
    }

    /// The keys a DM to `peer` is sealed to: their profile's (the main text) and their devices' (`encPubsOf`).
    async fn radica_dm_keys(&self, peer: &str) -> Result<(VerifyingKey, Vec<VerifyingKey>)> {
        let main = match self.radica_profile_enc(peer).await {
            Some(e) => e,
            None => rc::parse_pub(peer)?,
        };
        let st = self.log_entries(&Contract::log(&format!("devices/{peer}"), &self.cfg.radica.app_path)).await?;
        let bodies = rroom::bodies(&st.ordered());
        // `logfold.ts` deviceKeyTimes: the persona's own announcements, without revoked keys.
        let mine = || bodies.iter().filter(|(e, _)| e.author.eq_ignore_ascii_case(peer));
        let revoked: Vec<&str> = mine().filter(|(_, b)| b["type"] == "device_revoke").filter_map(|(_, b)| b["enc_pub"].as_str()).collect();
        let mut devices = Vec::new();
        for (_, b) in mine().filter(|(_, b)| b["type"] == "device") {
            let Some(k) = b["enc_pub"].as_str().filter(|k| !revoked.contains(k)) else { continue };
            if let Ok(vk) = rc::parse_pub(k) {
                if vk != main && !devices.contains(&vk) {
                    devices.push(vk);
                }
            }
        }
        Ok((main, devices))
    }

    fn dm_copies(key: &SigningKey, devices: &[VerifyingKey], text: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
        (!devices.is_empty()).then(|| devices.iter().map(|d| (rc::pub_hex(d), json!(rc::seal_dm(key, d, text)))).collect())
    }

    /// Send a DM from a persona, with a copy for each of the peer's devices; returns the message id.
    async fn radica_send_dm(&self, key: &SigningKey, peer: &str, text: &str, reply_to: Option<String>) -> Result<String> {
        let (main, devices) = self.radica_dm_keys(peer).await?;
        let mut m = ChatMessage::new_dm(key, peer, &main, text, reply_to, now_ms());
        if let Some(c) = Self::dm_copies(key, &devices, text) {
            m.copies = Some(c.into_iter().map(|(k, v)| (k, v.as_str().unwrap_or_default().to_string())).collect());
        }
        self.radica_dm_append(key, peer, &json!({"type": "chat", "message": m})).await?;
        Ok(m.id)
    }

    /// A Matrix user read their DM: a read mark in the conversation, up to the message they read (`markRoomRead`).
    pub(in crate::bridge) async fn radica_receipt(&self, room: &RoomId, user: &UserId, event: &EventId) -> Result<()> {
        let Some(d) = self.db.radica_dm_by_room(room.as_str()).await? else { return Ok(()) };
        if user.as_str() != d.matrix_user {
            return Ok(());
        }
        let Some((conv, id)) = self.db.radica_dm_message(event.as_str()).await? else { return Ok(()) };
        let st = self.log_entries(&self.dm_log(&conv)).await?;
        let Some(upto) = rroom::bodies(&st.ordered()).iter().find(|(_, b)| b["type"] == "chat" && b["message"]["id"] == id.as_str()).and_then(|(_, b)| b["message"]["timestamp"].as_u64()) else {
            return Ok(());
        };
        // Once per message: clients send receipts again and again.
        if !self.db.mark_seen(&conv, &format!("read:{upto}")).await? {
            return Ok(());
        }
        let key = self.radica_persona(user).await?;
        let c = self.dm_log(&conv);
        let e = rlog::sign(&key, &c.params, &format!("dm/{conv}"), &json!({"type": "chat_read", "room": conv, "upto": upto}), now_ms())?;
        self.radica.node.append(&c, &e).await?;
        self.db.mark_seen(&conv, &format!("{}:{}", e.author, e.id)).await.map(drop)
    }

    /// A Matrix user invited a Radica person's puppet: their DM.
    pub(in crate::bridge) async fn radica_dm_invite(&self, sender: &UserId, room: &RoomId, target: &UserId) -> Result<bool> {
        let Some(puppet) = self.db.radica_puppet(target.as_str()).await? else { return Ok(false) };
        if self.level(sender).is_none() {
            self.mx.leave(target, room, Some("you are not allowed to use this bridge")).await?;
            return Ok(true);
        }
        self.mx.join(target, room).await?;
        if self.is_encrypted(target, room).await? {
            self.crypto.prepare(target).await?;
        }
        if let Some(old) = self.db.radica_dm_by_pair(sender.as_str(), &puppet.pubkey).await? {
            self.db.delete_radica_dm(&old.matrix_room).await?;
        }
        self.radica_persona(sender).await?;
        self.db.insert_radica_dm(&RadicaDm { matrix_room: room.to_string(), matrix_user: sender.to_string(), peer: puppet.pubkey }).await?;
        Ok(true)
    }

    /// A Matrix event in a Radica DM room, from its Matrix user.
    pub(in crate::bridge) async fn radica_dm_from_matrix(&self, d: &RadicaDm, sender: &UserId, ev: &AnyMessageLikeEvent) -> Result<()> {
        if sender.as_str() != d.matrix_user {
            return Ok(());
        }
        let key = self.radica_persona(sender).await?;
        let me = rc::pub_hex(&key.verifying_key());
        let conv = ChatMessage::dm_room(&me, &d.peer);
        match ev {
            AnyMessageLikeEvent::RoomMessage(MessageLikeEvent::Original(m)) => match &m.content.relates_to {
                Some(Relation::Replacement(r)) => {
                    let Some((_, id)) = self.db.radica_dm_message(r.event_id.as_str()).await? else { return Ok(()) };
                    let Some(text) = format::matrix_to_river(&r.new_content.msgtype, false, &self.sender_name(sender).await, &|_| None, &|s| self.media_link(s)) else { return Ok(()) };
                    let (main, devices) = self.radica_dm_keys(&d.peer).await?;
                    let mut body = json!({"type": "chat_edit", "roomId": conv, "messageId": id, "text": rc::seal_dm(&key, &main, &text)});
                    // Copies too, so the peer's other devices read the edit (`foldChat` takes an edit's copies).
                    if let Some(c) = Self::dm_copies(&key, &devices, &text) {
                        body["copies"] = serde_json::Value::Object(c);
                    }
                    self.radica_dm_append(&key, &d.peer, &body).await?;
                    Ok(())
                }
                _ => {
                    let reply_to = match &m.content.relates_to {
                        Some(Relation::Reply(r)) => self.db.radica_dm_message(r.in_reply_to.event_id.as_str()).await?.map(|(_, id)| id),
                        None | Some(_) => None,
                    };
                    self.remember_media(&m.content.msgtype).await?;
                    let token = self.radica_media_from_matrix(&m.content.msgtype).await.unwrap_or_else(|e| {
                        tracing::warn!("sending a Matrix file to a Radica DM: {e:#}; sending a link instead");
                        None
                    });
                    let text = match token {
                        Some(t) => media_caption(&m.content.msgtype).map_or(t.clone(), |c| format!("{t}\n{c}")),
                        None => match format::matrix_to_river(&m.content.msgtype, reply_to.is_some(), &self.sender_name(sender).await, &|_| None, &|s| self.media_link(s)) {
                            Some(t) => t,
                            None => return Ok(()),
                        },
                    };
                    for (i, part) in split_radica(&text).into_iter().enumerate() {
                        let id = self.radica_send_dm(&key, &d.peer, &part, if i == 0 { reply_to.clone() } else { None }).await?;
                        self.db.insert_message(m.event_id.as_str(), m.room_id.as_str(), &conv, &id, i as i64).await?;
                    }
                    Ok(())
                }
            },
            AnyMessageLikeEvent::Reaction(MessageLikeEvent::Original(r)) => {
                let Annotation { event_id, key: emoji, .. } = &r.content.relates_to;
                let Some((_, id)) = self.db.radica_dm_message(event_id.as_str()).await? else { return Ok(()) };
                let Some(emoji) = rroom::REACTIONS.iter().find(|e| e.trim_end_matches('\u{fe0f}') == emoji.trim_end_matches('\u{fe0f}')) else { return Ok(()) };
                self.radica_dm_append(&key, &d.peer, &json!({"type": "chat_react", "roomId": conv, "messageId": id, "emoji": emoji, "on": true})).await?;
                self.db.insert_reaction(&Reaction { matrix_event: r.event_id.to_string(), room_owner: conv, target: id, emoji: emoji.to_string(), river_vk: me }).await
            }
            AnyMessageLikeEvent::RoomRedaction(RoomRedactionEvent::Original(r)) => {
                let Some(redacts) = r.redacts.as_ref().or(r.content.redacts.as_ref()) else { return Ok(()) };
                if let Some(rc_) = self.db.reaction(redacts.as_str()).await? {
                    self.radica_dm_append(&key, &d.peer, &json!({"type": "chat_react", "roomId": conv, "messageId": rc_.target, "emoji": rc_.emoji, "on": false})).await?;
                    return self.db.delete_reaction(redacts.as_str()).await;
                }
                if self.db.radica_dm_message(redacts.as_str()).await?.is_some() {
                    for (_, id) in self.db.river_parts(redacts.as_str()).await? {
                        self.radica_dm_append(&key, &d.peer, &json!({"type": "chat_delete", "roomId": conv, "messageId": id})).await?;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
