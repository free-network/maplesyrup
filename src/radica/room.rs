//! Radica groups: the room a `room/<id>` log describes (port of `shared/roomFold.js` `foldRoom`) and its entries as
//! bridgeable items (the `ui/src/logfold.ts` `foldChat` kinds).
use super::crypto::{self, RoomKey};
use super::log::{ChatMessage, Entry};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// The reactions Radica allows (`ui/src/logfold.ts` `CHAT_REACTIONS`).
pub const REACTIONS: [&str; 16] = ["👍", "❤️", "😂", "👀", "🔥", "😮", "😢", "😡", "🎉", "🤔", "👏", "✅", "💯", "🙏", "😍", "🥳"];

/// A group descriptor (`ui/src/types.ts` `PrivateRoom`) as folded.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Room {
    pub id: String,
    pub creator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_enc_pub: Option<String>,
    #[serde(default)]
    pub name_encrypted: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moderators: Vec<String>,
    #[serde(default)]
    pub encrypted_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_enc_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gardener_enc_pub: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bridges: BTreeMap<String, String>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub sig: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_channel: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub river: Option<Value>,
    /// Folded only: the sealed description (`room_info`) and the pin.
    #[serde(skip)]
    pub description: Option<String>,
    #[serde(skip)]
    pub pinned: Option<String>,
}

impl Room {
    pub fn is_admin(&self, k: &str) -> bool {
        self.creator == k || self.moderators.iter().any(|m| m == k)
    }

    /// The room key, if `me` holds a copy: tried against every key that may have sealed it (`roomCrypto.js`
    /// `decryptRoomKey`).
    pub fn open_key(&self, me: &SigningKey) -> Option<RoomKey> {
        let pk = crypto::pub_hex(&me.verifying_key());
        let sealed = self.encrypted_keys.get(&pk)?;
        let mut sealers: Vec<&String> = Vec::new();
        for c in [self.bridges.get(&pk), self.gardener_enc_pub.as_ref(), self.keys_enc_pub.as_ref(), self.creator_enc_pub.as_ref(), Some(&self.creator), Some(&pk)].into_iter().flatten() {
            if !sealers.contains(&c) {
                sealers.push(c);
            }
        }
        sealers.into_iter().find_map(|s| crypto::open_key(me, &crypto::parse_pub(s).ok()?, sealed))
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn norm(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_ascii_lowercase()
}

fn s<'a>(b: &'a Value, k: &str) -> Option<&'a str> {
    b.get(k)?.as_str()
}

fn sealed_ok(v: Option<&str>) -> bool {
    v.is_some_and(|v| v.starts_with("sym:") && v.len() <= 4096)
}

/// Bodies in log order, parsed.
pub fn bodies<'a>(entries: &[&'a Entry]) -> Vec<(&'a Entry, Value)> {
    entries.iter().filter_map(|e| Some((*e, serde_json::from_str::<Value>(&e.body).ok().filter(Value::is_object)?))).collect()
}

/// The room `entries` (in log order) describe, as Radica's clients see it (`foldRoom` without a maintainer or AI
/// reporter list: any `room_gardener` by the creator or a moderator counts).
pub fn fold(entries: &[&Entry], room_id: &str) -> Option<Room> {
    let mut room: Option<Room> = None;
    let mut kicked = BTreeSet::new();
    let mut joined: BTreeMap<String, String> = BTreeMap::new();
    let mut bridges: BTreeMap<String, String> = BTreeMap::new();
    let mut gardeners = BTreeSet::new();
    let mut info: Option<String> = None;
    let mut pin: Option<String> = None;
    let sync_bridges = |room: &mut Room, bridges: &mut BTreeMap<String, String>| {
        bridges.retain(|k, _| *k != room.creator && room.members.contains(k));
        room.bridges = bridges.clone();
    };
    for (e, b) in bodies(entries) {
        let a = e.author.to_ascii_lowercase();
        let ty = s(&b, "type").unwrap_or_default();
        let for_room = s(&b, "roomId") == Some(room_id);
        if (ty == "private_room" || ty == "room_invite") && b["room"]["id"].as_str() == Some(room_id) && norm(&b["room"]["creator"]) == a {
            let Ok(mut r) = serde_json::from_value::<Room>(b["room"].clone()) else { continue };
            r.creator = a.clone();
            for k in [&mut r.creator_enc_pub, &mut r.keys_enc_pub, &mut r.gardener_enc_pub].into_iter().flatten() {
                *k = k.to_ascii_lowercase();
            }
            r.members = r.members.iter().map(|m| m.to_ascii_lowercase()).filter(|m| !m.is_empty()).collect();
            let members = r.members.clone();
            r.moderators = r.moderators.iter().map(|m| m.to_ascii_lowercase()).filter(|m| *m != r.creator && members.contains(m)).collect();
            r.encrypted_keys = r.encrypted_keys.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
            for m in &r.members {
                kicked.remove(m);
            }
            for (m, k) in &joined {
                if !r.members.contains(m) {
                    r.members.push(m.clone());
                    if !k.is_empty() {
                        r.encrypted_keys.insert(m.clone(), k.clone());
                    }
                }
            }
            let listed = std::mem::take(&mut r.bridges);
            if !listed.is_empty() || !bridges.is_empty() {
                for (k, v) in listed {
                    if hex64(&k) && hex64(&v) {
                        bridges.insert(k.to_ascii_lowercase(), v.to_ascii_lowercase());
                    }
                }
                sync_bridges(&mut r, &mut bridges);
            }
            room = Some(r);
            continue;
        }
        let Some(r) = room.as_mut() else { continue };
        if !for_room {
            continue;
        }
        match ty {
            "room_join" if !r.members.contains(&a) && !kicked.contains(&a) => {
                r.members.push(a.clone());
                let k = s(&b, "encrypted_key").unwrap_or_default().to_string();
                if b["encrypted_key"].is_string() {
                    r.encrypted_keys.insert(a.clone(), k.clone());
                }
                joined.insert(a, k);
            }
            "room_leave" if a != r.creator && r.members.contains(&a) => {
                r.members.retain(|m| *m != a);
                joined.remove(&a);
                r.moderators.retain(|m| *m != a);
                r.encrypted_keys.remove(&a);
                if bridges.contains_key(&a) {
                    sync_bridges(r, &mut bridges);
                }
            }
            "room_kick" => {
                let Some(t) = s(&b, "target").map(str::to_ascii_lowercase) else { continue };
                let by_creator = a == r.creator;
                let mods = r.moderators.clone();
                if !(by_creator || mods.contains(&a)) || t == r.creator || !r.members.contains(&t) || (!by_creator && mods.contains(&t) && !gardeners.contains(&t)) {
                    continue;
                }
                r.members.retain(|m| *m != t);
                r.moderators.retain(|m| *m != t);
                kicked.insert(t.clone());
                joined.remove(&t);
                let keys: BTreeMap<String, String> = b["encrypted_keys"]
                    .as_object()
                    .map(|o| o.iter().filter_map(|(m, v)| Some((m.to_ascii_lowercase(), v.as_str()?.to_string()))).filter(|(m, _)| r.members.contains(m)).collect())
                    .unwrap_or_default();
                r.encrypted_keys = keys.clone();
                for (m, k) in joined.iter_mut() {
                    *k = keys.get(m).cloned().unwrap_or_default();
                }
                if let Some(n) = s(&b, "name_encrypted") {
                    r.name_encrypted = n.to_string();
                }
                info = sealed_ok(s(&b, "description_encrypted")).then(|| s(&b, "description_encrypted").unwrap().to_string());
                r.keys_enc_pub = s(&b, "keys_enc_pub").map(str::to_ascii_lowercase);
                r.gardener_enc_pub = None;
                if !bridges.is_empty() {
                    let sealer = r.keys_enc_pub.clone().or(r.creator_enc_pub.clone()).unwrap_or(r.creator.clone());
                    for v in bridges.values_mut() {
                        *v = sealer.clone();
                    }
                    sync_bridges(r, &mut bridges);
                }
            }
            "room_bridge" => {
                let Some(t) = s(&b, "target").map(str::to_ascii_lowercase) else { continue };
                let by_creator = a == r.creator;
                if !(by_creator || r.moderators.contains(&a)) || !hex64(&t) || t == r.creator || (kicked.contains(&t) && !by_creator) {
                    continue;
                }
                if b["on"] != Value::Bool(true) || (r.members.contains(&t) && !bridges.contains_key(&t)) {
                    continue;
                }
                kicked.remove(&t);
                if !r.members.contains(&t) {
                    r.members.push(t.clone());
                }
                let ek = s(&b, "encrypted_key").unwrap_or_default().to_string();
                if !ek.is_empty() {
                    r.encrypted_keys.insert(t.clone(), ek.clone());
                }
                let prev = joined.get(&t).cloned().unwrap_or_default();
                joined.insert(t.clone(), if ek.is_empty() { prev } else { ek });
                let inviter = s(&b, "inviter_enc_pub").filter(|v| hex64(v)).map(str::to_ascii_lowercase).unwrap_or(a.clone());
                bridges.insert(t, inviter);
                sync_bridges(r, &mut bridges);
            }
            "room_gardener" if b["on"] == Value::Bool(true) => {
                let Some(t) = s(&b, "target").map(str::to_ascii_lowercase).filter(|t| hex64(t)) else { continue };
                if !(a == r.creator || r.moderators.contains(&a)) {
                    continue;
                }
                gardeners.insert(t.clone());
                kicked.remove(&t);
                if !r.members.contains(&t) {
                    r.members.push(t.clone());
                }
                if t != r.creator && !r.moderators.contains(&t) {
                    r.moderators.push(t.clone());
                }
                if let Some(k) = s(&b, "encrypted_key").filter(|k| !k.is_empty()) {
                    r.encrypted_keys.insert(t.clone(), k.to_string());
                }
                r.gardener_enc_pub = Some(s(&b, "inviter_enc_pub").filter(|v| hex64(v)).map(str::to_ascii_lowercase).unwrap_or(a.clone()));
            }
            "room_avatar" if r.is_admin(&a) => r.avatar_url = s(&b, "avatar_url").map(str::trim).filter(|v| !v.is_empty()).map(String::from),
            "room_info" if r.is_admin(&a) => {
                if s(&b, "description_encrypted") == Some("") {
                    info = None;
                } else if sealed_ok(s(&b, "description_encrypted")) {
                    info = Some(s(&b, "description_encrypted").unwrap().to_string());
                }
            }
            "room_pin" if r.is_admin(&a) => pin = s(&b, "messageId").map(str::trim).filter(|v| !v.is_empty()).map(String::from),
            _ => {}
        }
    }
    let mut room = room?;
    room.description = info;
    room.pinned = pin;
    Some(room)
}

/// What one entry of a group log means to the bridge.
#[derive(Clone, Debug, PartialEq)]
pub enum Item {
    Chat(ChatMessage),
    /// The newest edit of the sender's own message wins; `text` is sealed.
    Edit { message: String, text: String },
    Delete { message: String },
    React { message: String, emoji: String, on: bool },
    Join,
    Leave,
    Kick { target: String },
    /// Descriptor, `room_bridge`, `room_info`, `room_avatar`, `room_pin`: something about the room changed.
    RoomChanged,
}

/// Each entry of the group as an item, in log order, with the entry key (`author:id`) for `seen`. Who may do what is
/// checked by the caller against the folded room.
pub fn items<'a>(entries: &[&'a Entry], room_id: &str) -> Vec<(&'a Entry, Item)> {
    let mut out = Vec::new();
    for (e, b) in bodies(entries) {
        let a = e.author.to_ascii_lowercase();
        let msg = || s(&b, "messageId").map(String::from);
        let for_room = s(&b, "roomId") == Some(room_id);
        let item = match s(&b, "type").unwrap_or_default() {
            "chat" => match serde_json::from_value::<ChatMessage>(b["message"].clone()) {
                Ok(m) if m.sender.to_ascii_lowercase() == a && m.room_id == room_id => Item::Chat(m),
                _ => continue,
            },
            "chat_edit" if for_room => match (msg(), s(&b, "text")) {
                (Some(message), Some(text)) => Item::Edit { message, text: text.into() },
                _ => continue,
            },
            "chat_delete" | "chat_burn" if for_room => match msg() {
                Some(message) => Item::Delete { message },
                None => continue,
            },
            "chat_react" if for_room => match (msg(), s(&b, "emoji")) {
                (Some(message), Some(emoji)) if REACTIONS.contains(&emoji) => Item::React { message, emoji: emoji.into(), on: b["on"] == Value::Bool(true) },
                _ => continue,
            },
            "room_join" if for_room => Item::Join,
            "room_leave" if for_room => Item::Leave,
            "room_kick" if for_room => match s(&b, "target") {
                Some(t) => Item::Kick { target: t.to_ascii_lowercase() },
                None => continue,
            },
            "private_room" | "room_invite" if b["room"]["id"].as_str() == Some(room_id) => Item::RoomChanged,
            "room_bridge" | "room_info" | "room_avatar" | "room_pin" | "room_gardener" if for_room => Item::RoomChanged,
            _ => continue,
        };
        out.push((e, item));
    }
    out
}

/// The entries a member key writes to join with the room key (`ui/src/privateRooms.ts` `joinPrivateRoomByLink`): its
/// own copy of the key, sealed to itself, and the proof it held the key.
pub fn join_body(me: &SigningKey, room_id: &str, key: &RoomKey) -> Value {
    serde_json::json!({
        "type": "room_join",
        "roomId": room_id,
        "encrypted_key": crypto::seal_key(me, &me.verifying_key(), key),
        "key_proof": crypto::join_proof(key, room_id, &me.verifying_key()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radica::crypto::tests::key;
    use crate::radica::log::{delta, sign, LogState};
    use serde_json::json;

    const ROOM: &str = "privroom_1765000000000_0123456789abcdef0123456789abcdef";

    fn entry(k: &SigningKey, body: Value, ts: u64) -> Entry {
        sign(k, b"p", &format!("room/{ROOM}"), &body, ts).unwrap()
    }

    #[test]
    fn fold_join_kick_bridge() {
        let (owner, joiner, bridge, outsider) = (key(1), key(2), key(3), key(4));
        let room_key = [5u8; 32];
        let pk = |k: &SigningKey| crypto::pub_hex(&k.verifying_key());
        let desc = json!({"type": "private_room", "room": {
            "id": ROOM, "creator": pk(&owner), "creator_enc_pub": pk(&owner), "name_encrypted": crypto::seal_text(&room_key, "Den"),
            "members": [pk(&owner)], "encrypted_keys": {pk(&owner): crypto::seal_key(&owner, &owner.verifying_key(), &room_key)}, "created_at": 1, "sig": "x"}});
        let bridged = json!({"type": "room_bridge", "roomId": ROOM, "on": true, "target": pk(&bridge), "encrypted_key": crypto::seal_key(&owner, &bridge.verifying_key(), &room_key), "inviter_enc_pub": pk(&owner), "net": "matrix"});
        let es = vec![
            entry(&owner, desc, 1),
            entry(&joiner, join_body(&joiner, ROOM, &room_key), 2),
            entry(&owner, bridged, 3),
            entry(&outsider, json!({"type": "room_kick", "roomId": ROOM, "target": pk(&joiner)}), 4),
            entry(&joiner, json!({"type": "chat", "message": ChatMessage::new(&joiner, ROOM, &room_key, "hi", None, 5)}), 5),
        ];
        let st: LogState = LogState::parse(&serde_json::to_vec(&json!({"entries": es.iter().map(|e| (format!("{}:{}", e.author, e.id), e)).collect::<BTreeMap<_, _>>()})).unwrap()).unwrap();
        let ordered = st.ordered();
        let r = fold(&ordered, ROOM).unwrap();
        assert_eq!(r.members, [pk(&owner), pk(&joiner), pk(&bridge)], "an outsider's kick does nothing");
        assert_eq!(r.bridges.get(&pk(&bridge)), Some(&pk(&owner)));
        for k in [&owner, &joiner, &bridge] {
            assert_eq!(r.open_key(k), Some(room_key));
        }
        assert_eq!(crypto::open_text(&room_key, &r.name_encrypted).as_deref(), Some("Den"));
        let its = items(&ordered, ROOM);
        assert!(matches!(&its[1].1, Item::Join));
        assert!(matches!(&its.last().unwrap().1, Item::Chat(m) if m.open(&[room_key]).as_deref() == Some("hi")));

        // The owner kicks the joiner and rotates: the bridge's copy is resealed by the owner.
        let new_key = [6u8; 32];
        let kick = json!({"type": "room_kick", "roomId": ROOM, "target": pk(&joiner), "name_encrypted": crypto::seal_text(&new_key, "Den"),
            "encrypted_keys": {pk(&owner): crypto::seal_key(&owner, &owner.verifying_key(), &new_key), pk(&bridge): crypto::seal_key(&owner, &bridge.verifying_key(), &new_key)}});
        let mut es2: Vec<&Entry> = ordered.clone();
        let k = entry(&owner, kick, 6);
        let rejoin = entry(&joiner, join_body(&joiner, ROOM, &room_key), 7);
        es2.push(&k);
        es2.push(&rejoin);
        let r = fold(&es2, ROOM).unwrap();
        assert_eq!(r.members, [pk(&owner), pk(&bridge)], "a kicked key cannot rejoin by link");
        assert_eq!(r.open_key(&bridge), Some(new_key));
        assert_eq!(r.open_key(&joiner), None);
        let _ = delta(&k);
    }
}
