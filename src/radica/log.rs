//! Radica log contracts (`log-contract/src/lib.rs`): named append-only sets of signed entries. Ported rather than
//! depended on: Radica's crate pulls freenet-stdlib 0.8, which clashes with ours.
use anyhow::{bail, Result};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use freenet_stdlib::prelude::{CodeHash, ContractInstanceId, ContractKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const POW_BITS: u32 = 12;
pub const MAX_BODY: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    pub author: String,
    pub id: String,
    pub ts: u64,
    /// JSON text; what it means is the clients' business.
    pub body: String,
    pub sig: String,
    /// A Viso delegation; we never write one and only read what it signed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<u8>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nonce: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct LogState {
    #[serde(default)]
    pub entries: BTreeMap<String, Entry>,
}

impl LogState {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_slice(bytes)?)
    }

    /// The entries, oldest first (`shared/roomFold.js` `orderedEntries`: ts, then author and id). The node's copy of
    /// the contract checked every signature and proof of work already.
    pub fn ordered(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.entries.iter().filter(|(k, e)| **k == format!("{}:{}", e.author, e.id)).map(|(_, e)| e).collect();
        v.sort_by(|a, b| (a.ts, &a.author, &a.id).cmp(&(b.ts, &b.author, &b.id)));
        v
    }
}

/// `<tag>|` then each field as `<byte length>:<bytes>`.
pub fn lp(tag: &str, fields: &[&str]) -> String {
    let mut m = format!("{tag}|");
    for f in fields {
        m.push_str(&format!("{}:{f}", f.len()));
    }
    m
}

pub fn entry_msg2(params_hex: &str, e: &Entry) -> String {
    let body = blake3::hash(e.body.as_bytes()).to_hex();
    lp("radica/log/v2", &[params_hex, &e.author, &e.id, &e.ts.to_string(), body.as_str(), &e.nonce.to_string()])
}

pub fn pow_bits(msg: &str) -> u32 {
    let mut n = 0;
    for b in blake3::hash(msg.as_bytes()).as_bytes() {
        n += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    n
}

/// Whether `e` is signed by its author as the contract checks it (v2, PoW unless the log is the author's own).
#[cfg(test)]
fn verify(params_hex: &str, e: &Entry) -> bool {
    if e.v != Some(2) || e.cert.is_some() {
        return false;
    }
    let msg = entry_msg2(params_hex, e);
    let owned = String::from_utf8(hex::decode(params_hex).unwrap_or_default()).unwrap_or_default().split('|').next().is_some_and(|n| n.ends_with(&format!("/{}", e.author)));
    let (Ok(pk), Ok(sig)) = (super::crypto::parse_pub(&e.author), hex::decode(&e.sig)) else { return false };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&sig) else { return false };
    (owned || pow_bits(&msg) >= POW_BITS) && pk.verify(msg.as_bytes(), &sig).is_ok()
}

/// A signed v2 entry for the log `name` (with PoW unless it is the author's own log).
pub fn sign(key: &SigningKey, params: &[u8], name: &str, body: &serde_json::Value, now_ms: u64) -> Result<Entry> {
    let body = body.to_string();
    if body.len() > MAX_BODY {
        bail!("Radica entry body of {} bytes is over {MAX_BODY}", body.len());
    }
    let author = super::crypto::pub_hex(&key.verifying_key());
    let mut rnd = [0u8; 3];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
    let mut e = Entry { id: format!("{}{}", base36(now_ms), hex::encode(rnd)), ts: now_ms, body, sig: String::new(), cert: None, v: Some(2), nonce: 0, author };
    let params_hex = hex::encode(params);
    let owned = name.rsplit('/').next() == Some(e.author.as_str()) && name.contains('/');
    while !owned && pow_bits(&entry_msg2(&params_hex, &e)) < POW_BITS {
        e.nonce += 1;
    }
    e.sig = hex::encode(key.sign(entry_msg2(&params_hex, &e).as_bytes()).to_bytes());
    Ok(e)
}

/// The delta (or first state) that adds `e`.
pub fn delta(e: &Entry) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "entries": { format!("{}:{}", e.author, e.id): e } })).expect("entries serialize")
}

fn base36(mut n: u64) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % 36) as usize]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    s.reverse();
    String::from_utf8(s).unwrap()
}

/// What a Radica contract is: its code and parameters.
#[derive(Clone, Debug)]
pub struct Contract {
    pub code: &'static [u8],
    pub params: Vec<u8>,
}

impl Contract {
    /// The log `name` (`room/<id>`, `inbox/<key>`, `dm/<a>:<b>`).
    pub fn log(name: &str, app_path: &str) -> Self {
        Self { code: super::LOG_WASM, params: format!("radica/{name}|{app_path}").into_bytes() }
    }

    /// A persona's feed (profile).
    pub fn feed(owner: &VerifyingKey, app_path: &str) -> Self {
        Self { code: super::FEED_WASM, params: [owner.as_bytes(), app_path.as_bytes()].concat() }
    }

    /// A media blob, by the BLAKE3 hash of its (sealed) bytes.
    pub fn media(hash: &[u8; 32]) -> Self {
        Self { code: super::MEDIA_WASM, params: hash.to_vec() }
    }

    /// BLAKE3(code) and BLAKE3(code hash ‖ params), as Radica derives them (`ui/src/network.ts` `contractKey`).
    pub fn key(&self) -> ContractKey {
        let code = blake3::hash(self.code);
        let mut h = blake3::Hasher::new();
        h.update(code.as_bytes()).update(&self.params);
        ContractKey::from_id_and_code(ContractInstanceId::new(*h.finalize().as_bytes()), CodeHash::new(*code.as_bytes()))
    }
}

/// A group chat message (`ui/src/types.ts` `ChatMessage`), its text sealed with the room key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ChatMessage {
    pub id: String,
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_room_id: Option<String>,
    pub sender: String,
    pub text: String,
    pub timestamp: u64,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    /// DMs: the recipient, the keys the text was sealed between, and copies for other devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enc_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_enc_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copies: Option<BTreeMap<String, String>>,
}

impl ChatMessage {
    /// A message from `key` in `room`; the signature covers the plaintext (`ui/src/privateRooms.ts:930`).
    pub fn new(key: &SigningKey, room: &str, room_key: &super::crypto::RoomKey, text: &str, reply_to: Option<String>, now_ms: u64) -> Self {
        let mut rnd = [0u8; 3];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
        let id = format!("msg_{now_ms}_{}", hex::encode(rnd));
        let sender = super::crypto::pub_hex(&key.verifying_key());
        let sig = hex::encode(key.sign(Self::sig_msg(&id, room, &sender, text, now_ms).as_bytes()).to_bytes());
        Self { id, room_id: room.into(), private_room_id: Some(room.into()), sender, text: super::crypto::seal_text(room_key, text), timestamp: now_ms, sig, reply_to, recipient: None, enc_pub: None, to_enc_pub: None, copies: None }
    }

    /// The DM conversation of two keys (`getRoomId`): both hex keys, lower first.
    pub fn dm_room(a: &str, b: &str) -> String {
        if a < b { format!("{a}:{b}") } else { format!("{b}:{a}") }
    }

    /// A direct message (`sendChatMessage`): sealed to the recipient's encryption key; the signature covers the
    /// ciphertext.
    pub fn new_dm(key: &SigningKey, recipient: &str, recipient_enc: &VerifyingKey, text: &str, reply_to: Option<String>, now_ms: u64) -> Self {
        let mut rnd = [0u8; 3];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
        let id = format!("msg_{now_ms}_{}", hex::encode(rnd));
        let sender = super::crypto::pub_hex(&key.verifying_key());
        let room = Self::dm_room(&sender, recipient);
        let ct = super::crypto::seal_dm(key, recipient_enc, text);
        let sig = hex::encode(key.sign(format!("{id}:{room}:{sender}:{recipient}:{ct}:{now_ms}").as_bytes()).to_bytes());
        Self { id, room_id: room, private_room_id: None, sender: sender.clone(), text: ct, timestamp: now_ms, sig, reply_to, recipient: Some(recipient.into()), enc_pub: Some(sender), to_enc_pub: Some(super::crypto::pub_hex(recipient_enc)), copies: None }
    }

    /// A DM's text, as `me` (the recipient) opens it: my copy, or the main text, sealed by the sender's key.
    pub fn open_dm(&self, me: &SigningKey) -> Option<String> {
        let mine = super::crypto::pub_hex(&me.verifying_key());
        let sealer = super::crypto::parse_pub(self.enc_pub.as_deref().unwrap_or(&self.sender)).ok()?;
        let sealed = self.copies.as_ref().and_then(|c| c.get(&mine)).unwrap_or(&self.text);
        let pk = super::crypto::parse_pub(&self.sender).ok()?;
        let sig = ed25519_dalek::Signature::from_slice(&hex::decode(&self.sig).ok()?).ok()?;
        let recipient = self.recipient.as_deref()?;
        pk.verify(format!("{}:{}:{}:{recipient}:{}:{}", self.id, self.room_id, self.sender, self.text, self.timestamp).as_bytes(), &sig).ok()?;
        super::crypto::open_dm(me, &sealer, sealed)
    }

    fn sig_msg(id: &str, room: &str, sender: &str, plain: &str, ts: u64) -> String {
        format!("{id}:{room}:{sender}:privateroom:{plain}:{ts}")
    }

    /// The plaintext, if one of `keys` opens it and the sender signed it.
    pub fn open(&self, keys: &[super::crypto::RoomKey]) -> Option<String> {
        let plain = keys.iter().find_map(|k| super::crypto::open_text(k, &self.text))?;
        let pk = super::crypto::parse_pub(&self.sender).ok()?;
        let sig = ed25519_dalek::Signature::from_slice(&hex::decode(&self.sig).ok()?).ok()?;
        pk.verify(Self::sig_msg(&self.id, &self.room_id, &self.sender, &plain, self.timestamp).as_bytes(), &sig).ok()?;
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radica::crypto::tests::{key, vectors};

    #[test]
    fn matches_radica_js() {
        let v = vectors();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let room = s("room");
        let c = Contract::log(&format!("room/{room}"), &s("app"));
        let e = Entry { author: s("a_pub"), id: "abc123".into(), ts: 1765000000000, body: r#"{"type":"x"}"#.into(), sig: String::new(), cert: None, v: Some(2), nonce: 7 };
        assert_eq!(entry_msg2(&hex::encode(&c.params), &e), s("log_message"));

        // Radica's entry verifies here, and ours would verify there (same message, PoW and signature).
        let theirs: Entry = serde_json::from_value(v["entry"].clone()).unwrap();
        let ph = hex::encode(&c.params);
        assert_eq!(LogState::parse(&delta(&theirs)).unwrap().ordered(), vec![&theirs]);
        assert!(verify(&ph, &theirs));
        let ours = sign(&key(1), &c.params, &format!("room/{room}"), &serde_json::json!({"type": "chat"}), 1765000000001).unwrap();
        assert!(pow_bits(&entry_msg2(&ph, &ours)) >= POW_BITS);
        assert!(verify(&ph, &ours));
        // A tampered body no longer verifies.
        let mut bad = ours.clone();
        bad.body = "{}".into();
        assert!(!verify(&ph, &bad));

        // Messages: Radica's opens with the room key; ours round-trips.
        let room_key = crate::radica::crypto::parse_room_key(&s("room_key")).unwrap();
        let m: ChatMessage = serde_json::from_value(v["message"].clone()).unwrap();
        assert_eq!(m.open(&[[0; 32], room_key]).as_deref(), Some(s("text").as_str()));
        let dm = ChatMessage::new_dm(&key(1), &s("b_pub"), &key(2).verifying_key(), "psst", None, 9);
        assert_eq!(dm.open_dm(&key(2)).as_deref(), Some("psst"));
        assert_eq!(dm.room_id, ChatMessage::dm_room(&s("b_pub"), &s("a_pub")));
        let mine = ChatMessage::new(&key(2), &room, &room_key, "hi", None, 1);
        assert_eq!(mine.open(&[room_key]).as_deref(), Some("hi"));
        let mut forged = mine.clone();
        forged.sender = s("a_pub");
        assert_eq!(forged.open(&[room_key]), None);
    }

    #[test]
    fn keys_match_radica() {
        // ui/src/network.ts: instance = BLAKE3(BLAKE3(code) ‖ params)
        let c = Contract::log("handles", crate::radica::DEFAULT_APP_PATH);
        let k = c.key();
        assert_eq!(k.code_hash().as_ref(), blake3::hash(crate::radica::LOG_WASM).as_bytes());
        assert_eq!(base36(1765000000000), "mitvfg1s");
    }
}
