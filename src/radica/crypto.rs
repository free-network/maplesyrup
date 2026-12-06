//! Radica room crypto (`attester/src/roomCrypto.js`, `ui/src/crypto.ts`): AES-256-GCM texts sealed with a room key
//! (`sym:`), room keys sealed to one member (`e2e:`, raw X25519 of the two Ed25519 keys, no KDF), and join proofs.
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit as _, Mac};
use rand::RngCore;

pub type RoomKey = [u8; 32];

/// The X25519 secret two Radica keys share: my Ed25519 key and the peer's `enc_pub` (an Ed25519 key), both mapped
/// to Curve25519 the usual way.
pub fn shared_secret(me: &SigningKey, peer_enc_pub: &VerifyingKey) -> [u8; 32] {
    peer_enc_pub.to_montgomery().mul_clamped(me.to_scalar_bytes()).to_bytes()
}

fn seal(key: &[u8; 32], plain: &[u8], prefix: &str) -> String {
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    let ct = Aes256Gcm::new(key.into()).encrypt(Nonce::from_slice(&iv), plain).expect("AES-GCM encryption cannot fail");
    format!("{prefix}:{}:{}", hex::encode(iv), hex::encode(ct))
}

fn open(key: &[u8; 32], sealed: &str, prefix: &str) -> Option<Vec<u8>> {
    let mut parts = sealed.strip_prefix(prefix)?.strip_prefix(':')?.split(':');
    let (iv, ct) = (hex::decode(parts.next()?).ok()?, hex::decode(parts.next()?).ok()?);
    if parts.next().is_some() || iv.len() != 12 || ct.len() < 16 {
        return None;
    }
    Aes256Gcm::new(key.into()).decrypt(Nonce::from_slice(&iv), &ct[..]).ok()
}

/// A room text sealed with the room key: `sym:<iv>:<ciphertext‖tag>`.
pub fn seal_text(key: &RoomKey, text: &str) -> String {
    seal(key, text.as_bytes(), "sym")
}

pub fn open_text(key: &RoomKey, sealed: &str) -> Option<String> {
    String::from_utf8(open(key, sealed, "sym")?).ok()
}

/// The room key sealed to one member: `e2e:` over the key's 64 hex chars.
pub fn seal_key(me: &SigningKey, peer_enc_pub: &VerifyingKey, key: &RoomKey) -> String {
    seal(&shared_secret(me, peer_enc_pub), hex::encode(key).as_bytes(), "e2e")
}

pub fn open_key(me: &SigningKey, sealer_enc_pub: &VerifyingKey, sealed: &str) -> Option<RoomKey> {
    let hexkey = open(&shared_secret(me, sealer_enc_pub), sealed, "e2e")?;
    hex::decode(hexkey).ok()?.try_into().ok()
}

/// A direct message to a peer: `e2e:` over the text, with the key the two share (`encryptDirectMessage`).
pub fn seal_dm(me: &SigningKey, peer_enc_pub: &VerifyingKey, text: &str) -> String {
    seal(&shared_secret(me, peer_enc_pub), text.as_bytes(), "e2e")
}

pub fn open_dm(me: &SigningKey, sealer_enc_pub: &VerifyingKey, sealed: &str) -> Option<String> {
    String::from_utf8(open(&shared_secret(me, sealer_enc_pub), sealed, "e2e")?).ok()
}

/// `key_proof` of a `room_join`: HMAC-SHA256 under the room key (`shared/protocol.js` `roomJoinProofMessage`).
pub fn join_proof(key: &RoomKey, room: &str, member: &VerifyingKey) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(format!("radica/room-join/v1|{room}|{}", hex::encode(member.as_bytes())).as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn new_room_key() -> RoomKey {
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

/// A 64-hex Radica key.
pub fn parse_pub(s: &str) -> Result<VerifyingKey> {
    let b: [u8; 32] = hex::decode(s).map_err(|_| anyhow!("Radica key {s:?} is not hex"))?.try_into().map_err(|_| anyhow!("Radica key {s:?} is not 32 bytes"))?;
    VerifyingKey::from_bytes(&b).map_err(|_| anyhow!("Radica key {s:?} is not a valid Ed25519 key"))
}

pub fn pub_hex(vk: &VerifyingKey) -> String {
    hex::encode(vk.as_bytes())
}

pub fn parse_room_key(s: &str) -> Result<RoomKey> {
    match hex::decode(s).ok().and_then(|b| b.try_into().ok()) {
        Some(k) => Ok(k),
        None => bail!("not a 64-hex room key"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../tests/radica/vectors.json")).unwrap()
    }

    pub fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    #[test]
    fn matches_radica_js() {
        let v = vectors();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let (a, b) = (key(1), key(2));
        assert_eq!(pub_hex(&a.verifying_key()), s("a_pub"));
        assert_eq!(hex::encode(shared_secret(&a, &b.verifying_key())), s("shared_ab"));
        assert_eq!(hex::encode(shared_secret(&b, &a.verifying_key())), s("shared_ab"));
        let room_key = parse_room_key(&s("room_key")).unwrap();
        assert_eq!(open_key(&b, &a.verifying_key(), &s("key_for_b")), Some(room_key));
        assert_eq!(open_text(&room_key, &s("sym")).as_deref(), Some(s("text").as_str()));
        assert_eq!(join_proof(&room_key, &s("room"), &b.verifying_key()), s("key_proof_b"));
        // and back: what we seal, the same functions open
        assert_eq!(open_text(&room_key, &seal_text(&room_key, "hi")).as_deref(), Some("hi"));
        assert_eq!(open_key(&a, &b.verifying_key(), &seal_key(&b, &a.verifying_key(), &room_key)), Some(room_key));
        assert_eq!(open_text(&[0; 32], &s("sym")), None);
    }
}
