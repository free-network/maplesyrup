//! A persona's profile in its own feed contract (`contract/src/lib.rs`): name, avatar and the key others seal to.
use super::crypto::pub_hex;
use super::log::lp;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

/// The feed state (or delta) that sets `key`'s profile, signed the v4 way (`v: 3` on the record). `enc_pub` is the
/// persona key itself: others seal room keys and DMs to it.
pub fn state(key: &SigningKey, display_name: &str, avatar_url: &str, now_ms: u64) -> Vec<u8> {
    let owner = pub_hex(&key.verifying_key());
    let msg = lp("radica/profile/v4", &[&owner, display_name, "", avatar_url, &owner, &now_ms.to_string()]);
    let sig = hex::encode(key.sign(msg.as_bytes()).to_bytes());
    let profile = json!({"display_name": display_name, "bio": "", "avatar_url": avatar_url, "enc_pub": owner, "updated_at": now_ms, "sig": sig, "v": 3});
    serde_json::to_vec(&json!({"owner": owner, "profile": profile})).expect("JSON")
}

/// (display name, avatar data URI) from a feed state.
pub fn read(feed: &[u8]) -> Option<(String, String)> {
    let v: Value = serde_json::from_slice(feed).ok()?;
    let p = v.get("profile")?;
    Some((p["display_name"].as_str()?.trim().to_string(), p["avatar_url"].as_str().unwrap_or_default().to_string()))
}
