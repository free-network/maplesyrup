//! What `link` was given: a River invitation, a Radica invite link, or a Radica group id (DESIGN §14.2).
use anyhow::{bail, Result};
use riverctl::api::Invitation;

#[derive(Debug)]
pub enum LinkTarget {
    River(Invitation),
    /// A Radica `#join_room=…&key=…` link: enough to join and read the group.
    RadicaInvite(RadicaInvite),
    /// A bare Radica group id: linkable once the group added the bridge's key.
    RadicaRoom(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct RadicaInvite {
    pub room: String,
    /// The room key, 64 hex.
    pub key: String,
    pub creator: Option<String>,
    pub name: Option<String>,
    pub channel: bool,
    /// The linked comments room and its key, if the link carries one.
    pub linked: Option<(String, String)>,
}

pub fn classify(s: &str) -> Result<LinkTarget> {
    let s = s.trim();
    if let Some(params) = radica_params(s) {
        let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        if get("river_owner").is_some() {
            bail!("that is an old Radica invite to a River room; Radica no longer opens those (River invites no longer work there). Send the River invitation itself, or the group's new Radica invite link");
        }
        let room = get("join_room").or_else(|| get("room_id")).unwrap_or_default();
        if !is_room_id(&room) {
            bail!("that Radica link names no group (`join_room=privroom_…`)");
        }
        let Some(key) = get("key").filter(|k| is_hex64(k)) else {
            bail!("that Radica link carries no group key: send the group's invite link, or add the bridge in Radica (Info → Add Matrix bridge) and link {room}");
        };
        let lower = |s: String| s.to_ascii_lowercase();
        let linked = match (get("lr").or_else(|| get("linked_room_id")), get("lr_key")) {
            (Some(r), Some(k)) if is_room_id(&r) && is_hex64(&k) => Some((r, lower(k))),
            _ => None,
        };
        return Ok(LinkTarget::RadicaInvite(RadicaInvite {
            room,
            key: lower(key),
            creator: get("creator").filter(|c| is_hex64(c)).map(lower),
            name: get("name").filter(|n| !n.is_empty()),
            channel: get("chan").as_deref() == Some("1") || get("is_channel").as_deref() == Some("true"),
            linked,
        }));
    }
    if is_room_id(s) {
        return Ok(LinkTarget::RadicaRoom(s.to_string()));
    }
    if s.starts_with("radica:") || s.contains("#user=") {
        bail!("that names a Radica person, not a group: send the group's invite link");
    }
    // River: `?invitation=…`, `#river_invite=…`, or the bare base58 invitation.
    let river = ["invitation=", "river_invite="].iter().find_map(|k| s.split_once(k).map(|(_, v)| v.split(['&', '#']).next().unwrap_or(v))).unwrap_or(s);
    match crate::river::decode_invitation(river) {
        Ok(inv) => Ok(LinkTarget::River(inv)),
        Err(_) => bail!("that is neither a River invitation nor a Radica invite link"),
    }
}

/// The form parameters of a Radica invite link (`[origin][path]#join_room=…`, or the bare fragment).
fn radica_params(s: &str) -> Option<Vec<(String, String)>> {
    let at = s.find("join_room=")?;
    let start = s[..at].rfind(['#', '?']).map_or(0, |i| i + 1);
    Some(form_urlencoded::parse(s[start..].as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())).collect())
}

/// `privroom_<ms>_<32 hex>`.
pub fn is_room_id(s: &str) -> bool {
    s.strip_prefix("privroom_").and_then(|r| r.split_once('_')).is_some_and(|(ts, hex)| {
        !ts.is_empty() && ts.bytes().all(|b| b.is_ascii_digit()) && hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: &str = "privroom_1765000000000_0123456789abcdef0123456789abcdef";

    fn key(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn radica_invite_forms() {
        let frag = format!("#join_room={ROOM}&name=Caf%C3%A9+Club&key={}&creator={}", key('A'), key('b'));
        for s in [frag.clone(), format!("http://127.0.0.1:7509/v1/contract/web/Ex88/{frag}"), format!("null{frag}"), format!("  {frag}\n")] {
            let LinkTarget::RadicaInvite(i) = classify(&s).unwrap() else { panic!("{s}") };
            assert_eq!(i, RadicaInvite { room: ROOM.into(), key: key('a'), creator: Some(key('b')), name: Some("Café Club".into()), channel: false, linked: None });
        }
        let chan = format!("#join_room={ROOM}&key={}&chan=1&lr={ROOM}&lr_key={}", key('c'), key('d'));
        let LinkTarget::RadicaInvite(i) = classify(&chan).unwrap() else { panic!() };
        assert!(i.channel);
        assert_eq!(i.linked, Some((ROOM.into(), key('d'))));
    }

    #[test]
    fn radica_ids_and_refusals() {
        assert!(matches!(classify(ROOM).unwrap(), LinkTarget::RadicaRoom(r) if r == ROOM));
        assert!(!is_room_id("privroom_12_xyz"));
        let no_key = classify(&format!("#join_room={ROOM}&name=x")).unwrap_err().to_string();
        assert!(no_key.contains("Add Matrix bridge"), "{no_key}");
        assert!(classify(&format!("#join_room={ROOM}&river_owner=abc&k=1")).unwrap_err().to_string().contains("River"));
        assert!(classify(&format!("radica:c1:{}:{}:bob", key('a'), key('b'))).unwrap_err().to_string().contains("person"));
        assert!(classify("hello").unwrap_err().to_string().contains("neither"));
    }

    #[test]
    fn river_forms() {
        let owner = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let inv = crate::river::new_invitation(&owner.verifying_key(), &owner, &crate::river::Secrets::new());
        let b58 = crate::river::encode_invitation(&inv).unwrap();
        for s in [b58.clone(), format!("https://river.example/?invitation={b58}"), format!("https://x/#river_invite={b58}&z=1")] {
            assert!(matches!(classify(&s).unwrap(), LinkTarget::River(i) if i.room == owner.verifying_key()), "{s}");
        }
    }
}
