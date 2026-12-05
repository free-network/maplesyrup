//! Text conversions between Matrix and River.
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::VerifyingKey;
use river_core::room_state::message::RoomMessageBody;
use ruma::events::room::message::{FormattedBody, MessageFormat, MessageType, RoomMessageEventContent};
use ruma::events::room::MediaSource;
use ruma::html::{HtmlSanitizerMode, RemoveReplyFallback};

/// Matrix puppet localpart for a River member key (full key, so no collisions).
pub fn puppet_localpart(prefix: &str, vk: &VerifyingKey) -> String {
    format!("{prefix}{}", BASE32_NOPAD.encode(vk.as_bytes()).to_lowercase())
}

/// River text (markdown) → Matrix message; ruma adds HTML only when the markdown has formatting.
pub fn river_to_matrix(text: &str) -> RoomMessageEventContent {
    RoomMessageEventContent::text_markdown(text)
}

/// Matrix message → River markdown text. `None` for message types the bridge does not carry.
/// `reply` strips the rich-reply fallback, which River renders itself. `link` turns a file into a
/// URL River users can open (`None` when the bridge has no public media URL).
pub fn matrix_to_river(msgtype: &MessageType, reply: bool, sender_name: &str, link: &dyn Fn(&MediaSource) -> Option<String>) -> Option<String> {
    let mut msgtype = msgtype.clone();
    msgtype.sanitize(HtmlSanitizerMode::Compat, if reply { RemoveReplyFallback::Yes } else { RemoveReplyFallback::No });
    let text = |body: &str, formatted: &Option<FormattedBody>| match formatted {
        Some(f) if f.format == MessageFormat::Html => html2md::parse_html(&f.body).trim().to_string(),
        _ => body.to_string(),
    };
    let file = |body: &str, source: &MediaSource| match link(source) {
        Some(url) => format!("[file] {body} {url}"),
        None => format!("[file] {body} (not shared: the bridge has no media_url_base)"),
    };
    Some(match &msgtype {
        MessageType::Text(m) => text(&m.body, &m.formatted),
        MessageType::Notice(m) => text(&m.body, &m.formatted),
        MessageType::Emote(m) => format!("* {sender_name} {}", text(&m.body, &m.formatted)),
        MessageType::Image(m) => file(&m.body, &m.source),
        MessageType::File(m) => file(&m.body, &m.source),
        MessageType::Video(m) => file(&m.body, &m.source),
        MessageType::Audio(m) => file(&m.body, &m.source),
        _ => return None,
    })
}

/// The file of a media message and its declared mimetype.
pub fn media(msgtype: &MessageType) -> Option<(&MediaSource, Option<&str>)> {
    match msgtype {
        MessageType::Image(m) => Some((&m.source, m.info.as_ref().and_then(|i| i.mimetype.as_deref()))),
        MessageType::File(m) => Some((&m.source, m.info.as_ref().and_then(|i| i.mimetype.as_deref()))),
        MessageType::Video(m) => Some((&m.source, m.info.as_ref().and_then(|i| i.mimetype.as_deref()))),
        MessageType::Audio(m) => Some((&m.source, m.info.as_ref().and_then(|i| i.mimetype.as_deref()))),
        _ => None,
    }
}

/// Split text so each part fits River's `max_message_size` (measured like the contract does).
/// `encrypted`: the parts will be sealed for a private room, which adds overhead.
pub fn split_for_river(text: &str, max: usize, encrypted: bool) -> Vec<String> {
    let fits = |s: &str| RoomMessageBody::measure_text(s, encrypted) <= max;
    let mut parts = Vec::new();
    let mut rest = text.trim();
    while !rest.is_empty() {
        if fits(rest) {
            parts.push(rest.to_string());
            break;
        }
        // Largest char boundary prefix that fits, preferring to cut at whitespace.
        let bounds: Vec<usize> = rest.char_indices().map(|(i, _)| i).chain([rest.len()]).collect();
        let (mut lo, mut hi) = (1usize, bounds.len() - 1);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if fits(&rest[..bounds[mid]]) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let mut cut = bounds[lo];
        if let Some(ws) = rest[..cut].rfind(char::is_whitespace) {
            if ws > cut / 2 {
                cut = ws;
            }
        }
        parts.push(rest[..cut].trim_end().to_string());
        rest = rest[cut..].trim_start();
    }
    parts
}

/// Clip to at most `max` bytes on a char boundary.
pub fn clip(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localpart_is_lowercase_base32_of_full_key() {
        let vk = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let lp = puppet_localpart("river_", &vk);
        assert_eq!(lp.len(), "river_".len() + 52);
        assert_eq!(lp, lp.to_lowercase());
    }

    #[test]
    fn split_respects_limit_and_keeps_text() {
        let text = "wörd ".repeat(700);
        let parts = split_for_river(&text, 1000, false);
        for p in split_for_river(&text, 1000, true) {
            assert!(RoomMessageBody::measure_text(&p, true) <= 1000);
        }
        assert!(parts.len() >= 3);
        for p in &parts {
            assert!(RoomMessageBody::measure_text(p, false) <= 1000);
        }
        assert_eq!(parts.join(" ").split_whitespace().count(), 700);
        assert_eq!(split_for_river("short", 1000, false), vec!["short"]);
    }

    #[test]
    fn markdown_both_ways() {
        use serde_json::json;
        let to = |s| serde_json::to_value(river_to_matrix(s)).unwrap();
        assert_eq!(to("plain")["formatted_body"], serde_json::Value::Null);
        assert_eq!(to("**bold**")["formatted_body"], "<strong>bold</strong>");
        let from = |v: serde_json::Value, reply| {
            let c: RoomMessageEventContent = serde_json::from_value(v).unwrap();
            matrix_to_river(&c.msgtype, reply, "bob", &|m: &MediaSource| match m {
                MediaSource::Plain(m) => Some(format!("http://h/{m}")),
                MediaSource::Encrypted(f) => Some(format!("http://h/enc/{}", f.url)),
            })
        };
        assert_eq!(from(json!({"msgtype": "m.text", "body": "**b**", "format": "org.matrix.custom.html", "formatted_body": "<strong>b</strong>"}), false).unwrap(), "**b**");
        assert_eq!(from(json!({"msgtype": "m.emote", "body": "waves"}), false).unwrap(), "* bob waves");
        assert_eq!(from(json!({"msgtype": "m.file", "body": "a.pdf", "url": "mxc://s/id"}), false).unwrap(), "[file] a.pdf http://h/mxc://s/id");
        assert_eq!(from(json!({"msgtype": "m.text", "body": "> <@a:b> old\n\nnew"}), true).unwrap(), "new");
        assert_eq!(from(json!({"msgtype": "m.text", "body": "> quote\n\nnew"}), false).unwrap(), "> quote\n\nnew");
        assert_eq!(from(json!({"msgtype": "m.location", "body": "here", "geo_uri": "geo:1,2"}), false), None);
    }
}
