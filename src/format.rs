//! Text conversions between Matrix and River.
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::VerifyingKey;
use river_core::mention::{self, MentionSegment};
use river_core::room_state::member::MemberId;
use river_core::room_state::message::RoomMessageBody;
use ruma::events::room::message::{FormattedBody, MessageFormat, MessageType, RoomMessageEventContent};
use ruma::events::room::MediaSource;
use ruma::events::Mentions;
use ruma::html::matrix::{AnchorUri, MatrixElement};
use ruma::html::{Html, HtmlSanitizerMode, NodeRef, RemoveReplyFallback};
use ruma::matrix_uri::MatrixId;
use ruma::{MatrixToUri, MatrixUri, OwnedUserId, UserId};

/// Matrix puppet localpart for a River member key (full key, so no collisions).
pub fn puppet_localpart(prefix: &str, vk: &VerifyingKey) -> String {
    format!("{prefix}{}", BASE32_NOPAD.encode(vk.as_bytes()).to_lowercase())
}

/// Someone a portal shows on both sides, for translating mentions: a River member and the Matrix
/// user that stands for them (their puppet, or the Matrix user behind a sockpuppet).
pub struct Person {
    pub river: MemberId,
    pub matrix: OwnedUserId,
    /// How River and Matrix name them.
    pub river_name: String,
    pub matrix_name: String,
}

/// River text (markdown) → Matrix message; ruma adds HTML only when the markdown has formatting.
/// River mentions (`@[Name](rv:ID)`) of `people` become Matrix pills and `m.mentions`; others plain `@Name`.
pub fn river_to_matrix(text: &str, people: &[Person]) -> RoomMessageEventContent {
    let (mut md, mut plain, mut users) = (String::new(), String::new(), Vec::new());
    for seg in mention::parse_segments(text) {
        match seg {
            MentionSegment::Text(t) => {
                md.push_str(&t);
                plain.push_str(&t);
            }
            MentionSegment::Mention(m) => {
                let id = m.member_ref.resolve(people.iter().map(|p| p.river));
                match people.iter().find(|p| Some(p.river) == id) {
                    Some(p) => {
                        md.push_str(&format!("[{}]({})", mention::sanitize_name(&p.matrix_name), p.matrix.matrix_to_uri()));
                        plain.push_str(&p.matrix_name);
                        users.push(p.matrix.clone());
                    }
                    None => {
                        md.push_str(&format!("@{}", mention::sanitize_name(&m.display_name)));
                        plain.push_str(&format!("@{}", m.display_name));
                    }
                }
            }
        }
    }
    let mut content = RoomMessageEventContent::text_markdown(&md);
    if !users.is_empty() {
        if let MessageType::Text(t) = &mut content.msgtype {
            t.body = plain;
        }
        content = content.add_mentions(Mentions::with_user_ids(users));
    }
    content
}

/// The mention token `pill` gives for a pill of that Matrix user (River's `@[Name](rv:ID)`, Radica's `@<key>`),
/// `None` for people the other side does not know.
pub type Pill<'a> = &'a dyn Fn(&UserId) -> Option<String>;

/// River mention tokens for pills of `people`.
pub fn river_pill(people: &[Person]) -> impl Fn(&UserId) -> Option<String> + '_ {
    move |u| people.iter().find(|p| p.matrix == u).map(|p| mention::encode_mention(p.river, &p.river_name))
}

/// Someone in a Radica group, for mentions: their key (64 hex) and who stands for them in Matrix.
pub struct RadicaPerson {
    pub key: String,
    pub matrix: OwnedUserId,
    pub matrix_name: String,
}

/// Radica text (its markdown subset) → Matrix message. Radica mentions (`@<64-hex key>`) of `people` become pills
/// and `m.mentions`; others stay as they are.
pub fn radica_to_matrix(text: &str, people: &[RadicaPerson]) -> RoomMessageEventContent {
    let (mut md, mut plain, mut users) = (String::new(), String::new(), Vec::new());
    let mut rest = text;
    while let Some(at) = rest.find('@') {
        let cand = &rest[at + 1..];
        let key = cand.get(..64).filter(|k| k.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_ascii_lowercase);
        let person = key.and_then(|k| people.iter().find(|p| p.key == k));
        md.push_str(&rest[..at]);
        plain.push_str(&rest[..at]);
        match person {
            Some(p) => {
                md.push_str(&format!("[{}]({})", mention::sanitize_name(&p.matrix_name), p.matrix.matrix_to_uri()));
                plain.push_str(&p.matrix_name);
                if !users.contains(&p.matrix) {
                    users.push(p.matrix.clone());
                }
                rest = &cand[64..];
            }
            None => {
                md.push('@');
                plain.push('@');
                rest = cand;
            }
        }
    }
    md.push_str(rest);
    plain.push_str(rest);
    let mut content = RoomMessageEventContent::text_markdown(&md);
    if !users.is_empty() {
        if let MessageType::Text(t) = &mut content.msgtype {
            t.body = plain;
        }
        content = content.add_mentions(Mentions::with_user_ids(users));
    }
    content
}

/// Matrix HTML → markdown, with pills turned into the other side's mention tokens.
fn html_to_river(html: &str, pill: Pill) -> String {
    let html = Html::parse(html);
    // html2md cannot be told about mentions: mark each pill's text with a placeholder, then
    // replace the link html2md makes of it with the token.
    let mut tokens = Vec::new();
    let mut stack: Vec<NodeRef> = html.children().collect();
    while let Some(node) = stack.pop() {
        stack.extend(node.children());
        let Some(el) = node.as_element() else { continue };
        let MatrixElement::A(a) = el.to_matrix().element else { continue };
        let user = match &a.href {
            Some(AnchorUri::MatrixTo(u)) => user_of_matrix_to(u),
            Some(AnchorUri::Matrix(u)) => user_of_matrix_uri(u),
            _ => None,
        };
        // A pill is a link around plain text (its label, the Matrix name; the other side shows its own).
        let Some(token) = user.and_then(|u| pill(&u)) else { continue };
        let Some(label) = node.first_child().filter(|c| c.next_sibling().is_none()) else { continue };
        let Some(text) = label.as_text() else { continue };
        *text.borrow_mut() = format!("\u{E000}{}\u{E001}", tokens.len()).into();
        tokens.push(token);
    }
    let mut md = html2md::parse_html(&html.to_string()).trim().to_string();
    for (i, token) in tokens.iter().enumerate() {
        let mark = format!("\u{E000}{i}\u{E001}");
        let link = format!("[{mark}](");
        match md.find(&link).and_then(|at| md[at..].find(')').map(|end| at..at + end + 1)) {
            Some(range) => md.replace_range(range, token),
            None => md = md.replace(&mark, token),
        }
    }
    md
}

fn user_of_matrix_to(u: &MatrixToUri) -> Option<OwnedUserId> {
    match u.id() {
        MatrixId::User(user) => Some(user.clone()),
        _ => None,
    }
}

fn user_of_matrix_uri(u: &MatrixUri) -> Option<OwnedUserId> {
    match u.id() {
        MatrixId::User(user) => Some(user.clone()),
        _ => None,
    }
}

/// Matrix message → River markdown text. `None` for message types the bridge does not carry.
/// `reply` strips the rich-reply fallback, which River renders itself. `link` turns a file into a
/// URL River users can open (`None` when the bridge has no public media URL).
/// Pills become mention tokens through `pill`.
pub fn matrix_to_river(msgtype: &MessageType, reply: bool, sender_name: &str, pill: Pill, link: &dyn Fn(&MediaSource) -> Option<String>) -> Option<String> {
    let mut msgtype = msgtype.clone();
    msgtype.sanitize(HtmlSanitizerMode::Compat, if reply { RemoveReplyFallback::Yes } else { RemoveReplyFallback::No });
    let text = |body: &str, formatted: &Option<FormattedBody>| match formatted {
        Some(f) if f.format == MessageFormat::Html => html_to_river(&f.body, pill),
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
        let to = |s| serde_json::to_value(river_to_matrix(s, &[])).unwrap();
        assert_eq!(to("plain")["formatted_body"], serde_json::Value::Null);
        assert_eq!(to("**bold**")["formatted_body"], "<strong>bold</strong>");
        let from = |v: serde_json::Value, reply| {
            let c: RoomMessageEventContent = serde_json::from_value(v).unwrap();
            matrix_to_river(&c.msgtype, reply, "bob", &|_| None, &|m: &MediaSource| match m {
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

    #[test]
    fn mentions_both_ways() {
        use serde_json::json;
        let vk = |b| ed25519_dalek::SigningKey::from_bytes(&[b; 32]).verifying_key();
        let alice = Person { river: MemberId::from(&vk(1)), matrix: "@alice:hs".try_into().unwrap(), river_name: "alice [matrix]".into(), matrix_name: "Alice".into() };
        let bob = Person { river: MemberId::from(&vk(2)), matrix: "@river_b:hs".try_into().unwrap(), river_name: "bob".into(), matrix_name: "bob (River)".into() };
        let people = [alice, bob];
        let stranger = MemberId::from(&vk(3));

        // River → Matrix: a pill and m.mentions for known members, plain text for others.
        let text = format!("hi {} and {}!", mention::encode_mention(people[0].river, "old name"), mention::encode_mention(stranger, "carol"));
        let c = serde_json::to_value(river_to_matrix(&text, &people)).unwrap();
        assert_eq!(c["body"], "hi Alice and @carol!");
        assert_eq!(c["formatted_body"], r#"hi <a href="https://matrix.to/#/@alice:hs">Alice</a> and @carol!"#);
        assert_eq!(c["m.mentions"], json!({"user_ids": ["@alice:hs"]}));

        // Matrix → River: pills (matrix.to and matrix: URIs) become River tokens, other links stay links.
        let html = r#"<a href="https://matrix.to/#/@river_b:hs">bob (River)</a>: ask <a href="matrix:u/alice:hs">Alice</a>, see <a href="https://example.org">this</a> <b>now</b>"#;
        let c: RoomMessageEventContent = serde_json::from_value(json!({"msgtype": "m.text", "body": "x", "format": "org.matrix.custom.html", "formatted_body": html})).unwrap();
        let river = matrix_to_river(&c.msgtype, false, "x", &river_pill(&people), &|_| None).unwrap();
        assert_eq!(river, format!("{}: ask {}, see [this](https://example.org) **now**", mention::encode_mention(people[1].river, "bob"), mention::encode_mention(people[0].river, "alice [matrix]")));
        let names: Vec<_> = mention::parse_mentions(&river).into_iter().map(|m| m.member_ref.resolve(people.iter().map(|p| p.river))).collect();
        assert_eq!(names, [Some(people[1].river), Some(people[0].river)]);
    }

    #[test]
    fn radica_mentions() {
        let k = "ab".repeat(32);
        let people = [RadicaPerson { key: k.clone(), matrix: "@bob:hs".try_into().unwrap(), matrix_name: "Bob".into() }];
        let c = serde_json::to_value(radica_to_matrix(&format!("hi @{k}, mail me@x and @{}", "cd".repeat(32)), &people)).unwrap();
        assert_eq!(c["body"], format!("hi Bob, mail me@x and @{}", "cd".repeat(32)));
        assert_eq!(c["formatted_body"], format!(r#"hi <a href="https://matrix.to/#/@bob:hs">Bob</a>, mail me@x and @{}"#, "cd".repeat(32)));
        assert_eq!(c["m.mentions"]["user_ids"][0], "@bob:hs");
        let html = r#"<a href="https://matrix.to/#/@bob:hs">Bob</a> look"#;
        let c: RoomMessageEventContent = serde_json::from_value(serde_json::json!({"msgtype": "m.text", "body": "x", "format": "org.matrix.custom.html", "formatted_body": html})).unwrap();
        let pill = |u: &UserId| people.iter().find(|p| p.matrix == u).map(|p| format!("@{}", p.key));
        assert_eq!(matrix_to_river(&c.msgtype, false, "x", &pill, &|_| None).unwrap(), format!("@{k} look"));
    }
}
