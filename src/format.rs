//! Text conversions between Matrix and River.
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::VerifyingKey;
use river_core::room_state::message::RoomMessageBody;

/// Matrix puppet localpart for a River member key (full key, so no collisions).
pub fn puppet_localpart(prefix: &str, vk: &VerifyingKey) -> String {
    format!("{prefix}{}", BASE32_NOPAD.encode(vk.as_bytes()).to_lowercase())
}

/// Markdown (River) → Matrix `body` + `formatted_body`.
pub fn river_to_matrix(text: &str) -> serde_json::Value {
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, pulldown_cmark::Parser::new(text));
    let html = html.trim_end().to_string();
    let plain_para = format!("<p>{}</p>", escape(text));
    if html == plain_para || html.is_empty() {
        serde_json::json!({"msgtype": "m.text", "body": text})
    } else {
        serde_json::json!({"msgtype": "m.text", "body": text, "format": "org.matrix.custom.html", "formatted_body": html})
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Matrix message content → River markdown text. `None` for content the bridge does not carry.
pub fn matrix_to_river(content: &serde_json::Value, sender_name: &str, media_base: &str) -> Option<String> {
    let body = content["body"].as_str()?;
    let text = match content["format"].as_str() {
        Some("org.matrix.custom.html") => {
            let html = content["formatted_body"].as_str().unwrap_or(body);
            // Replies carry a quoted fallback that River renders itself.
            let html = strip_reply_fallback_html(html);
            html2md::parse_html(&html).trim().to_string()
        }
        _ => strip_reply_fallback_text(body),
    };
    Some(match content["msgtype"].as_str()? {
        "m.text" | "m.notice" => text,
        "m.emote" => format!("* {sender_name} {text}"),
        "m.image" | "m.file" | "m.video" | "m.audio" => {
            let url = content["url"].as_str().and_then(|u| mxc_to_http(u, media_base)).unwrap_or_default();
            format!("[file] {body} {url}").trim_end().to_string()
        }
        _ => return None,
    })
}

fn strip_reply_fallback_html(html: &str) -> String {
    match (html.find("<mx-reply>"), html.find("</mx-reply>")) {
        (Some(a), Some(b)) if b > a => format!("{}{}", &html[..a], &html[b + "</mx-reply>".len()..]),
        _ => html.to_string(),
    }
}

fn strip_reply_fallback_text(body: &str) -> String {
    if !body.starts_with("> ") {
        return body.to_string();
    }
    body.lines().skip_while(|l| l.starts_with("> ")).skip_while(|l| l.is_empty()).collect::<Vec<_>>().join("\n")
}

pub fn mxc_to_http(mxc: &str, base: &str) -> Option<String> {
    let rest = mxc.strip_prefix("mxc://")?;
    Some(format!("{}/_matrix/media/v3/download/{rest}", base.trim_end_matches('/')))
}

/// Split text so each part fits River's `max_message_size` (measured like the contract does).
pub fn split_for_river(text: &str, max: usize) -> Vec<String> {
    let fits = |s: &str| RoomMessageBody::measure_text(s, false) <= max;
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
        let parts = split_for_river(&text, 1000);
        assert!(parts.len() >= 3);
        for p in &parts {
            assert!(RoomMessageBody::measure_text(p, false) <= 1000);
        }
        assert_eq!(parts.join(" ").split_whitespace().count(), 700);
        assert_eq!(split_for_river("short", 1000), vec!["short"]);
    }

    #[test]
    fn markdown_both_ways() {
        assert_eq!(river_to_matrix("plain")["formatted_body"], serde_json::Value::Null);
        assert_eq!(river_to_matrix("**bold**")["formatted_body"], "<p><strong>bold</strong></p>");
        let c = serde_json::json!({"msgtype": "m.text", "body": "**b**", "format": "org.matrix.custom.html", "formatted_body": "<strong>b</strong>"});
        assert_eq!(matrix_to_river(&c, "x", "http://h").unwrap(), "**b**");
        let e = serde_json::json!({"msgtype": "m.emote", "body": "waves"});
        assert_eq!(matrix_to_river(&e, "bob", "http://h").unwrap(), "* bob waves");
        let f = serde_json::json!({"msgtype": "m.file", "body": "a.pdf", "url": "mxc://s/id"});
        assert_eq!(matrix_to_river(&f, "bob", "http://h/").unwrap(), "[file] a.pdf http://h/_matrix/media/v3/download/s/id");
        let r = serde_json::json!({"msgtype": "m.text", "body": "> <@a:b> old\n\nnew"});
        assert_eq!(matrix_to_river(&r, "bob", "h").unwrap(), "new");
    }
}
