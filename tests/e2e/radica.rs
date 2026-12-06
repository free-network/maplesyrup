//! Radica groups (DESIGN §14), against a Radica peer built from Radica's own JS (tests/radica/peer.mjs).
use crate::harness::eventually;
use ed25519_dalek::SigningKey;
use maplesyrup::radica::{self, crypto, log, net::Node};
use serde_json::{json, Value};

/// A Radica person: drives tests/radica/peer.mjs with their key.
pub struct RadicaPeer {
    pub seed: String,
    node_url: String,
}

impl RadicaPeer {
    pub fn new(node_url: &str) -> Self {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        // Radica's JS client speaks the node's default (flatbuffers) encoding.
        Self { seed: hex::encode(key.to_bytes()), node_url: node_url.split('?').next().unwrap().into() }
    }

    pub async fn run(&self, cmd: &str, mut args: Value) -> Value {
        args["seed"] = json!(self.seed);
        let radica = std::env::var("RADICA_JS").expect("RADICA_JS: a Radica tree with attester/node_modules (nix develop sets it)");
        use tokio::io::AsyncWriteExt;
        let mut child = tokio::process::Command::new(std::env::var("NODE_BIN").unwrap_or_else(|_| "node".into()))
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/radica/peer.mjs"))
            .arg(cmd)
            .env("RADICA", radica)
            .env("NODE_WS", &self.node_url)
            .env("APP", radica::DEFAULT_APP_PATH)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("running node");
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(args.to_string().as_bytes()).await.unwrap();
        drop(stdin);
        let out = child.wait_with_output().await.unwrap();
        assert!(out.status.success(), "peer.mjs {cmd} failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("peer.mjs {cmd} printed no JSON ({e}): {}", String::from_utf8_lossy(&out.stdout)))
    }
}

/// Our log client and crypto interoperate with Radica's: each reads what the other wrote to a group.
#[tokio::test]
async fn log_and_crypto_interop() {
    let dir = tempfile::tempdir().unwrap();
    let freenet = crate::harness::Freenet::start(dir.path()).await.unwrap();
    let alice = RadicaPeer::new(&freenet.url);
    let g = alice.run("create", json!({"name": "Café"})).await;
    let (room, key) = (g["room"].as_str().unwrap().to_string(), crypto::parse_room_key(g["key"].as_str().unwrap()).unwrap());
    alice.run("post", json!({"room": room, "key": g["key"], "text": "from radica"})).await;

    let node = Node::new(&freenet.url);
    let c = log::Contract::log(&format!("room/{room}"), radica::DEFAULT_APP_PATH);
    let st = log::LogState::parse(&node.get(&c).await.unwrap().expect("the group's log")).unwrap();
    let texts: Vec<String> = st.ordered().iter().filter_map(|e| {
        let b: Value = serde_json::from_str(&e.body).ok()?;
        let m: log::ChatMessage = serde_json::from_value(b.get("message")?.clone()).ok()?;
        m.open(&[key])
    }).collect();
    assert_eq!(texts, ["from radica"]);

    let bob = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let m = log::ChatMessage::new(&bob, &room, &key, "from rust", None, now);
    let e = log::sign(&bob, &c.params, &format!("room/{room}"), &json!({"type": "chat", "message": m}), now).unwrap();
    node.append(&c, &e).await.unwrap();
    eventually(30, "Radica reads our message", || async {
        let msgs = alice.run("messages", json!({"room": room, "keys": [g["key"]]})).await;
        msgs.as_array().unwrap().iter().any(|m| m["text"] == "from rust" && m["sender"] == crypto::pub_hex(&bob.verifying_key())).then_some(())
    })
    .await;
}

/// The SdkUser-free part of a Radica portal test: link through the bot DM, return the portal (joined).
async fn link_radica(env: &crate::env::Env, bob: &crate::harness::MxUser, sdk: &crate::encrypted::SdkUser, dm: &str, what: &str) -> String {
    sdk.send(dm, &format!("link {what}")).await;
    sdk.wait_for("the link answer", |(r, s, b, _)| r.as_str() == dm && *s == env.bot && b.contains("Linked Radica")).await;
    let portal = bob.accept_invite(30).await;
    sdk.wait_joined(&portal, &bob.id).await;
    portal
}

/// Link by invite link: the bridge joins with its own member key, announces itself, and Radica messages reach Matrix.
#[tokio::test]
async fn link_by_invite_and_text_to_matrix() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let g = alice.run("create", json!({"name": "Café"})).await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;
    let enc = bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/m.room.encryption/", urlencoding::encode(&portal)), None).await;
    assert_eq!(enc["algorithm"], "m.megolm.v1.aes-sha2", "Radica portals are encrypted");

    // The group sees the bridge join and its announcement.
    let room = alice.run("room", json!({"room": g["room"]})).await;
    assert_eq!(room["members"].as_array().unwrap().len(), 2, "{room}");
    eventually(30, "the announcement in Radica", || async {
        let msgs = alice.run("messages", json!({"room": g["room"], "keys": [g["key"]]})).await;
        msgs.as_array().unwrap().iter().any(|m| m["text"].as_str().is_some_and(|t| t.starts_with("This group is now bridged to Matrix"))).then_some(())
    })
    .await;

    let id = alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "hello **matrix**"})).await;
    sdk.wait_for("alice's message in Matrix", |(r, s, b, _)| r.as_str() == portal && s.starts_with("@radica_") && b == "hello **matrix**").await;
    alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "a reply", "reply_to": id})).await;
    sdk.wait_for("alice's reply in Matrix", |(r, _, b, _)| r.as_str() == portal && b.ends_with("a reply")).await;
    // A Viso persona's message carries an app key's signature, not the persona's: it is bridged all the same.
    let app = hex::encode(SigningKey::generate(&mut rand::rngs::OsRng).to_bytes());
    alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "signed by my app key", "app_seed": app})).await;
    sdk.wait_for("the app-key-signed message in Matrix", |(r, _, b, _)| r.as_str() == portal && b == "signed by my app key").await;
    assert!(!sdk.seen.lock().unwrap().iter().any(|(_, _, b, _)| b.contains("cannot decrypt")));
}

/// Link by group id: refused with the bridge key until the owner adds it (Add Matrix bridge), then linked as the bridge.
#[tokio::test]
async fn link_by_group_id_after_add_bridge() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let g = alice.run("create", json!({"name": "Den"})).await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let room_id = g["room"].as_str().unwrap();
    sdk.send(&dm, &format!("link {room_id}")).await;
    let (_, _, refusal, _) = sdk.wait_for("the refusal", |(r, s, b, _)| r.as_str() == dm && *s == env.bot && b.contains("Add Matrix bridge")).await;
    let key = refusal.split(|c: char| !c.is_ascii_hexdigit()).find(|w| w.len() == 64).expect("the bridge key in the refusal").to_string();

    alice.run("add-bridge", json!({"room": room_id, "key": g["key"], "bridge": key})).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, room_id).await;
    let room = alice.run("room", json!({"room": room_id})).await;
    assert!(room["bridges"].get(&key).is_some(), "the bridge stays the group's bridge member: {room}");
    assert_eq!(room["members"].as_array().unwrap().len(), 2, "no extra member: {room}");
    alice.run("post", json!({"room": room_id, "key": g["key"], "text": "via the bridge key"})).await;
    sdk.wait_for("alice's message in Matrix", |(r, _, b, _)| r.as_str() == portal && b == "via the bridge key").await;
}

/// Matrix messages reach Radica from the Matrix user's own persona (a member with a profile), replies included,
/// and are not echoed back to Matrix.
#[tokio::test]
async fn text_to_radica() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let g = alice.run("create", json!({"name": "Café"})).await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;

    let first = alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "anyone there?"})).await;
    sdk.wait_for("alice's message in Matrix", |(r, _, b, _)| r.as_str() == portal && b == "anyone there?").await;
    sdk.send(&portal, "hi from **matrix**").await;
    let msgs = |want: &'static str| {
        let (alice, g) = (&alice, &g);
        async move {
            eventually(60, want, || async {
                let msgs = alice.run("messages", json!({"room": g["room"], "keys": [g["key"]]})).await;
                msgs.as_array().unwrap().iter().find(|m| m["text"] == want).cloned()
            })
            .await
        }
    };
    let m = msgs("hi from **matrix**").await;
    let persona = m["sender"].as_str().unwrap().to_string();
    assert_eq!(alice.run("profile", json!({"pk": persona})).await, "bob [matrix]");
    let room = alice.run("room", json!({"room": g["room"]})).await;
    assert!(room["members"].as_array().unwrap().iter().any(|k| k == &persona), "the persona joined: {room}");

    // A Matrix reply to alice's message is a Radica reply to it.
    let first_ev = eventually(30, "alice's message event", || async {
        bob.messages(&portal).await.into_iter().filter(|e| e["type"] == "m.room.encrypted" && e["sender"].as_str().is_some_and(|s| s.starts_with("@radica_"))).map(|e| e["event_id"].as_str().unwrap().to_string()).next()
    })
    .await;
    let r = sdk.room_handle(&portal).await;
    let mut content = matrix_sdk::ruma::events::room::message::RoomMessageEventContent::text_plain("yes, me");
    content.relates_to = Some(matrix_sdk::ruma::events::room::message::Relation::Reply(matrix_sdk::ruma::events::relation::Reply::new(
        matrix_sdk::ruma::events::relation::InReplyTo::new(matrix_sdk::ruma::OwnedEventId::try_from(first_ev).unwrap()),
    )));
    r.send(content).await.unwrap();
    let reply = msgs("yes, me").await;
    assert_eq!(reply["reply_to"], first);

    // Nothing the bridge wrote comes back to Matrix as a puppet message.
    alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "marker"})).await;
    sdk.wait_for("marker", |(r, _, b, _)| r.as_str() == portal && b == "marker").await;
    let puppets: Vec<String> = sdk.seen.lock().unwrap().iter().filter(|(r, s, _, _)| r.as_str() == portal && s.starts_with("@radica_")).map(|(_, _, b, _)| b.clone()).collect();
    assert!(!puppets.iter().any(|b| b.contains("from **matrix**") || b == "yes, me"), "{puppets:?}");
}

/// Edits, deletes, reactions and mentions, both ways.
#[tokio::test]
async fn actions_and_mentions_both_ways() {
    use matrix_sdk::ruma::events::{reaction::ReactionEventContent, relation::Annotation, room::message::RoomMessageEventContent};
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let alice_pk = alice.run("pub", json!({})).await.as_str().unwrap().to_string();
    let g = alice.run("create", json!({"name": "Café"})).await;
    let (room, key) = (g["room"].clone(), g["key"].clone());
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;
    let r = sdk.room_handle(&portal).await;
    let event_of = |body: &'static str| {
        let (bob, portal, sdk) = (&bob, &portal, &sdk);
        async move {
            sdk.wait_for(body, |(rm, _, b, _)| rm.as_str() == portal && b == body).await;
            // The newest encrypted event from a puppet is the one just seen.
            eventually(30, body, || async {
                bob.messages(portal).await.into_iter().rev().find(|e| e["type"] == "m.room.encrypted" && e["sender"].as_str().is_some_and(|s| s.starts_with("@radica_"))).map(|e| e["event_id"].as_str().unwrap().to_string())
            })
            .await
        }
    };

    // Radica -> Matrix: edit, reaction, delete.
    let id = alice.run("post", json!({"room": room, "key": key, "text": "first draft"})).await;
    let ev = event_of("first draft").await;
    alice.run("edit", json!({"room": room, "key": key, "id": id, "text": "final"})).await;
    sdk.wait_for("the edit", |(rm, _, b, _)| rm.as_str() == portal && b.contains("final")).await;
    // Bob reacts to alice's message in Matrix: a Radica reaction from his persona.
    r.send(ReactionEventContent::new(Annotation::new(ev.as_str().try_into().unwrap(), "👍".into()))).await.unwrap();
    eventually(60, "bob's reaction in Radica", || async {
        let rs = alice.run("actions", json!({"room": room, "type": "chat_react"})).await;
        rs.as_array().unwrap().iter().any(|x| x["messageId"] == id && x["emoji"] == "👍" && x["on"] == true).then_some(())
    })
    .await;
    alice.run("delete", json!({"room": room, "id": id})).await;
    eventually(60, "the delete in Matrix", || async {
        let e = bob.messages(&portal).await.into_iter().find(|e| e["event_id"] == ev.as_str())?;
        e["content"].as_object().is_some_and(|c| c.is_empty()).then_some(())
    })
    .await;

    // Matrix -> Radica: a pill of alice becomes @<her key>; bob's edit and delete follow.
    sdk.wait_joined(&portal, &env.puppet_of_radica(&alice_pk)).await;
    let mut content = RoomMessageEventContent::text_html("alice: look", format!(r#"<a href="https://matrix.to/#/{}">alice</a>: look"#, env.puppet_of_radica(&alice_pk)));
    content.mentions = None;
    r.send(content).await.unwrap();
    let want = format!("@{alice_pk}: look");
    let msgs = || async { alice.run("messages", json!({"room": room, "keys": [key]})).await.as_array().unwrap().clone() };
    let mine = eventually(60, "bob's mention in Radica", || async { msgs().await.into_iter().find(|m| m["text"] == want.as_str()) }).await;
    let bob_ev = eventually(30, "bob's event", || async {
        bob.messages(&portal).await.into_iter().rev().find(|e| e["type"] == "m.room.encrypted" && e["sender"] == bob.id.as_str()).map(|e| e["event_id"].as_str().unwrap().to_string())
    })
    .await;
    r.redact(&matrix_sdk::ruma::OwnedEventId::try_from(bob_ev).unwrap(), None, None).await.unwrap();
    eventually(60, "bob's delete in Radica", || async {
        let ds = alice.run("actions", json!({"room": room, "type": "chat_delete"})).await;
        ds.as_array().unwrap().iter().any(|d| d["messageId"] == mine["id"] && d["author"] == mine["sender"]).then_some(())
    })
    .await;
}

/// Images and files both ways; big ones go through Radica's Reed–Solomon chunks. Bytes are compared end to end.
#[tokio::test]
async fn media_both_ways() {
    use base64::Engine;
    use matrix_sdk::ruma::events::room::message::{MessageType, OriginalSyncRoomMessageEvent};
    let b64 = base64::engine::general_purpose::STANDARD;
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let g = alice.run("create", json!({"name": "Gallery"})).await;
    let (room, key) = (g["room"].clone(), g["key"].clone());
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let got: std::sync::Arc<std::sync::Mutex<Vec<MessageType>>> = Default::default();
    let g2 = got.clone();
    sdk.client.add_event_handler(move |ev: OriginalSyncRoomMessageEvent| {
        let g2 = g2.clone();
        async move { g2.lock().unwrap().push(ev.content.msgtype) }
    });
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;

    // Radica -> Matrix: an image with a caption, and a file over one blob.
    let png: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
    alice.run("send-media", json!({"room": room, "key": key, "b64": b64.encode(&png), "kind": "img", "mime": "image/png", "w": 40, "h": 30, "caption": "a cat"})).await;
    let big: Vec<u8> = (0..1_600_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    alice.run("send-media", json!({"room": room, "key": key, "b64": b64.encode(&big), "kind": "file", "mime": "application/zip", "name": "big.zip"})).await;
    let mp4: Vec<u8> = (0..9000u32).map(|i| (i % 241) as u8).collect();
    let jpeg: Vec<u8> = (0..700u32).map(|i| (i % 239) as u8).collect();
    alice.run("send-media", json!({"room": room, "key": key, "b64": b64.encode(&mp4), "kind": "vnote", "mime": "video/mp4", "dur": 4.5, "poster_b64": b64.encode(&jpeg)})).await;
    sdk.wait_for("the caption", |(r, _, b, _)| r.as_str() == portal && b == "a cat").await;
    let media = |pick: fn(&MessageType) -> bool| {
        let got = got.clone();
        async move { eventually(120, "a media event", || async { got.lock().unwrap().iter().find(|m| pick(m)).cloned() }).await }
    };
    let MessageType::Image(img) = media(|m| matches!(m, MessageType::Image(_))).await else { unreachable!() };
    assert_eq!(img.info.as_ref().unwrap().width, Some(40u32.into()));
    assert_eq!(sdk.client.media().get_file(&img, false).await.unwrap().unwrap(), png);
    // A video note: the video, with its poster as the thumbnail.
    let MessageType::Video(video) = media(|m| matches!(m, MessageType::Video(_))).await else { unreachable!() };
    assert_eq!(sdk.client.media().get_file(&video, false).await.unwrap().unwrap(), mp4);
    let thumb = video.info.as_ref().and_then(|i| i.thumbnail_source.clone()).expect("a thumbnail");
    let req = matrix_sdk::media::MediaRequestParameters { source: thumb, format: matrix_sdk::media::MediaFormat::File };
    assert_eq!(sdk.client.media().get_media_content(&req, false).await.unwrap(), jpeg);
    let MessageType::File(file) = media(|m| matches!(m, MessageType::File(f) if f.body == "big.zip")).await else { unreachable!() };
    assert_eq!(sdk.client.media().get_file(&file, false).await.unwrap().unwrap(), big, "the FEC file, joined");

    // Matrix -> Radica: an image and a big file arrive as Radica media tokens that open to the same bytes.
    let r = sdk.room_handle(&portal).await;
    let cfg = || matrix_sdk::attachment::AttachmentConfig::new();
    r.send_attachment("dot.png", &mime::IMAGE_PNG, png.clone(), cfg()).await.unwrap();
    r.send_attachment("big.bin", &mime::APPLICATION_OCTET_STREAM, big.clone(), cfg()).await.unwrap();
    for (want_kind, bytes) in [("img", &png), ("file", &big)] {
        let token = eventually(120, "the attachment in Radica", || async {
            let msgs = alice.run("messages", json!({"room": room, "keys": [key]})).await;
            msgs.as_array().unwrap().iter().filter_map(|m| m["text"].as_str()).flat_map(|t| maplesyrup::radica::media::parse(t).0).find(|t| match (&t.kind, want_kind) {
                (maplesyrup::radica::media::Kind::Img { .. }, "img") => true,
                (maplesyrup::radica::media::Kind::File { name, .. }, "file") => name == "big.bin",
                _ => false,
            })
        })
        .await;
        let fetched = alice.run("fetch-media", json!({"hash": token.hash, "keyHex": hex::encode(token.key)})).await;
        assert_eq!(&b64.decode(fetched.as_str().unwrap()).unwrap(), bytes, "{want_kind}");
    }
}

/// Group details and membership: Radica's description and pin reach the Matrix room; a Radica join and kick (with
/// key rotation) show in Matrix; with the bridge as a moderator, a Matrix kick removes the persona from the group
/// and rotates the key, and a Matrix topic becomes the group's description.
#[tokio::test]
async fn group_details_and_membership() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let alice_pk = alice.run("pub", json!({})).await.as_str().unwrap().to_string();
    let g = alice.run("create", json!({"name": "Club"})).await;
    let room = g["room"].clone();
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;
    let state = |kind: &'static str| {
        let (bob, portal) = (&bob, &portal);
        async move { bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/{kind}/", urlencoding::encode(portal)), None).await }
    };

    // Description and pin.
    alice.run("info", json!({"room": room, "key": g["key"], "text": "a quiet place"})).await;
    let id = alice.run("post", json!({"room": room, "key": g["key"], "text": "rules: be kind"})).await;
    sdk.wait_for("the rules", |(r, _, b, _)| r.as_str() == portal && b == "rules: be kind").await;
    alice.run("pin", json!({"room": room, "id": id})).await;
    eventually(60, "the topic", || async { (state("m.room.topic").await["topic"] == "a quiet place").then_some(()) }).await;
    eventually(60, "the pin", || async { (state("m.room.pinned_events").await["pinned"].as_array().is_some_and(|p| p.len() == 1)).then_some(()) }).await;

    // A Radica join shows as the person's puppet joining; the creator's kick (new key) kicks it, and the bridge reads on.
    let carol = RadicaPeer::new(&env.node_url);
    let carol_pk = carol.run("pub", json!({})).await.as_str().unwrap().to_string();
    carol.run("join", json!({"room": room, "key": g["key"]})).await;
    let carol_mx = env.puppet_of_radica(&carol_pk);
    eventually(60, "carol's puppet joins", || async { bob.joined_members(&portal).await.contains(&carol_mx).then_some(()) }).await;
    let key2 = alice.run("kick", json!({"room": room, "target": carol_pk, "name": "Club"})).await;
    eventually(60, "carol's puppet kicked", || async { (!bob.joined_members(&portal).await.contains(&carol_mx)).then_some(()) }).await;
    alice.run("post", json!({"room": room, "key": key2, "text": "after the new key"})).await;
    sdk.wait_for("a message under the new key", |(r, _, b, _)| r.as_str() == portal && b == "after the new key").await;

    // The creator makes the bridge's member a moderator; then a Matrix kick removes dave's persona from the group.
    let members = alice.run("room", json!({"room": room})).await["members"].clone();
    let relay = members.as_array().unwrap().iter().map(|m| m.as_str().unwrap()).find(|m| *m != alice_pk).unwrap().to_string();
    alice.run("promote", json!({"room": room, "member": relay})).await;
    let dave = env.mx_user("dave").await;
    let dave_sdk = crate::encrypted::SdkUser::login(&env.hs.url, "dave").await;
    bob.invite(&portal, &dave.id).await;
    dave.join(&portal).await;
    dave_sdk.wait_joined(&portal, &dave.id).await;
    dave_sdk.send(&portal, "hi, dave here").await;
    let dave_pk = eventually(60, "dave's message in Radica", || async {
        let msgs = alice.run("messages", json!({"room": room, "keys": [key2]})).await;
        msgs.as_array().unwrap().iter().find(|m| m["text"] == "hi, dave here").map(|m| m["sender"].as_str().unwrap().to_string())
    })
    .await;
    bob.kick(&portal, &dave.id).await;
    eventually(60, "dave's persona out of the group", || async {
        let r = alice.run("room", json!({"room": room})).await;
        (!r["members"].as_array().unwrap().iter().any(|m| m == dave_pk.as_str())).then_some(())
    })
    .await;
    let key3 = alice.run("mykey", json!({"room": room})).await;
    assert!(key3.is_string() && key3 != key2, "the key rotated and alice holds the new one: {key3}");

    // A Matrix topic becomes the group's description (the bridge's member is a moderator now).
    bob.req(reqwest::Method::PUT, &format!("/rooms/{}/state/m.room.topic/", urlencoding::encode(&portal)), Some(json!({"topic": "set in Matrix"}))).await;
    eventually(60, "the description in Radica", || async {
        let r = alice.run("room", json!({"room": room})).await;
        let k = maplesyrup::radica::crypto::parse_room_key(key3.as_str().unwrap()).unwrap();
        r["description"]["enc"].as_str().and_then(|d| maplesyrup::radica::crypto::open_text(&k, d)).filter(|d| d == "set in Matrix")
    })
    .await;
}

/// A broadcast channel: the owner's posts reach Matrix, a member's do not (Radica hides them), and Matrix users who
/// are not moderators are told their messages stay in Matrix.
#[tokio::test]
async fn channel_is_read_only() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let g = alice.run("create", json!({"name": "News", "channel": true})).await;
    assert!(g["link"].as_str().unwrap().contains("chan=1"));
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;
    let carol = RadicaPeer::new(&env.node_url);
    carol.run("join", json!({"room": g["room"], "key": g["key"]})).await;
    carol.run("post", json!({"room": g["room"], "key": g["key"], "text": "not shown"})).await;
    alice.run("post", json!({"room": g["room"], "key": g["key"], "text": "issue 1"})).await;
    sdk.wait_for("the owner's post", |(r, _, b, _)| r.as_str() == portal && b == "issue 1").await;
    assert!(!sdk.seen.lock().unwrap().iter().any(|(_, _, b, _)| b == "not shown"));
    sdk.send(&portal, "reply from matrix").await;
    sdk.wait_for("the refusal", |(r, s, b, _)| r.as_str() == portal && *s == env.bot && b.contains("broadcast channel")).await;
    let msgs = alice.run("messages", json!({"room": g["room"], "keys": [g["key"]]})).await;
    assert!(!msgs.as_array().unwrap().iter().any(|m| m["text"] == "reply from matrix"));
}

/// DMs both ways: a Radica DM to a Matrix user's persona opens a Matrix DM from the person's puppet; the Matrix
/// user's answer reaches Radica sealed to the person; Radica's read mark becomes the puppet's read receipt.
#[tokio::test]
async fn dms_both_ways() {
    let env = crate::env::Env::new().await;
    let alice = RadicaPeer::new(&env.node_url);
    let alice_pk = alice.run("pub", json!({})).await.as_str().unwrap().to_string();
    let g = alice.run("create", json!({"name": "Lobby"})).await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = link_radica(&env, &bob, &sdk, &dm, g["link"].as_str().unwrap()).await;
    sdk.send(&portal, "hello lobby").await;
    let bob_pk = eventually(60, "bob's persona", || async {
        let msgs = alice.run("messages", json!({"room": g["room"], "keys": [g["key"]]})).await;
        msgs.as_array().unwrap().iter().find(|m| m["text"] == "hello lobby").map(|m| m["sender"].as_str().unwrap().to_string())
    })
    .await;

    // Alice reads on a second device too: the bridge must seal a copy for it (devices/<alice>).
    let phone = hex::encode(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng).to_bytes());
    alice.run("announce-device", json!({"device_seed": phone})).await;

    // Radica -> Matrix: alice writes to bob's persona; her puppet opens a DM with bob.
    alice.run("dm-send", json!({"to": bob_pk, "text": "psst, bob"})).await;
    let dm_room = bob.accept_invite(60).await;
    let puppet = env.puppet_of_radica(&alice_pk);
    sdk.wait_for("alice's DM", |(r, s, b, _)| r.as_str() == dm_room && *s == puppet && b == "psst, bob").await;

    // Matrix -> Radica: bob answers in the DM.
    sdk.wait_joined(&dm_room, &puppet).await;
    sdk.send(&dm_room, "hi alice, in private").await;
    eventually(60, "bob's DM in Radica", || async {
        let msgs = alice.run("dm-messages", json!({"peer": bob_pk})).await;
        msgs.as_array().unwrap().iter().any(|m| m["text"] == "hi alice, in private").then_some(())
    })
    .await;

    let on_phone = alice.run("dm-messages", json!({"peer": bob_pk, "device_seed": phone})).await;
    assert!(on_phone.as_array().unwrap().iter().any(|m| m["text"] == "hi alice, in private"), "alice's other device reads its copy: {on_phone}");

    // Bob reads alice's message in Matrix: a read mark for alice in Radica.
    let r = sdk.room_handle(&dm_room).await;
    let alice_ev = eventually(30, "alice's DM event", || async {
        bob.messages(&dm_room).await.into_iter().find(|e| e["type"] == "m.room.encrypted" && e["sender"] == puppet.as_str()).map(|e| e["event_id"].as_str().unwrap().to_string())
    })
    .await;
    r.send_single_receipt(
        matrix_sdk::ruma::api::client::receipt::create_receipt::v3::ReceiptType::Read,
        matrix_sdk::ruma::events::receipt::ReceiptThread::Unthreaded,
        matrix_sdk::ruma::OwnedEventId::try_from(alice_ev).unwrap(),
    )
    .await
    .unwrap();
    eventually(60, "bob's read mark in Radica", || async {
        let rs = alice.run("dm-actions", json!({"peer": bob_pk, "type": "chat_read"})).await;
        rs.as_array().unwrap().iter().any(|x| x["author"] == bob_pk.as_str() && x["upto"].as_u64().is_some()).then_some(())
    })
    .await;

    // Alice's read mark: her puppet's read receipt on bob's message.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    alice.run("dm-read", json!({"peer": bob_pk, "upto": now})).await;
    let pid = matrix_sdk::ruma::UserId::parse(&puppet).unwrap();
    eventually(60, "the puppet's read receipt", || async {
        use matrix_sdk::ruma::events::receipt::{ReceiptThread, ReceiptType};
        r.load_user_receipt(ReceiptType::Read, &ReceiptThread::Unthreaded, &pid).await.ok().flatten().map(drop)
    })
    .await;

    // A Matrix user can also start one: bob invites alice's puppet to a new DM, which replaces the old one.
    let encryption = json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}});
    let fresh = bob.create_room(json!({"is_direct": true, "invite": [puppet], "preset": "trusted_private_chat", "initial_state": [encryption]})).await;
    sdk.wait_joined(&fresh, &puppet).await;
    sdk.send(&fresh, "a new thread").await;
    eventually(60, "the DM bob started, in Radica", || async {
        let msgs = alice.run("dm-messages", json!({"peer": bob_pk})).await;
        msgs.as_array().unwrap().iter().any(|m| m["text"] == "a new thread").then_some(())
    })
    .await;
    let _ = &dm;
}

/// `create --radica`: the bridge owns a new group; its invite link lets a Radica user in; as the creator the bridge
/// removes a kicked Matrix user from the group with a new key, and a Matrix rename renames the group.
#[tokio::test]
async fn bridge_created_group() {
    let env = crate::env::Env::new().await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    sdk.send(&dm, "create --radica Matrix Den").await;
    let (_, _, reply, _) = sdk.wait_for("the create answer", |(r, s, b, _)| r.as_str() == dm && *s == env.bot && b.contains("Created Radica group")).await;
    let link = reply.lines().last().unwrap().to_string();
    let portal = bob.accept_invite(30).await;
    sdk.wait_joined(&portal, &bob.id).await;
    let maplesyrup::link::LinkTarget::RadicaInvite(inv) = maplesyrup::link::classify(&link).unwrap() else { panic!("{link}") };

    let alice = RadicaPeer::new(&env.node_url);
    alice.run("join", json!({"room": inv.room, "key": inv.key})).await;
    alice.run("post", json!({"room": inv.room, "key": inv.key, "text": "hi from radica"})).await;
    sdk.wait_for("alice in Matrix", |(r, _, b, _)| r.as_str() == portal && b == "hi from radica").await;

    // A second Matrix user posts (gets a persona), then bob kicks them: the bridge, as creator, rotates the key.
    let dave = env.mx_user("dave").await;
    let dave_sdk = crate::encrypted::SdkUser::login(&env.hs.url, "dave").await;
    bob.invite(&portal, &dave.id).await;
    dave.join(&portal).await;
    dave_sdk.wait_joined(&portal, &dave.id).await;
    dave_sdk.send(&portal, "dave was here").await;
    let dave_pk = eventually(60, "dave in Radica", || async {
        let msgs = alice.run("messages", json!({"room": inv.room, "keys": [inv.key]})).await;
        msgs.as_array().unwrap().iter().find(|m| m["text"] == "dave was here").map(|m| m["sender"].as_str().unwrap().to_string())
    })
    .await;
    bob.kick(&portal, &dave.id).await;
    let new_key = eventually(60, "a new key for alice", || async {
        let k = alice.run("mykey", json!({"room": inv.room})).await;
        k.as_str().filter(|k| *k != inv.key).map(String::from)
    })
    .await;
    let r = alice.run("room", json!({"room": inv.room})).await;
    assert!(!r["members"].as_array().unwrap().iter().any(|m| m == dave_pk.as_str()), "{r}");
    alice.run("post", json!({"room": inv.room, "key": new_key, "text": "after dave"})).await;
    sdk.wait_for("a message under the new key", |(r, _, b, _)| r.as_str() == portal && b == "after dave").await;

    // A Matrix rename renames the group; `invite` hands out a fresh link with the current key.
    bob.req(reqwest::Method::PUT, &format!("/rooms/{}/state/m.room.name/", urlencoding::encode(&portal)), Some(json!({"name": "Renamed Den"}))).await;
    eventually(60, "the new name in Radica", || async {
        let r = alice.run("room", json!({"room": inv.room})).await;
        let k = maplesyrup::radica::crypto::parse_room_key(&new_key).unwrap();
        maplesyrup::radica::crypto::open_text(&k, r["name_encrypted"].as_str()?).filter(|n| n == "Renamed Den")
    })
    .await;
    sdk.send(&portal, "!ms invite").await;
    let (_, _, inv2, _) = sdk.wait_for("the invite link", |(r, s, b, _)| r.as_str() == portal && *s == env.bot && b.contains("join_room=")).await;
    assert!(inv2.contains(&new_key), "{inv2}");
}

/// One Matrix room bridged to a River room and a Radica group at once: River and Radica people reach each other
/// through it (each message once, nothing echoed), and Matrix users reach both.
#[tokio::test]
async fn river_and_radica_in_one_room() {
    use maplesyrup::river::Content;
    let env = crate::env::Env::new().await;
    let river_alice = env.river_user("alice").await;
    let owner = river_alice.create_room("cafe", "alice").await;
    let carol = RadicaPeer::new(&env.node_url);
    let g = carol.run("create", json!({"name": "Café"})).await;
    let bob = env.mx_user("bob").await;
    let sdk = crate::encrypted::SdkUser::login(&env.hs.url, "bob").await;

    // Bob's own encrypted room, with the bot as an admin, linked to both.
    let encryption = json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}});
    let room = bob.create_room(json!({"invite": [env.bot], "initial_state": [encryption], "power_level_content_override": {"users": {bob.id.clone(): 100, env.bot.clone(): 100}}})).await;
    sdk.wait_joined(&room, &env.bot).await;
    sdk.send(&room, &format!("!ms link --here {}", river_alice.invite(&owner).await)).await;
    sdk.wait_for("the River link", |(r, s, b, _)| r.as_str() == room && *s == env.bot && b.contains("Linked River room")).await;
    sdk.send(&room, &format!("!ms link --here {}", g["link"].as_str().unwrap())).await;
    sdk.wait_for("the Radica link", |(r, s, b, _)| r.as_str() == room && *s == env.bot && b.contains("Linked Radica group")).await;
    sdk.send(&room, &format!("!ms link --here {}", g["link"].as_str().unwrap())).await;
    sdk.wait_for("a second Radica link refused", |(r, s, b, _)| r.as_str() == room && *s == env.bot && b.contains("already bridged")).await;

    // River -> Matrix -> Radica, from alice's puppet's own Radica identity.
    river_alice.send(&owner, "hello from river").await;
    let radica_msgs = || async { carol.run("messages", json!({"room": g["room"], "keys": [g["key"]]})).await.as_array().unwrap().clone() };
    let from_river = eventually(90, "the River message in Radica", || async { radica_msgs().await.into_iter().find(|m| m["text"] == "hello from river") }).await;
    assert_eq!(carol.run("profile", json!({"pk": from_river["sender"]})).await, "alice (River)");

    // Radica -> Matrix -> River, from carol's River sockpuppet.
    carol.run("post", json!({"room": g["room"], "key": g["key"], "text": "hello from radica"})).await;
    let item = eventually(90, "the Radica message in River", || async {
        river_alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("hello from radica".into()))
    })
    .await;
    let carol_pk = carol.run("pub", json!({})).await.as_str().unwrap().to_string();
    let carol_name = carol.run("profile", json!({"pk": carol_pk})).await;
    let expect = format!("{} (Radica)", carol_name.as_str().unwrap_or(&carol_pk[..8]));
    assert_eq!(river_alice.nickname(&owner, &item.author).await.as_deref(), Some(expect.as_str()));

    // A Matrix user reaches both.
    sdk.send(&room, "hello from matrix").await;
    eventually(90, "bob in Radica", || async { radica_msgs().await.into_iter().any(|m| m["text"] == "hello from matrix").then_some(()) }).await;
    eventually(90, "bob in River", || async { river_alice.items(&owner).await.into_iter().any(|i| i.content == Content::Text("hello from matrix".into())).then_some(()) }).await;

    // Settle, then: every message exists once on each side, nothing echoed back to its own network.
    river_alice.send(&owner, "marker").await;
    eventually(90, "the marker in Radica", || async { radica_msgs().await.into_iter().any(|m| m["text"] == "marker").then_some(()) }).await;
    let rv = river_alice.items(&owner).await;
    let count_rv = |t: &str| rv.iter().filter(|i| i.content == Content::Text(t.into())).count();
    assert_eq!((count_rv("hello from river"), count_rv("hello from radica"), count_rv("hello from matrix")), (1, 1, 1));
    let rd = radica_msgs().await;
    let count_rd = |t: &str| rd.iter().filter(|m| m["text"] == t).count();
    assert_eq!((count_rd("hello from river"), count_rd("hello from radica"), count_rd("hello from matrix")), (1, 1, 1));
    let mx = sdk.seen.lock().unwrap().iter().filter(|(r, _, _, _)| r.as_str() == room).map(|(_, _, b, _)| b.clone()).collect::<Vec<_>>();
    for t in ["hello from river", "hello from radica", "hello from matrix"] {
        assert_eq!(mx.iter().filter(|b| *b == t).count(), 1, "{t} once in Matrix: {mx:?}");
    }

    // `unlink` asks which.
    sdk.send(&room, "!ms unlink").await;
    sdk.wait_for("unlink asks which", |(r, s, b, _)| r.as_str() == room && *s == env.bot && b.contains("--radica")).await;
}
