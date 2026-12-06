//! End-to-end encrypted Matrix rooms, with a real E2EE client (matrix-sdk) on the Matrix side.
use crate::env::Env;
use crate::harness::*;
use maplesyrup::river::Content;
use river_core::room_state::member::MemberId;
use matrix_sdk::config::SyncSettings;
use matrix_sdk::ruma::events::room::message::{OriginalSyncRoomMessageEvent, RoomMessageEventContent};
use matrix_sdk::ruma::{OwnedRoomId, RoomId};
use matrix_sdk::{Client, Room};
use std::sync::{Arc, Mutex};

/// (room, sender, body, msgtype) of a message a client saw.
pub type Seen = (OwnedRoomId, String, String, String);

/// A Matrix user with an encrypting client: decrypted messages land in `seen`.
pub struct SdkUser {
    pub client: Client,
    /// Every decrypted or plain message.
    pub seen: Arc<Mutex<Vec<Seen>>>,
    _sync: tokio::task::JoinHandle<()>,
}

impl SdkUser {
    /// Log in as an already registered `MxUser` (password from the harness) with a new device.
    pub async fn login(hs: &str, name: &str) -> Self {
        // Only satisfies reqwest's provider check: the tests speak plain HTTP on loopback, so the
        // provider's missing post-quantum key exchange (why it is deprecated) never comes up.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder().homeserver_url(hs).build().await.unwrap();
        client.matrix_auth().login_username(name, "password-1234").initial_device_display_name("e2e test").await.unwrap();
        let seen: Arc<Mutex<Vec<_>>> = Arc::default();
        let s = seen.clone();
        client.add_event_handler(move |ev: OriginalSyncRoomMessageEvent, room: Room| {
            let s = s.clone();
            async move {
                s.lock().unwrap().push((room.room_id().to_owned(), ev.sender.to_string(), ev.content.body().to_string(), ev.content.msgtype().to_string()));
            }
        });
        // One sync uploads this device's keys before anyone encrypts to it.
        client.sync_once(SyncSettings::default()).await.unwrap();
        let c = client.clone();
        let sync = tokio::spawn(async move {
            let _ = c.sync(SyncSettings::default()).await;
        });
        Self { client, seen, _sync: sync }
    }

    pub async fn wait_for(&self, what: &str, f: impl Fn(&Seen) -> bool) -> Seen {
        eventually(60, what, || async { self.seen.lock().unwrap().iter().find(|e| f(e)).cloned() }).await
    }

    pub async fn room_handle(&self, id: &str) -> Room {
        self.room(id).await
    }

    async fn room(&self, id: &str) -> Room {
        let id = RoomId::parse(id).unwrap();
        eventually(30, "the client knows the room", || async { self.client.get_room(&id) }).await
    }

    /// Wait until this client has seen `user` join `room`, as a person would before writing.
    pub async fn wait_joined(&self, room: &str, user: &str) {
        let r = self.room(room).await;
        let user = matrix_sdk::ruma::UserId::parse(user).unwrap();
        eventually(30, "the client sees the join", || async {
            r.get_member_no_sync(&user).await.ok().flatten().filter(|m| *m.membership() == matrix_sdk::ruma::events::room::member::MembershipState::Join).map(drop)
        })
        .await;
    }

    pub async fn send(&self, room: &str, text: &str) {
        self.room(room).await.send(RoomMessageEventContent::text_plain(text)).await.unwrap();
    }
}

/// Portals created with `[encryption] default = true` are encrypted; text flows both ways through
/// a real E2EE client, and the bot's notices are encrypted too.
#[tokio::test]
async fn encrypted_portal_both_ways() {
    let env = Env::with_config("[encryption]\ndefault = true\n").await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_room("secret cafe", "alice").await;
    let bob = env.mx_user("bob").await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = env.link(&bob, &dm, &alice.invite(&owner).await).await;
    let enc = bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/m.room.encryption/", urlencoding::encode(&portal)), None).await;
    assert_eq!(enc["algorithm"], "m.megolm.v1.aes-sha2");

    // River -> Matrix: the homeserver only sees ciphertext, bob's client decrypts.
    alice.send(&owner, "secret hello").await;
    let puppet = env.puppet_of(&alice.vk(&owner));
    sdk.wait_for("decrypted River message", |(r, s, b, _)| r.as_str() == portal && *s == puppet && b == "secret hello").await;
    let raw = bob.messages(&portal).await;
    assert!(raw.iter().any(|e| e["sender"] == puppet && e["type"] == "m.room.encrypted"));
    assert!(raw.iter().all(|e| e["content"]["body"] != "secret hello"), "plaintext on the homeserver");

    // Matrix -> River: an encrypted message from bob's client reaches River in clear.
    sdk.send(&portal, "from an encrypted room").await;
    eventually(60, "bob's message in River", || async { alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("from an encrypted room".into())) }).await;

    // The bot answers commands in the portal with encrypted notices.
    sdk.send(&portal, "!ms status").await;
    sdk.wait_for("encrypted status notice", |(r, s, b, t)| r.as_str() == portal && *s == env.bot && t == "m.notice" && b.contains("Portals:")).await;

    // A file from the encrypted room reaches River as a link that serves it decrypted.
    let room = sdk.room(&portal).await;
    let mimetype: mime::Mime = "text/plain".parse().unwrap();
    room.send_attachment("plan.txt", &mimetype, b"meet at the cafe".to_vec(), matrix_sdk::attachment::AttachmentConfig::new()).await.unwrap();
    let item = eventually(60, "the file in River", || async {
        alice.items(&owner).await.into_iter().find(|i| matches!(&i.content, Content::Text(t) if t.starts_with("[file] plan.txt ")))
    })
    .await;
    let Content::Text(text) = item.content else { unreachable!() };
    let url = text.rsplit(' ').next().unwrap().to_string();
    let resp = reqwest::get(&url).await.unwrap();
    assert_eq!(resp.status(), 200, "{url}");
    assert_eq!(resp.headers()["content-type"], "text/plain");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"meet at the cafe");

    // The bridge's devices are cross-signed by their owners, so clients do not flag them.
    let bot = matrix_sdk::ruma::UserId::parse(&env.bot).unwrap();
    eventually(30, "the bot's device, cross-signed", || async {
        let dev = sdk.client.encryption().get_device(&bot, "MAPLESYRUP".into()).await.ok()??;
        dev.is_cross_signed_by_owner().then_some(())
    })
    .await;

    // Edits travel encrypted too.
    let first = alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("secret hello".into())).unwrap();
    alice.api.edit_message(&owner, maplesyrup::river::parse_msg_id(&first.id).unwrap(), "secret hello, edited".into()).await.unwrap();
    sdk.wait_for("decrypted edit", |(r, s, b, _)| r.as_str() == portal && *s == puppet && b.contains("secret hello, edited")).await;
}

/// Commands sent in an encrypted DM with the bot (not a portal) are decrypted and answered.
#[tokio::test]
async fn commands_in_encrypted_bot_dm() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_room("quiet corner", "alice").await;
    let bob = env.mx_user("bob").await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    let encryption = serde_json::json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}});
    let dm = bob.create_room(serde_json::json!({"is_direct": true, "invite": [env.bot], "preset": "trusted_private_chat", "initial_state": [encryption]})).await;
    sdk.wait_joined(&dm, &env.bot).await;

    sdk.send(&dm, "status").await;
    sdk.wait_for("status answer in the encrypted DM", |(r, s, b, t)| r.as_str() == dm && *s == env.bot && t == "m.notice" && b.contains("Portals:")).await;

    sdk.send(&dm, &format!("link {}", alice.invite(&owner).await)).await;
    sdk.wait_for("link answer in the encrypted DM", |(r, s, b, _)| r.as_str() == dm && *s == env.bot && b.contains("Linked River room")).await;
}

/// The encryption state (identities, Olm sessions, sync position) survives a bridge restart.
#[tokio::test]
async fn encryption_survives_restart() {
    let mut env = Env::with_config("[encryption]\ndefault = true\n").await;
    let l = env.linked().await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    l.alice.send(&l.owner, "before restart").await;
    sdk.wait_for("message before restart", |(_, s, b, _)| *s == l.puppet && b == "before restart").await;
    env.stop_bridge().await;
    env.start_bridge().await;
    l.alice.send(&l.owner, "after restart").await;
    sdk.wait_for("message after restart", |(_, s, b, _)| *s == l.puppet && b == "after restart").await;
    sdk.send(&l.portal, "to River after restart").await;
    l.river_item("Matrix message after restart", |i| i.content == Content::Text("to River after restart".into())).await;
}

/// River DMs from a member of an encrypted portal open an encrypted Matrix DM; replies go back.
#[tokio::test]
async fn encrypted_dm_both_ways() {
    let env = Env::with_config("[encryption]\ndefault = true\n").await;
    let l = env.linked().await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    sdk.send(&l.portal, "I exist").await; // creates bob's sockpuppet
    let item = l.river_item("bob's message", |i| i.content == Content::Text("I exist".into())).await;
    l.alice.dm(&l.owner, &item.author, "psst, encrypted").await;
    // The bridge sent the first message before bob joined; it must still be readable.
    l.bob.accept_invite(30).await;
    let (dm_room, ..) = sdk.wait_for("the River DM, decrypted", |(_, s, b, _)| *s == l.puppet && b == "psst, encrypted").await;
    let enc = l.bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/m.room.encryption/", urlencoding::encode(dm_room.as_str())), None).await;
    assert_eq!(enc["algorithm"], "m.megolm.v1.aes-sha2");
    sdk.send(dm_room.as_str(), "encrypted reply").await;
    eventually(60, "the reply as a River DM", || async { l.alice.dms(&l.owner).await.into_iter().find(|(_, t)| t == "encrypted reply") }).await;
}

/// A Matrix user opens an encrypted DM with a River member's puppet; their first message,
/// encrypted before the puppet has said anything, still reaches River.
#[tokio::test]
async fn matrix_opens_encrypted_dm() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.alice.send(&l.owner, "hello").await; // makes alice's puppet exist
    l.mx_event("alice's puppet", |e| e["content"]["body"] == "hello").await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    let encryption = serde_json::json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}});
    let room = l.bob.create_room(serde_json::json!({"is_direct": true, "invite": [l.puppet], "preset": "trusted_private_chat", "initial_state": [encryption]})).await;
    sdk.wait_joined(&room, &l.puppet).await;
    let puppet = matrix_sdk::ruma::UserId::parse(&l.puppet).unwrap();
    eventually(30, "bob's client knows the puppet's device", || async {
        let n = sdk.client.encryption().get_user_devices(&puppet).await.ok()?.devices().count();
        (n > 0).then_some(())
    })
    .await;
    sdk.send(&room, "first, encrypted").await;
    eventually(60, "the River DM", || async { l.alice.dms(&l.owner).await.into_iter().find(|(_, t)| t == "first, encrypted") }).await;
}

/// A private River room bridges into an end-to-end encrypted portal (whatever `[encryption]`
/// says), and content stays sealed on both sides: River state holds ciphertext, the homeserver too.
#[tokio::test]
async fn private_river_room_both_ways() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_private_room("the den", "alice").await;
    let bob = env.mx_user("bob").await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = env.link(&bob, &dm, &alice.invite(&owner).await).await;
    let enc = bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/m.room.encryption/", urlencoding::encode(&portal)), None).await;
    assert_eq!(enc["algorithm"], "m.megolm.v1.aes-sha2");
    let name = bob.req(reqwest::Method::GET, &format!("/rooms/{}/state/m.room.name/", urlencoding::encode(&portal)), None).await;
    assert_eq!(name["name"], "the den", "the sealed room name, unsealed");

    alice.send(&owner, "sealed hello").await;
    let puppet = env.puppet_of(&alice.vk(&owner));
    sdk.wait_for("the private River message", |(r, s, b, _)| r.as_str() == portal && *s == puppet && b == "sealed hello").await;

    sdk.send(&portal, "into the private room").await;
    let item = eventually(60, "bob's message in River", || async { alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("into the private room".into())) }).await;
    // River holds it sealed, and bob's nickname too.
    let st = alice.state(&owner).await;
    let author = MemberId::from(&item.author);
    assert!(st.recent_messages.messages.iter().filter(|m| m.message.author == author).all(|m| matches!(m.message.content, river_core::room_state::message::RoomMessageBody::Private { .. })));
    assert!(st.member_info.member_info.iter().filter(|i| i.member_info.member_id == author).all(|i| i.member_info.preferred_nickname.is_private()));
    assert_eq!(alice.nickname(&owner, &item.author).await.as_deref(), Some("bob [matrix]"));
}

/// `create --private`: the bridge owns a private River room. It hands the secret to members who
/// join with its invitation, and rotates it when someone is banned, so the rest read on.
#[tokio::test]
async fn bridge_owned_private_room() {
    let env = Env::new().await;
    let bob = env.mx_user("bob").await;
    let sdk = SdkUser::login(&env.hs.url, "bob").await;
    let dm = env.bot_dm(&bob).await;
    bob.text(&dm, "create --private Matrix Den").await;
    let notice = bob.wait_notice(&dm, "private River room").await;
    let inv = notice.lines().last().unwrap().trim().to_string();
    let portal = bob.accept_invite(30).await;
    let carol = env.river_user("carol").await;
    let (owner, _) = carol.api.accept_invitation(&inv, "carol").await.unwrap();
    carol.send(&owner, "carol, privately").await;
    let cp = env.puppet_of(&carol.vk(&owner));
    sdk.wait_for("carol's message", |(r, s, b, _)| r.as_str() == portal && *s == cp && b == "carol, privately").await;
    sdk.send(&portal, "bob, privately").await;
    eventually(60, "bob's message at carol", || async { carol.items(&owner).await.into_iter().find(|i| i.content == Content::Text("bob, privately".into())) }).await;

    // A Matrix ban bans the River account; the bridge, as owner, rotates the secret.
    let dave = env.mx_user("dave").await;
    bob.invite(&portal, &dave.id).await;
    dave.join(&portal).await;
    sdk.wait_joined(&portal, &dave.id).await;
    let dave_sdk = SdkUser::login(&env.hs.url, "dave").await;
    dave_sdk.send(&portal, "dave was here").await;
    eventually(60, "dave's message at carol", || async { carol.items(&owner).await.into_iter().find(|i| i.content == Content::Text("dave was here".into())) }).await;
    let before = carol.state(&owner).await.secrets.current_version;
    bob.ban(&portal, &dave.id).await;
    eventually(60, "a new room secret", || async { (carol.state(&owner).await.secrets.current_version > before).then_some(()) }).await;
    sdk.send(&portal, "after the ban").await;
    eventually(60, "carol reads on under the new secret", || async { carol.items(&owner).await.into_iter().find(|i| i.content == Content::Text("after the ban".into())) }).await;
}
