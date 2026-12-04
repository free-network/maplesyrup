use crate::env::Env;
use crate::harness::*;
use maplesyrup::river::Content;
use river_core::room_state::member::MemberId;
use serde_json::json;

/// Scenario 12: private River rooms are refused.
#[tokio::test]
async fn private_room_refused() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.api.create_room("secret".into(), "alice".into(), true).await.unwrap().0;
    let bob = env.mx_user("bob").await;
    let dm = env.bot_dm(&bob).await;
    bob.text(&dm, &format!("link {}", alice.invite(&owner).await)).await;
    bob.wait_notice(&dm, "private River rooms are not supported").await;
}

/// Scenario 13: only permitted users may use the bridge.
#[tokio::test]
async fn permissions() {
    let env = Env::with_permissions(&format!("\"@bob:{SERVER}\" = \"user\"\n")).await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_room("perm", "alice").await;
    let bob = env.mx_user("bob").await;
    let eve = env.mx_user("eve").await;

    // The bot refuses invites from unlisted users.
    let room = eve.create_room(json!({"invite": [env.bot]})).await;
    eventually(30, "bot rejects", || async {
        eve.messages(&room).await.into_iter().find(|e| e["type"] == "m.room.member" && e["state_key"] == env.bot && e["content"]["membership"] == "leave")
    })
    .await;

    // In a portal, an unlisted user's messages stay on Matrix and they are told so.
    let dm = env.bot_dm(&bob).await;
    let portal = env.link(&bob, &dm, &alice.invite(&owner).await).await;
    bob.invite(&portal, &eve.id).await;
    eve.join(&portal).await;
    eve.text(&portal, "from eve").await;
    bob.wait_notice(&portal, "not allowed").await;
    bob.text(&portal, "from bob").await;
    eventually(30, "bob bridged", || async { alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("from bob".into())) }).await;
    assert!(alice.items(&owner).await.iter().all(|i| i.content != Content::Text("from eve".into())));
}

/// Scenario 14: a River ban of a sockpuppet kicks the Matrix user from the portal.
#[tokio::test]
async fn river_ban_kicks() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.bob.text(&l.portal, "about to be banned").await;
    let item = l.river_item("bob's message", |i| i.content == Content::Text("about to be banned".into())).await;
    l.alice.api.ban_member(&l.owner, &MemberId::from(&item.author).to_string()).await.unwrap();
    eventually(30, "bob kicked", || async { (!l.bob.joined_rooms().await.contains(&l.portal)).then_some(()) }).await;
}

/// Scenario 15: one Matrix user in two portals gets two River identities and no cross-talk.
#[tokio::test]
async fn two_portals_are_separate() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let r1 = alice.create_room("one", "alice").await;
    let r2 = alice.create_room("two", "alice").await;
    let bob = env.mx_user("bob").await;
    let dm = env.bot_dm(&bob).await;
    let p1 = env.link(&bob, &dm, &alice.invite(&r1).await).await;
    let p2 = env.link(&bob, &dm, &alice.invite(&r2).await).await;
    assert_ne!(p1, p2);
    bob.text(&p1, "in one").await;
    bob.text(&p2, "in two").await;
    let a = eventually(30, "one", || async { alice.items(&r1).await.into_iter().find(|i| i.content == Content::Text("in one".into())) }).await;
    let b = eventually(30, "two", || async { alice.items(&r2).await.into_iter().find(|i| i.content == Content::Text("in two".into())) }).await;
    assert_ne!(a.author, b.author);
    assert!(alice.items(&r1).await.iter().all(|i| i.content != Content::Text("in two".into())));
    alice.send(&r2, "only two").await;
    let p = env.puppet_of(&alice.vk(&r2));
    eventually(30, "two in p2", || async { bob.bodies(&p2, |s| s == p).await.contains(&"only two".to_string()).then_some(()) }).await;
    assert!(!bob.bodies(&p1, |_| true).await.contains(&"only two".to_string()));
}
