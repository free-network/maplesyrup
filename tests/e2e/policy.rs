use crate::env::Env;
use crate::harness::*;
use maplesyrup::river::Content;
use river_core::room_state::member::MemberId;
use serde_json::json;

/// Scenario 12: a private River room is only bridged into an end-to-end encrypted Matrix room.
#[tokio::test]
async fn private_room_needs_encrypted_portal() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_private_room("secret", "alice").await;
    let bob = env.mx_user("bob").await;
    let room = bob.create_room(json!({"invite": [env.bot], "power_level_content_override": {"users": {bob.id.clone(): 100, env.bot.clone(): 50}}})).await;
    eventually(30, "bot joins", || async { bob.joined_members(&room).await.contains(&env.bot).then_some(()) }).await;
    bob.text(&room, &format!("!ms link --here {}", alice.invite(&owner).await)).await;
    bob.wait_notice(&room, "end-to-end encrypted Matrix room").await;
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

/// Scenario 14: a River ban of a sockpuppet kicks the Matrix user from the portal, and anything
/// they send after coming back gets an error notice. A River ban of a River member kicks their puppet.
#[tokio::test]
async fn river_ban_kicks() {
    let env = Env::new().await;
    let l = env.linked().await;
    let dave = env.mx_user("dave").await;
    l.bob.invite(&l.portal, &dave.id).await;
    dave.join(&l.portal).await;
    l.bob.text(&l.portal, "about to be banned").await;
    let item = l.river_item("bob's message", |i| i.content == Content::Text("about to be banned".into())).await;
    l.alice.api.ban_member(&l.owner, &MemberId::from(&item.author).to_string()).await.unwrap();
    eventually(30, "bob kicked", || async { (!l.bob.joined_rooms().await.contains(&l.portal)).then_some(()) }).await;

    // Back in the Matrix room, bob's messages no longer reach River, and he is told.
    dave.invite(&l.portal, &l.bob.id).await;
    l.bob.join(&l.portal).await;
    l.bob.text(&l.portal, "still here?").await;
    l.bob.wait_notice(&l.portal, "banned in this River room").await;
    assert!(l.alice.items(&l.owner).await.iter().all(|i| i.content != Content::Text("still here?".into())));

    // A River member banned in River: their Matrix puppet is kicked.
    let carol = env.river_user("carol").await;
    carol.api.accept_invitation(&l.alice.invite(&l.owner).await, "carol").await.unwrap();
    let cp = env.puppet_of(&carol.vk(&l.owner));
    eventually(30, "carol's puppet joins", || async { l.bob.joined_members(&l.portal).await.contains(&cp).then_some(()) }).await;
    l.alice.api.ban_member(&l.owner, &MemberId::from(&carol.vk(&l.owner)).to_string()).await.unwrap();
    eventually(30, "carol's puppet kicked", || async { (!l.bob.joined_members(&l.portal).await.contains(&cp)).then_some(()) }).await;
}

/// A Matrix ban or kick in a portal bans the user's River account; leaving on your own does not.
#[tokio::test]
async fn matrix_ban_and_kick_ban_in_river() {
    let env = Env::new().await;
    let l = env.linked().await;
    let mut authors = Vec::new();
    for name in ["dave", "eve", "frank"] {
        let u = env.mx_user(name).await;
        l.bob.invite(&l.portal, &u.id).await;
        u.join(&l.portal).await;
        let text = format!("{name} was here");
        u.text(&l.portal, &text).await;
        authors.push((u, l.river_item("message", |i| i.content == Content::Text(text.clone())).await.author));
    }
    let [(dave, dave_vk), (eve, eve_vk), (frank, frank_vk)] = <[_; 3]>::try_from(authors).ok().unwrap();
    l.bob.ban(&l.portal, &dave.id).await;
    l.bob.wait_notice(&l.portal, &format!("{} was banned by", dave.id)).await;
    l.bob.kick(&l.portal, &eve.id).await;
    l.bob.wait_notice(&l.portal, &format!("{} was kicked by", eve.id)).await;
    frank.leave(&l.portal).await;
    let st = l.alice.state(&l.owner).await;
    assert!(maplesyrup::river::is_banned(&st, &dave_vk));
    assert!(maplesyrup::river::is_banned(&st, &eve_vk));
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(!maplesyrup::river::is_banned(&l.alice.state(&l.owner).await, &frank_vk), "leaving is not a kick");
}

/// `unlink --ban` bans the bridged Matrix users' River accounts.
#[tokio::test]
async fn unlink_with_ban() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.bob.text(&l.portal, "bye").await;
    let item = l.river_item("bob's message", |i| i.content == Content::Text("bye".into())).await;
    l.bob.text(&l.portal, "!ms unlink --ban").await;
    l.bob.wait_notice(&l.portal, "Banned 1 Matrix users' River accounts").await;
    assert!(maplesyrup::river::is_banned(&l.alice.state(&l.owner).await, &item.author));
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
