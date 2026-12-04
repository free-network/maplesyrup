use crate::env::Env;
use crate::harness::*;
use maplesyrup::river::Content;
use serde_json::json;

/// Scenarios 1, 2, 3, 6: link from the bot DM, text both ways, nicknames, no echoes.
#[tokio::test]
async fn link_and_text_both_ways() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_room("cafe", "alice").await;
    let bob = env.mx_user("bob").await;
    let dm = env.bot_dm(&bob).await;
    let portal = env.link(&bob, &dm, &alice.invite(&owner).await).await;

    // The invitation is redacted from the bot DM.
    let link_msg = bob.messages(&dm).await.into_iter().find(|e| e["sender"] == bob.id && e["type"] == "m.room.message" && e["content"].get("body").is_none());
    assert!(link_msg.is_some(), "link message should be redacted");

    // Bridge member is a River member.
    let st = alice.state(&owner).await;
    assert!(st.member_info.member_info.iter().any(|i| i.member_info.preferred_nickname.to_string_lossy() == maplesyrup::bridge::BRIDGE_NICK));

    // River -> Matrix
    alice.send(&owner, "hello **matrix**").await;
    let puppet = env.puppet_of(&alice.vk(&owner));
    let ev = eventually(30, "alice's message in Matrix", || async {
        bob.messages(&portal).await.into_iter().find(|e| e["sender"] == puppet && e["type"] == "m.room.message")
    })
    .await;
    assert_eq!(ev["content"]["body"], "hello **matrix**");
    assert_eq!(ev["content"]["formatted_body"], "<p>hello <strong>matrix</strong></p>");
    assert_eq!(bob.displayname(&puppet).await.as_deref(), Some("alice (River)"));

    // Matrix -> River
    bob.text(&portal, "hi from matrix").await;
    let item = eventually(30, "bob's message in River", || async {
        alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("hi from matrix".into()))
    })
    .await;
    let st = alice.state(&owner).await;
    assert_eq!(maplesyrup::river::nickname(&st, (&item.author).into()).as_deref(), Some("bob [matrix]"));

    // Nickname change in River propagates.
    alice.api.set_nickname(&owner, "alice2".into()).await.unwrap();
    eventually(30, "puppet rename", || async { (bob.displayname(&puppet).await.as_deref() == Some("alice2 (River)")).then_some(()) }).await;

    // No echoes after things settle: each message exists once on each side.
    alice.send(&owner, "sync marker").await;
    eventually(30, "marker", || async { bob.bodies(&portal, |s| s == puppet).await.contains(&"sync marker".to_string()).then_some(()) }).await;
    let mx = bob.bodies(&portal, |_| true).await;
    assert_eq!(mx.iter().filter(|b| *b == "hi from matrix").count(), 1, "{mx:?}");
    assert_eq!(mx.iter().filter(|b| *b == "hello **matrix**").count(), 1, "{mx:?}");
    let rv = alice.items(&owner).await;
    assert_eq!(rv.iter().filter(|i| i.content == Content::Text("hi from matrix".into())).count(), 1);
    assert_eq!(rv.iter().filter(|i| i.content == Content::Text("hello **matrix**".into())).count(), 1);
    let _ = json!({});
}
