use crate::env::Env;
use crate::harness::*;
use maplesyrup::river::{self, Content};
use serde_json::json;

/// Scenario 10: a River DM to a Matrix user's sockpuppet opens a Matrix DM; the reply goes back as a River DM.
#[tokio::test]
async fn river_dm_to_matrix_and_back() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.bob.text(&l.portal, "I exist").await; // creates bob's sockpuppet
    let item = l.river_item("bob's message", |i| i.content == Content::Text("I exist".into())).await;
    l.alice.dm(&l.owner, &item.author, "psst bob").await;
    let dm_room = l.bob.accept_invite(30).await;
    let ev = eventually(30, "DM in Matrix", || async { l.bob.messages(&dm_room).await.into_iter().find(|e| e["content"]["body"] == "psst bob") }).await;
    assert_eq!(ev["sender"], l.puppet);
    let create = l.bob.messages(&dm_room).await.into_iter().find(|e| e["type"] == "m.room.member" && e["state_key"] == l.bob.id).unwrap();
    assert_eq!(create["content"]["is_direct"], true);
    l.bob.text(&dm_room, "hi alice, privately").await;
    let got = eventually(30, "reply in River", || async { l.alice.dms(&l.owner).await.into_iter().find(|(_, t)| t == "hi alice, privately") }).await;
    assert_eq!(got.0, item.author);
    // A second River DM reuses the same Matrix room.
    l.alice.dm(&l.owner, &item.author, "again").await;
    eventually(30, "second DM", || async { l.bob.bodies(&dm_room, |_| true).await.contains(&"again".to_string()).then_some(()) }).await;
    assert!(l.bob.invites().await.is_empty());

    // Bob deletes alice's DM in Matrix: his sockpuppet, the recipient, purges it in River.
    let psst = l.bob.messages(&dm_room).await.into_iter().find(|e| e["content"]["body"] == "psst bob").unwrap();
    let sent = l.alice.sent_dm_count(&l.owner).await;
    l.bob.redact(&dm_room, psst["event_id"].as_str().unwrap()).await;
    eventually(30, "DM purged in River", || async { (l.alice.sent_dm_count(&l.owner).await == sent - 1).then_some(()) }).await;
    // His own DMs cannot be unsent: River keeps them, and he is told.
    let mine = l.bob.messages(&dm_room).await.into_iter().find(|e| e["content"]["body"] == "hi alice, privately").unwrap();
    l.bob.redact(&dm_room, mine["event_id"].as_str().unwrap()).await;
    l.bob.wait_notice(&dm_room, "cannot be unsent").await;
    assert!(l.alice.dms(&l.owner).await.iter().any(|(_, t)| t == "hi alice, privately"));

    // An invitation to another River room arrives as a card bob can forward to the bot.
    let other = l.alice.create_room("elsewhere", "alice").await;
    l.alice.dm_invite(&l.owner, &item.author, &other, "come over").await;
    let card = l.bob.wait_notice(&dm_room, "come over").await;
    let link = card.lines().last().unwrap().to_string();
    assert!(link.starts_with("link "), "{card}");
    l.bob.text(&l.dm, &link).await;
    l.bob.wait_notice(&l.dm, &format!("Linked River room {}", river::vk_str(&other))).await;
}

/// Scenario 11: a Matrix user opens a DM with a River member's puppet; strangers are refused.
#[tokio::test]
async fn matrix_dm_to_river() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.alice.send(&l.owner, "hello").await; // makes alice's puppet exist
    l.mx_event("alice's puppet", |e| e["content"]["body"] == "hello").await;
    let room = l.bob.create_room(json!({"is_direct": true, "invite": [l.puppet], "preset": "trusted_private_chat"})).await;
    eventually(30, "puppet joins DM", || async { l.bob.joined_members(&room).await.contains(&l.puppet).then_some(()) }).await;
    l.bob.text(&room, "secret for alice").await;
    eventually(30, "River DM", || async { l.alice.dms(&l.owner).await.into_iter().find(|(_, t)| t == "secret for alice") }).await;
    // Alice answers; it lands in the same room.
    let bob_vk = l.alice.dms(&l.owner).await.into_iter().find(|(_, t)| t == "secret for alice").unwrap().0;
    l.alice.dm(&l.owner, &bob_vk, "got it").await;
    eventually(30, "answer in same room", || async { l.bob.bodies(&room, |s| s == l.puppet).await.contains(&"got it".to_string()).then_some(()) }).await;

    // Dave is not in the portal: the puppet rejects his invite, saying why.
    let dave = env.mx_user("dave").await;
    let droom = dave.create_room(json!({"is_direct": true, "invite": [l.puppet]})).await;
    let left = eventually(30, "invite rejected", || async {
        dave.messages(&droom).await.into_iter().find(|e| e["type"] == "m.room.member" && e["state_key"] == l.puppet && e["content"]["membership"] == "leave")
    })
    .await;
    assert!(left["content"]["reason"].as_str().unwrap_or_default().contains("bridged"), "{left}");

    // Leaving the DM drops it: the next River DM opens a fresh Matrix room.
    l.bob.leave(&room).await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    l.alice.dm(&l.owner, &bob_vk, "still there?").await;
    let fresh = l.bob.accept_invite(30).await;
    assert_ne!(fresh, room);
    eventually(30, "DM in fresh room", || async { l.bob.bodies(&fresh, |_| true).await.contains(&"still there?".to_string()).then_some(()) }).await;
    let _ = river::vk_str(&bob_vk);
}
