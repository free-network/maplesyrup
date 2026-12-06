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
    assert_eq!(ev["content"]["formatted_body"], "hello <strong>matrix</strong>");
    assert_eq!(bob.displayname(&puppet).await.as_deref(), Some("alice (River)"));

    // Matrix -> River
    bob.text(&portal, "hi from matrix").await;
    let item = eventually(30, "bob's message in River", || async {
        alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("hi from matrix".into()))
    })
    .await;
    let st = alice.state(&owner).await;
    assert_eq!(maplesyrup::river::nickname(&st, (&item.author).into(), &Default::default()).as_deref(), Some("bob [matrix]"));

    // A Matrix rename propagates to River.
    bob.req(reqwest::Method::PUT, &format!("/profile/{}/displayname", urlencoding::encode(&bob.id)), Some(json!({"displayname": "Robert"}))).await;
    eventually(30, "River nickname follows the Matrix rename", || async {
        (alice.nickname(&owner, &item.author).await.as_deref() == Some("Robert [matrix]")).then_some(())
    })
    .await;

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

/// Scenario 4: edit, delete, react, unreact and reply in both directions.
#[tokio::test]
async fn actions_both_ways() {
    let env = Env::new().await;
    let l = env.linked().await;
    let api = &l.alice.api;

    // River -> Matrix
    let rid = api.send_message(&l.owner, "river original".into()).await.unwrap();
    let mev = l.mx_event("river original", |e| e["content"]["body"] == "river original").await;
    let mev_id = mev["event_id"].as_str().unwrap().to_string();
    api.edit_message(&l.owner, rid.clone(), "river edited".into()).await.unwrap();
    l.mx_event("edit", |e| e["content"]["m.relates_to"]["rel_type"] == "m.replace" && e["content"]["m.new_content"]["body"] == "river edited").await;
    api.add_reaction(&l.owner, rid.clone(), "👍".into()).await.unwrap();
    let react = eventually(30, "reaction", || async {
        l.bob.messages(&l.portal).await.into_iter().find(|e| e["type"] == "m.reaction" && e["content"]["m.relates_to"]["event_id"] == mev_id.as_str())
    })
    .await;
    api.remove_reaction(&l.owner, rid.clone(), "👍".into()).await.unwrap();
    let react_id = react["event_id"].as_str().unwrap().to_string();
    eventually(30, "reaction redacted", || async {
        l.bob.messages(&l.portal).await.into_iter().find(|e| e["event_id"] == react_id.as_str() && e["content"].as_object().is_some_and(|o| o.is_empty()))
    })
    .await;
    api.send_reply(&l.owner, rid.clone(), "river reply".into()).await.unwrap();
    l.mx_event("reply", |e| e["content"]["body"] == "river reply" && e["content"]["m.relates_to"]["m.in_reply_to"]["event_id"] == mev_id.as_str()).await;
    api.delete_message(&l.owner, rid).await.unwrap();
    eventually(30, "message redacted", || async {
        l.bob.messages(&l.portal).await.into_iter().find(|e| e["event_id"] == mev_id.as_str() && e["content"].get("body").is_none())
    })
    .await;

    // Matrix -> River
    let ev = l.bob.text(&l.portal, "matrix original").await;
    let item = l.river_item("matrix original", |i| i.content == Content::Text("matrix original".into())).await;
    l.bob
        .send(&l.portal, "m.room.message", json!({"msgtype": "m.text", "body": "* matrix edited", "m.new_content": {"msgtype": "m.text", "body": "matrix edited"}, "m.relates_to": {"rel_type": "m.replace", "event_id": ev}}))
        .await;
    l.river_item("edit", |i| i.content == Content::Edit { target: item.id.clone(), text: "matrix edited".into() }).await;
    let r = l.bob.send(&l.portal, "m.reaction", json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": ev, "key": "🎉"}})).await;
    l.river_item("react", |i| i.content == Content::React { target: item.id.clone(), emoji: "🎉".into() }).await;
    l.bob.redact(&l.portal, &r).await;
    l.river_item("unreact", |i| i.content == Content::Unreact { target: item.id.clone(), emoji: "🎉".into() }).await;
    l.bob.send(&l.portal, "m.room.message", json!({"msgtype": "m.text", "body": "matrix reply", "m.relates_to": {"m.in_reply_to": {"event_id": ev}}})).await;
    l.river_item("reply", |i| i.content == Content::Reply { text: "matrix reply".into(), target: item.id.clone() }).await;
    l.bob.redact(&l.portal, &ev).await;
    l.river_item("delete", |i| i.content == Content::Delete { target: item.id.clone() }).await;
}

/// A Matrix file reaches River as a signed link served by the bridge; unsigned links are refused.
#[tokio::test]
async fn files_are_linked() {
    let env = Env::new().await;
    let l = env.linked().await;
    let mxc = l.bob.upload("notes.html", "text/html", b"<script>alert(1)</script>".to_vec()).await;
    l.bob.req(reqwest::Method::PUT, &format!("/rooms/{}/send/m.room.message/f1", urlencoding::encode(&l.portal)), Some(json!({"msgtype": "m.file", "body": "notes.html", "url": mxc}))).await;
    let item = l.river_item("file message", |i| matches!(&i.content, Content::Text(t) if t.starts_with("[file] notes.html "))).await;
    let Content::Text(text) = item.content else { unreachable!() };
    let url = text.rsplit(' ').next().unwrap().to_string();
    let resp = reqwest::get(&url).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    assert!(resp.headers()["content-security-policy"].to_str().unwrap().contains("sandbox"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"<script>alert(1)</script>");
    // Change the media id: the signature no longer matches.
    let (head, sig) = url.rsplit_once('/').unwrap();
    let (base, _id) = head.rsplit_once('/').unwrap();
    assert_eq!(reqwest::get(format!("{base}/someoneelses/{sig}")).await.unwrap().status(), 403);
}

/// Scenario 5: a long Matrix message arrives in River as several parts.
#[tokio::test]
async fn long_message_is_split() {
    let env = Env::new().await;
    let l = env.linked().await;
    let text = (0..900).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ");
    assert!(text.len() > 3000);
    l.bob.text(&l.portal, &text).await;
    let parts = eventually(30, "all parts", || async {
        let texts: Vec<String> = l.alice.items(&l.owner).await.into_iter().filter_map(|i| match i.content {
            Content::Text(t) if t.starts_with('w') => Some(t),
            _ => None,
        }).collect();
        (texts.join(" ").split_whitespace().count() == 900).then_some(texts)
    })
    .await;
    assert!(parts.len() >= 3, "{} parts", parts.len());
    assert_eq!(parts.join(" "), text);
}

/// Scenario 7: messages sent while the bridge is down arrive after restart, in order, with River timestamps.
#[tokio::test]
async fn restart_catches_up() {
    let mut env = Env::new().await;
    let l = env.linked().await;
    env.stop_bridge().await;
    for i in 0..5 {
        l.alice.send(&l.owner, &format!("offline {i}")).await;
    }
    let river_times: Vec<u64> = l.alice.items(&l.owner).await.iter().filter(|i| matches!(&i.content, Content::Text(t) if t.starts_with("offline"))).map(|i| i.time.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64).collect();
    env.start_bridge().await;
    let evs = eventually(30, "catch-up", || async {
        let evs: Vec<serde_json::Value> = l.bob.messages(&l.portal).await.into_iter().filter(|e| e["content"]["body"].as_str().is_some_and(|b| b.starts_with("offline"))).collect();
        (evs.len() >= 5).then_some(evs)
    })
    .await;
    let bodies: Vec<&str> = evs.iter().map(|e| e["content"]["body"].as_str().unwrap()).collect();
    assert_eq!(bodies, (0..5).map(|i| format!("offline {i}")).collect::<Vec<_>>());
    let ts: Vec<u64> = evs.iter().map(|e| e["origin_server_ts"].as_u64().unwrap()).collect();
    assert_eq!(ts, river_times);
    // Five messages fit River's window: no gap is reported.
    assert!(l.bob.messages(&l.portal).await.iter().all(|e| !e["content"]["body"].as_str().unwrap_or_default().contains("may be missing")));
}

/// More River messages than River keeps arrive while the bridge is down: the portal is told.
#[tokio::test]
async fn gap_is_reported() {
    let mut env = Env::new().await;
    let l = env.linked().await;
    l.alice.send(&l.owner, "before the gap").await;
    l.mx_event("first message", |e| e["content"]["body"] == "before the gap").await;
    env.stop_bridge().await;
    let window = l.alice.state(&l.owner).await.configuration.configuration.max_recent_messages;
    for i in 0..=window {
        l.alice.send(&l.owner, &format!("flood {i}")).await;
    }
    env.start_bridge().await;
    l.bob.wait_notice(&l.portal, "may be missing").await;
    l.mx_event("newest flood message", |e| e["content"]["body"] == format!("flood {window}")).await;
}

/// Scenario 8: create a River room from Matrix; a River user joins with the returned invitation.
#[tokio::test]
async fn create_from_matrix() {
    let env = Env::new().await;
    let bob = env.mx_user("bob").await;
    let dm = env.bot_dm(&bob).await;
    bob.text(&dm, "create Matrix Lounge").await;
    let notice = bob.wait_notice(&dm, "River invitation").await;
    let inv = notice.lines().last().unwrap().trim().to_string();
    let portal = bob.accept_invite(30).await;
    let carol = env.river_user("carol").await;
    let (owner, _) = carol.api.accept_invitation(&inv, "carol").await.unwrap();
    assert_eq!(maplesyrup::river::room_name(&carol.state(&owner).await, &Default::default()), "Matrix Lounge");
    carol.send(&owner, "carol here").await;
    let puppet = env.puppet_of(&carol.vk(&owner));
    eventually(30, "carol in Matrix", || async { bob.bodies(&portal, |s| s == puppet).await.contains(&"carol here".to_string()).then_some(()) }).await;
    bob.text(&portal, "welcome carol").await;
    eventually(30, "bob in River", || async { carol.items(&owner).await.into_iter().find(|i| i.content == Content::Text("welcome carol".into())) }).await;
}

/// Scenario 9: link an existing Matrix room with --here, then unlink.
#[tokio::test]
async fn link_here_and_unlink() {
    let env = Env::new().await;
    let alice = env.river_user("alice").await;
    let owner = alice.create_room("here", "alice").await;
    let bob = env.mx_user("bob").await;
    let dave = env.mx_user("dave").await;
    let room = bob.create_room(json!({"invite": [env.bot, dave.id], "power_level_content_override": {"users": {bob.id.clone(): 100, env.bot.clone(): 50}}})).await;
    dave.join(&room).await;
    eventually(30, "bot joins", || async { bob.joined_members(&room).await.contains(&env.bot).then_some(()) }).await;
    let dm = env.bot_dm(&bob).await;
    // A group room: plain chatter is not a command.
    bob.text(&room, "just chatting").await;
    bob.text(&room, &format!("!ms link --here {}", alice.invite(&owner).await)).await;
    bob.wait_notice(&room, "Linked River room").await;
    alice.send(&owner, "into the old room").await;
    let puppet = env.puppet_of(&alice.vk(&owner));
    eventually(30, "message in linked room", || async { bob.bodies(&room, |s| s == puppet).await.contains(&"into the old room".to_string()).then_some(()) }).await;
    assert!(alice.items(&owner).await.iter().all(|i| i.content != Content::Text("just chatting".into())));
    bob.text(&room, "bob before unlink").await;
    let bob_vk = eventually(30, "bob in River", || async { alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("bob before unlink".into())) }).await.author;

    // A room that is bridged cannot be linked again.
    bob.text(&room, &format!("!ms link --here {}", alice.invite(&owner).await)).await;
    bob.wait_notice(&room, "already bridged").await;

    // In a group, commands that change the bridging need a room admin; the others do not.
    dave.text(&room, "!ms unlink").await;
    bob.wait_notice(&room, "Only admins of this room").await;
    dave.text(&room, "!ms invite").await;
    eventually(30, "invite refused", || async { (bob.bodies(&room, |s| s == env.bot).await.iter().filter(|b| b.starts_with("Only admins of this room")).count() == 2).then_some(()) }).await;
    dave.text(&room, "!ms status").await;
    bob.wait_notice(&room, "Portals:").await;
    bob.text(&room, "!ms unlink").await;
    bob.wait_notice(&room, "Unlinked").await;
    eventually(30, "puppet left", || async { (!bob.joined_members(&room).await.contains(&puppet)).then_some(()) }).await;
    alice.send(&owner, "after unlink").await;
    bob.text(&room, "after unlink from matrix").await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(!bob.bodies(&room, |_| true).await.contains(&"after unlink".to_string()));
    assert!(alice.items(&owner).await.iter().all(|i| i.content != Content::Text("after unlink from matrix".into())));

    // Linking again reuses the bridge member and bob's River identity.
    let members_before = alice.state(&owner).await.members.members.len();
    let portal = env.link(&bob, &dm, &alice.invite(&owner).await).await;
    bob.wait_notice(&dm, "again").await;
    bob.text(&portal, "bob after relink").await;
    let item = eventually(30, "bob after relink", || async { alice.items(&owner).await.into_iter().find(|i| i.content == Content::Text("bob after relink".into())) }).await;
    assert_eq!(item.author, bob_vk);
    assert!(alice.state(&owner).await.members.members.len() <= members_before, "relink added River members");
    // Messages from while it was unlinked are not backfilled; new ones flow.
    alice.send(&owner, "after relink").await;
    eventually(30, "River after relink", || async { bob.bodies(&portal, |s| s == puppet).await.contains(&"after relink".to_string()).then_some(()) }).await;
    assert!(!bob.bodies(&portal, |_| true).await.contains(&"after unlink".to_string()));
}

/// Bot commands inside a portal and in the bot DM: invite, nick, list, status.
#[tokio::test]
async fn portal_commands() {
    let env = Env::new().await;
    let l = env.linked().await;
    l.bob.text(&l.portal, "!ms invite").await;
    let notice = l.bob.wait_notice(&l.portal, "River invitation").await;
    let carol = env.river_user("carol").await;
    carol.api.accept_invitation(notice.lines().last().unwrap().trim(), "carol").await.unwrap();
    let cp = env.puppet_of(&carol.vk(&l.owner));
    // A new River member shows up in Matrix before saying anything.
    eventually(30, "carol's puppet joins", || async { l.bob.joined_members(&l.portal).await.contains(&cp).then_some(()) }).await;
    carol.send(&l.owner, "carol joined via bridge invite").await;
    eventually(30, "carol bridged", || async { l.bob.bodies(&l.portal, |s| s == cp).await.contains(&"carol joined via bridge invite".to_string()).then_some(()) }).await;

    // River prunes members that never posted, so a nickname set before the first message is
    // carried by that message instead.
    l.bob.text(&l.portal, "!ms nick Bobby Tables").await;
    l.bob.wait_notice(&l.portal, "now \"Bobby Tables\"").await;
    l.bob.text(&l.portal, "named").await;
    let item = l.river_item("named", |i| i.content == Content::Text("named".into())).await;
    assert_eq!(l.alice.nickname(&l.owner, &item.author).await.as_deref(), Some("Bobby Tables"));
    l.bob.text(&l.portal, "!ms nick Robert").await;
    l.bob.wait_notice(&l.portal, "now \"Robert\"").await;
    assert_eq!(l.alice.nickname(&l.owner, &item.author).await.as_deref(), Some("Robert"));
    // A chosen nickname survives a Matrix rename.
    l.bob.req(reqwest::Method::PUT, &format!("/profile/{}/displayname", urlencoding::encode(&l.bob.id)), Some(json!({"displayname": "Bob Renamed"}))).await;
    l.bob.text(&l.portal, "after rename").await;
    l.river_item("after rename", |i| i.content == Content::Text("after rename".into())).await;
    assert_eq!(l.alice.nickname(&l.owner, &item.author).await.as_deref(), Some("Robert"));

    l.bob.text(&l.dm, "list").await;
    l.bob.wait_notice(&l.dm, &l.portal).await;
    l.bob.text(&l.dm, "status").await;
    l.bob.wait_notice(&l.dm, "Portals: 1 (1 subscribed)").await;
    let status = l.bob.wait_notice(&l.dm, "last River message").await;
    assert!(status.contains("cafe") && status.contains(&l.portal), "{status}");
    l.bob.text(&l.dm, "bogus").await;
    l.bob.wait_notice(&l.dm, "unrecognized subcommand").await;
}

/// Mentions translate: River mention tokens become Matrix pills (which notify), pills become tokens.
#[tokio::test]
async fn mentions_both_ways() {
    use river_core::mention::encode_mention;
    use river_core::room_state::member::MemberId;
    let env = Env::new().await;
    let l = env.linked().await;
    l.bob.text(&l.portal, "hello").await;
    let bob_in_river = l.river_item("bob's message", |i| i.content == Content::Text("hello".into())).await.author;

    // River -> Matrix: a pill to bob himself, and m.mentions so his client notifies him.
    l.alice.send(&l.owner, &format!("hey {}", encode_mention(MemberId::from(&bob_in_river), "bob"))).await;
    let ev = l.mx_event("alice's mention", |e| e["content"]["body"].as_str().is_some_and(|b| b.starts_with("hey"))).await;
    assert_eq!(ev["content"]["body"], "hey bob");
    assert_eq!(ev["content"]["m.mentions"]["user_ids"], json!([l.bob.id]));
    assert_eq!(ev["content"]["formatted_body"], format!(r#"hey <a href="https://matrix.to/#/{}">bob</a>"#, l.bob.id));

    // Matrix -> River: a pill of alice's puppet becomes a mention of alice.
    let html = format!(r#"<a href="https://matrix.to/#/{}">alice (River)</a>: hi"#, l.puppet);
    l.bob.send(&l.portal, "m.room.message", json!({"msgtype": "m.text", "body": "alice (River): hi", "format": "org.matrix.custom.html", "formatted_body": html, "m.mentions": {"user_ids": [l.puppet]}})).await;
    let want = format!("{}: hi", encode_mention(MemberId::from(&l.alice.vk(&l.owner)), "alice"));
    l.river_item("bob's mention", |i| i.content == Content::Text(want.clone())).await;
}
