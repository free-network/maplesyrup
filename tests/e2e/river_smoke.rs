//! The bridge's River client against a real node and riverctl's own client.
use crate::harness::*;
use maplesyrup::river::{self, Author, Content, River};
use riverctl::api::ApiClient;

#[tokio::test]
async fn river_client_joins_posts_and_reads() {
    let dir = tempfile::tempdir().unwrap();
    let node = Freenet::start(dir.path()).await.unwrap();
    let alice_dir = dir.path().join("alice");
    std::fs::create_dir_all(&alice_dir).unwrap();
    let alice = ApiClient::new(&node.url, Default::default(), Some(alice_dir.to_str().unwrap())).await.unwrap();
    let (owner, _) = alice.create_room("smoke".into(), "alice".into(), false).await.unwrap();
    let inv = river::decode_invitation(&alice.create_invitation(&owner).await.unwrap()).unwrap();

    let bridge = River::connect(&node.url, &dir.path().join("bridge")).await.unwrap();
    let chain = bridge.join(&inv, "bridge").await.unwrap();
    let access = river::RoomAccess { member_key: inv.invitee_signing_key.clone(), invitation_secrets: river::Secrets::new() };
    let me = Author { key: inv.invitee_signing_key.clone(), chain, nickname: "bridge".into(), access: access.clone() };
    bridge.post(&owner, &me, river_core::room_state::message::RoomMessageBody::public("hi from bridge".into())).await.unwrap();

    alice.send_message(&owner, "hi from alice".into()).await.unwrap();
    let items = eventually(30, "alice's message at the bridge", || async {
        let st = bridge.state(&owner).await.ok()?;
        let items = river::room_items(&st, &owner, &river::Secrets::new());
        items.iter().any(|i| i.content == Content::Text("hi from alice".into())).then_some(items)
    })
    .await;
    assert!(items.iter().any(|i| i.content == Content::Text("hi from bridge".into()) && i.author == me.key.verifying_key()));

    // A puppet signed by the bridge member can post too.
    let puppet = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let mut chain = me.chain.clone();
    chain.push(river::member_signed_by(&owner, &me.key, puppet.verifying_key()));
    let pa = Author { key: puppet, chain, nickname: "bob [matrix]".into(), access };
    bridge.post(&owner, &pa, river_core::room_state::message::RoomMessageBody::public("from puppet".into())).await.unwrap();
    let st = bridge.state(&owner).await.unwrap();
    assert_eq!(river::nickname(&st, (&pa.key.verifying_key()).into(), &river::Secrets::new()).as_deref(), Some("bob [matrix]"));

    // Owner-created room via the bridge.
    let key = bridge.create_room("bridged", "maplesyrup", false).await.unwrap();
    let st = bridge.state(&key.verifying_key()).await.unwrap();
    assert_eq!(river::room_name(&st, &river::Secrets::new()), "bridged");
}
