//! Bridge commands from River: the room owner and deputies drive the bridge from inside River.
use crate::env::{Env, RiverUser};
use crate::harness::*;
use ed25519_dalek::VerifyingKey;
use maplesyrup::river::{self, Content};
use river_core::room_state::member::MemberId;

/// The bridge member's key in a River room.
async fn bridge_vk(user: &RiverUser, owner: &VerifyingKey) -> VerifyingKey {
    let st = user.state(owner).await;
    let id = st.member_info.member_info.iter().find(|i| i.member_info.preferred_nickname.to_string_lossy() == maplesyrup::bridge::BRIDGE_NICK).unwrap().member_info.member_id;
    river::member_vk(&st, owner, id).unwrap()
}

/// The bridge's answer in River containing `needle`.
async fn answer(user: &RiverUser, owner: &VerifyingKey, needle: &str) -> String {
    let bridge = bridge_vk(user, owner).await;
    eventually(30, needle, || async {
        user.items(owner).await.into_iter().find_map(|i| match i.content {
            Content::Text(t) if i.author == bridge && t.contains(needle) => Some(t),
            _ => None,
        })
    })
    .await
}

/// A matrix.to alias link in a bridge answer, as the alias.
fn alias_in(text: &str) -> String {
    let link = text.split_whitespace().find(|w| w.starts_with("https://matrix.to/#/#")).unwrap_or_else(|| panic!("no alias link in {text:?}"));
    link.trim_start_matches("https://matrix.to/#/").trim_end_matches('.').to_string()
}

#[tokio::test]
async fn owner_and_deputies_command_the_bridge() {
    let env = Env::new().await;
    let l = env.linked().await;
    let carol = env.river_user("carol").await;
    carol.api.accept_invitation(&l.alice.invite(&l.owner).await, "carol").await.unwrap();
    carol.send(&l.owner, "hi, carol here").await;

    // Members who are not admins are refused, and commands are not bridged to Matrix.
    carol.send(&l.owner, "!ms status").await;
    answer(&l.alice, &l.owner, "Only the room owner and their deputies").await;
    l.alice.send(&l.owner, "!ms status").await;
    answer(&l.alice, &l.owner, "Bridged to Matrix: https://matrix.to/#/").await;
    assert!(!l.bob.bodies(&l.portal, |_| true).await.iter().any(|b| b.starts_with("!ms")), "commands reached Matrix");

    // A deputy is a River admin too.
    l.alice.api.deputize(&l.owner, &MemberId::from(&carol.vk(&l.owner)).to_string()).await.unwrap();
    eventually(30, "carol is a deputy", || async { river::is_admin(&l.alice.state(&l.owner).await, &l.owner, &carol.vk(&l.owner)).then_some(()) }).await;
    let dave = env.mx_user("dave").await;
    carol.send(&l.owner, &format!("!ms invite {}", dave.id)).await;
    answer(&l.alice, &l.owner, &format!("Invited {}", dave.id)).await;
    eventually(30, "dave invited", || async { dave.invites().await.contains(&l.portal).then_some(()) }).await;

    // The owner unlinks from River, then bridges the room again into a new public room.
    l.alice.send(&l.owner, "!ms unlink").await;
    answer(&l.alice, &l.owner, "Unlinked").await;
    eventually(30, "puppet left", || async { (!l.bob.joined_members(&l.portal).await.contains(&l.puppet)).then_some(()) }).await;
    l.alice.send(&l.owner, "!ms bridge").await;
    let alias = alias_in(&answer(&l.alice, &l.owner, "Bridged to Matrix: https://matrix.to/#/#").await);
    assert_eq!(alias, format!("#river_cafe:{SERVER}"));
    let room = dave.join(&alias).await;
    l.alice.send(&l.owner, "into the public room").await;
    eventually(30, "message in the public room", || async { dave.bodies(&room, |s| s == l.puppet).await.contains(&"into the public room".to_string()).then_some(()) }).await;

    // Bridged rooms are not bridged twice.
    l.alice.send(&l.owner, "!ms bridge").await;
    answer(&l.alice, &l.owner, "Error: this room is already bridged").await;
}

#[tokio::test]
async fn invitation_by_dm_bridges_a_room() {
    let env = Env::new().await;
    let l = env.linked().await;
    let garden = l.alice.create_room("garden", "alice").await;
    let bridge = bridge_vk(&l.alice, &l.owner).await;

    // An invitation from the owner, sent to the bridge member by DM, bridges the room.
    l.alice.dm_invite(&l.owner, &bridge, &garden, "bridge this please").await;
    let reply = eventually(30, "the bridge's DM answer", || async { l.alice.dms(&l.owner).await.into_iter().find(|(from, t)| *from == bridge && t.contains("matrix.to")).map(|(_, t)| t) }).await;
    let alias = alias_in(&reply);
    assert_eq!(alias, format!("#river_garden:{SERVER}"));
    let room = l.bob.join(&alias).await;
    l.alice.send(&garden, "in the garden").await;
    let puppet = env.puppet_of(&l.alice.vk(&garden));
    eventually(30, "garden message in Matrix", || async { l.bob.bodies(&room, |s| s == puppet).await.contains(&"in the garden".to_string()).then_some(()) }).await;

    // The same room again is refused.
    l.alice.dm_invite(&l.owner, &bridge, &garden, "again").await;
    eventually(30, "already bridged answer", || async { l.alice.dms(&l.owner).await.into_iter().any(|(from, t)| from == bridge && t.contains("already bridged")).then_some(()) }).await;

    // An invitation that a plain member issued does not bridge anything.
    let shed = l.alice.create_room("shed", "alice").await;
    let carol = env.river_user("carol").await;
    carol.api.accept_invitation(&l.alice.invite(&shed).await, "carol").await.unwrap();
    carol.send(&shed, "carol in the shed").await;
    l.bob.text(&l.dm, &format!("link {}", carol.invite(&shed).await)).await;
    l.bob.wait_notice(&l.dm, "not issued by the River room's owner").await;
}
