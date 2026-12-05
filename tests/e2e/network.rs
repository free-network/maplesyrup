//! Over a real multi-peer Freenet network (`--features e2e-network`): the bridge and the River
//! users sit on different peers, so every update crosses the network instead of one local node.
//!
//! ponytail: starts the nodes itself, the way `freenet-test-network` does. That crate cannot be
//! linked here: it pins freenet-stdlib 0.1, whose `#[no_mangle]` symbols clash with our 0.12.
use crate::env::Env;
use crate::harness::*;
use anyhow::{bail, Result};
use freenet_stdlib::client_api::{ClientRequest, HostResponse, NodeQuery, QueryResponse, WebApi};
use maplesyrup::river::Content;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

struct Node {
    _proc: Proc,
    ws_port: u16,
    url: String,
}

/// One gateway plus `peers` peers, each on its own 127.0.0.x address (Linux routes all of 127/8
/// to loopback; freenet treats one address as one peer).
struct Network {
    _gateway: Node,
    peers: Vec<Node>,
}

fn keypair(dir: &Path) -> std::path::PathBuf {
    let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = x25519_dalek::PublicKey::from(&secret);
    std::fs::write(dir.join("keypair.pem"), data_encoding::HEXLOWER.encode(secret.as_bytes())).unwrap();
    std::fs::write(dir.join("public_key.pem"), data_encoding::HEXLOWER.encode(public.as_bytes())).unwrap();
    dir.join("public_key.pem")
}

fn free_udp_port(addr: &str) -> u16 {
    std::net::UdpSocket::bind((addr, 0)).unwrap().local_addr().unwrap().port()
}

fn spawn(root: &Path, name: &'static str, n: u8, gateway: Option<(&str, u16, &Path)>) -> (Node, String, u16) {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let addr = format!("127.0.{n}.1");
    let (ws_port, net_port) = (free_port(), free_udp_port(&addr));
    keypair(&dir);
    let mut cmd = Command::new(binary("FREENET_BIN", &["freenet"]));
    cmd.arg("network");
    for (flag, val) in [
        ("--data-dir", dir.display().to_string()),
        ("--config-dir", dir.display().to_string()),
        ("--ws-api-port", ws_port.to_string()),
        ("--network-address", addr.clone()),
        ("--network-port", net_port.to_string()),
        ("--public-network-address", addr.clone()),
        ("--public-network-port", net_port.to_string()),
        ("--transport-keypair", dir.join("keypair.pem").display().to_string()),
        // Without it the node logs to the user's freenet state dir, next to their real node's logs.
        ("--log-dir", dir.join("logs").display().to_string()),
    ] {
        cmd.arg(flag).arg(val);
    }
    cmd.arg("--skip-load-from-network").env("FREENET_TELEMETRY_ENABLED", "false");
    match gateway {
        None => {
            cmd.arg("--is-gateway");
        }
        Some((gw_addr, gw_port, gw_pub)) => {
            let toml = format!("[[gateways]]\naddress = {{ hostname = \"{gw_addr}:{gw_port}\" }}\npublic_key = \"{}\"\n", gw_pub.display());
            std::fs::write(dir.join("gateways.toml"), toml).unwrap();
        }
    }
    let proc = Proc::spawn(name, cmd, dir.join("node.log")).unwrap();
    let url = format!("ws://127.0.0.1:{ws_port}/v1/contract/command?encodingProtocol=native");
    (Node { _proc: proc, ws_port, url }, addr, net_port)
}

async fn connected_peers(url: &str) -> Result<usize> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let mut api = WebApi::start(ws);
    api.send(ClientRequest::NodeQueries(NodeQuery::ConnectedPeers)).await?;
    match api.recv().await? {
        HostResponse::QueryResponse(QueryResponse::ConnectedPeers { peers }) => Ok(peers.len()),
        other => bail!("unexpected answer to ConnectedPeers: {other:?}"),
    }
}

impl Network {
    async fn start(root: &Path, peers: u8) -> Self {
        let (mut gateway, gw_addr, gw_port) = spawn(root, "gateway", 1, None);
        wait_tcp(&mut gateway._proc, gateway.ws_port).await.unwrap();
        let gw_pub = root.join("gateway").join("public_key.pem");
        let names = ["peer0", "peer1", "peer2", "peer3"];
        let mut nodes = Vec::new();
        for i in 0..peers {
            let (mut node, _, _) = spawn(root, names[i as usize], i + 2, Some((&gw_addr, gw_port, &gw_pub)));
            wait_tcp(&mut node._proc, node.ws_port).await.unwrap();
            nodes.push(node);
        }
        // Every peer must reach another node before the test means anything.
        let deadline = Instant::now() + Duration::from_secs(120);
        for node in &nodes {
            loop {
                if connected_peers(&node.url).await.unwrap_or(0) > 0 {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("peer on port {} never connected:\n{}", node.ws_port, node._proc.log_tail());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        Self { _gateway: gateway, peers: nodes }
    }
}

/// riverctl calls wait for the node without a deadline; over a network that can mean forever.
async fn within<T>(secs: u64, what: &str, f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(secs), f).await.unwrap_or_else(|_| panic!("{what} took over {secs}s"))
}

/// Scenario 2 across peers: link from one peer to a room hosted on another, then text both ways.
#[tokio::test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs 127.0.x.1 loopback addresses")]
async fn bridge_across_peers() {
    let root = tempfile::tempdir().unwrap();
    let net = Network::start(root.path(), 2).await;
    let env = Env::on_node(&net.peers[0].url).await;
    let alice = env.river_user_at("alice", &net.peers[1].url).await;
    let owner = within(120, "alice creating the room", alice.create_room("across", "alice")).await;
    within(120, "alice subscribing", alice.follow(&owner)).await;
    let bob = env.mx_user("bob").await;
    let dm = env.bot_dm(&bob).await;
    let inv = within(120, "alice making an invitation", alice.invite(&owner)).await;
    let portal = env.link(&bob, &dm, &inv).await;
    eventually(120, "the bridge member on alice's peer", || async {
        let st = tokio::time::timeout(Duration::from_secs(20), alice.state(&owner)).await.ok()?;
        st.member_info.member_info.iter().any(|i| i.member_info.preferred_nickname.to_string_lossy() == maplesyrup::bridge::BRIDGE_NICK).then_some(())
    })
    .await;

    within(120, "alice posting", alice.send(&owner, "from another peer")).await;
    let puppet = env.puppet_of(&alice.vk(&owner));
    eventually(120, "River -> Matrix across peers", || async { bob.bodies(&portal, |s| s == puppet).await.contains(&"from another peer".to_string()).then_some(()) }).await;

    bob.text(&portal, "from matrix, via the other peer").await;
    let item = eventually(120, "Matrix -> River across peers", || async {
        // A read can stall on a network node; drop it and poll again rather than wait forever.
        let items = tokio::time::timeout(Duration::from_secs(20), alice.items(&owner)).await.ok()?;
        items.into_iter().find(|i| i.content == Content::Text("from matrix, via the other peer".into()))
    })
    .await;
    let st = alice.state(&owner).await;
    assert_eq!(maplesyrup::river::nickname(&st, (&item.author).into(), &Default::default()).as_deref(), Some("bob [matrix]"));
}

/// Control for `bridge_across_peers`, without the bridge: plain River users on different peers
/// see each other's messages. If this fails, the network (not the bridge) is at fault.
#[tokio::test]
#[cfg_attr(not(target_os = "linux"), ignore = "needs 127.0.x.1 loopback addresses")]
async fn river_across_peers() {
    let root = tempfile::tempdir().unwrap();
    let net = Network::start(root.path(), 2).await;
    let (alice, carol, owner, _env) = two_river_users(&net).await;
    for (who, from, to) in [("alice", &alice, &carol), ("carol", &carol, &alice)] {
        let text = format!("{who} says hi");
        within(120, "posting", from.send(&owner, &text)).await;
        eventually(180, &format!("{who}'s message on the other peer"), || async {
            let items = tokio::time::timeout(Duration::from_secs(20), to.items(&owner)).await.ok()?;
            items.into_iter().any(|i| i.content == Content::Text(text.clone())).then_some(())
        })
        .await;
    }
}

/// Many updates from one peer, no bridge involved. With freenet-core 0.2.171 updates stop reaching
/// the other peer after the first few, so many Matrix users posting at once through one bridge
/// cannot be tested across peers yet (DESIGN.md §12). Run with `--ignored` to check a newer node.
#[tokio::test]
#[ignore = "freenet-core 0.2.171 stops propagating updates between peers after a few"]
async fn many_updates_across_peers() {
    let root = tempfile::tempdir().unwrap();
    let net = Network::start(root.path(), 2).await;
    let (alice, carol, owner, _env) = two_river_users(&net).await;
    for i in 0..10 {
        within(120, "posting", carol.send(&owner, &format!("burst {i}"))).await;
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let n = match tokio::time::timeout(Duration::from_secs(20), alice.items(&owner)).await {
            Ok(items) => items.iter().filter(|i| matches!(&i.content, Content::Text(t) if t.starts_with("burst "))).count(),
            Err(_) => 0,
        };
        if n == 10 {
            break;
        }
        assert!(Instant::now() < deadline, "only {n} of 10 messages reached the other peer");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// alice on peer 1 owns a room; carol on peer 0 has joined it. Both follow it.
async fn two_river_users(net: &Network) -> (crate::env::RiverUser, crate::env::RiverUser, ed25519_dalek::VerifyingKey, Env) {
    let env = Env::on_node(&net.peers[0].url).await;
    let alice = env.river_user_at("alice", &net.peers[1].url).await;
    let carol = env.river_user_at("carol", &net.peers[0].url).await;
    let owner = within(120, "alice creating the room", alice.create_room("control", "alice")).await;
    within(120, "alice subscribing", alice.follow(&owner)).await;
    let inv = within(120, "alice making an invitation", alice.invite(&owner)).await;
    within(120, "carol joining", carol.api.accept_invitation(&inv, "carol")).await.unwrap();
    within(120, "carol subscribing", carol.follow(&owner)).await;
    (alice, carol, owner, env)
}
