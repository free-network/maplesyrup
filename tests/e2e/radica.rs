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
        let out = tokio::process::Command::new(std::env::var("NODE_BIN").unwrap_or_else(|_| "node".into()))
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/radica/peer.mjs"))
            .args([cmd, &args.to_string()])
            .env("RADICA", radica)
            .env("NODE_WS", &self.node_url)
            .env("APP", radica::DEFAULT_APP_PATH)
            .output()
            .await
            .expect("running node");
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
    let texts: Vec<String> = st.verified(&c.params).iter().filter_map(|e| {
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
