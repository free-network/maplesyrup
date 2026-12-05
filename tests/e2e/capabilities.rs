//! What the homeserver offers an appservice for end-to-end encryption (spike for encrypted
//! portals, DESIGN.md §12). Prints a report; asserts only what the encrypted-portal design needs.
use crate::harness::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

struct As {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl As {
    /// A client-server call as the appservice, optionally masquerading as `user` / `device`.
    async fn call(&self, method: reqwest::Method, path: &str, user: &str, device: Option<&str>, body: Value) -> (u16, Value) {
        let mut q = vec![("user_id", user.to_string())];
        if let Some(d) = device {
            q.push(("org.matrix.msc3202.device_id", d.to_string()));
            q.push(("device_id", d.to_string()));
        }
        let mut r = self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.token).query(&q);
        if !body.is_null() {
            r = r.json(&body);
        }
        let resp = r.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn appservice_e2ee_support() {
    // Record every transaction body the homeserver pushes.
    let txns: Arc<Mutex<Vec<Value>>> = Arc::default();
    let rec = txns.clone();
    let port = free_port();
    let app = axum::Router::new()
        .route(
            "/_matrix/app/v1/transactions/{txn}",
            axum::routing::put(move |axum::Json(body): axum::Json<Value>| {
                let rec = rec.clone();
                async move {
                    rec.lock().unwrap().push(body);
                    axum::Json(json!({}))
                }
            }),
        )
        .fallback(|| async { (axum::http::StatusCode::NOT_FOUND, axum::Json(json!({"errcode": "M_NOT_FOUND"}))) });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let (as_token, hs_token) = (format!("as-{}", rand::random::<u64>()), format!("hs-{}", rand::random::<u64>()));
    let reg = format!(
        "id: spike\nurl: http://127.0.0.1:{port}\nas_token: {as_token}\nhs_token: {hs_token}\nsender_localpart: spikebot\nrate_limited: false\n\
         receive_ephemeral: true\nde.sorunome.msc2409.push_ephemeral: true\npush_ephemeral: true\n\
         org.matrix.msc3202: true\nio.element.msc4190: true\n\
         namespaces:\n  users:\n    - exclusive: true\n      regex: '@river_.*:test\\.local'\n  aliases: []\n  rooms: []\n"
    );
    let hs = Continuwuity::start(dir.path(), &reg).await.unwrap();
    let asc = As { http: reqwest::Client::new(), base: hs.url.clone(), token: as_token };
    let puppet = format!("@river_spike:{SERVER}");
    let mut report = Vec::new();

    let (s, v) = asc.call(reqwest::Method::POST, "/_matrix/client/v3/register", &puppet, None, json!({"type": "m.login.application_service", "username": "river_spike", "inhibit_login": true})).await;
    report.push(format!("register puppet: {s} {v}"));

    // Device creation, two ways.
    let (s, v) = asc
        .call(reqwest::Method::POST, "/_matrix/client/v3/login", &puppet, None, json!({"type": "m.login.application_service", "identifier": {"type": "m.id.user", "user": "river_spike"}, "device_id": "SPIKEDEV"}))
        .await;
    let login_device = (s == 200).then(|| v["device_id"].as_str().unwrap_or_default().to_string());
    report.push(format!("device via appservice login: {s} device_id={:?}", v["device_id"]));
    let (s, v) = asc.call(reqwest::Method::PUT, "/_matrix/client/v3/devices/SPIKEDEV2", &puppet, None, json!({"display_name": "msc4190"})).await;
    report.push(format!("device via MSC4190 PUT /devices: {s} {v}"));

    // Device masquerading.
    let (s, v) = asc.call(reqwest::Method::GET, "/_matrix/client/v3/account/whoami", &puppet, Some("SPIKEDEV"), Value::Null).await;
    report.push(format!("whoami masquerading as SPIKEDEV: {s} {v}"));

    // Key upload as that device.
    let otks: serde_json::Map<String, Value> = (0..5).map(|i| (format!("curve25519:AAAA{i}"), json!(format!("a2V5{i}a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5")))).collect();
    let (s, v) = asc.call(reqwest::Method::POST, "/_matrix/client/v3/keys/upload", &puppet, Some("SPIKEDEV"), json!({"one_time_keys": otks})).await;
    report.push(format!("keys/upload as SPIKEDEV: {s} {v}"));

    // A normal user shares a room with the puppet, uploads device keys, sends a to-device message.
    let alice = MxUser::register(&hs.url, "alice").await;
    let encryption = json!({"type": "m.room.encryption", "state_key": "", "content": {"algorithm": "m.megolm.v1.aes-sha2"}});
    let room = alice.create_room(json!({"invite": [puppet], "initial_state": [encryption]})).await;
    let (s, _) = asc.call(reqwest::Method::POST, &format!("/_matrix/client/v3/join/{}", urlencoding::encode(&room)), &puppet, None, json!({})).await;
    report.push(format!("puppet joins alice's room: {s}"));
    let alice_dev = alice.req(reqwest::Method::GET, "/account/whoami", None).await["device_id"].as_str().unwrap().to_string();
    let r = alice
        .try_req_pub(
            reqwest::Method::POST,
            "/keys/upload",
            Some(json!({"device_keys": {"user_id": alice.id, "device_id": alice_dev, "algorithms": ["m.olm.v1.curve25519-aes-sha2"], "keys": {format!("curve25519:{alice_dev}"): "Y3VydmU", format!("ed25519:{alice_dev}"): "ZWQyNTUxOQ"}, "signatures": {}}})),
        )
        .await;
    report.push(format!("alice uploads device keys: {r:?}"));
    let dev = login_device.clone().unwrap_or("SPIKEDEV".into());
    let r = alice.try_req_pub(reqwest::Method::PUT, "/sendToDevice/org.example.spike/t1", Some(json!({"messages": {puppet.clone(): {dev.clone(): {"hello": "device"}}}}))).await;
    report.push(format!("alice sends to-device to the puppet: {r:?}"));
    alice.text(&room, "a room message, so a transaction certainly flows").await;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

    // Fallback: does /sync, masquerading as the puppet's device, carry the encryption traffic?
    let (s, v) = asc.call(reqwest::Method::GET, "/_matrix/client/v3/sync?timeout=0", &puppet, Some(&dev), Value::Null).await;
    assert_eq!(s, 200, "masqueraded /sync");
    let since = v["next_batch"].as_str().unwrap().to_string();
    let sync_to_device = v["to_device"]["events"].as_array().is_some_and(|e| e.iter().any(|e| e["type"] == "org.example.spike"));
    let sync_otks = v["device_one_time_keys_count"]["curve25519"] == 5;
    report.push(format!(
        "masqueraded /sync as {dev}: {s}; to_device={} device_lists={} otk_counts={} fallback_types={}",
        v["to_device"]["events"],
        v["device_lists"],
        v["device_one_time_keys_count"],
        v["device_unused_fallback_key_types"]
    ));
    // Device-list changes show up on the next incremental sync.
    let bob = MxUser::register(&hs.url, "bob").await;
    alice.invite(&room, &bob.id).await;
    bob.join(&room).await;
    let bob_dev = bob.req(reqwest::Method::GET, "/account/whoami", None).await["device_id"].as_str().unwrap().to_string();
    bob.req(
        reqwest::Method::POST,
        "/keys/upload",
        Some(json!({"device_keys": {"user_id": bob.id, "device_id": bob_dev, "algorithms": ["m.olm.v1.curve25519-aes-sha2"], "keys": {format!("curve25519:{bob_dev}"): "Ym9i", format!("ed25519:{bob_dev}"): "Ym9iMg"}, "signatures": {}}})),
    )
    .await;
    let (_, v) = asc.call(reqwest::Method::GET, &format!("/_matrix/client/v3/sync?timeout=0&since={since}"), &puppet, Some(&dev), Value::Null).await;
    let sync_device_lists = v["device_lists"]["changed"].as_array().is_some_and(|c| c.iter().any(|u| u == &json!(bob.id)));
    report.push(format!("incremental masqueraded /sync after bob joined and uploaded keys: device_lists={}", v["device_lists"]));

    // Does the puppet see alice's device keys?
    let (s, v) = asc.call(reqwest::Method::POST, "/_matrix/client/v3/keys/query", &puppet, Some(&dev), json!({"device_keys": {alice.id.clone(): []}})).await;
    report.push(format!("keys/query for alice as the puppet: {s} {}", v["device_keys"]));

    // Which fields arrived in transactions?
    let txns = txns.lock().unwrap().clone();
    let mut fields = std::collections::BTreeMap::<String, Vec<String>>::new();
    for t in &txns {
        for (k, v) in t.as_object().into_iter().flatten() {
            if !v.is_null() && v != &json!([]) && v != &json!({}) {
                fields.entry(k.clone()).or_default().push(v.to_string().chars().take(300).collect());
            }
        }
    }
    report.push(format!("{} transactions; non-empty fields:", txns.len()));
    for (k, vs) in &fields {
        report.push(format!("  {k}: {}", vs.join(" | ")));
    }
    eprintln!("\n==== appservice E2EE capability report ====\n{}\n====", report.join("\n"));

    // What encrypted portals build on: a device per bridged user without a password, acting as that
    // device, and a masqueraded /sync per device for to-device traffic, key counts and device lists.
    assert_eq!(login_device.as_deref(), Some("SPIKEDEV"), "appservice login creates the device");
    assert!(sync_to_device, "to-device messages reach the bridged device over masqueraded /sync");
    assert!(sync_otks, "one-time key counts come with masqueraded /sync");
    assert!(sync_device_lists, "device list changes come with masqueraded /sync");
    // Not offered (yet): pushing that traffic in appservice transactions (MSC2409 to-device, MSC3202).
    // If this starts failing, the homeserver gained it and the per-device /sync can go.
    assert!(!fields.contains_key("de.sorunome.msc2409.to_device") && !fields.contains_key("to_device"), "transactions now carry to-device events");
    assert!(!fields.contains_key("org.matrix.msc3202.device_lists") && !fields.contains_key("device_lists"), "transactions now carry device lists");
}
