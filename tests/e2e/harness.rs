//! Spawns real `freenet local` and continuwuity processes in temp dirs.
use anyhow::{bail, Context, Result};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A port nothing listens on yet. Tests run in parallel and the kernel may hand a just-released
/// port out again, so never return the same port twice in one run.
pub fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

/// A binary from `$ENV` or PATH; fails loudly when missing.
pub fn binary(env: &str, names: &[&str]) -> PathBuf {
    if let Ok(p) = std::env::var(env) {
        return p.into();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for n in names {
            for cand in [dir.join(n), dir.join(format!("{n}.exe"))] {
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    panic!("none of {names:?} found: put it on PATH or set {env} (nix develop provides it)");
}

pub struct Proc {
    child: Child,
    pub name: &'static str,
    log: PathBuf,
}

impl Proc {
    pub fn spawn(name: &'static str, mut cmd: Command, log: PathBuf) -> Result<Self> {
        let out = std::fs::File::create(&log)?;
        cmd.stdout(out.try_clone()?).stderr(out).stdin(Stdio::null());
        let child = cmd.spawn().with_context(|| format!("spawning {name}"))?;
        Ok(Self { child, name, log })
    }

    pub fn log_tail(&self) -> String {
        let s = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    fn check_alive(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("{} exited early ({status}):\n{}", self.name, self.log_tail());
        }
        Ok(())
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub async fn wait_tcp(proc: &mut Proc, port: u16) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        proc.check_alive()?;
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!("{} did not listen on {port}:\n{}", proc.name, proc.log_tail())
}

pub struct Freenet {
    _proc: Proc,
    pub url: String,
}

impl Freenet {
    pub async fn start(dir: &Path) -> Result<Self> {
        let port = free_port();
        let mut cmd = Command::new(binary("FREENET_BIN", &["freenet"]));
        cmd.arg("local").arg("--ws-api-port").arg(port.to_string());
        for (flag, sub) in [("--config-dir", "cfg"), ("--data-dir", "data"), ("--log-dir", "log")] {
            let p = dir.join("freenet").join(sub);
            std::fs::create_dir_all(&p)?;
            cmd.arg(flag).arg(p);
        }
        let mut proc = Proc::spawn("freenet", cmd, dir.join("freenet.log"))?;
        if let Err(e) = wait_tcp(&mut proc, port).await {
            let errlog = std::fs::read_dir(dir.join("freenet/log"))?
                .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
                .collect::<Vec<_>>()
                .join("\n");
            bail!("{e}\nfreenet logs:\n{}", &errlog[errlog.len().saturating_sub(4000)..]);
        }
        Ok(Self { _proc: proc, url: format!("ws://127.0.0.1:{port}/v1/contract/command?encodingProtocol=native") })
    }
}

/// Poll until `f` returns Some, or fail after `secs`.
pub async fn eventually<T, F, Fut>(secs: u64, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub const SERVER: &str = "test.local";
pub const REG_TOKEN: &str = "e2e-token";

pub struct Continuwuity {
    _proc: Proc,
    pub url: String,
}

impl Continuwuity {
    pub async fn start(dir: &Path, registration_yaml: &str) -> Result<Self> {
        let port = free_port();
        let db = dir.join("continuwuity-db");
        let register = format!("appservices register\n```\n{registration_yaml}```");
        let cfg = format!(
            "[global]\nserver_name = {SERVER:?}\ndatabase_path = {db:?}\naddress = [\"127.0.0.1\"]\nport = {port}\n\
             allow_registration = true\nregistration_token = {REG_TOKEN:?}\nallow_federation = false\n\
             force_disable_first_run_mode = true\nstartup_netburst = false\n\
             dns_servers = [\"127.0.0.1\"]\nadmin_execute = [{register:?}]\n"
        );
        let cfg_path = dir.join("continuwuity.toml");
        std::fs::write(&cfg_path, cfg)?;
        let mut cmd = Command::new(binary("CONTINUWUITY_BIN", &["conduwuit", "continuwuity"]));
        cmd.arg("-c").arg(&cfg_path);
        let mut proc = Proc::spawn("continuwuity", cmd, dir.join("continuwuity.log"))?;
        wait_tcp(&mut proc, port).await?;
        let url = format!("http://127.0.0.1:{port}");
        // admin_execute runs right after startup; wait until the appservice exists.
        let deadline = Instant::now() + Duration::from_secs(30);
        while !std::fs::read_to_string(dir.join("continuwuity.log"))?.contains("Appservice registered") {
            if Instant::now() > deadline {
                bail!("appservice was not registered:\n{}", proc.log_tail());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(Self { _proc: proc, url })
    }
}

/// A real Matrix user talking to the homeserver.
#[derive(Clone)]
pub struct MxUser {
    pub id: String,
    token: String,
    base: String,
    http: reqwest::Client,
}

use serde_json::{json, Value};

impl MxUser {
    pub async fn register(base: &str, name: &str) -> Self {
        let http = reqwest::Client::new();
        let v: Value = http
            .post(format!("{base}/_matrix/client/v3/register"))
            .json(&json!({"username": name, "password": "password-1234", "auth": {"type": "m.login.registration_token", "token": REG_TOKEN}}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = v["access_token"].as_str().unwrap_or_else(|| panic!("register {name}: {v}")).to_string();
        let u = Self { id: v["user_id"].as_str().unwrap().into(), token, base: base.into(), http };
        u.req(reqwest::Method::PUT, &format!("/profile/{}/displayname", enc(&u.id)), Some(json!({"displayname": name}))).await;
        u
    }

    async fn try_req(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value> {
        let mut r = self.http.request(method, format!("{}/_matrix/client/v3{path}", self.base)).bearer_auth(&self.token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!("{path}: {status} {v}");
        }
        Ok(v)
    }

    /// Like `req`, but returns the error instead of panicking.
    #[allow(dead_code)]
    pub async fn try_req_pub(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value> {
        self.try_req(method, path, body).await
    }

    pub async fn req(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        self.try_req(method, path, body).await.unwrap()
    }

    /// Upload a file; returns its mxc:// URI.
    pub async fn upload(&self, name: &str, content_type: &str, bytes: Vec<u8>) -> String {
        let resp = self
            .http
            .post(format!("{}/_matrix/media/v3/upload?filename={}", self.base, enc(name)))
            .bearer_auth(&self.token)
            .header("content-type", content_type)
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "upload: {}", resp.status());
        resp.json::<Value>().await.unwrap()["content_uri"].as_str().unwrap().into()
    }

    pub async fn create_room(&self, body: Value) -> String {
        self.req(reqwest::Method::POST, "/createRoom", Some(body)).await["room_id"].as_str().unwrap().into()
    }

    /// Join a room by id or alias; returns its id.
    pub async fn join(&self, room: &str) -> String {
        self.req(reqwest::Method::POST, &format!("/join/{}", enc(room)), Some(json!({}))).await["room_id"].as_str().unwrap().to_string()
    }

    pub async fn kick(&self, room: &str, user: &str) {
        self.req(reqwest::Method::POST, &format!("/rooms/{}/kick", enc(room)), Some(json!({"user_id": user, "reason": "test"}))).await;
    }

    pub async fn ban(&self, room: &str, user: &str) {
        self.req(reqwest::Method::POST, &format!("/rooms/{}/ban", enc(room)), Some(json!({"user_id": user, "reason": "test"}))).await;
    }

    pub async fn invite(&self, room: &str, user: &str) {
        self.req(reqwest::Method::POST, &format!("/rooms/{}/invite", enc(room)), Some(json!({"user_id": user}))).await;
    }

    pub async fn leave(&self, room: &str) {
        self.req(reqwest::Method::POST, &format!("/rooms/{}/leave", enc(room)), Some(json!({}))).await;
    }

    pub async fn send(&self, room: &str, kind: &str, content: Value) -> String {
        let txn = format!("t{}", rand::random::<u64>());
        self.req(reqwest::Method::PUT, &format!("/rooms/{}/send/{kind}/{txn}", enc(room)), Some(content)).await["event_id"]
            .as_str()
            .unwrap()
            .into()
    }

    pub async fn text(&self, room: &str, body: &str) -> String {
        self.send(room, "m.room.message", json!({"msgtype": "m.text", "body": body})).await
    }

    pub async fn redact(&self, room: &str, event: &str) {
        let txn = format!("t{}", rand::random::<u64>());
        self.req(reqwest::Method::PUT, &format!("/rooms/{}/redact/{}/{txn}", enc(room), enc(event)), Some(json!({}))).await;
    }

    /// Room timeline, oldest first.
    pub async fn messages(&self, room: &str) -> Vec<Value> {
        let v = self.req(reqwest::Method::GET, &format!("/rooms/{}/messages?dir=b&limit=200", enc(room)), None).await;
        let mut evs: Vec<Value> = v["chunk"].as_array().cloned().unwrap_or_default();
        evs.reverse();
        evs
    }

    /// Text bodies of m.room.message events from `sender_pred`.
    pub async fn bodies(&self, room: &str, from: impl Fn(&str) -> bool) -> Vec<String> {
        self.messages(room)
            .await
            .into_iter()
            .filter(|e| e["type"] == "m.room.message" && from(e["sender"].as_str().unwrap_or_default()))
            .filter_map(|e| e["content"]["body"].as_str().map(String::from))
            .collect()
    }

    pub async fn invites(&self) -> Vec<String> {
        let v = self.req(reqwest::Method::GET, "/sync?timeout=0", None).await;
        v["rooms"]["invite"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
    }

    pub async fn joined_members(&self, room: &str) -> Vec<String> {
        let v = self.req(reqwest::Method::GET, &format!("/rooms/{}/joined_members", enc(room)), None).await;
        v["joined"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
    }

    pub async fn joined_rooms(&self) -> Vec<String> {
        let v = self.req(reqwest::Method::GET, "/joined_rooms", None).await;
        v["joined_rooms"].as_array().map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default()
    }

    pub async fn displayname(&self, user: &str) -> Option<String> {
        let v = self.try_req(reqwest::Method::GET, &format!("/profile/{}/displayname", enc(user)), None).await.ok()?;
        v["displayname"].as_str().map(String::from)
    }

    /// Wait for an invite, accept it and return the room.
    pub async fn accept_invite(&self, secs: u64) -> String {
        let room = eventually(secs, &format!("invite for {}", self.id), || async { self.invites().await.into_iter().next() }).await;
        self.join(&room).await;
        room
    }

    /// Wait for a notice from the bot containing `needle`, return its body.
    pub async fn wait_notice(&self, room: &str, needle: &str) -> String {
        eventually(60, &format!("notice containing {needle:?}"), || async {
            self.messages(room)
                .await
                .into_iter()
                .filter(|e| e["content"]["msgtype"] == "m.notice")
                .filter_map(|e| e["content"]["body"].as_str().map(String::from))
                .find(|b| b.contains(needle))
        })
        .await
    }
}

pub fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}
