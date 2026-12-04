//! Matrix side: appservice transaction endpoint (axum) and a small client-server API client.
//!
//! ponytail: raw JSON over reqwest. ruma's typed requests need per-endpoint auth/path inputs, which
//! cost more code than the dozen endpoints used here.
use crate::db::Db;
use anyhow::{anyhow, bail, Result};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;
use tokio::sync::mpsc;
use urlencoding::encode;

#[derive(Clone)]
pub struct Matrix {
    http: reqwest::Client,
    base: String,
    token: String,
    pub server_name: String,
}

static TXN: AtomicU64 = AtomicU64::new(0);

fn txn_id() -> String {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    format!("ms{now}-{}", TXN.fetch_add(1, Ordering::Relaxed))
}

impl Matrix {
    pub fn new(base: &str, as_token: &str, server_name: &str) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base.trim_end_matches('/').into(),
            token: as_token.into(),
            server_name: server_name.into(),
        }
    }

    /// Call the client-server API as `user` (appservice masquerading).
    async fn call(&self, method: reqwest::Method, path: &str, user: &str, query: &[(&str, String)], body: Option<Value>) -> Result<Value> {
        let mut q: Vec<(&str, String)> = vec![("user_id", user.to_string())];
        q.extend_from_slice(query);
        let mut req = self.http.request(method.clone(), format!("{}{path}", self.base)).bearer_auth(&self.token).query(&q);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!(MatrixError { status: status.as_u16(), errcode: v["errcode"].as_str().unwrap_or("").into(), error: format!("{method} {path} as {user}: {v}") });
        }
        Ok(v)
    }

    pub async fn register(&self, localpart: &str) -> Result<()> {
        let user = format!("@{localpart}:{}", self.server_name);
        let body = json!({"type": "m.login.application_service", "username": localpart, "inhibit_login": true});
        match self.call(reqwest::Method::POST, "/_matrix/client/v3/register", &user, &[], Some(body)).await {
            Ok(_) => Ok(()),
            Err(e) if errcode(&e) == Some("M_USER_IN_USE") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn set_displayname(&self, user: &str, name: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/profile/{}/displayname", encode(user));
        self.call(reqwest::Method::PUT, &path, user, &[], Some(json!({"displayname": name}))).await?;
        Ok(())
    }

    pub async fn displayname(&self, as_user: &str, of: &str) -> Result<Option<String>> {
        let path = format!("/_matrix/client/v3/profile/{}/displayname", encode(of));
        match self.call(reqwest::Method::GET, &path, as_user, &[], None).await {
            Ok(v) => Ok(v["displayname"].as_str().map(String::from)),
            Err(e) if errcode(&e) == Some("M_NOT_FOUND") => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn create_room(&self, as_user: &str, body: Value) -> Result<String> {
        let v = self.call(reqwest::Method::POST, "/_matrix/client/v3/createRoom", as_user, &[], Some(body)).await?;
        v["room_id"].as_str().map(String::from).ok_or_else(|| anyhow!("createRoom returned no room_id"))
    }

    pub async fn invite(&self, as_user: &str, room: &str, user: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/rooms/{}/invite", encode(room));
        match self.call(reqwest::Method::POST, &path, as_user, &[], Some(json!({"user_id": user}))).await {
            Ok(_) => Ok(()),
            // Already joined or invited.
            Err(e) if errcode(&e) == Some("M_FORBIDDEN") && e.to_string().contains("already") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn join(&self, as_user: &str, room: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/join/{}", encode(room));
        self.call(reqwest::Method::POST, &path, as_user, &[], Some(json!({}))).await?;
        Ok(())
    }

    /// Bot invites `user`, then `user` joins.
    pub async fn invite_and_join(&self, bot: &str, room: &str, user: &str) -> Result<()> {
        self.invite(bot, room, user).await?;
        self.join(user, room).await
    }

    pub async fn leave(&self, as_user: &str, room: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/rooms/{}/leave", encode(room));
        self.call(reqwest::Method::POST, &path, as_user, &[], Some(json!({}))).await?;
        Ok(())
    }

    pub async fn kick(&self, as_user: &str, room: &str, user: &str, reason: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/rooms/{}/kick", encode(room));
        self.call(reqwest::Method::POST, &path, as_user, &[], Some(json!({"user_id": user, "reason": reason}))).await?;
        Ok(())
    }

    /// Send an event; `ts` (ms since epoch) is honoured for appservices.
    pub async fn send(&self, as_user: &str, room: &str, kind: &str, content: Value, ts: Option<u64>) -> Result<String> {
        let path = format!("/_matrix/client/v3/rooms/{}/send/{}/{}", encode(room), encode(kind), txn_id());
        let q: Vec<(&str, String)> = ts.map(|t| vec![("ts", t.to_string())]).unwrap_or_default();
        let v = self.call(reqwest::Method::PUT, &path, as_user, &q, Some(content)).await?;
        v["event_id"].as_str().map(String::from).ok_or_else(|| anyhow!("send returned no event_id"))
    }

    pub async fn notice(&self, as_user: &str, room: &str, text: &str) -> Result<String> {
        self.send(as_user, room, "m.room.message", json!({"msgtype": "m.notice", "body": text}), None).await
    }

    pub async fn redact(&self, as_user: &str, room: &str, event: &str, reason: &str) -> Result<()> {
        let path = format!("/_matrix/client/v3/rooms/{}/redact/{}/{}", encode(room), encode(event), txn_id());
        self.call(reqwest::Method::PUT, &path, as_user, &[], Some(json!({"reason": reason}))).await?;
        Ok(())
    }

    pub async fn set_state(&self, as_user: &str, room: &str, kind: &str, key: &str, content: Value) -> Result<()> {
        let path = format!("/_matrix/client/v3/rooms/{}/state/{}/{}", encode(room), encode(kind), encode(key));
        self.call(reqwest::Method::PUT, &path, as_user, &[], Some(content)).await?;
        Ok(())
    }

    pub async fn joined_members(&self, as_user: &str, room: &str) -> Result<Vec<String>> {
        let path = format!("/_matrix/client/v3/rooms/{}/joined_members", encode(room));
        let v = self.call(reqwest::Method::GET, &path, as_user, &[], None).await?;
        Ok(v["joined"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default())
    }
}

#[derive(Debug)]
pub struct MatrixError {
    pub status: u16,
    pub errcode: String,
    pub error: String,
}

impl std::fmt::Display for MatrixError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status, self.errcode, self.error)
    }
}
impl std::error::Error for MatrixError {}

pub fn errcode(e: &anyhow::Error) -> Option<&str> {
    e.downcast_ref::<MatrixError>().map(|m| m.errcode.as_str())
}

// ---- appservice HTTP server

#[derive(Clone)]
struct AsState {
    hs_token: String,
    db: Db,
    tx: mpsc::UnboundedSender<Value>,
    user_prefix: String,
}

fn authorized(st: &AsState, headers: &HeaderMap, query: &std::collections::HashMap<String, String>) -> bool {
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    bearer.or(query.get("access_token").map(String::as_str)) == Some(st.hs_token.as_str())
}

type Q = axum::extract::Query<std::collections::HashMap<String, String>>;

async fn transaction(State(st): State<AsState>, Path(txn): Path<String>, q: Q, headers: HeaderMap, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return (StatusCode::FORBIDDEN, Json(json!({"errcode": "M_FORBIDDEN"})));
    }
    match st.db.mark_txn(&txn).await {
        Ok(false) => return (StatusCode::OK, Json(json!({}))),
        Ok(true) => {}
        Err(e) => {
            tracing::error!("recording transaction {txn}: {e:#}");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"errcode": "M_UNKNOWN"})));
        }
    }
    // ponytail: events are queued and acked; a crash before processing drops them (at-most-once).
    for ev in body["events"].as_array().into_iter().flatten() {
        if st.tx.send(ev.clone()).is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"errcode": "M_UNKNOWN"})));
        }
    }
    (StatusCode::OK, Json(json!({})))
}

async fn user_query(State(st): State<AsState>, Path(user): Path<String>, q: Q, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return (StatusCode::FORBIDDEN, Json(json!({"errcode": "M_FORBIDDEN"})));
    }
    // Only puppets the bridge already knows exist; unknown ones would have no River member behind them.
    match st.db.matrix_puppet(&user).await {
        Ok(Some(_)) if user.starts_with(&format!("@{}", st.user_prefix)) => (StatusCode::OK, Json(json!({}))),
        Ok(_) => (StatusCode::NOT_FOUND, Json(json!({"errcode": "M_NOT_FOUND"}))),
        Err(e) => {
            tracing::error!("user query {user}: {e:#}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"errcode": "M_UNKNOWN"})))
        }
    }
}

async fn not_found() -> (StatusCode, Json<Value>) {
    (StatusCode::NOT_FOUND, Json(json!({"errcode": "M_NOT_FOUND"})))
}

async fn ping(State(st): State<AsState>, q: Q, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return (StatusCode::FORBIDDEN, Json(json!({"errcode": "M_FORBIDDEN"})));
    }
    (StatusCode::OK, Json(json!({})))
}

/// Serve the appservice API; events go to `tx`.
pub async fn serve(listener: tokio::net::TcpListener, hs_token: String, user_prefix: String, db: Db, tx: mpsc::UnboundedSender<Value>) -> Result<()> {
    let st = AsState { hs_token, db, tx, user_prefix };
    let app = Router::new()
        .route("/_matrix/app/v1/transactions/{txn}", put(transaction))
        .route("/transactions/{txn}", put(transaction))
        .route("/_matrix/app/v1/users/{user}", get(user_query))
        .route("/_matrix/app/v1/rooms/{alias}", get(not_found))
        .route("/_matrix/app/v1/ping", post(ping))
        .with_state(st);
    axum::serve(listener, app).await?;
    Ok(())
}
