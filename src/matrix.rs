//! Matrix side: appservice transaction endpoint (axum) and a client-server API client, both on
//! ruma's typed requests and events.
use crate::db::Db;
use anyhow::{anyhow, Context, Result};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use ruma::api::appservice::event::push_events;
use ruma::api::auth_scheme::{AuthScheme, SendAccessToken};
use ruma::api::client::membership::invite_user::v3::InviteUserId;
use ruma::api::client::profile::{DisplayName, ProfileFieldValue};
use ruma::api::client::uiaa::UiaaResponse;
use ruma::api::client::{account::register, discovery::get_supported_versions, membership, message, profile, redact, room::create_room, state};
use ruma::api::error::{Error as ApiError, ErrorKind, FromHttpResponseError, FromHttpResponseErrorExt};
use ruma::api::path_builder::VersionHistory;
use ruma::api::{AppserviceUserIdentity, IncomingRequestExt, IncomingResponseExt, Metadata, OutgoingRequest, OutgoingRequestAppserviceExt, OutgoingRequestExt, SupportedVersions};
use ruma::events::room::message::RoomMessageEventContent;
use ruma::events::{AnyTimelineEvent, MessageLikeEventContent, StateEventType};
use ruma::serde::Raw;
use ruma::{EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, TransactionId, UserId};
use serde_json::{json, Value};
use std::borrow::Cow;
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct Matrix {
    http: reqwest::Client,
    base: String,
    token: String,
    versions: SupportedVersions,
}

/// The error kind (`errcode`) of a failed Matrix request.
pub fn error_kind(e: &anyhow::Error) -> Option<&ErrorKind> {
    if let Some(e) = e.downcast_ref::<FromHttpResponseError<ApiError>>() {
        return e.error_kind();
    }
    // `register` answers with UIAA-shaped errors.
    match e.downcast_ref::<FromHttpResponseError<UiaaResponse>>()? {
        FromHttpResponseError::Server(UiaaResponse::MatrixError(m)) => m.error_kind(),
        _ => None,
    }
}

fn borrowed(r: &http::Response<Vec<u8>>) -> http::Response<&[u8]> {
    let mut out = http::Response::new(r.body().as_slice());
    *out.status_mut() = r.status();
    *out.headers_mut() = r.headers().clone();
    out
}

async fn exchange(http: &reqwest::Client, req: http::Request<Vec<u8>>) -> Result<http::Response<Vec<u8>>> {
    let resp = http.execute(req.try_into()?).await?;
    let mut out = http::Response::builder().status(resp.status());
    for (k, v) in resp.headers() {
        out = out.header(k, v);
    }
    Ok(out.body(resp.bytes().await?.to_vec())?)
}

impl Matrix {
    /// Connect and learn the homeserver's spec versions (ruma picks endpoint paths from them).
    pub async fn connect(base: &str, as_token: &str) -> Result<Self> {
        let http = reqwest::Client::new();
        let base = base.trim_end_matches('/').to_string();
        let req = get_supported_versions::Request::new().try_into_http_request(&base, SendAccessToken::None, ())?;
        let resp = get_supported_versions::Response::try_from_http_response(borrowed(&exchange(&http, req).await?))
            .with_context(|| format!("GET {base}/_matrix/client/versions"))?;
        let versions = SupportedVersions::from_parts(&resp.versions, &resp.unstable_features);
        Ok(Self { http, base, token: as_token.into(), versions })
    }

    /// Send `req` as `user` (appservice identity assertion).
    async fn send<R>(&self, user: &UserId, req: R) -> Result<R::IncomingResponse>
    where
        R: OutgoingRequest + Metadata<PathBuilder = VersionHistory>,
        FromHttpResponseError<R::EndpointError>: std::error::Error + Send + Sync + 'static,
        for<'a> R::Authentication: AuthScheme<Input<'a> = SendAccessToken<'a>>,
    {
        let what = format!("{} {} as {user}", R::METHOD, std::any::type_name::<R>());
        let http_req = req.try_into_http_request_with_identity(&self.base, SendAccessToken::Appservice(&self.token), AppserviceUserIdentity::new(user), Cow::Borrowed(&self.versions))?;
        let resp = exchange(&self.http, http_req).await.with_context(|| what.clone())?;
        R::IncomingResponse::try_from_http_response(borrowed(&resp)).map_err(|e| anyhow::Error::new(e).context(what))
    }

    pub async fn register(&self, user: &UserId) -> Result<()> {
        let mut req = register::v3::Request::new();
        req.username = Some(user.localpart().into());
        req.inhibit_login = true;
        req.login_type = Some(register::LoginType::ApplicationService);
        match self.send(user, req).await {
            Err(e) if !matches!(error_kind(&e), Some(ErrorKind::UserInUse)) => Err(e),
            _ => Ok(()),
        }
    }

    pub async fn set_displayname(&self, user: &UserId, name: &str) -> Result<()> {
        self.send(user, profile::set_profile_field::v3::Request::new(user.to_owned(), ProfileFieldValue::DisplayName(name.into()))).await?;
        Ok(())
    }

    pub async fn displayname(&self, as_user: &UserId, of: &UserId) -> Result<Option<String>> {
        match self.send(as_user, profile::get_profile_field::v3::Request::new_static::<DisplayName>(of.to_owned())).await {
            Ok(r) => Ok(r.value),
            Err(e) if matches!(error_kind(&e), Some(ErrorKind::NotFound)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn create_room(&self, as_user: &UserId, req: create_room::v3::Request) -> Result<OwnedRoomId> {
        Ok(self.send(as_user, req).await?.room_id)
    }

    pub async fn invite(&self, as_user: &UserId, room: &RoomId, user: &UserId) -> Result<()> {
        let req = membership::invite_user::v3::Request::new(room.to_owned(), InviteUserId::new(user.to_owned()).into());
        match self.send(as_user, req).await {
            // Already joined or invited.
            Err(e) if !(matches!(error_kind(&e), Some(ErrorKind::Forbidden)) && format!("{e:#}").contains("already")) => Err(e),
            _ => Ok(()),
        }
    }

    pub async fn join(&self, as_user: &UserId, room: &RoomId) -> Result<()> {
        self.send(as_user, membership::join_room_by_id::v3::Request::new(room.to_owned())).await?;
        Ok(())
    }

    /// Bot invites `user`, then `user` joins.
    pub async fn invite_and_join(&self, bot: &UserId, room: &RoomId, user: &UserId) -> Result<()> {
        self.invite(bot, room, user).await?;
        self.join(user, room).await
    }

    /// Leave a room, or reject an invite; `reason` is shown to the room.
    pub async fn leave(&self, as_user: &UserId, room: &RoomId, reason: Option<&str>) -> Result<()> {
        let mut req = membership::leave_room::v3::Request::new(room.to_owned());
        req.reason = reason.map(String::from);
        self.send(as_user, req).await?;
        Ok(())
    }

    pub async fn kick(&self, as_user: &UserId, room: &RoomId, user: &UserId, reason: &str) -> Result<()> {
        let mut req = membership::kick_user::v3::Request::new(room.to_owned(), user.to_owned());
        req.reason = Some(reason.into());
        self.send(as_user, req).await?;
        Ok(())
    }

    /// Send a message-like event; `ts` (ms since epoch) is honoured for appservices.
    pub async fn send_event<C: MessageLikeEventContent>(&self, as_user: &UserId, room: &RoomId, content: &C, ts: Option<u64>) -> Result<OwnedEventId> {
        let mut req = message::send_message_event::v3::Request::new(room.to_owned(), TransactionId::new(), content)?;
        req.timestamp = ts.and_then(ruma::UInt::new).map(MilliSecondsSinceUnixEpoch);
        Ok(self.send(as_user, req).await?.event_id)
    }

    pub async fn notice(&self, as_user: &UserId, room: &RoomId, text: &str) -> Result<OwnedEventId> {
        self.send_event(as_user, room, &RoomMessageEventContent::notice_plain(text), None).await
    }

    pub async fn redact(&self, as_user: &UserId, room: &RoomId, event: &EventId, reason: &str) -> Result<()> {
        let mut req = redact::redact_event::v3::Request::new(room.to_owned(), event.to_owned(), TransactionId::new());
        req.reason = Some(reason.into());
        self.send(as_user, req).await?;
        Ok(())
    }

    /// Set a state event with custom content (the `m.bridge` events have no ruma type).
    pub async fn set_state(&self, as_user: &UserId, room: &RoomId, kind: &str, key: &str, content: &Value) -> Result<()> {
        let req = state::send_state_event::v3::Request::new_raw(room.to_owned(), StateEventType::from(kind), key.into(), Raw::new(content)?.cast_unchecked());
        self.send(as_user, req).await?;
        Ok(())
    }

    pub async fn joined_members(&self, as_user: &UserId, room: &RoomId) -> Result<Vec<OwnedUserId>> {
        Ok(self.send(as_user, membership::joined_members::v3::Request::new(room.to_owned())).await?.joined.into_keys().collect())
    }
}

// ---- appservice HTTP server

#[derive(Clone)]
struct AsState {
    hs_token: String,
    db: Db,
    tx: mpsc::UnboundedSender<AnyTimelineEvent>,
    user_prefix: String,
}

fn authorized(st: &AsState, headers: &HeaderMap, query: &std::collections::HashMap<String, String>) -> bool {
    let bearer = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    bearer.or(query.get("access_token").map(String::as_str)) == Some(st.hs_token.as_str())
}

type Q = axum::extract::Query<std::collections::HashMap<String, String>>;

fn err(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"errcode": code})))
}

async fn transaction(State(st): State<AsState>, Path(txn): Path<String>, q: Q, headers: HeaderMap, body: axum::body::Bytes) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return err(StatusCode::FORBIDDEN, "M_FORBIDDEN");
    }
    let mut req = http::Request::builder().method(http::Method::PUT).uri(format!("/_matrix/app/v1/transactions/{txn}"));
    for (k, v) in &headers {
        req = req.header(k, v);
    }
    let parsed = req.body(body.as_ref()).map_err(anyhow::Error::from).and_then(|r| Ok(push_events::v1::Request::try_from_http_request(r, &[&txn])?));
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("malformed transaction {txn}: {e:#}");
            return err(StatusCode::BAD_REQUEST, "M_BAD_JSON");
        }
    };
    match st.db.mark_txn(&txn).await {
        Ok(false) => return (StatusCode::OK, Json(json!({}))),
        Ok(true) => {}
        Err(e) => {
            tracing::error!("recording transaction {txn}: {e:#}");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "M_UNKNOWN");
        }
    }
    // ponytail: events are queued and acked; a crash before processing drops them (at-most-once).
    for raw in parsed.events {
        let ev = match raw.deserialize() {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!("skipping undecodable event in {txn}: {e}: {}", raw.json());
                continue;
            }
        };
        if st.tx.send(ev).is_err() {
            return err(StatusCode::SERVICE_UNAVAILABLE, "M_UNKNOWN");
        }
    }
    (StatusCode::OK, Json(json!({})))
}

async fn user_query(State(st): State<AsState>, Path(user): Path<String>, q: Q, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return err(StatusCode::FORBIDDEN, "M_FORBIDDEN");
    }
    // Only puppets the bridge already knows exist; unknown ones would have no River member behind them.
    match st.db.matrix_puppet(&user).await {
        Ok(Some(_)) if user.starts_with(&format!("@{}", st.user_prefix)) => (StatusCode::OK, Json(json!({}))),
        Ok(_) => err(StatusCode::NOT_FOUND, "M_NOT_FOUND"),
        Err(e) => {
            tracing::error!("user query {user}: {e:#}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "M_UNKNOWN")
        }
    }
}

async fn not_found() -> (StatusCode, Json<Value>) {
    err(StatusCode::NOT_FOUND, "M_NOT_FOUND")
}

async fn ping(State(st): State<AsState>, q: Q, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return err(StatusCode::FORBIDDEN, "M_FORBIDDEN");
    }
    (StatusCode::OK, Json(json!({})))
}

/// Serve the appservice API; events go to `tx`.
pub async fn serve(listener: tokio::net::TcpListener, hs_token: String, user_prefix: String, db: Db, tx: mpsc::UnboundedSender<AnyTimelineEvent>) -> Result<()> {
    let st = AsState { hs_token, db, tx, user_prefix };
    let app = Router::new()
        .route("/_matrix/app/v1/transactions/{txn}", put(transaction))
        .route("/transactions/{txn}", put(transaction))
        .route("/_matrix/app/v1/users/{user}", get(user_query))
        .route("/_matrix/app/v1/rooms/{alias}", get(not_found))
        .route("/_matrix/app/v1/ping", post(ping))
        .with_state(st);
    axum::serve(listener, app).await.map_err(|e| anyhow!(e))
}
