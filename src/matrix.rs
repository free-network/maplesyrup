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
use ruma::events::AnyMessageLikeEventContent;
use ruma::{DeviceId, EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, TransactionId, UserId};
use serde_json::{json, Value};
use std::borrow::Cow;
use tokio::sync::mpsc;

/// Signature that makes a media link valid: only files the bridge linked can be fetched.
pub fn media_sig(key: &[u8; 32], server: &str, media_id: &str) -> blake3::Hash {
    blake3::keyed_hash(key, format!("{server}/{media_id}").as_bytes())
}

/// Public link for an `mxc://` file, served by this bridge's listener.
pub fn media_link(base: &str, key: &[u8; 32], mxc: &ruma::MxcUri) -> Option<String> {
    let (server, id) = mxc.parts().ok()?;
    let sig = media_sig(key, server.as_str(), id);
    Some(format!("{}/_maplesyrup/media/{server}/{}/{}", base.trim_end_matches('/'), urlencode(id), sig.to_hex()))
}

fn urlencode(s: &str) -> String {
    // Media ids are [A-Za-z0-9_-] in practice; escape anything else rather than trust that.
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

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
        self.send_as(user, None, req).await
    }

    /// Send `req` as `user`, and as one of their devices if given (MSC3202 device masquerading,
    /// which end-to-end encryption needs: keys and to-device messages belong to a device).
    pub async fn send_as<R>(&self, user: &UserId, device: Option<&DeviceId>, req: R) -> Result<R::IncomingResponse>
    where
        R: OutgoingRequest + Metadata<PathBuilder = VersionHistory>,
        FromHttpResponseError<R::EndpointError>: std::error::Error + Send + Sync + 'static,
        for<'a> R::Authentication: AuthScheme<Input<'a> = SendAccessToken<'a>>,
    {
        let what = format!("{} {} as {user}", R::METHOD, std::any::type_name::<R>());
        let mut identity = AppserviceUserIdentity::new(user);
        identity.device_id = device;
        let http_req = req.try_into_http_request_with_identity(&self.base, SendAccessToken::Appservice(&self.token), identity, Cow::Borrowed(&self.versions))?;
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

    /// Mark `event` read for `user` (a public read receipt).
    pub async fn read_receipt(&self, user: &UserId, room: &RoomId, event: &EventId) -> Result<()> {
        use ruma::api::client::receipt::create_receipt::v3::{ReceiptType, Request};
        self.send(user, Request::new(room.to_owned(), ReceiptType::Read, event.to_owned())).await?;
        Ok(())
    }

    pub async fn set_avatar(&self, user: &UserId, mxc: &ruma::MxcUri) -> Result<()> {
        self.send(user, profile::set_profile_field::v3::Request::new(user.to_owned(), ProfileFieldValue::AvatarUrl(mxc.to_owned()))).await?;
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

    /// Download a file through authenticated media, as `as_user`.
    /// Upload a file as `as_user`; its `mxc://` URI.
    pub async fn upload(&self, as_user: &UserId, bytes: Vec<u8>, content_type: &str, filename: Option<&str>) -> Result<ruma::OwnedMxcUri> {
        let mut req = ruma::api::client::media::create_content::v3::Request::new(bytes);
        req.content_type = Some(content_type.into());
        req.filename = filename.map(Into::into);
        Ok(self.send_as(as_user, None, req).await?.content_uri)
    }

    pub async fn download(&self, as_user: &UserId, server: &str, media_id: &str) -> Result<ruma::api::client::authenticated_media::get_content::v1::Response> {
        let req = ruma::api::client::authenticated_media::get_content::v1::Request::new(media_id.into(), server.try_into()?);
        self.send(as_user, req).await
    }

    /// Make sure `user` has a device `device`, creating it with an appservice login (no password).
    pub async fn ensure_device(&self, user: &UserId, device: &DeviceId) -> Result<()> {
        let mut req = ruma::api::client::session::login::v3::Request::new(ruma::api::client::session::login::v3::LoginInfo::ApplicationService(
            ruma::api::client::session::login::v3::ApplicationService::new(user.to_owned().into()),
        ));
        req.device_id = Some(device.to_owned());
        req.initial_device_display_name = Some("maplesyrup bridge".into());
        self.send(user, req).await?;
        Ok(())
    }

    /// Whether a room is end-to-end encrypted, asked as `as_user` (who must be able to see its state).
    pub async fn room_encrypted(&self, as_user: &UserId, room: &RoomId) -> Result<bool> {
        let req = state::get_state_event_for_key::v3::Request::new(room.to_owned(), StateEventType::RoomEncryption, String::new());
        match self.send(as_user, req).await {
            Ok(_) => Ok(true),
            Err(e) if matches!(error_kind(&e), Some(ErrorKind::NotFound)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// A room's state event of `kind` (empty state key) as the full event, `None` when unset.
    pub async fn state_event(&self, as_user: &UserId, room: &RoomId, kind: StateEventType) -> Result<Option<Value>> {
        let mut req = state::get_state_event_for_key::v3::Request::new(room.to_owned(), kind, String::new());
        req.format = state::get_state_event_for_key::v3::StateEventFormat::Event;
        match self.send(as_user, req).await {
            Ok(r) => Ok(Some(serde_json::from_str(r.event_or_content.get())?)),
            Err(e) if matches!(error_kind(&e), Some(ErrorKind::NotFound)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `user`'s power level in `room`, read as `as_user`.
    pub async fn power_level(&self, as_user: &UserId, room: &RoomId, user: &UserId) -> Result<i64> {
        let create = self.state_event(as_user, room, StateEventType::RoomCreate).await?.ok_or_else(|| anyhow!("{room} has no create event"))?;
        let levels = self.state_event(as_user, room, StateEventType::RoomPowerLevels).await?;
        Ok(power_of(&create, levels.as_ref(), user.as_str()))
    }

    /// Send an already encrypted (`m.room.encrypted`) event.
    pub async fn send_encrypted(&self, as_user: &UserId, room: &RoomId, content: Raw<AnyMessageLikeEventContent>, ts: Option<u64>) -> Result<OwnedEventId> {
        let mut req = message::send_message_event::v3::Request::new_raw(room.to_owned(), TransactionId::new(), ruma::events::MessageLikeEventType::RoomEncrypted, content);
        req.timestamp = ts.and_then(ruma::UInt::new).map(MilliSecondsSinceUnixEpoch);
        Ok(self.send(as_user, req).await?.event_id)
    }

    /// Users joined to or invited into `room`: who an encrypted message must be readable by.
    pub async fn joined_and_invited(&self, as_user: &UserId, room: &RoomId) -> Result<Vec<OwnedUserId>> {
        use ruma::events::room::member::{MembershipState, RoomMemberEvent};
        let resp = self.send(as_user, membership::get_member_events::v3::Request::new(room.to_owned())).await?;
        let mut users = Vec::new();
        for raw in resp.chunk {
            let ev: RoomMemberEvent = raw.deserialize()?;
            if matches!(ev.membership(), MembershipState::Join | MembershipState::Invite) {
                users.push(ev.state_key().clone());
            }
        }
        Ok(users)
    }

    pub async fn joined_members(&self, as_user: &UserId, room: &RoomId) -> Result<Vec<OwnedUserId>> {
        Ok(self.send(as_user, membership::joined_members::v3::Request::new(room.to_owned())).await?.joined.into_keys().collect())
    }
}

/// A user's power level from the room's create and power-levels events (full events, or bare
/// content from a server that ignores `format=event`). From room version 12 the creators outrank
/// everyone and are not listed in the power levels.
pub fn power_of(create: &Value, levels: Option<&Value>, user: &str) -> i64 {
    let content = create.get("content").unwrap_or(create);
    let creators: Vec<&str> = create["sender"]
        .as_str()
        .into_iter()
        .chain(content["creator"].as_str())
        .chain(content["additional_creators"].as_array().into_iter().flatten().filter_map(Value::as_str))
        .collect();
    let creator = creators.contains(&user);
    let version = content["room_version"].as_str().unwrap_or("1");
    if creator && !matches!(version.parse::<u32>(), Ok(v) if v < 12) {
        return i64::MAX;
    }
    match levels {
        Some(l) => {
            let l = l.get("content").unwrap_or(l);
            l["users"].get(user).and_then(Value::as_i64).or_else(|| l["users_default"].as_i64()).unwrap_or(0)
        }
        // No power levels yet: the creator rules.
        None if creator => 100,
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_levels_and_creators() {
        let v10 = json!({"sender": "@c:x", "content": {"room_version": "10", "creator": "@c:x"}});
        let levels = json!({"content": {"users": {"@a:x": 100, "@c:x": 50}, "users_default": 10}});
        assert_eq!(power_of(&v10, Some(&levels), "@a:x"), 100);
        assert_eq!(power_of(&v10, Some(&levels), "@c:x"), 50, "before v12 the creator is just listed");
        assert_eq!(power_of(&v10, Some(&levels), "@z:x"), 10);
        assert_eq!(power_of(&v10, None, "@c:x"), 100);
        let v12 = json!({"sender": "@c:x", "content": {"room_version": "12", "additional_creators": ["@d:x"]}});
        assert_eq!(power_of(&v12, Some(&levels), "@c:x"), i64::MAX);
        assert_eq!(power_of(&v12, Some(&levels), "@d:x"), i64::MAX);
        assert_eq!(power_of(&v12, Some(&levels), "@a:x"), 100);
        // Bare content (no `format=event`): no sender, so only the listed levels count.
        assert_eq!(power_of(&json!({"room_version": "12"}), Some(&levels), "@c:x"), 50);
    }

    #[test]
    fn media_links_are_signed_per_file() {
        let key = [7; 32];
        let mxc: &ruma::MxcUri = "mxc://example.org/abc-DEF_1".into();
        let link = media_link("https://br.example/", &key, mxc).unwrap();
        let sig = media_sig(&key, "example.org", "abc-DEF_1").to_hex();
        assert_eq!(link, format!("https://br.example/_maplesyrup/media/example.org/abc-DEF_1/{sig}"));
        assert_ne!(media_sig(&key, "example.org", "other"), media_sig(&key, "example.org", "abc-DEF_1"));
        assert_ne!(media_sig(&[8; 32], "example.org", "abc-DEF_1"), media_sig(&key, "example.org", "abc-DEF_1"));
        assert!(media_link("https://br.example", &key, "not-mxc".into()).is_none());
    }
}

// ---- appservice HTTP server

/// An event from a transaction, parsed, plus its JSON (encrypted events are decrypted from it).
pub type Incoming = (AnyTimelineEvent, Raw<AnyTimelineEvent>);

/// What the appservice HTTP server needs.
pub type Receipt = (ruma::OwnedRoomId, OwnedUserId, ruma::OwnedEventId);

#[derive(Clone)]
pub struct AsState {
    pub hs_token: String,
    pub db: Db,
    pub tx: mpsc::UnboundedSender<Incoming>,
    /// Public read receipts (room, reader, event read), from the transactions' ephemeral events.
    pub receipts: mpsc::UnboundedSender<Receipt>,
    /// Client and identity used to fetch media for links.
    pub mx: Matrix,
    pub bot: OwnedUserId,
    pub media_key: std::sync::Arc<zeroize::Zeroizing<[u8; 32]>>,
    /// Opens the keys of files from encrypted rooms.
    pub mk: std::sync::Arc<crate::crypto::MasterKey>,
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
        if st.tx.send((ev, raw)).is_err() {
            return err(StatusCode::SERVICE_UNAVAILABLE, "M_UNKNOWN");
        }
    }
    // Read receipts (public ones only: a private receipt is not to be shown to others).
    for raw in parsed.ephemeral {
        let Ok(push_events::v1::EphemeralData::Receipt(r)) = raw.deserialize() else { continue };
        for (event, by_type) in r.content.0 {
            for user in by_type.get(&ruma::events::receipt::ReceiptType::Read).into_iter().flat_map(|u| u.keys()) {
                let _ = st.receipts.send((r.room_id.clone(), user.clone(), event.clone()));
            }
        }
    }
    (StatusCode::OK, Json(json!({})))
}

async fn user_query(State(st): State<AsState>, Path(user): Path<String>, q: Q, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    if !authorized(&st, &headers, &q) {
        return err(StatusCode::FORBIDDEN, "M_FORBIDDEN");
    }
    // Only puppets the bridge already knows exist; unknown ones would have no River member behind them.
    let known = match st.db.matrix_puppet(&user).await {
        Ok(Some(_)) => Ok(true),
        Ok(None) => st.db.radica_puppet(&user).await.map(|p| p.is_some()),
        Err(e) => Err(e),
    };
    match known {
        Ok(true) => (StatusCode::OK, Json(json!({}))),
        Ok(false) => err(StatusCode::NOT_FOUND, "M_NOT_FOUND"),
        Err(e) => {
            tracing::error!("user query {user}: {e:#}");
            err(StatusCode::INTERNAL_SERVER_ERROR, "M_UNKNOWN")
        }
    }
}

/// A file the bridge linked in River. The signature proves the bridge made the link, so this is
/// not an open proxy to the homeserver's media.
async fn media(State(st): State<AsState>, Path((server, id, sig)): Path<(String, String, String)>) -> axum::response::Response {
    use axum::response::IntoResponse;
    // blake3::Hash compares in constant time.
    if blake3::Hash::from_hex(&sig).ok() != Some(media_sig(&st.media_key, &server, &id)) {
        return err(StatusCode::FORBIDDEN, "M_FORBIDDEN").into_response();
    }
    // ponytail: buffers the whole file (ruma's response type); stream it if large files matter.
    match st.mx.download(&st.bot, &server, &id).await {
        Ok(mut f) => {
            // A file from an encrypted room: the homeserver has ciphertext, decrypt it here.
            let mxc = format!("mxc://{server}/{id}");
            match decrypt_media(&st, &mxc, &f.file).await {
                Ok(Some((plain, mimetype))) => {
                    f.file = plain;
                    f.content_type = mimetype.or(Some("application/octet-stream".into()));
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::error!("decrypting media {mxc}: {e:#}");
                    return err(StatusCode::BAD_GATEWAY, "M_UNKNOWN").into_response();
                }
            }
            let mut headers = HeaderMap::new();
            let ct = f.content_type.as_deref().unwrap_or("application/octet-stream");
            headers.insert(http::header::CONTENT_TYPE, ct.parse().unwrap_or(http::HeaderValue::from_static("application/octet-stream")));
            if let Some(d) = f.content_disposition.and_then(|d| d.to_string().parse().ok()) {
                headers.insert(http::header::CONTENT_DISPOSITION, d);
            }
            // Uploaded HTML must not run script on the bridge's origin.
            headers.insert(http::header::X_CONTENT_TYPE_OPTIONS, http::HeaderValue::from_static("nosniff"));
            headers.insert(http::header::CONTENT_SECURITY_POLICY, http::HeaderValue::from_static("sandbox; default-src 'none'"));
            (StatusCode::OK, headers, f.file).into_response()
        }
        Err(e) if matches!(error_kind(&e), Some(ErrorKind::NotFound)) => err(StatusCode::NOT_FOUND, "M_NOT_FOUND").into_response(),
        Err(e) => {
            tracing::error!("fetching media {server}/{id}: {e:#}");
            err(StatusCode::BAD_GATEWAY, "M_UNKNOWN").into_response()
        }
    }
}

/// Plaintext and mimetype of a file the bridge linked from an encrypted room; `None` if the file
/// was not encrypted.
async fn decrypt_media(st: &AsState, mxc: &str, ciphertext: &[u8]) -> Result<Option<(Vec<u8>, Option<String>)>> {
    use std::io::Read;
    let Some((sealed, mimetype)) = st.db.encrypted_media(mxc).await? else { return Ok(None) };
    let json = st.mk.open(&format!("encrypted_media|{mxc}"), &sealed)?;
    let file: ruma::events::room::EncryptedFile = serde_json::from_slice(&json)?;
    let mut reader = std::io::Cursor::new(ciphertext);
    let mut plain = Vec::new();
    matrix_sdk_crypto::AttachmentDecryptor::new(&mut reader, file.into())
        .map_err(|e| anyhow!("{e}"))?
        .read_to_end(&mut plain)
        .context("decrypting (wrong key, or the file was changed)")?;
    Ok(Some((plain, mimetype)))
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

/// Serve the appservice API (events go to `st.tx`) and the media links.
pub async fn serve(listener: tokio::net::TcpListener, st: AsState) -> Result<()> {
    let app = Router::new()
        .route("/_maplesyrup/media/{server}/{id}/{sig}", get(media))
        .route("/_matrix/app/v1/transactions/{txn}", put(transaction))
        .route("/transactions/{txn}", put(transaction))
        .route("/_matrix/app/v1/users/{user}", get(user_query))
        .route("/_matrix/app/v1/rooms/{alias}", get(not_found))
        .route("/_matrix/app/v1/ping", post(ping))
        .with_state(st);
    axum::serve(listener, app).await.map_err(|e| anyhow!(e))
}
