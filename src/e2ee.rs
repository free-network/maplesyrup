//! End-to-end encryption for the Matrix side: one Olm/Megolm identity (`OlmMachine`) per Matrix
//! user the bridge acts as, each with its own device and SQLite crypto store under
//! `data_dir/crypto/<localpart>`, sealed with a key derived from the master key.
//!
//! Continuwuity does not push to-device messages, device lists or key counts to appservices
//! (MSC2409/MSC3202), so every machine is fed by a `/sync` masquerading as its device that
//! filters out room events (`tests/e2e/capabilities.rs` checks both facts).
//! ponytail: one long-poll per user with a device; when the homeserver pushes that traffic in
//! transactions, feed the machines from there and drop the loops.
use crate::matrix::Matrix;
use anyhow::{anyhow, Context, Result};
use matrix_sdk_crypto::types::events::room::encrypted::EncryptedEvent;
use matrix_sdk_crypto::types::requests::AnyOutgoingRequest;
use matrix_sdk_crypto::{DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, MegolmError, OlmMachine, OlmMachineBuilder, TrustRequirement};
use matrix_sdk_sqlite::SqliteCryptoStore;
use ruma::api::client::filter::{FilterDefinition, RoomEventFilter, RoomFilter};
use ruma::api::client::keys::{get_keys, upload_signing_keys};
use ruma::api::client::sync::sync_events;
use ruma::api::client::to_device::send_event_to_device;
use ruma::events::{AnyMessageLikeEventContent, AnyTimelineEvent};
use ruma::serde::Raw;
use ruma::{DeviceId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// The device id of every user the bridge encrypts as (device ids are per user).
pub const DEVICE: &str = "MAPLESYRUP";

fn device() -> &'static DeviceId {
    DEVICE.into()
}

/// The bridge decrypts everything and only bridges between people who already share a room, so
/// it does not demand cross-signed senders. Clients make their own trust decisions.
fn decryption_settings() -> DecryptionSettings {
    DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted }
}

#[derive(Clone)]
struct Machine {
    olm: OlmMachine,
    /// Serialises outgoing requests: the machine hands out the same pending request until it is
    /// marked as sent, so two concurrent drains would upload keys twice.
    busy: Arc<Mutex<()>>,
}

pub struct Crypto {
    mx: Matrix,
    dir: PathBuf,
    store_key: Arc<Zeroizing<[u8; 32]>>,
    machines: Mutex<HashMap<OwnedUserId, Machine>>,
    /// Rooms that just received room keys, so held-back events there can be retried.
    keys_tx: mpsc::UnboundedSender<OwnedRoomId>,
    loops: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for Crypto {
    fn drop(&mut self) {
        for h in self.loops.lock().unwrap().drain(..) {
            h.abort();
        }
    }
}

/// Outcome of decrypting an event.
pub enum Decrypted {
    Event(Raw<AnyTimelineEvent>),
    /// The room key has not arrived yet: retry when keys for this room come in.
    MissingKey,
}

impl Crypto {
    pub fn new(mx: Matrix, dir: PathBuf, store_key: Zeroizing<[u8; 32]>, keys_tx: mpsc::UnboundedSender<OwnedRoomId>) -> Self {
        Self { mx, dir, store_key: Arc::new(store_key), machines: Mutex::default(), keys_tx, loops: Default::default() }
    }

    /// Start every user that already has a crypto store, so their keys keep flowing.
    pub async fn resume(&self, server_name: &str) -> Result<()> {
        let Ok(entries) = std::fs::read_dir(&self.dir) else { return Ok(()) };
        for e in entries {
            let name = e?.file_name().into_string().map_err(|n| anyhow!("crypto store dir {n:?} is not UTF-8"))?;
            let user = UserId::parse(format!("@{name}:{server_name}")).with_context(|| format!("crypto store dir {name}"))?;
            self.machine(&user).await?;
        }
        Ok(())
    }

    /// `user`'s machine: on first use creates the device, opens the store, uploads keys and starts
    /// its sync loop.
    async fn machine(&self, user: &UserId) -> Result<Machine> {
        let mut machines = self.machines.lock().await;
        if let Some(m) = machines.get(user) {
            return Ok(m.clone());
        }
        self.mx.ensure_device(user, device()).await.with_context(|| format!("creating the encryption device of {user}"))?;
        let dir = self.dir.join(user.localpart());
        crate::river::create_private_dir_all(&dir)?;
        let store = SqliteCryptoStore::open_with_key(&dir, Some(&self.store_key[..])).await.with_context(|| format!("opening crypto store {}", dir.display()))?;
        let olm = OlmMachineBuilder::new(user, device()).with_crypto_store(store).build().await?;
        let m = Machine { olm, busy: Arc::default() };
        drain(&self.mx, user, &m).await.with_context(|| format!("uploading the encryption keys of {user}"))?;
        let status = m.olm.cross_signing_status().await;
        if !(status.has_master && status.has_self_signing) {
            // Not fatal: encryption works without it, clients just show the device as unverified.
            if let Err(e) = self.cross_sign(user, &m).await {
                tracing::warn!("{user}: cross-signing not set up, so its device shows as unverified: {e:#}");
            }
        }
        let handle = tokio::spawn(sync_loop(self.mx.clone(), user.to_owned(), m.clone(), self.keys_tx.clone()));
        self.loops.lock().unwrap().push(handle);
        machines.insert(user.to_owned(), m.clone());
        tracing::info!("end-to-end encryption ready for {user}");
        Ok(m)
    }

    /// Give `user` a cross-signing identity and sign its device with it, so clients show the
    /// bridge's devices as verified by their owner (appservice users need no interactive auth).
    async fn cross_sign(&self, user: &UserId, m: &Machine) -> Result<()> {
        let _busy = m.busy.lock().await;
        let reqs = m.olm.bootstrap_cross_signing(false).await?;
        if let Some(r) = &reqs.upload_keys_req {
            if let AnyOutgoingRequest::KeysUpload(req) = r.request() {
                m.olm.mark_request_as_sent(r.request_id(), &self.mx.send_as(user, Some(device()), req.clone()).await?).await?;
            }
        }
        self.mx.send_as(user, Some(device()), upload_signing_keys::v3::Request::from(&reqs.upload_signing_keys_req)).await.context("uploading cross-signing keys")?;
        self.mx.send_as(user, Some(device()), reqs.upload_signatures_req.clone()).await.context("uploading the device signature")?;
        Ok(())
    }

    /// Make sure `user` can receive keys in encrypted rooms (it has a device with uploaded keys).
    pub async fn prepare(&self, user: &UserId) -> Result<()> {
        self.machine(user).await.map(drop)
    }

    /// Encrypt an event as `user` for everyone in `room`, invited users included (a DM's first
    /// message is sent before the other side has joined), then send it.
    pub async fn send(&self, user: &UserId, room: &RoomId, event_type: &str, content: &Raw<AnyMessageLikeEventContent>, ts: Option<u64>) -> Result<OwnedEventId> {
        let m = self.machine(user).await?;
        let members = self.mx.joined_and_invited(user, room).await?;
        {
            let _busy = m.busy.lock().await;
            m.olm.update_tracked_users(members.iter().map(|u| u.as_ref())).await?;
        }
        drain(&self.mx, user, &m).await?; // device keys of the members
        {
            let _busy = m.busy.lock().await;
            if let Some((txn, req)) = m.olm.get_missing_sessions(members.iter().map(|u| u.as_ref())).await? {
                let resp = self.mx.send_as(user, Some(device()), req).await?;
                m.olm.mark_request_as_sent(&txn, &resp).await?;
            }
            for req in m.olm.share_room_key(room, members.iter().map(|u| u.as_ref()), EncryptionSettings::default()).await? {
                let resp = self.mx.send_as(user, Some(device()), to_device(&req)).await?;
                m.olm.mark_request_as_sent(&req.txn_id, &resp).await?;
            }
        }
        let encrypted = m.olm.encrypt_room_event_raw(room, event_type, content).await?;
        self.mx.send_encrypted(user, room, encrypted.content.cast_unchecked(), ts).await
    }

    /// Decrypt an event with `user`'s keys (a member of the room).
    pub async fn decrypt(&self, user: &UserId, room: &RoomId, event: &Raw<EncryptedEvent>) -> Result<Decrypted> {
        let m = self.machine(user).await?;
        match m.olm.decrypt_room_event(event, room, &decryption_settings()).await {
            Ok(d) => Ok(Decrypted::Event(d.event)),
            Err(MegolmError::MissingRoomKey(_)) => Ok(Decrypted::MissingKey),
            Err(e) => Err(anyhow!("decrypting: {e}")),
        }
    }
}

fn to_device(req: &matrix_sdk_crypto::types::requests::ToDeviceRequest) -> send_event_to_device::v3::Request {
    send_event_to_device::v3::Request::new_raw(req.event_type.clone(), req.txn_id.clone(), req.messages.clone())
}

/// Send everything the machine wants sent (key uploads and queries, Olm sessions, to-device).
async fn drain(mx: &Matrix, user: &UserId, m: &Machine) -> Result<()> {
    let _busy = m.busy.lock().await;
    let dev = Some(device());
    for r in m.olm.outgoing_requests().await? {
        let id = r.request_id();
        match r.request() {
            AnyOutgoingRequest::KeysUpload(req) => m.olm.mark_request_as_sent(id, &mx.send_as(user, dev, req.clone()).await?).await?,
            AnyOutgoingRequest::KeysQuery(q) => {
                let mut req = get_keys::v3::Request::new();
                req.device_keys = q.device_keys.clone();
                m.olm.mark_request_as_sent(id, &mx.send_as(user, dev, req).await?).await?
            }
            AnyOutgoingRequest::KeysClaim(req) => m.olm.mark_request_as_sent(id, &mx.send_as(user, dev, req.clone()).await?).await?,
            AnyOutgoingRequest::ToDeviceRequest(req) => m.olm.mark_request_as_sent(id, &mx.send_as(user, dev, to_device(req)).await?).await?,
            AnyOutgoingRequest::SignatureUpload(req) => m.olm.mark_request_as_sent(id, &mx.send_as(user, dev, req.clone()).await?).await?,
            // ponytail: in-room verification is not supported; the bridge's devices stay unverified.
            AnyOutgoingRequest::RoomMessage(_) => tracing::debug!("{user}: dropping an in-room verification message"),
        }
    }
    Ok(())
}

/// Keep `user`'s machine fed with its device's to-device messages, key counts and device lists.
async fn sync_loop(mx: Matrix, user: OwnedUserId, m: Machine, keys_tx: mpsc::UnboundedSender<OwnedRoomId>) {
    let mut room = RoomFilter::empty();
    room.timeline = RoomEventFilter::ignore_all();
    room.state = RoomEventFilter::ignore_all();
    room.ephemeral = RoomEventFilter::ignore_all();
    room.account_data = RoomEventFilter::ignore_all();
    let mut filter = FilterDefinition::empty();
    filter.room = room;
    let mut since = m.olm.store().next_batch_token().await.ok().flatten();
    loop {
        let mut req = sync_events::v3::Request::new();
        req.filter = Some(sync_events::v3::Filter::FilterDefinition(filter.clone()));
        req.since = since.clone();
        req.timeout = Some(Duration::from_secs(30));
        let res = async {
            let resp = mx.send_as(&user, Some(device()), req).await?;
            let changes = EncryptionSyncChanges {
                to_device_events: resp.to_device.events,
                changed_devices: &resp.device_lists,
                one_time_keys_counts: &resp.device_one_time_keys_count,
                unused_fallback_keys: resp.device_unused_fallback_key_types.as_deref(),
                next_batch_token: Some(resp.next_batch.clone()),
            };
            let (_, room_keys) = {
                let _busy = m.busy.lock().await;
                m.olm.receive_sync_changes(changes, &decryption_settings()).await?
            };
            for k in room_keys {
                let _ = keys_tx.send(k.room_id);
            }
            drain(&mx, &user, &m).await?;
            Ok::<_, anyhow::Error>(resp.next_batch)
        }
        .await;
        match res {
            Ok(next) => since = Some(next),
            Err(e) => {
                tracing::warn!("encryption sync for {user} failed: {e:#}; retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
