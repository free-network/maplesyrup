//! One complete test world: Freenet node, homeserver, bridge, and helpers for actors on both sides.
use crate::harness::*;
use ed25519_dalek::{SigningKey, VerifyingKey};
use maplesyrup::bridge::{self, Running};
use maplesyrup::config::Config;
use maplesyrup::crypto::MasterKey;
use maplesyrup::river::{self, RoomItem};
use river_core::room_state::direct_messages::{compose_direct_message, DirectMessagesDelta};
use river_core::room_state::ChatRoomStateV1Delta;
use riverctl::api::ApiClient;
use serde_json::json;
use std::path::PathBuf;

pub struct Env {
    pub dir: tempfile::TempDir,
    /// The `freenet local` node, unless the test brought its own network.
    _node: Option<Freenet>,
    /// Websocket URL River users connect to by default (the bridge's node).
    pub node_url: String,
    pub hs: Continuwuity,
    pub cfg: Config,
    pub bot: String,
    bridge: Option<Running>,
}

fn default_permissions() -> String {
    format!("{SERVER:?} = \"user\"\n\"@admin:{SERVER}\" = \"admin\"\n")
}

/// SQLite file by default. With MAPLESYRUP_TEST_POSTGRES=postgres://user@host:port (no database),
/// each test gets a fresh Postgres database.
async fn database_url(dir: &std::path::Path) -> String {
    match std::env::var("MAPLESYRUP_TEST_POSTGRES") {
        Ok(base) => {
            use sqlx::Connection;
            let base = base.trim_end_matches('/');
            let name = format!("ms_{}", rand::random::<u32>());
            let mut c = sqlx::PgConnection::connect(&format!("{base}/postgres")).await.expect("connecting to MAPLESYRUP_TEST_POSTGRES");
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut c).await.unwrap();
            format!("{base}/{name}")
        }
        Err(_) => format!("sqlite://{}?mode=rwc", dir.join("bridge.db").display()),
    }
}

impl Env {
    pub async fn new() -> Self {
        Self::with_permissions(&default_permissions()).await
    }

    /// The default world plus extra config tables (appended after `[permissions]`).
    #[allow(dead_code)]
    pub async fn with_config(extra: &str) -> Self {
        Self::with_permissions(&format!("{}{extra}", default_permissions())).await
    }

    pub async fn with_permissions(permissions: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let node = Freenet::start(dir.path()).await.unwrap();
        let url = node.url.clone();
        Self::build(dir, Some(node), url, permissions).await
    }

    /// The bridge on an existing node, e.g. one peer of a multi-node network.
    #[allow(dead_code)]
    pub async fn on_node(node_url: &str) -> Self {
        Self::build(tempfile::tempdir().unwrap(), None, node_url.into(), &format!("{SERVER:?} = \"user\"\n")).await
    }

    async fn build(dir: tempfile::TempDir, node: Option<Freenet>, node_url: String, permissions: &str) -> Self {
        let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "maplesyrup=debug,warn".into())).with_test_writer().try_init();
        let key = dir.path().join("master.key");
        MasterKey::generate(&key).unwrap();
        let db = database_url(dir.path()).await;
        let port = free_port();
        let cfg_text = format!(
            "database = {db:?}\ndata_dir = {data:?}\n[matrix]\nhomeserver_url = \"http://placeholder\"\nserver_name = {SERVER:?}\n\
             as_token = \"as-{a}\"\nhs_token = \"hs-{h}\"\nlisten = \"127.0.0.1:{port}\"\nmedia_url_base = \"http://127.0.0.1:{port}\"\n\
             [river]\nnode_url = {node:?}\n\
             [keys]\nsource = {{ file = {key:?} }}\n[permissions]\n{permissions}",
            data = dir.path().join("bridge-data"),
            a = rand::random::<u64>(),
            h = rand::random::<u64>(),
            node = node_url,
        );
        let mut cfg: Config = toml::from_str(&cfg_text).unwrap();
        let hs = Continuwuity::start(dir.path(), &cfg.registration_yaml()).await.unwrap();
        cfg.matrix.homeserver_url = hs.url.clone();
        let bot = cfg.bot_mxid();
        let mut env = Self { dir, _node: node, node_url, hs, cfg, bot, bridge: None };
        env.start_bridge().await;
        env
    }

    pub async fn start_bridge(&mut self) {
        assert!(self.bridge.is_none());
        self.bridge = Some(bridge::start(self.cfg.clone()).await.unwrap());
    }

    pub async fn stop_bridge(&mut self) {
        self.bridge.take().expect("bridge running").stop().await;
    }

    pub async fn mx_user(&self, name: &str) -> MxUser {
        MxUser::register(&self.hs.url, name).await
    }

    pub async fn river_user(&self, name: &str) -> RiverUser {
        self.river_user_at(name, &self.node_url).await
    }

    /// A River user on a given node.
    pub async fn river_user_at(&self, name: &str, node_url: &str) -> RiverUser {
        let dir = self.dir.path().join(format!("river-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let api = ApiClient::new(node_url, Default::default(), Some(dir.to_str().unwrap())).await.unwrap();
        RiverUser { api, dir }
    }

    /// The Matrix puppet of a Radica person (64-hex key).
    pub fn puppet_of_radica(&self, pk: &str) -> String {
        let vk = maplesyrup::radica::crypto::parse_pub(pk).unwrap();
        format!("@{}:{SERVER}", maplesyrup::format::puppet_localpart(&self.cfg.radica.puppet_prefix, &vk))
    }

    pub fn puppet_of(&self, vk: &VerifyingKey) -> String {
        format!("@{}:{SERVER}", maplesyrup::format::puppet_localpart(&self.cfg.matrix.puppet_prefix, vk))
    }

    /// A DM room between `user` and the bridge bot.
    pub async fn bot_dm(&self, user: &MxUser) -> String {
        let room = user.create_room(json!({"is_direct": true, "invite": [self.bot], "preset": "trusted_private_chat"})).await;
        eventually(30, "bot joins the DM", || async { user.joined_members(&room).await.contains(&self.bot).then_some(()) }).await;
        room
    }

    /// Link a River room through the bot DM; returns the new portal room (joined).
    pub async fn link(&self, user: &MxUser, dm: &str, invitation: &str) -> String {
        user.text(dm, &format!("link {invitation}")).await;
        user.wait_notice(dm, "Linked River room").await;
        user.accept_invite(30).await
    }
}

pub struct RiverUser {
    pub api: ApiClient,
    #[allow(dead_code)]
    dir: PathBuf,
}

impl RiverUser {
    pub async fn create_room(&self, name: &str, nick: &str) -> VerifyingKey {
        self.api.create_room(name.into(), nick.into(), false).await.unwrap().0
    }

    pub async fn invite(&self, owner: &VerifyingKey) -> String {
        self.api.create_invitation(owner).await.unwrap()
    }

    pub fn key(&self, owner: &VerifyingKey) -> SigningKey {
        self.api.storage().get_room(owner).unwrap().unwrap().0
    }

    pub fn vk(&self, owner: &VerifyingKey) -> VerifyingKey {
        self.key(owner).verifying_key()
    }

    pub async fn send(&self, owner: &VerifyingKey, text: &str) -> String {
        river::msg_id_str(&self.api.send_message(owner, text.into()).await.unwrap())
    }

    /// Subscribe this user's node to the room, as River clients do. On a single local node it makes
    /// no difference; on a network a node only receives others' updates for rooms it follows.
    #[allow(dead_code)]
    pub async fn follow(&self, owner: &VerifyingKey) {
        self.api.get_room(owner, true).await.unwrap();
    }

    pub async fn items(&self, owner: &VerifyingKey) -> Vec<RoomItem> {
        let st = self.api.get_room(owner, false).await.unwrap();
        river::room_items(&st, owner, &self.secrets_for(&st, owner))
    }

    /// The secrets this user can read a private room with (empty for public rooms).
    pub fn secrets_for(&self, st: &river_core::room_state::ChatRoomStateV1, owner: &VerifyingKey) -> river::Secrets {
        let inv = self.api.storage().get_invitation_secrets(owner).unwrap_or_default();
        riverctl::private_room::collect_secrets_for_room(st, &self.key(owner), &inv)
    }

    /// A member's nickname as this user reads it.
    pub async fn nickname(&self, owner: &VerifyingKey, member: &VerifyingKey) -> Option<String> {
        let st = self.state(owner).await;
        river::nickname(&st, member.into(), &self.secrets_for(&st, owner))
    }

    pub async fn create_private_room(&self, name: &str, nick: &str) -> VerifyingKey {
        self.api.create_room(name.into(), nick.into(), true).await.unwrap().0
    }

    pub async fn state(&self, owner: &VerifyingKey) -> river_core::room_state::ChatRoomStateV1 {
        self.api.get_room(owner, false).await.unwrap()
    }

    /// Send a River DM like riverctl's `dm send` (raw UTF-8 body).
    pub async fn dm(&self, owner: &VerifyingKey, to: &VerifyingKey, text: &str) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let auth = compose_direct_message(&self.key(owner), to, owner, now, now, text.as_bytes()).unwrap();
        let delta = ChatRoomStateV1Delta { direct_messages: Some(DirectMessagesDelta { new_messages: vec![auth], advanced_purges: vec![] }), ..Default::default() };
        self.api.send_state_delta(owner, &delta).await.unwrap();
    }

    /// Text DMs addressed to this user, decrypted.
    pub async fn dms(&self, owner: &VerifyingKey) -> Vec<(VerifyingKey, String)> {
        let st = self.state(owner).await;
        let key = self.key(owner);
        river::dm_items(&st, owner)
            .into_iter()
            .filter(|d| d.recipient == key.verifying_key())
            .filter_map(|d| match d.open(&key).unwrap() {
                river::DmBody::Text(t) => Some((d.sender, t)),
                _ => None,
            })
            .collect()
    }

    /// How many DMs this user sent in `owner`'s room River still holds.
    pub async fn sent_dm_count(&self, owner: &VerifyingKey) -> usize {
        let me = self.vk(owner);
        river::dm_items(&self.state(owner).await, owner).iter().filter(|d| d.sender == me).count()
    }

    /// Send an invitation to room `target` over a DM, like riverctl's `dm invite`.
    pub async fn dm_invite(&self, owner: &VerifyingKey, to: &VerifyingKey, target: &VerifyingKey, message: &str) {
        use river_core::room_state::dm_body::{encode_body, DirectMessageBody, InvitePayload};
        let inv = river::decode_invitation(&self.invite(target).await).unwrap();
        let mut invitation_payload = Vec::new();
        ciborium::ser::into_writer(&inv, &mut invitation_payload).unwrap();
        let body = encode_body(&DirectMessageBody::Invite(Box::new(InvitePayload { room_owner_vk: *target, invitation_payload, personal_message: Some(message.into()) }))).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let auth = compose_direct_message(&self.key(owner), to, owner, now, now, &body).unwrap();
        let delta = ChatRoomStateV1Delta { direct_messages: Some(DirectMessagesDelta { new_messages: vec![auth], advanced_purges: vec![] }), ..Default::default() };
        self.api.send_state_delta(owner, &delta).await.unwrap();
    }
}

/// A River room owned by `alice`, bridged by Matrix user `bob`.
pub struct Linked {
    pub alice: RiverUser,
    pub owner: VerifyingKey,
    pub bob: crate::harness::MxUser,
    pub dm: String,
    pub portal: String,
    pub puppet: String,
}

impl Env {
    pub async fn linked(&self) -> Linked {
        let alice = self.river_user("alice").await;
        let owner = alice.create_room("cafe", "alice").await;
        let bob = self.mx_user("bob").await;
        let dm = self.bot_dm(&bob).await;
        let portal = self.link(&bob, &dm, &alice.invite(&owner).await).await;
        let puppet = self.puppet_of(&alice.vk(&owner));
        Linked { alice, owner, bob, dm, portal, puppet }
    }
}

impl Linked {
    /// Wait for a Matrix event from the alice puppet matching `pred`.
    pub async fn mx_event(&self, what: &str, pred: impl Fn(&serde_json::Value) -> bool) -> serde_json::Value {
        crate::harness::eventually(30, what, || async { self.bob.messages(&self.portal).await.into_iter().find(|e| e["sender"] == self.puppet && pred(e)) }).await
    }

    /// Wait for a River item matching `pred`.
    pub async fn river_item(&self, what: &str, pred: impl Fn(&RoomItem) -> bool) -> RoomItem {
        crate::harness::eventually(30, what, || async { self.alice.items(&self.owner).await.into_iter().find(|i| pred(i)) }).await
    }
}
