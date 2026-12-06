//! Persistence through sqlx's `Any` driver: SQLite or Postgres picked by URL.
//!
//! Queries use `$1, $2, …` in ascending order, which both backends accept.
use crate::crypto::MasterKey;
use anyhow::{bail, Context, Result};
use sqlx::any::{install_default_drivers, AnyPoolOptions};
use sqlx::{AnyPool, AssertSqlSafe};

mod radica;
pub use radica::{RadicaDm, RadicaPersona, RadicaPortal, RadicaPuppet};

static SQLITE: sqlx::migrate::Migrator = sqlx::migrate!("migrations/sqlite");
static POSTGRES: sqlx::migrate::Migrator = sqlx::migrate!("migrations/postgres");

#[derive(Clone)]
pub struct Db {
    pool: AnyPool,
}

#[derive(Debug, Clone)]
pub struct Portal {
    pub room_owner: String,
    pub kind: String,
    pub matrix_room: String,
    pub bridge_key: Vec<u8>,
    pub bridge_chain: Vec<u8>,
    pub created_by: String,
    /// Time (ms) of the newest River message the bridge has seen.
    pub last_river_at: Option<i64>,
    /// Sealed secrets of a private room from the bridge's invitation.
    pub invitation_secrets: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct RiverPuppet {
    pub room_owner: String,
    pub matrix_user: String,
    pub river_vk: String,
    pub signing_key: Vec<u8>,
    pub nickname: String,
}

#[derive(Debug, Clone)]
pub struct MatrixPuppet {
    pub mxid: String,
    pub room_owner: String,
    pub river_vk: String,
    pub displayname: String,
}

#[derive(Debug, Clone)]
pub struct DmPortal {
    pub matrix_room: String,
    pub room_owner: String,
    pub river_vk: String,
    pub matrix_user: String,
}

#[derive(Debug, Clone)]
pub struct Reaction {
    pub matrix_event: String,
    pub room_owner: String,
    pub target: String,
    pub emoji: String,
    pub river_vk: String,
}

type PortalRow = (String, String, String, Vec<u8>, Vec<u8>, String, Option<i64>, Option<Vec<u8>>);
fn portal(r: PortalRow) -> Portal {
    Portal { room_owner: r.0, kind: r.1, matrix_room: r.2, bridge_key: r.3, bridge_chain: r.4, created_by: r.5, last_river_at: r.6, invitation_secrets: r.7 }
}
type RiverPuppetRow = (String, String, String, Vec<u8>, String);
fn river_puppet(r: RiverPuppetRow) -> RiverPuppet {
    RiverPuppet { room_owner: r.0, matrix_user: r.1, river_vk: r.2, signing_key: r.3, nickname: r.4 }
}
fn matrix_puppet(r: (String, String, String, String)) -> MatrixPuppet {
    MatrixPuppet { mxid: r.0, room_owner: r.1, river_vk: r.2, displayname: r.3 }
}
fn dm(r: (String, String, String, String)) -> DmPortal {
    DmPortal { matrix_room: r.0, room_owner: r.1, river_vk: r.2, matrix_user: r.3 }
}
fn reaction(r: (String, String, String, String, String)) -> Reaction {
    Reaction { matrix_event: r.0, room_owner: r.1, target: r.2, emoji: r.3, river_vk: r.4 }
}

const PORTAL_COLS: &str = "room_owner, kind, matrix_room, bridge_key, bridge_chain, created_by, last_river_at, invitation_secrets";
/// Linked portals only; unlinked ones have no Matrix room.
const LINKED: &str = "matrix_room IS NOT NULL";
const RP_COLS: &str = "room_owner, matrix_user, river_vk, signing_key, nickname";

/// Create a missing SQLite database file owner-only (0600 on Unix; on Windows it inherits the
/// directory's ACL). SQLite gives its -wal/-shm/-journal files the database file's mode.
fn create_sqlite_file(url: &str) -> Result<()> {
    use std::str::FromStr;
    let opts = sqlx::sqlite::SqliteConnectOptions::from_str(url).with_context(|| format!("parsing {url}"))?;
    let path = opts.get_filename();
    // sqlx names an in-memory database `file:sqlx-in-memory-N`: not a file to create.
    if path.as_os_str().is_empty() || url.contains(":memory:") || url.contains("mode=memory") || path.exists() {
        return Ok(());
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    match o.open(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
    }
}

impl Db {
    pub async fn connect(url: &str) -> Result<Self> {
        install_default_drivers();
        let sqlite = url.starts_with("sqlite:");
        let migrator = if sqlite {
            &SQLITE
        } else if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            &POSTGRES
        } else {
            bail!("unsupported database URL {url:?}: use sqlite:// or postgres://");
        };
        if sqlite {
            create_sqlite_file(url)?;
        }
        // ponytail: one connection for SQLite (also makes `sqlite::memory:` a single shared DB).
        let max = if sqlite { 1 } else { 8 };
        let pool = AnyPoolOptions::new().max_connections(max).connect(url).await.with_context(|| format!("connecting to {url}"))?;
        migrator.run(&pool).await.context("running migrations")?;
        Ok(Self { pool })
    }

    /// Record the master key id on first start; refuse a different key later.
    pub async fn check_master_key(&self, mk: &MasterKey) -> Result<()> {
        let id = mk.id().to_string();
        sqlx::query("INSERT INTO meta (k, v) VALUES ('master_key_id', $1) ON CONFLICT (k) DO NOTHING")
            .bind(&id)
            .execute(&self.pool)
            .await?;
        let (stored,): (String,) = sqlx::query_as("SELECT v FROM meta WHERE k = 'master_key_id'").fetch_one(&self.pool).await?;
        if stored != id {
            bail!("master key does not match the one this database was created with (id {stored}, got {id})");
        }
        Ok(())
    }

    // ---- portals

    pub async fn insert_portal(&self, p: &Portal) -> Result<()> {
        sqlx::query("INSERT INTO portals (room_owner, kind, matrix_room, bridge_key, bridge_chain, created_by, invitation_secrets) VALUES ($1, $2, $3, $4, $5, $6, $7)")
            .bind(&p.room_owner)
            .bind(&p.kind)
            .bind(&p.matrix_room)
            .bind(&p.bridge_key)
            .bind(&p.bridge_chain)
            .bind(&p.created_by)
            .bind(&p.invitation_secrets)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn portal(&self, room_owner: &str) -> Result<Option<Portal>> {
        let r: Option<PortalRow> = sqlx::query_as(AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM portals WHERE room_owner = $1 AND {LINKED}")))
            .bind(room_owner)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.map(portal))
    }

    pub async fn portal_by_matrix_room(&self, room: &str) -> Result<Option<Portal>> {
        let r: Option<PortalRow> = sqlx::query_as(AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM portals WHERE matrix_room = $1")))
            .bind(room)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.map(portal))
    }

    pub async fn portals(&self) -> Result<Vec<Portal>> {
        let r: Vec<PortalRow> = sqlx::query_as(AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM portals WHERE {LINKED} ORDER BY room_owner")))
            .fetch_all(&self.pool)
            .await?;
        Ok(r.into_iter().map(portal).collect())
    }

    /// An unlinked portal: its River identities are kept for a later link.
    /// Portals unlinked from Matrix: the bridge is still in their River rooms.
    pub async fn unlinked_portals(&self) -> Result<Vec<Portal>> {
        let rows: Vec<PortalRow> = sqlx::query_as(
            "SELECT room_owner, kind, '' AS matrix_room, bridge_key, bridge_chain, created_by, last_river_at, invitation_secrets FROM portals \
             WHERE matrix_room IS NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(portal).collect())
    }

    pub async fn unlinked_portal(&self, room_owner: &str) -> Result<Option<Portal>> {
        let r: Option<PortalRow> = sqlx::query_as(
            "SELECT room_owner, kind, '' AS matrix_room, bridge_key, bridge_chain, created_by, last_river_at, invitation_secrets FROM portals \
             WHERE room_owner = $1 AND matrix_room IS NULL",
        )
        .bind(room_owner)
        .fetch_optional(&self.pool)
        .await?;
        Ok(r.map(portal))
    }

    /// Stop bridging: drop everything tied to the Matrix side, keep the River identities
    /// (bridge member, sockpuppets) and the seen set.
    pub async fn unlink_portal(&self, room_owner: &str, now_ms: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE portals SET matrix_room = NULL, unlinked_at = $1 WHERE room_owner = $2").bind(now_ms).bind(room_owner).execute(&mut *tx).await?;
        for table in ["matrix_puppets", "dm_portals", "messages", "reactions"] {
            sqlx::query(AssertSqlSafe(format!("DELETE FROM {table} WHERE room_owner = $1"))).bind(room_owner).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Link an unlinked portal to a Matrix room again.
    pub async fn relink_portal(&self, room_owner: &str, matrix_room: &str, created_by: &str) -> Result<()> {
        let r = sqlx::query("UPDATE portals SET matrix_room = $1, created_by = $2, unlinked_at = NULL WHERE room_owner = $3 AND matrix_room IS NULL")
            .bind(matrix_room)
            .bind(created_by)
            .bind(room_owner)
            .execute(&self.pool)
            .await?;
        if r.rows_affected() != 1 {
            bail!("no unlinked portal for {room_owner}");
        }
        Ok(())
    }

    pub async fn set_last_river_at(&self, room_owner: &str, ms: i64) -> Result<()> {
        sqlx::query("UPDATE portals SET last_river_at = $1 WHERE room_owner = $2").bind(ms).bind(room_owner).execute(&self.pool).await?;
        Ok(())
    }

    // ---- river puppets (Matrix users in River)

    pub async fn insert_river_puppet(&self, p: &RiverPuppet) -> Result<()> {
        sqlx::query(AssertSqlSafe(format!("INSERT INTO river_puppets ({RP_COLS}) VALUES ($1, $2, $3, $4, $5)")))
            .bind(&p.room_owner)
            .bind(&p.matrix_user)
            .bind(&p.river_vk)
            .bind(&p.signing_key)
            .bind(&p.nickname)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn river_puppet(&self, room_owner: &str, matrix_user: &str) -> Result<Option<RiverPuppet>> {
        let r: Option<RiverPuppetRow> =
            sqlx::query_as(AssertSqlSafe(format!("SELECT {RP_COLS} FROM river_puppets WHERE room_owner = $1 AND matrix_user = $2")))
                .bind(room_owner)
                .bind(matrix_user)
                .fetch_optional(&self.pool)
                .await?;
        Ok(r.map(river_puppet))
    }

    pub async fn river_puppet_by_vk(&self, room_owner: &str, river_vk: &str) -> Result<Option<RiverPuppet>> {
        let r: Option<RiverPuppetRow> =
            sqlx::query_as(AssertSqlSafe(format!("SELECT {RP_COLS} FROM river_puppets WHERE room_owner = $1 AND river_vk = $2")))
                .bind(room_owner)
                .bind(river_vk)
                .fetch_optional(&self.pool)
                .await?;
        Ok(r.map(river_puppet))
    }

    pub async fn river_puppets(&self, room_owner: &str) -> Result<Vec<RiverPuppet>> {
        let r: Vec<RiverPuppetRow> = sqlx::query_as(AssertSqlSafe(format!("SELECT {RP_COLS} FROM river_puppets WHERE room_owner = $1")))
            .bind(room_owner)
            .fetch_all(&self.pool)
            .await?;
        Ok(r.into_iter().map(river_puppet).collect())
    }

    pub async fn set_river_puppet_nickname(&self, room_owner: &str, matrix_user: &str, nick: &str) -> Result<()> {
        sqlx::query("UPDATE river_puppets SET nickname = $1 WHERE room_owner = $2 AND matrix_user = $3")
            .bind(nick)
            .bind(room_owner)
            .bind(matrix_user)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // ---- matrix puppets (River members in Matrix)

    pub async fn upsert_matrix_puppet(&self, p: &MatrixPuppet) -> Result<()> {
        sqlx::query(
            "INSERT INTO matrix_puppets (mxid, room_owner, river_vk, displayname) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (mxid) DO UPDATE SET displayname = excluded.displayname",
        )
        .bind(&p.mxid)
        .bind(&p.room_owner)
        .bind(&p.river_vk)
        .bind(&p.displayname)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn matrix_puppet(&self, mxid: &str) -> Result<Option<MatrixPuppet>> {
        let r: Option<(String, String, String, String)> =
            sqlx::query_as("SELECT mxid, room_owner, river_vk, displayname FROM matrix_puppets WHERE mxid = $1")
                .bind(mxid)
                .fetch_optional(&self.pool)
                .await?;
        Ok(r.map(matrix_puppet))
    }

    pub async fn matrix_puppets(&self, room_owner: &str) -> Result<Vec<MatrixPuppet>> {
        let r: Vec<(String, String, String, String)> =
            sqlx::query_as("SELECT mxid, room_owner, river_vk, displayname FROM matrix_puppets WHERE room_owner = $1")
                .bind(room_owner)
                .fetch_all(&self.pool)
                .await?;
        Ok(r.into_iter().map(matrix_puppet).collect())
    }

    // ---- DM portals

    pub async fn dms(&self, room_owner: &str) -> Result<Vec<DmPortal>> {
        let r: Vec<(String, String, String, String)> =
            sqlx::query_as("SELECT matrix_room, room_owner, river_vk, matrix_user FROM dm_portals WHERE room_owner = $1")
                .bind(room_owner)
                .fetch_all(&self.pool)
                .await?;
        Ok(r.into_iter().map(dm).collect())
    }

    pub async fn insert_dm(&self, d: &DmPortal) -> Result<()> {
        sqlx::query("INSERT INTO dm_portals (matrix_room, room_owner, river_vk, matrix_user) VALUES ($1, $2, $3, $4)")
            .bind(&d.matrix_room)
            .bind(&d.room_owner)
            .bind(&d.river_vk)
            .bind(&d.matrix_user)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn dm_by_room(&self, matrix_room: &str) -> Result<Option<DmPortal>> {
        let r = sqlx::query_as("SELECT matrix_room, room_owner, river_vk, matrix_user FROM dm_portals WHERE matrix_room = $1")
            .bind(matrix_room)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.map(dm))
    }

    pub async fn dm_by_pair(&self, room_owner: &str, river_vk: &str, matrix_user: &str) -> Result<Option<DmPortal>> {
        let r = sqlx::query_as(
            "SELECT matrix_room, room_owner, river_vk, matrix_user FROM dm_portals \
             WHERE room_owner = $1 AND river_vk = $2 AND matrix_user = $3",
        )
        .bind(room_owner)
        .bind(river_vk)
        .bind(matrix_user)
        .fetch_optional(&self.pool)
        .await?;
        Ok(r.map(dm))
    }

    pub async fn delete_dm(&self, matrix_room: &str) -> Result<()> {
        sqlx::query("DELETE FROM dm_portals WHERE matrix_room = $1").bind(matrix_room).execute(&self.pool).await?;
        Ok(())
    }

    // ---- message id mapping

    pub async fn insert_message(&self, matrix_event: &str, matrix_room: &str, room_owner: &str, river_id: &str, part: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO messages (matrix_event, matrix_room, room_owner, river_id, part) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (matrix_event, room_owner, part) DO NOTHING",
        )
        .bind(matrix_event)
        .bind(matrix_room)
        .bind(room_owner)
        .bind(river_id)
        .bind(part)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Matrix events for a River message, first part first.
    pub async fn matrix_events(&self, room_owner: &str, river_id: &str) -> Result<Vec<(String, String)>> {
        Ok(sqlx::query_as("SELECT matrix_event, matrix_room FROM messages WHERE room_owner = $1 AND river_id = $2 ORDER BY part")
            .bind(room_owner)
            .bind(river_id)
            .fetch_all(&self.pool)
            .await?)
    }

    /// (room_owner, river_id) of a Matrix event's first part in one portal.
    pub async fn river_message(&self, matrix_event: &str, room_owner: &str) -> Result<Option<(String, String)>> {
        Ok(self.river_parts(matrix_event, room_owner).await?.into_iter().next())
    }

    /// (room_owner, river_id) of every part of a Matrix event in one portal (River room, Radica group or Radica
    /// conversation), in order. A room bridged to two networks has an event's parts for each.
    pub async fn river_parts(&self, matrix_event: &str, room_owner: &str) -> Result<Vec<(String, String)>> {
        Ok(sqlx::query_as("SELECT room_owner, river_id FROM messages WHERE matrix_event = $1 AND room_owner = $2 ORDER BY part")
            .bind(matrix_event)
            .bind(room_owner)
            .fetch_all(&self.pool)
            .await?)
    }

    // ---- reactions

    pub async fn insert_reaction(&self, r: &Reaction) -> Result<()> {
        sqlx::query(
            "INSERT INTO reactions (matrix_event, room_owner, target, emoji, river_vk) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (matrix_event, room_owner) DO NOTHING",
        )
        .bind(&r.matrix_event)
        .bind(&r.room_owner)
        .bind(&r.target)
        .bind(&r.emoji)
        .bind(&r.river_vk)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn reaction(&self, matrix_event: &str, room_owner: &str) -> Result<Option<Reaction>> {
        let r = sqlx::query_as("SELECT matrix_event, room_owner, target, emoji, river_vk FROM reactions WHERE matrix_event = $1 AND room_owner = $2")
            .bind(matrix_event)
            .bind(room_owner)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.map(reaction))
    }

    pub async fn reactions_of(&self, room_owner: &str, target: &str, river_vk: &str) -> Result<Vec<Reaction>> {
        let r: Vec<_> = sqlx::query_as(
            "SELECT matrix_event, room_owner, target, emoji, river_vk FROM reactions \
             WHERE room_owner = $1 AND target = $2 AND river_vk = $3",
        )
        .bind(room_owner)
        .bind(target)
        .bind(river_vk)
        .fetch_all(&self.pool)
        .await?;
        Ok(r.into_iter().map(reaction).collect())
    }

    pub async fn delete_reaction(&self, matrix_event: &str, room_owner: &str) -> Result<()> {
        sqlx::query("DELETE FROM reactions WHERE matrix_event = $1 AND room_owner = $2").bind(matrix_event).bind(room_owner).execute(&self.pool).await?;
        Ok(())
    }

    // ---- encrypted media

    pub async fn insert_encrypted_media(&self, mxc: &str, sealed_file: &[u8], mimetype: Option<&str>) -> Result<()> {
        sqlx::query("INSERT INTO encrypted_media (mxc, file, mimetype) VALUES ($1, $2, $3) ON CONFLICT (mxc) DO NOTHING")
            .bind(mxc)
            .bind(sealed_file)
            .bind(mimetype)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// (sealed EncryptedFile JSON, mimetype) of a linked encrypted file.
    pub async fn encrypted_media(&self, mxc: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        Ok(sqlx::query_as("SELECT file, mimetype FROM encrypted_media WHERE mxc = $1").bind(mxc).fetch_optional(&self.pool).await?)
    }

    // ---- seen set and transactions

    /// Mark a River item as bridged. Returns false if it already was.
    pub async fn mark_seen(&self, room_owner: &str, river_id: &str) -> Result<bool> {
        let r = sqlx::query("INSERT INTO seen (room_owner, river_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
            .bind(room_owner)
            .bind(river_id)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn is_seen(&self, room_owner: &str, river_id: &str) -> Result<bool> {
        let r: Option<(String,)> = sqlx::query_as("SELECT river_id FROM seen WHERE room_owner = $1 AND river_id = $2")
            .bind(room_owner)
            .bind(river_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.is_some())
    }

    /// Returns false if the appservice transaction was already handled.
    pub async fn mark_txn(&self, id: &str) -> Result<bool> {
        let r = sqlx::query("INSERT INTO txns (id) VALUES ($1) ON CONFLICT DO NOTHING").bind(id).execute(&self.pool).await?;
        Ok(r.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Db {
        Db::connect("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn portal_roundtrip_unlink_and_relink() {
        let db = db().await;
        let p = Portal {
            room_owner: "own".into(),
            kind: "river".into(),
            matrix_room: "!r:x".into(),
            bridge_key: vec![1, 2, 3],
            bridge_chain: vec![],
            created_by: "@a:x".into(),
            last_river_at: None,
            invitation_secrets: None,
        };
        db.insert_portal(&p).await.unwrap();
        assert_eq!(db.portal_by_matrix_room("!r:x").await.unwrap().unwrap().bridge_key, vec![1, 2, 3]);
        db.insert_river_puppet(&RiverPuppet {
            room_owner: "own".into(),
            matrix_user: "@a:x".into(),
            river_vk: "vk".into(),
            signing_key: vec![9],
            nickname: "a".into(),
        })
        .await
        .unwrap();
        assert!(db.river_puppet_by_vk("own", "vk").await.unwrap().is_some());
        db.insert_message("$e1", "!r:x", "own", "42", 0).await.unwrap();
        db.insert_message("$e0", "!r:x", "own", "43", 1).await.unwrap();
        db.insert_message("$e0", "!r:x", "own", "42", 0).await.unwrap();
        assert_eq!(db.matrix_events("own", "42").await.unwrap().len(), 2);
        assert_eq!(db.river_parts("$e0", "own").await.unwrap(), vec![("own".into(), "42".into()), ("own".into(), "43".into())]);
        assert!(db.mark_seen("own", "42").await.unwrap());
        assert!(!db.mark_seen("own", "42").await.unwrap());
        db.set_last_river_at("own", 7).await.unwrap();
        db.unlink_portal("own", 1).await.unwrap();
        assert!(db.portal("own").await.unwrap().is_none());
        assert!(db.portal_by_matrix_room("!r:x").await.unwrap().is_none());
        assert!(db.portals().await.unwrap().is_empty());
        assert!(db.river_message("$e0", "own").await.unwrap().is_none());
        // River identities survive the unlink.
        assert!(db.river_puppet("own", "@a:x").await.unwrap().is_some());
        assert!(db.is_seen("own", "42").await.unwrap());
        let dead = db.unlinked_portal("own").await.unwrap().unwrap();
        assert_eq!((dead.bridge_key, dead.last_river_at), (vec![1, 2, 3], Some(7)));
        // A second unlinked portal does not collide on the (NULL) Matrix room.
        db.insert_portal(&Portal { room_owner: "own2".into(), matrix_room: "!r2:x".into(), ..p.clone() }).await.unwrap();
        db.unlink_portal("own2", 1).await.unwrap();
        db.relink_portal("own", "!new:x", "@b:x").await.unwrap();
        let p2 = db.portal("own").await.unwrap().unwrap();
        assert_eq!((p2.matrix_room.as_str(), p2.created_by.as_str()), ("!new:x", "@b:x"));
        assert!(db.unlinked_portal("own").await.unwrap().is_none());
        assert!(db.relink_portal("own", "!x:x", "@b:x").await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sqlite_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.db");
        Db::connect(&format!("sqlite://{}?mode=rwc", path.display())).await.unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn master_key_check_and_txns() {
        let db = db().await;
        db.check_master_key(&MasterKey::from_bytes([1; 32])).await.unwrap();
        db.check_master_key(&MasterKey::from_bytes([1; 32])).await.unwrap();
        assert!(db.check_master_key(&MasterKey::from_bytes([2; 32])).await.is_err());
        assert!(db.mark_txn("t1").await.unwrap());
        assert!(!db.mark_txn("t1").await.unwrap());
    }
}
