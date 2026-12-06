//! Radica tables (migration 0005). Messages, reactions and the seen set use the River tables, keyed by room id.
use super::Db;
use anyhow::Result;

#[derive(Debug, Clone)]
pub struct RadicaPortal {
    pub room_id: String,
    pub matrix_room: Option<String>,
    /// Sealed signing key the bridge acts as in the group.
    pub member_key: Vec<u8>,
    /// `bridge` (a `room_bridge` member, the bridge key) or `link` (joined by invite link with its own key).
    pub via: String,
    pub created_by: String,
    pub last_entry_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RadicaPersona {
    pub matrix_user: String,
    pub pubkey: String,
    pub signing_key: Vec<u8>,
    pub profile: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RadicaPuppet {
    pub mxid: String,
    pub pubkey: String,
    pub displayname: String,
    pub avatar: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RadicaDm {
    pub matrix_room: String,
    pub matrix_user: String,
    pub peer: String,
}

type PortalRow = (String, Option<String>, Vec<u8>, String, String, Option<i64>);
const PORTAL_COLS: &str = "room_id, matrix_room, member_key, via, created_by, last_entry_at";

fn portal((room_id, matrix_room, member_key, via, created_by, last_entry_at): PortalRow) -> RadicaPortal {
    RadicaPortal { room_id, matrix_room, member_key, via, created_by, last_entry_at }
}

impl Db {
    pub async fn meta(&self, k: &str) -> Result<Option<String>> {
        Ok(sqlx::query_as::<_, (String,)>("SELECT v FROM meta WHERE k = $1").bind(k).fetch_optional(&self.pool).await?.map(|r| r.0))
    }

    /// Set `k` unless it is set; returns the value that is stored now.
    pub async fn init_meta(&self, k: &str, v: &str) -> Result<String> {
        sqlx::query("INSERT INTO meta (k, v) VALUES ($1, $2) ON CONFLICT (k) DO NOTHING").bind(k).bind(v).execute(&self.pool).await?;
        Ok(self.meta(k).await?.unwrap_or_default())
    }

    /// A new portal, or an unlinked one linked again (keeping its member key).
    pub async fn upsert_radica_portal(&self, p: &RadicaPortal) -> Result<()> {
        sqlx::query(
            "INSERT INTO radica_portals (room_id, matrix_room, member_key, via, created_by, last_entry_at) VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (room_id) DO UPDATE SET matrix_room = excluded.matrix_room, member_key = excluded.member_key, via = excluded.via, created_by = excluded.created_by, unlinked_at = NULL",
        )
        .bind(&p.room_id)
        .bind(&p.matrix_room)
        .bind(&p.member_key)
        .bind(&p.via)
        .bind(&p.created_by)
        .bind(p.last_entry_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A portal, linked or not.
    pub async fn radica_portal(&self, room_id: &str) -> Result<Option<RadicaPortal>> {
        let r: Option<PortalRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM radica_portals WHERE room_id = $1"))).bind(room_id).fetch_optional(&self.pool).await?;
        Ok(r.map(portal))
    }

    pub async fn radica_portal_by_matrix_room(&self, matrix_room: &str) -> Result<Option<RadicaPortal>> {
        let r: Option<PortalRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM radica_portals WHERE matrix_room = $1"))).bind(matrix_room).fetch_optional(&self.pool).await?;
        Ok(r.map(portal))
    }

    /// Linked portals.
    pub async fn radica_portals(&self) -> Result<Vec<RadicaPortal>> {
        let r: Vec<PortalRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {PORTAL_COLS} FROM radica_portals WHERE matrix_room IS NOT NULL"))).fetch_all(&self.pool).await?;
        Ok(r.into_iter().map(portal).collect())
    }

    pub async fn unlink_radica_portal(&self, room_id: &str, at_ms: i64) -> Result<()> {
        sqlx::query("UPDATE radica_portals SET matrix_room = NULL, unlinked_at = $1 WHERE room_id = $2").bind(at_ms).bind(room_id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn set_radica_last_entry_at(&self, room_id: &str, ms: i64) -> Result<()> {
        sqlx::query("UPDATE radica_portals SET last_entry_at = $1 WHERE room_id = $2").bind(ms).bind(room_id).execute(&self.pool).await?;
        Ok(())
    }

    /// Remember a room key; false if it was known.
    pub async fn add_radica_room_key(&self, room_id: &str, key_id: &str, sealed: &[u8], now_ms: i64) -> Result<bool> {
        let r = sqlx::query("INSERT INTO radica_room_keys (room_id, key_id, room_key, first_seen) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING")
            .bind(room_id)
            .bind(key_id)
            .bind(sealed)
            .bind(now_ms)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    /// (key id, sealed key), newest first.
    pub async fn radica_room_keys(&self, room_id: &str) -> Result<Vec<(String, Vec<u8>)>> {
        Ok(sqlx::query_as("SELECT key_id, room_key FROM radica_room_keys WHERE room_id = $1 ORDER BY first_seen DESC").bind(room_id).fetch_all(&self.pool).await?)
    }

    pub async fn insert_radica_persona(&self, p: &RadicaPersona) -> Result<()> {
        sqlx::query("INSERT INTO radica_personas (matrix_user, pubkey, signing_key, profile) VALUES ($1, $2, $3, $4)")
            .bind(&p.matrix_user)
            .bind(&p.pubkey)
            .bind(&p.signing_key)
            .bind(&p.profile)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn radica_persona(&self, matrix_user: &str) -> Result<Option<RadicaPersona>> {
        let r: Option<(String, String, Vec<u8>, Option<String>)> =
            sqlx::query_as("SELECT matrix_user, pubkey, signing_key, profile FROM radica_personas WHERE matrix_user = $1").bind(matrix_user).fetch_optional(&self.pool).await?;
        Ok(r.map(|(matrix_user, pubkey, signing_key, profile)| RadicaPersona { matrix_user, pubkey, signing_key, profile }))
    }

    pub async fn radica_persona_by_pubkey(&self, pubkey: &str) -> Result<Option<RadicaPersona>> {
        let r: Option<(String, String, Vec<u8>, Option<String>)> =
            sqlx::query_as("SELECT matrix_user, pubkey, signing_key, profile FROM radica_personas WHERE pubkey = $1").bind(pubkey).fetch_optional(&self.pool).await?;
        Ok(r.map(|(matrix_user, pubkey, signing_key, profile)| RadicaPersona { matrix_user, pubkey, signing_key, profile }))
    }

    pub async fn set_radica_persona_profile(&self, matrix_user: &str, profile: &str) -> Result<()> {
        sqlx::query("UPDATE radica_personas SET profile = $1 WHERE matrix_user = $2").bind(profile).bind(matrix_user).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn upsert_radica_puppet(&self, p: &RadicaPuppet) -> Result<()> {
        sqlx::query(
            "INSERT INTO radica_puppets (mxid, pubkey, displayname, avatar) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (mxid) DO UPDATE SET displayname = excluded.displayname, avatar = excluded.avatar",
        )
        .bind(&p.mxid)
        .bind(&p.pubkey)
        .bind(&p.displayname)
        .bind(&p.avatar)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn radica_puppet(&self, mxid: &str) -> Result<Option<RadicaPuppet>> {
        let r: Option<(String, String, String, Option<String>)> = sqlx::query_as("SELECT mxid, pubkey, displayname, avatar FROM radica_puppets WHERE mxid = $1").bind(mxid).fetch_optional(&self.pool).await?;
        Ok(r.map(|(mxid, pubkey, displayname, avatar)| RadicaPuppet { mxid, pubkey, displayname, avatar }))
    }

    pub async fn insert_radica_dm(&self, d: &RadicaDm) -> Result<()> {
        sqlx::query("INSERT INTO radica_dms (matrix_room, matrix_user, peer) VALUES ($1, $2, $3)").bind(&d.matrix_room).bind(&d.matrix_user).bind(&d.peer).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn radica_dm_by_room(&self, matrix_room: &str) -> Result<Option<RadicaDm>> {
        let r: Option<(String, String, String)> = sqlx::query_as("SELECT matrix_room, matrix_user, peer FROM radica_dms WHERE matrix_room = $1").bind(matrix_room).fetch_optional(&self.pool).await?;
        Ok(r.map(|(matrix_room, matrix_user, peer)| RadicaDm { matrix_room, matrix_user, peer }))
    }

    pub async fn radica_dm_by_pair(&self, matrix_user: &str, peer: &str) -> Result<Option<RadicaDm>> {
        let r: Option<(String, String, String)> =
            sqlx::query_as("SELECT matrix_room, matrix_user, peer FROM radica_dms WHERE matrix_user = $1 AND peer = $2").bind(matrix_user).bind(peer).fetch_optional(&self.pool).await?;
        Ok(r.map(|(matrix_room, matrix_user, peer)| RadicaDm { matrix_room, matrix_user, peer }))
    }

    pub async fn delete_radica_dm(&self, matrix_room: &str) -> Result<()> {
        sqlx::query("DELETE FROM radica_dms WHERE matrix_room = $1").bind(matrix_room).execute(&self.pool).await?;
        Ok(())
    }

    /// Every persona's key, to watch their inboxes.
    pub async fn radica_persona_keys(&self) -> Result<Vec<String>> {
        Ok(sqlx::query_as::<_, (String,)>("SELECT pubkey FROM radica_personas").fetch_all(&self.pool).await?.into_iter().map(|r| r.0).collect())
    }

    /// The Radica message a Matrix event in a DM became: ("<low>:<high>" conversation, message id).
    pub async fn radica_dm_message(&self, matrix_event: &str) -> Result<Option<(String, String)>> {
        Ok(sqlx::query_as("SELECT m.room_owner, m.river_id FROM messages m JOIN radica_dms d ON d.matrix_room = m.matrix_room WHERE m.matrix_event = $1 ORDER BY m.part LIMIT 1")
            .bind(matrix_event)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Undo `mark_seen` (a member who left and may come back).
    pub async fn forget_seen(&self, room_owner: &str, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM seen WHERE room_owner = $1 AND river_id = $2").bind(room_owner).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    /// (room id, "<sender>:<message id>") of the Radica message a Matrix event became, if any.
    pub async fn radica_message(&self, matrix_event: &str) -> Result<Option<(String, String)>> {
        Ok(sqlx::query_as("SELECT m.room_owner, m.river_id FROM messages m JOIN radica_portals p ON p.room_id = m.room_owner WHERE m.matrix_event = $1 ORDER BY m.part LIMIT 1")
            .bind(matrix_event)
            .fetch_optional(&self.pool)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn radica_tables() {
        let db = Db::connect("sqlite::memory:").await.unwrap();
        let p = RadicaPortal { room_id: "privroom_1_x".into(), matrix_room: Some("!r:x".into()), member_key: vec![1], via: "link".into(), created_by: "@a:x".into(), last_entry_at: None };
        db.upsert_radica_portal(&p).await.unwrap();
        assert_eq!(db.radica_portal_by_matrix_room("!r:x").await.unwrap().unwrap().via, "link");
        db.unlink_radica_portal(&p.room_id, 5).await.unwrap();
        assert!(db.radica_portals().await.unwrap().is_empty());
        assert!(db.radica_portal(&p.room_id).await.unwrap().unwrap().matrix_room.is_none());
        db.upsert_radica_portal(&RadicaPortal { matrix_room: Some("!s:x".into()), ..p.clone() }).await.unwrap();
        assert_eq!(db.radica_portals().await.unwrap().len(), 1);
        assert!(db.add_radica_room_key(&p.room_id, "k1", &[1], 1).await.unwrap());
        assert!(!db.add_radica_room_key(&p.room_id, "k1", &[1], 2).await.unwrap());
        db.add_radica_room_key(&p.room_id, "k2", &[2], 3).await.unwrap();
        assert_eq!(db.radica_room_keys(&p.room_id).await.unwrap()[0].0, "k2");
        db.insert_message("$e", "!s:x", &p.room_id, "ab:msg_1", 0).await.unwrap();
        assert_eq!(db.radica_message("$e").await.unwrap(), Some((p.room_id.clone(), "ab:msg_1".into())));
        assert_eq!(db.init_meta("k", "v1").await.unwrap(), "v1");
        assert_eq!(db.init_meta("k", "v2").await.unwrap(), "v1");
    }
}
