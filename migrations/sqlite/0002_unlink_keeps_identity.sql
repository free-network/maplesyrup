-- Unlinking keeps the portal's River identities (bridge member, sockpuppets) so a later link
-- reuses them: matrix_room becomes NULL instead of the row being deleted.
-- SQLite cannot drop NOT NULL in place, so the table is rebuilt.
CREATE TABLE portals_new (
    room_owner    TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    matrix_room   TEXT UNIQUE,     -- NULL while unlinked
    bridge_key    BLOB NOT NULL,
    bridge_chain  BLOB NOT NULL,
    created_by    TEXT NOT NULL,
    unlinked_at   BIGINT,          -- ms since epoch; NULL while linked
    last_river_at BIGINT           -- ms timestamp of the newest River message seen
);
INSERT INTO portals_new (room_owner, kind, matrix_room, bridge_key, bridge_chain, created_by)
    SELECT room_owner, kind, matrix_room, bridge_key, bridge_chain, created_by FROM portals;
DROP TABLE portals;
ALTER TABLE portals_new RENAME TO portals;
