-- Radica groups (DESIGN §14). Messages, reactions and seen entries share the River tables, keyed by the
-- Radica room id (privroom_…) in room_owner; Radica message ids there are "<sender>:<id>".

-- One bridged Radica group.
CREATE TABLE radica_portals (
    room_id       TEXT PRIMARY KEY,
    matrix_room   TEXT UNIQUE,      -- NULL once unlinked
    member_key    BYTEA NOT NULL,   -- sealed signing key the bridge reads and writes the group as
    via           TEXT NOT NULL,    -- 'bridge': added with Add Matrix bridge (member_key is the bridge key); 'link': joined by invite link
    created_by    TEXT NOT NULL,
    last_entry_at BIGINT,
    unlinked_at   BIGINT
);

-- Every room key the bridge has held for a group (keys rotate on kicks; messages carry no key id).
CREATE TABLE radica_room_keys (
    room_id    TEXT NOT NULL,
    key_id     TEXT NOT NULL,       -- BLAKE3 of the key, hex
    room_key   BYTEA NOT NULL,      -- sealed
    first_seen BIGINT NOT NULL,
    PRIMARY KEY (room_id, key_id)
);

-- A Matrix user's Radica identity, one for all groups.
CREATE TABLE radica_personas (
    matrix_user TEXT PRIMARY KEY,
    pubkey      TEXT NOT NULL UNIQUE,
    signing_key BYTEA NOT NULL,     -- sealed
    profile     TEXT                -- what was last published: display name and avatar mxc, for change detection
);

-- A Radica person's Matrix puppet, one for all portals.
CREATE TABLE radica_puppets (
    mxid        TEXT PRIMARY KEY,
    pubkey      TEXT NOT NULL UNIQUE,
    displayname TEXT NOT NULL,
    avatar      TEXT                -- the profile avatar it shows (hash of the data URI)
);
