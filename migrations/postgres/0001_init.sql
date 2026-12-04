CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

-- One linked River room. room_owner = bs58 owner verifying key.
CREATE TABLE portals (
    room_owner   TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    matrix_room  TEXT NOT NULL UNIQUE,
    bridge_key   BYTEA NOT NULL,  -- sealed signing key of the bridge member
    bridge_chain BYTEA NOT NULL,  -- CBOR Vec<AuthorizedMember>: bridge member + its invite chain; empty when the bridge owns the room
    created_by   TEXT NOT NULL
);

-- Matrix user -> River sockpuppet in one room.
CREATE TABLE river_puppets (
    room_owner  TEXT NOT NULL,
    matrix_user TEXT NOT NULL,
    river_vk    TEXT NOT NULL,
    signing_key BYTEA NOT NULL,   -- sealed
    nickname    TEXT NOT NULL,
    PRIMARY KEY (room_owner, matrix_user),
    UNIQUE (room_owner, river_vk)
);

-- River member -> Matrix puppet.
CREATE TABLE matrix_puppets (
    mxid        TEXT PRIMARY KEY,
    room_owner  TEXT NOT NULL,
    river_vk    TEXT NOT NULL,
    displayname TEXT NOT NULL
);

CREATE TABLE dm_portals (
    matrix_room TEXT PRIMARY KEY,
    room_owner  TEXT NOT NULL,
    river_vk    TEXT NOT NULL,   -- the River human
    matrix_user TEXT NOT NULL,   -- the Matrix human
    UNIQUE (room_owner, river_vk, matrix_user)
);

-- One Matrix event <-> one or more River messages (long Matrix messages are split into parts).
CREATE TABLE messages (
    matrix_event TEXT NOT NULL,
    part         INTEGER NOT NULL,
    matrix_room  TEXT NOT NULL,
    room_owner   TEXT NOT NULL,
    river_id     TEXT NOT NULL,
    PRIMARY KEY (matrix_event, part)
);
CREATE INDEX messages_river ON messages (room_owner, river_id);

CREATE TABLE reactions (
    matrix_event TEXT PRIMARY KEY,
    room_owner   TEXT NOT NULL,
    target       TEXT NOT NULL,
    emoji        TEXT NOT NULL,
    river_vk     TEXT NOT NULL
);

-- River message ids (and dm:<token>) already bridged, for catch-up.
CREATE TABLE seen (
    room_owner TEXT NOT NULL,
    river_id   TEXT NOT NULL,
    PRIMARY KEY (room_owner, river_id)
);

CREATE TABLE txns (id TEXT PRIMARY KEY);
