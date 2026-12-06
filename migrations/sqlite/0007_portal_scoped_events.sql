-- One Matrix room can bridge a River room and a Radica group at once, so one Matrix event can stand for a message
-- (or reaction) on each: key them by the portal (room_owner) too.
CREATE TABLE messages_new (
    matrix_event TEXT NOT NULL,
    part         INTEGER NOT NULL,
    matrix_room  TEXT NOT NULL,
    room_owner   TEXT NOT NULL,
    river_id     TEXT NOT NULL,
    PRIMARY KEY (matrix_event, room_owner, part)
);
INSERT INTO messages_new (matrix_event, part, matrix_room, room_owner, river_id) SELECT matrix_event, part, matrix_room, room_owner, river_id FROM messages;
DROP TABLE messages;
ALTER TABLE messages_new RENAME TO messages;
CREATE INDEX messages_river ON messages (room_owner, river_id);

CREATE TABLE reactions_new (
    matrix_event TEXT NOT NULL,
    room_owner   TEXT NOT NULL,
    target       TEXT NOT NULL,
    emoji        TEXT NOT NULL,
    river_vk     TEXT NOT NULL,
    PRIMARY KEY (matrix_event, room_owner)
);
INSERT INTO reactions_new (matrix_event, room_owner, target, emoji, river_vk) SELECT matrix_event, room_owner, target, emoji, river_vk FROM reactions;
DROP TABLE reactions;
ALTER TABLE reactions_new RENAME TO reactions;
