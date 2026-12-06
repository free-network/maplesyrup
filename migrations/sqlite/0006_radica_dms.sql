-- A Radica DM (log dm/<low key>:<high key>) between a Radica person and a Matrix user's persona, as a Matrix DM room
-- shared by the person's puppet and the Matrix user (DESIGN §14.5).
CREATE TABLE radica_dms (
    matrix_room TEXT PRIMARY KEY,
    matrix_user TEXT NOT NULL,
    peer        TEXT NOT NULL,   -- the Radica person's key (hex)
    UNIQUE (matrix_user, peer)
);
