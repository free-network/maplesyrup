-- One Matrix room can bridge a River room and a Radica group at once, so one Matrix event can stand for a message
-- (or reaction) on each: key them by the portal (room_owner) too.
ALTER TABLE messages DROP CONSTRAINT messages_pkey, ADD PRIMARY KEY (matrix_event, room_owner, part);
ALTER TABLE reactions DROP CONSTRAINT reactions_pkey, ADD PRIMARY KEY (matrix_event, room_owner);
