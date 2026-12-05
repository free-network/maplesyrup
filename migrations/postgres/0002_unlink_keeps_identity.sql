-- Unlinking keeps the portal's River identities (bridge member, sockpuppets) so a later link
-- reuses them: matrix_room becomes NULL instead of the row being deleted.
ALTER TABLE portals ALTER COLUMN matrix_room DROP NOT NULL;
ALTER TABLE portals ADD COLUMN unlinked_at BIGINT;    -- ms since epoch; NULL while linked
ALTER TABLE portals ADD COLUMN last_river_at BIGINT;  -- ms timestamp of the newest River message seen
