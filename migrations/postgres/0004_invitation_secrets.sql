-- Secrets of a private River room carried by the invitation the bridge joined with (versions
-- the owner has not addressed to the bridge member yet). Sealed CBOR Vec<(version, secret)>.
ALTER TABLE portals ADD COLUMN invitation_secrets BYTEA;
