-- Files from encrypted Matrix rooms that the bridge linked in River. The media proxy needs the
-- file's key to serve it decrypted; it is kept sealed with the master key.
CREATE TABLE encrypted_media (
    mxc      TEXT PRIMARY KEY,
    file     BYTEA NOT NULL,  -- sealed JSON of the event's EncryptedFile (url, key, iv, hashes)
    mimetype TEXT
);
