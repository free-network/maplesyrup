//! Master key and sealing of River signing keys at rest (DESIGN §7a).
use crate::config::KeySource;
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use rand::RngCore;
use std::path::Path;
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const HEADER: usize = 2 + 24;

pub struct MasterKey {
    key: Zeroizing<[u8; 32]>,
}

impl MasterKey {
    pub fn load(source: &KeySource) -> Result<Self> {
        match source {
            KeySource::File(path) => {
                let bytes = Zeroizing::new(
                    std::fs::read(path).with_context(|| format!("reading master key {}", path.display()))?,
                );
                let key: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("master key {} must be exactly 32 bytes, got {}", path.display(), bytes.len()))?;
                Ok(Self::from_bytes(key))
            }
        }
    }

    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key: Zeroizing::new(key) }
    }

    /// Write a fresh random key; refuses to overwrite.
    pub fn generate(path: &Path) -> Result<()> {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(key.as_mut());
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        // Windows: a file under the user profile inherits a per-user ACL.
        let mut f = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
        std::io::Write::write_all(&mut f, key.as_ref())?;
        Ok(())
    }

    /// One byte that identifies this key, stored in the DB to catch a wrong key at startup.
    /// A subkey for one purpose, so the master key itself is only ever used for sealing.
    pub fn derive(&self, context: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(context, &*self.key))
    }

    pub fn id(&self) -> u8 {
        blake3::hash(self.key.as_ref()).as_bytes()[0]
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.key.as_ref().into())
    }

    pub fn seal(&self, aad: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher()
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
            .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory buffers");
        let mut out = Vec::with_capacity(HEADER + ct.len());
        out.push(VERSION);
        out.push(self.id());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, aad: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.len() < HEADER {
            bail!("sealed blob too short");
        }
        if blob[0] != VERSION {
            bail!("unknown sealed blob version {}", blob[0]);
        }
        if blob[1] != self.id() {
            bail!("sealed blob was made with a different master key");
        }
        let pt = self
            .cipher()
            .decrypt(XNonce::from_slice(&blob[2..HEADER]), Payload { msg: &blob[HEADER..], aad: aad.as_bytes() })
            .map_err(|_| anyhow!("sealed blob failed authentication (wrong row or tampered)"))?;
        Ok(Zeroizing::new(pt))
    }

    pub fn seal_key(&self, aad: &str, key: &SigningKey) -> Vec<u8> {
        self.seal(aad, key.as_bytes())
    }

    pub fn open_key(&self, aad: &str, blob: &[u8]) -> Result<SigningKey> {
        let pt = self.open(aad, blob)?;
        let bytes: [u8; 32] = pt.as_slice().try_into().map_err(|_| anyhow!("sealed signing key has wrong length"))?;
        Ok(SigningKey::from_bytes(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_aad_binding() {
        let mk = MasterKey::from_bytes([7; 32]);
        let sk = SigningKey::from_bytes(&[3; 32]);
        let blob = mk.seal_key("river_puppets|room|@a:b", &sk);
        assert_eq!(mk.open_key("river_puppets|room|@a:b", &blob).unwrap().to_bytes(), sk.to_bytes());
        assert!(mk.open_key("river_puppets|room|@c:d", &blob).is_err());
        assert!(MasterKey::from_bytes([8; 32]).open_key("river_puppets|room|@a:b", &blob).is_err());
    }

    #[test]
    fn generate_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        MasterKey::generate(&p).unwrap();
        assert!(MasterKey::generate(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap().len(), 32);
        MasterKey::load(&KeySource::File(p)).unwrap();
    }
}
