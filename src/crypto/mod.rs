//! Bitwarden / Vaultwarden compatible cryptography.

pub mod encstring;
pub mod kdf;
pub mod keys;

use crate::error::{Result, VwError};
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use encstring::EncString;
pub use kdf::{KdfParams, KdfType};

/// A 512-bit symmetric key: 256-bit AES encryption key + 256-bit HMAC key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc: [u8; 32],
    pub mac: [u8; 32],
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey(<redacted>)")
    }
}

impl SymmetricKey {
    /// Build from a 64-byte buffer (`enc || mac`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 64 {
            return Err(VwError::crypto(format!(
                "unsupported symmetric key length: {} bytes (expected 64)",
                bytes.len()
            )));
        }
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        enc.copy_from_slice(&bytes[..32]);
        mac.copy_from_slice(&bytes[32..]);
        Ok(Self { enc, mac })
    }

    /// Serialize to `enc || mac`.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&self.enc);
        v.extend_from_slice(&self.mac);
        Zeroizing::new(v)
    }

    /// Generate a fresh random key.
    pub fn generate() -> Self {
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut enc);
        rand::rngs::OsRng.fill_bytes(&mut mac);
        Self { enc, mac }
    }
}

/// Fill a buffer with cryptographically secure random bytes.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}
