//! Master key derivation (PBKDF2-SHA256 / Argon2id) and key stretching.

use super::SymmetricKey;
use crate::error::{Result, VwError};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfType {
    Pbkdf2Sha256,
    Argon2id,
}

impl KdfType {
    pub fn from_id(id: u8) -> Result<Self> {
        match id {
            0 => Ok(KdfType::Pbkdf2Sha256),
            1 => Ok(KdfType::Argon2id),
            other => Err(VwError::crypto(format!("unknown KDF type {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub kdf: KdfType,
    pub iterations: u32,
    /// Argon2 memory in MiB.
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

impl KdfParams {
    pub fn pbkdf2(iterations: u32) -> Self {
        Self {
            kdf: KdfType::Pbkdf2Sha256,
            iterations,
            memory: None,
            parallelism: None,
        }
    }

    pub fn argon2id(iterations: u32, memory_mib: u32, parallelism: u32) -> Self {
        Self {
            kdf: KdfType::Argon2id,
            iterations,
            memory: Some(memory_mib),
            parallelism: Some(parallelism),
        }
    }
}

/// Derive the 256-bit master key from the master password and e-mail.
pub fn derive_master_key(
    password: &str,
    email: &str,
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    let email = email.trim().to_lowercase();
    let mut out = Zeroizing::new([0u8; 32]);
    match params.kdf {
        KdfType::Pbkdf2Sha256 => {
            if params.iterations == 0 {
                return Err(VwError::crypto("PBKDF2 iterations must be > 0"));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                email.as_bytes(),
                params.iterations,
                out.as_mut(),
            );
        }
        KdfType::Argon2id => {
            let memory_kib = params
                .memory
                .ok_or_else(|| VwError::crypto("Argon2id requires a memory parameter"))?
                .checked_mul(1024)
                .ok_or_else(|| VwError::crypto("Argon2id memory overflow"))?;
            let parallelism = params
                .parallelism
                .ok_or_else(|| VwError::crypto("Argon2id requires a parallelism parameter"))?;
            let salt = Sha256::digest(email.as_bytes());
            let argon_params =
                argon2::Params::new(memory_kib, params.iterations, parallelism, Some(32))
                    .map_err(|e| VwError::crypto(format!("invalid Argon2 parameters: {e}")))?;
            let argon = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon_params,
            );
            argon
                .hash_password_into(password.as_bytes(), &salt, out.as_mut())
                .map_err(|e| VwError::crypto(format!("Argon2 failure: {e}")))?;
        }
    }
    Ok(out)
}

/// Hash sent to the server for authentication: `PBKDF2(master_key, password, 1 iteration)`, base64.
pub fn master_password_hash(master_key: &[u8; 32], password: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), 1, &mut out);
    STANDARD.encode(out)
}

/// Stretch the master key into a 512-bit key using HKDF-Expand (no Extract step, as Bitwarden does).
pub fn stretch_master_key(master_key: &[u8; 32]) -> Result<SymmetricKey> {
    let hk = Hkdf::<Sha256>::from_prk(master_key)
        .map_err(|e| VwError::crypto(format!("HKDF PRK error: {e}")))?;
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    hk.expand(b"enc", &mut enc)
        .map_err(|e| VwError::crypto(format!("HKDF expand error: {e}")))?;
    hk.expand(b"mac", &mut mac)
        .map_err(|e| VwError::crypto(format!("HKDF expand error: {e}")))?;
    Ok(SymmetricKey { enc, mac })
}
