//! Bitwarden `EncString` parsing, encryption and decryption.
//!
//! Supported wire formats:
//! * `0.iv|ct`            AES-256-CBC (no MAC, decrypt only)
//! * `2.iv|ct|mac`        AES-256-CBC + HMAC-SHA256
//! * `3.ct`               RSA-2048 OAEP SHA-256
//! * `4.ct`               RSA-2048 OAEP SHA-1
//! * `5.ct|mac` `6.ct|mac` RSA OAEP with (ignored) HMAC

use super::SymmetricKey;
use crate::error::{Result, VwError};
use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine};
use cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::Sha256;
use std::fmt;
use std::str::FromStr;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncString {
    AesCbc256 { iv: Vec<u8>, ct: Vec<u8> },
    AesCbc256HmacSha256 { iv: Vec<u8>, ct: Vec<u8>, mac: Vec<u8> },
    Rsa2048OaepSha256 { ct: Vec<u8> },
    Rsa2048OaepSha1 { ct: Vec<u8> },
    Rsa2048OaepSha256Hmac { ct: Vec<u8> },
    Rsa2048OaepSha1Hmac { ct: Vec<u8> },
}

fn b64(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s.trim())
        .map_err(|e| VwError::crypto(format!("invalid base64 in EncString: {e}")))
}

impl FromStr for EncString {
    type Err = VwError;

    fn from_str(s: &str) -> Result<Self> {
        let (ty, payload) = match s.split_once('.') {
            Some((t, p)) if t.len() == 1 && t.chars().all(|c| c.is_ascii_digit()) => {
                (t.parse::<u8>().unwrap_or(255), p)
            }
            // Legacy format without a type prefix.
            _ => {
                let n = s.split('|').count();
                (if n == 3 { 2 } else { 0 }, s)
            }
        };
        let parts: Vec<&str> = payload.split('|').collect();
        match (ty, parts.len()) {
            (0, 2) => Ok(EncString::AesCbc256 {
                iv: b64(parts[0])?,
                ct: b64(parts[1])?,
            }),
            (2, 3) => Ok(EncString::AesCbc256HmacSha256 {
                iv: b64(parts[0])?,
                ct: b64(parts[1])?,
                mac: b64(parts[2])?,
            }),
            (3, 1) => Ok(EncString::Rsa2048OaepSha256 { ct: b64(parts[0])? }),
            (4, 1) => Ok(EncString::Rsa2048OaepSha1 { ct: b64(parts[0])? }),
            (5, 2) => Ok(EncString::Rsa2048OaepSha256Hmac { ct: b64(parts[0])? }),
            (6, 2) => Ok(EncString::Rsa2048OaepSha1Hmac { ct: b64(parts[0])? }),
            _ => Err(VwError::crypto(format!(
                "unsupported or malformed EncString (type {ty}, {} segments)",
                parts.len()
            ))),
        }
    }
}

impl fmt::Display for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncString::AesCbc256 { iv, ct } => {
                write!(f, "0.{}|{}", STANDARD.encode(iv), STANDARD.encode(ct))
            }
            EncString::AesCbc256HmacSha256 { iv, ct, mac } => write!(
                f,
                "2.{}|{}|{}",
                STANDARD.encode(iv),
                STANDARD.encode(ct),
                STANDARD.encode(mac)
            ),
            EncString::Rsa2048OaepSha256 { ct } => write!(f, "3.{}", STANDARD.encode(ct)),
            EncString::Rsa2048OaepSha1 { ct } => write!(f, "4.{}", STANDARD.encode(ct)),
            EncString::Rsa2048OaepSha256Hmac { ct } => write!(f, "5.{}|", STANDARD.encode(ct)),
            EncString::Rsa2048OaepSha1Hmac { ct } => write!(f, "6.{}|", STANDARD.encode(ct)),
        }
    }
}

fn compute_mac(mac_key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(mac_key)
        .map_err(|e| VwError::crypto(format!("invalid HMAC key: {e}")))?;
    mac.update(iv);
    mac.update(ct);
    Ok(mac.finalize().into_bytes().to_vec())
}

impl EncString {
    /// Encrypt bytes with AES-256-CBC + HMAC-SHA256 (type 2) using a random IV.
    pub fn encrypt(data: &[u8], key: &SymmetricKey) -> Result<Self> {
        let iv = super::random_bytes(16);
        let ct = Aes256CbcEnc::new_from_slices(&key.enc, &iv)
            .map_err(|e| VwError::crypto(format!("AES init: {e}")))?
            .encrypt_padded_vec_mut::<Pkcs7>(data);
        let mac = compute_mac(&key.mac, &iv, &ct)?;
        Ok(EncString::AesCbc256HmacSha256 { iv, ct, mac })
    }

    pub fn encrypt_str(data: &str, key: &SymmetricKey) -> Result<Self> {
        Self::encrypt(data.as_bytes(), key)
    }

    /// Encrypt with an RSA public key (type 4, OAEP SHA-1, the format the Bitwarden clients emit).
    pub fn encrypt_rsa(data: &[u8], key: &RsaPublicKey) -> Result<Self> {
        let ct = key
            .encrypt(&mut rand::rngs::OsRng, Oaep::new::<Sha1>(), data)
            .map_err(|e| VwError::crypto(format!("RSA encrypt: {e}")))?;
        Ok(EncString::Rsa2048OaepSha1 { ct })
    }

    /// Decrypt a symmetric EncString (type 0 or 2).
    pub fn decrypt(&self, key: &SymmetricKey) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            EncString::AesCbc256HmacSha256 { iv, ct, mac } => {
                let expected = compute_mac(&key.mac, iv, ct)?;
                if expected.ct_eq(mac).unwrap_u8() != 1 {
                    return Err(VwError::crypto("MAC verification failed (wrong key or tampered data)"));
                }
                aes_decrypt(&key.enc, iv, ct)
            }
            EncString::AesCbc256 { iv, ct } => aes_decrypt(&key.enc, iv, ct),
            _ => Err(VwError::crypto(
                "cannot decrypt an RSA EncString with a symmetric key",
            )),
        }
    }

    pub fn decrypt_to_string(&self, key: &SymmetricKey) -> Result<String> {
        let bytes = self.decrypt(key)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| VwError::crypto("decrypted data is not valid UTF-8"))
    }

    /// Decrypt an RSA EncString (types 3-6).
    pub fn decrypt_rsa(&self, key: &RsaPrivateKey) -> Result<Zeroizing<Vec<u8>>> {
        let out = match self {
            EncString::Rsa2048OaepSha256 { ct } | EncString::Rsa2048OaepSha256Hmac { ct } => {
                key.decrypt(Oaep::new::<Sha256>(), ct)
            }
            EncString::Rsa2048OaepSha1 { ct } | EncString::Rsa2048OaepSha1Hmac { ct } => {
                key.decrypt(Oaep::new::<Sha1>(), ct)
            }
            _ => {
                return Err(VwError::crypto(
                    "cannot decrypt a symmetric EncString with an RSA key",
                ))
            }
        }
        .map_err(|e| VwError::crypto(format!("RSA decrypt: {e}")))?;
        Ok(Zeroizing::new(out))
    }
}

fn aes_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let pt = Aes256CbcDec::new_from_slices(key, iv)
        .map_err(|e| VwError::crypto(format!("AES init: {e}")))?
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|e| VwError::crypto(format!("AES decrypt: {e}")))?;
    Ok(Zeroizing::new(pt))
}

/// Compute an HMAC-SHA256 over `iv || ct` (exposed for attachment handling).
pub(crate) fn hmac_iv_ct(mac_key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    compute_mac(mac_key, iv, ct)
}

/// Encrypt/decrypt helpers for raw AES-CBC.
pub(crate) fn aes_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Ok(Aes256CbcEnc::new_from_slices(key, iv)
        .map_err(|e| VwError::crypto(format!("AES init: {e}")))?
        .encrypt_padded_vec_mut::<Pkcs7>(data))
}

pub(crate) fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    aes_decrypt(key, iv, ct)
}
