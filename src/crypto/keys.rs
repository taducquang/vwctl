//! Key hierarchy helpers: user key, RSA key, organization keys, Send keys, attachment crypto.

use super::encstring::{aes_cbc_decrypt, aes_cbc_encrypt, hmac_iv_ct};
use super::{EncString, SymmetricKey};
use crate::error::{Result, VwError};
use hkdf::Hkdf;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Decrypt the account's protected symmetric key using the stretched master key.
pub fn decrypt_user_key(protected_key: &str, stretched_master_key: &SymmetricKey) -> Result<SymmetricKey> {
    let enc: EncString = protected_key.parse()?;
    let bytes = enc.decrypt(stretched_master_key)?;
    SymmetricKey::from_bytes(&bytes)
}

/// Decrypt the user's RSA private key (PKCS#8 DER).
pub fn decrypt_private_key(enc_private_key: &str, user_key: &SymmetricKey) -> Result<RsaPrivateKey> {
    let enc: EncString = enc_private_key.parse()?;
    let der = enc.decrypt(user_key)?;
    RsaPrivateKey::from_pkcs8_der(&der)
        .map_err(|e| VwError::crypto(format!("invalid RSA private key: {e}")))
}

/// Decrypt an organization's symmetric key with the user's RSA private key.
pub fn decrypt_org_key(enc_org_key: &str, private_key: &RsaPrivateKey) -> Result<SymmetricKey> {
    let enc: EncString = enc_org_key.parse()?;
    let bytes = enc.decrypt_rsa(private_key)?;
    SymmetricKey::from_bytes(&bytes)
}

/// Parse an SPKI DER public key.
pub fn parse_public_key(der: &[u8]) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_der(der)
        .map_err(|e| VwError::crypto(format!("invalid RSA public key: {e}")))
}

/// Derive the 512-bit key used to encrypt a Send from its 16 random bytes.
pub fn derive_send_key(key_material: &[u8]) -> Result<SymmetricKey> {
    let hk = Hkdf::<Sha256>::new(Some(b"bitwarden-send"), key_material);
    let mut okm = [0u8; 64];
    hk.expand(b"send", &mut okm)
        .map_err(|e| VwError::crypto(format!("HKDF error: {e}")))?;
    SymmetricKey::from_bytes(&okm)
}

/// Encrypt attachment / file data into Bitwarden's binary format: `0x02 || iv || mac || ciphertext`.
pub fn encrypt_file_bytes(data: &[u8], key: &SymmetricKey) -> Result<Vec<u8>> {
    let iv = super::random_bytes(16);
    let ct = aes_cbc_encrypt(&key.enc, &iv, data)?;
    let mac = hmac_iv_ct(&key.mac, &iv, &ct)?;
    let mut out = Vec::with_capacity(1 + 16 + 32 + ct.len());
    out.push(2);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt attachment / file data from the binary format.
pub fn decrypt_file_bytes(data: &[u8], key: &SymmetricKey) -> Result<Vec<u8>> {
    if data.len() < 1 + 16 + 32 || data[0] != 2 {
        return Err(VwError::crypto("unsupported or truncated encrypted file format"));
    }
    let iv = &data[1..17];
    let mac = &data[17..49];
    let ct = &data[49..];
    let expected = hmac_iv_ct(&key.mac, iv, ct)?;
    if expected.ct_eq(mac).unwrap_u8() != 1 {
        return Err(VwError::crypto("file MAC verification failed"));
    }
    Ok(aes_cbc_decrypt(&key.enc, iv, ct)?.to_vec())
}

/// Hash a Send password the way Bitwarden clients do (PBKDF2-SHA256, 100k iterations, salted with the
/// Send's 16 key-material bytes) so the plaintext password never leaves the machine.
pub fn hash_send_password(password: &str, key_material: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), key_material, 100_000, &mut out);
    STANDARD.encode(out)
}