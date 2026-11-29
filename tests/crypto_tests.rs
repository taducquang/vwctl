use aes::Aes256;
use base64::{engine::general_purpose::STANDARD, Engine};
use cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use std::str::FromStr;
use std::sync::OnceLock;
use vwctl::crypto::kdf::{derive_master_key, master_password_hash, stretch_master_key};
use vwctl::crypto::keys::{
    decrypt_file_bytes, decrypt_org_key, decrypt_private_key, decrypt_user_key, derive_send_key,
    encrypt_file_bytes, hash_send_password,
};
use vwctl::crypto::{EncString, KdfParams, SymmetricKey};

fn rsa_key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap())
}

#[test]
fn pbkdf2_master_key_matches_reference_vectors() {
    // Reference values computed independently with Python's hashlib / hmac.
    let params = KdfParams::pbkdf2(5000);
    let mk = derive_master_key("p4ssw0rd", "nobody@example.com", &params).unwrap();
    assert_eq!(
        hex(&*mk),
        "13886a60996de3464194ee27f0b21a21b63e5c29f4d5ca23e51ba666356f7baa"
    );
    assert_eq!(
        master_password_hash(&mk, "p4ssw0rd"),
        "r5CFRR+n9NQI8a525FY+0BPR0HGOjVJX0cR1KEMnIOo="
    );
    let stretched = stretch_master_key(&mk).unwrap();
    assert_eq!(
        hex(&stretched.enc),
        "5be64d196fc5e705d395017a027b881cfcbb3ebcbd823661f8dd55c59dfe2119"
    );
    assert_eq!(
        hex(&stretched.mac),
        "8522167ed9fd12a52b89ad3d679055ab48c72501c3387ba3a6916c82036d8046"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn email_is_trimmed_and_lowercased() {
    let params = KdfParams::pbkdf2(1000);
    let a = derive_master_key("pw", "  NoBody@Example.COM ", &params).unwrap();
    let b = derive_master_key("pw", "nobody@example.com", &params).unwrap();
    assert_eq!(*a, *b);
}

#[test]
fn argon2id_is_deterministic_and_parameter_sensitive() {
    let p = KdfParams::argon2id(2, 1, 1);
    let a = derive_master_key("pw", "a@example.com", &p).unwrap();
    let b = derive_master_key("pw", "a@example.com", &p).unwrap();
    assert_eq!(*a, *b);
    let c = derive_master_key("pw", "a@example.com", &KdfParams::argon2id(3, 1, 1)).unwrap();
    assert_ne!(*a, *c);
    let d = derive_master_key("pw", "b@example.com", &p).unwrap();
    assert_ne!(*a, *d);
    // PBKDF2 and Argon2 never collide
    let e = derive_master_key("pw", "a@example.com", &KdfParams::pbkdf2(2)).unwrap();
    assert_ne!(*a, *e);
}

#[test]
fn argon2id_requires_memory_and_parallelism() {
    let mut p = KdfParams::argon2id(2, 1, 1);
    p.memory = None;
    assert!(derive_master_key("pw", "a@example.com", &p).is_err());
    let mut p = KdfParams::argon2id(2, 1, 1);
    p.parallelism = None;
    assert!(derive_master_key("pw", "a@example.com", &p).is_err());
}

#[test]
fn encstring_roundtrip_and_wire_format() {
    let key = SymmetricKey::generate();
    let enc = EncString::encrypt_str("héllo wörld", &key).unwrap();
    let s = enc.to_string();
    assert!(s.starts_with("2."));
    assert_eq!(s.matches('|').count(), 2);
    let parsed = EncString::from_str(&s).unwrap();
    assert_eq!(parsed, enc);
    assert_eq!(parsed.decrypt_to_string(&key).unwrap(), "héllo wörld");
    // empty and large payloads
    let empty = EncString::encrypt(b"", &key).unwrap();
    assert_eq!(empty.decrypt(&key).unwrap().len(), 0);
    let big = vec![7u8; 100_000];
    assert_eq!(EncString::encrypt(&big, &key).unwrap().decrypt(&key).unwrap().to_vec(), big);
    // IVs are random
    assert_ne!(EncString::encrypt_str("x", &key).unwrap(), EncString::encrypt_str("x", &key).unwrap());
}

#[test]
fn encstring_rejects_tampering_and_wrong_keys() {
    let key = SymmetricKey::generate();
    let enc = EncString::encrypt_str("secret", &key).unwrap();
    // wrong key
    assert!(enc.decrypt(&SymmetricKey::generate()).is_err());
    // flipped ciphertext bit
    if let EncString::AesCbc256HmacSha256 { iv, mut ct, mac } = enc.clone() {
        ct[0] ^= 1;
        let bad = EncString::AesCbc256HmacSha256 { iv, ct, mac };
        let err = bad.decrypt(&key).unwrap_err().to_string();
        assert!(err.contains("MAC"), "{err}");
    } else {
        panic!("expected type 2");
    }
    // flipped MAC bit
    if let EncString::AesCbc256HmacSha256 { iv, ct, mut mac } = enc {
        mac[5] ^= 0x80;
        assert!(EncString::AesCbc256HmacSha256 { iv, ct, mac }.decrypt(&key).is_err());
    }
}

#[test]
fn encstring_parsing_edge_cases() {
    assert!(EncString::from_str("garbage").is_err());
    assert!(EncString::from_str("9.AAAA|BBBB").is_err());
    assert!(EncString::from_str("2.AAAA|BBBB").is_err()); // missing mac
    assert!(EncString::from_str("2.!!!|BBBB|CCCC").is_err()); // bad base64
    // legacy: no type prefix, three segments => type 2
    let key = SymmetricKey::generate();
    let s = EncString::encrypt_str("legacy", &key).unwrap().to_string();
    let stripped = s.strip_prefix("2.").unwrap();
    assert_eq!(EncString::from_str(stripped).unwrap().decrypt_to_string(&key).unwrap(), "legacy");
}

#[test]
fn encstring_type0_decrypts() {
    let key = SymmetricKey::generate();
    let iv = [3u8; 16];
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(&key.enc, &iv)
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(b"old style");
    let s = format!("0.{}|{}", STANDARD.encode(iv), STANDARD.encode(ct));
    let enc = EncString::from_str(&s).unwrap();
    assert_eq!(enc.decrypt_to_string(&key).unwrap(), "old style");
    assert_eq!(enc.to_string(), s);
}

#[test]
fn rsa_encstrings_roundtrip() {
    let private = rsa_key();
    let public = RsaPublicKey::from(private);
    // type 4 (OAEP SHA-1) produced by encrypt_rsa
    let enc = EncString::encrypt_rsa(b"top secret", &public).unwrap();
    assert!(enc.to_string().starts_with("4."));
    let parsed = EncString::from_str(&enc.to_string()).unwrap();
    assert_eq!(parsed.decrypt_rsa(private).unwrap().to_vec(), b"top secret");
    // type 3 (OAEP SHA-256)
    let ct = public
        .encrypt(&mut rand::rngs::OsRng, Oaep::new::<Sha256>(), b"sha256 payload")
        .unwrap();
    let t3 = EncString::from_str(&format!("3.{}", STANDARD.encode(ct))).unwrap();
    assert_eq!(t3.decrypt_rsa(private).unwrap().to_vec(), b"sha256 payload");
    // RSA strings cannot be decrypted symmetrically and vice versa
    assert!(parsed.decrypt(&SymmetricKey::generate()).is_err());
    let sym = EncString::encrypt_str("x", &SymmetricKey::generate()).unwrap();
    assert!(sym.decrypt_rsa(private).is_err());
}

#[test]
fn key_hierarchy_unwraps_correctly() {
    let params = KdfParams::pbkdf2(1000);
    let mk = derive_master_key("hunter2", "u@example.com", &params).unwrap();
    let stretched = stretch_master_key(&mk).unwrap();
    let user_key = SymmetricKey::generate();
    let protected = EncString::encrypt(&user_key.to_bytes(), &stretched).unwrap().to_string();
    let unlocked = decrypt_user_key(&protected, &stretched).unwrap();
    assert_eq!(unlocked.to_bytes().to_vec(), user_key.to_bytes().to_vec());

    // wrong master password
    let wrong = stretch_master_key(&derive_master_key("nope", "u@example.com", &params).unwrap()).unwrap();
    assert!(decrypt_user_key(&protected, &wrong).is_err());

    // RSA private key wrapped by the user key
    let private = rsa_key();
    let der = private.to_pkcs8_der().unwrap();
    let enc_priv = EncString::encrypt(der.as_bytes(), &user_key).unwrap().to_string();
    let recovered = decrypt_private_key(&enc_priv, &user_key).unwrap();
    assert_eq!(RsaPublicKey::from(&recovered), RsaPublicKey::from(private));

    // organization key wrapped by the user's public key
    let org_key = SymmetricKey::generate();
    let public = RsaPublicKey::from(private);
    let enc_org = EncString::encrypt_rsa(&org_key.to_bytes(), &public).unwrap().to_string();
    let org = decrypt_org_key(&enc_org, &recovered).unwrap();
    assert_eq!(org.to_bytes().to_vec(), org_key.to_bytes().to_vec());

    // the public key DER parses
    let spki = public.to_public_key_der().unwrap();
    assert!(vwctl::crypto::keys::parse_public_key(spki.as_bytes()).is_ok());
    assert!(vwctl::crypto::keys::parse_public_key(b"junk").is_err());
}

#[test]
fn symmetric_key_validation() {
    assert!(SymmetricKey::from_bytes(&[0u8; 63]).is_err());
    assert!(SymmetricKey::from_bytes(&[0u8; 32]).is_err());
    let k = SymmetricKey::generate();
    let again = SymmetricKey::from_bytes(&k.to_bytes()).unwrap();
    assert_eq!(k.enc, again.enc);
    assert_eq!(k.mac, again.mac);
    assert_eq!(format!("{k:?}"), "SymmetricKey(<redacted>)");
}

#[test]
fn send_key_derivation_and_password_hash() {
    let material: Vec<u8> = (0u8..16).collect();
    let k1 = derive_send_key(&material).unwrap();
    let k2 = derive_send_key(&material).unwrap();
    assert_eq!(k1.to_bytes().to_vec(), k2.to_bytes().to_vec());
    assert_ne!(k1.enc, k1.mac);
    let other = derive_send_key(&[9u8; 16]).unwrap();
    assert_ne!(k1.enc, other.enc);
    // reference value computed independently with Python hashlib.pbkdf2_hmac
    assert_eq!(
        hash_send_password("hunter2", &material),
        "hE1uCS3vlWo9J3PkHXIb8tlaHY9STZcMp2zSBSigNnk="
    );
}

#[test]
fn file_encryption_roundtrip_and_tamper_detection() {
    let key = SymmetricKey::generate();
    let data = b"attachment bytes \x00\x01\x02".to_vec();
    let enc = encrypt_file_bytes(&data, &key).unwrap();
    assert_eq!(enc[0], 2);
    assert_eq!(decrypt_file_bytes(&enc, &key).unwrap(), data);
    assert!(decrypt_file_bytes(&enc, &SymmetricKey::generate()).is_err());
    let mut bad = enc.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(decrypt_file_bytes(&bad, &key).is_err());
    assert!(decrypt_file_bytes(&enc[..40], &key).is_err());
    let mut wrong_type = enc;
    wrong_type[0] = 9;
    assert!(decrypt_file_bytes(&wrong_type, &key).is_err());
    // empty file
    let e = encrypt_file_bytes(b"", &key).unwrap();
    assert!(decrypt_file_bytes(&e, &key).unwrap().is_empty());
}
