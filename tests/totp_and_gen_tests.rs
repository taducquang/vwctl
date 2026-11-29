use std::collections::HashSet;
use vwctl::generator::{
    generate_passphrase, generate_password, wordlist_len, PassphraseOptions, PasswordOptions,
};
use vwctl::totp::{Algorithm, TotpConfig};

fn cfg(secret: &[u8], algorithm: Algorithm) -> TotpConfig {
    TotpConfig {
        secret: secret.to_vec(),
        algorithm,
        digits: 8,
        period: 30,
        steam: false,
    }
}

// RFC 6238 appendix B test vectors.
const SHA1_SECRET: &[u8] = b"12345678901234567890";
const SHA256_SECRET: &[u8] = b"12345678901234567890123456789012";
const SHA512_SECRET: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

const TIMES: [u64; 6] = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];

#[test]
fn rfc6238_sha1_vectors() {
    let expected = ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"];
    for (t, e) in TIMES.iter().zip(expected) {
        assert_eq!(cfg(SHA1_SECRET, Algorithm::Sha1).generate_at(*t).unwrap().code, e, "t={t}");
    }
}

#[test]
fn rfc6238_sha256_vectors() {
    let expected = ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"];
    for (t, e) in TIMES.iter().zip(expected) {
        assert_eq!(cfg(SHA256_SECRET, Algorithm::Sha256).generate_at(*t).unwrap().code, e, "t={t}");
    }
}

#[test]
fn rfc6238_sha512_vectors() {
    let expected = ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"];
    for (t, e) in TIMES.iter().zip(expected) {
        assert_eq!(cfg(SHA512_SECRET, Algorithm::Sha512).generate_at(*t).unwrap().code, e, "t={t}");
    }
}

#[test]
fn raw_base32_secret_defaults() {
    // base32("12345678901234567890")
    let c = TotpConfig::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    assert_eq!((c.digits, c.period, c.algorithm), (6, 30, Algorithm::Sha1));
    let code = c.generate_at(59).unwrap();
    assert_eq!(code.code, "287082");
    assert_eq!(code.period, 30);
    assert_eq!(code.remaining_seconds, 1);
    // whitespace, dashes and lowercase are tolerated
    let c2 = TotpConfig::parse("gezd gnbv-gy3t qojq gezd gnbv gy3t qojq").unwrap();
    assert_eq!(c2.secret, c.secret);
}

#[test]
fn otpauth_uri_parsing() {
    let uri = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA256&digits=8&period=60";
    let c = TotpConfig::parse(uri).unwrap();
    assert_eq!(c.algorithm, Algorithm::Sha256);
    assert_eq!(c.digits, 8);
    assert_eq!(c.period, 60);
    assert!(!c.steam);
    assert_eq!(c.generate_at(59).unwrap().remaining_seconds, 1);

    assert!(TotpConfig::parse("otpauth://totp/x?issuer=y").is_err());
    assert!(TotpConfig::parse("otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5").is_err());
    assert!(TotpConfig::parse("otpauth://totp/x?secret=GEZDGNBV&digits=2").is_err());
    assert!(TotpConfig::parse("otpauth://totp/x?secret=GEZDGNBV&period=0").is_err());
    assert!(TotpConfig::parse("not base32 !!!").is_err());
}

#[test]
fn steam_guard_codes() {
    let c = TotpConfig::parse("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    assert!(c.steam);
    let code = c.generate_at(1_700_000_000).unwrap().code;
    assert_eq!(code.len(), 5);
    assert!(code.chars().all(|ch| "23456789BCDFGHJKMNPQRTVWXY".contains(ch)), "{code}");
    // deterministic
    assert_eq!(code, c.generate_at(1_700_000_000).unwrap().code);
}

#[test]
fn password_generator_respects_options() {
    for _ in 0..50 {
        let p = generate_password(&PasswordOptions {
            length: 24,
            min_digits: 3,
            min_special: 2,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(p.chars().count(), 24);
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().filter(|c| c.is_ascii_digit()).count() >= 3);
        assert!(p.chars().filter(|c| "!@#$%^&*".contains(*c)).count() >= 2);
    }
}

#[test]
fn password_generator_character_classes_and_ambiguity() {
    let p = generate_password(&PasswordOptions {
        length: 64,
        uppercase: false,
        special: false,
        digits: false,
        ..Default::default()
    })
    .unwrap();
    assert!(p.chars().all(|c| c.is_ascii_lowercase()), "{p}");

    for _ in 0..30 {
        let p = generate_password(&PasswordOptions {
            length: 128,
            avoid_ambiguous: true,
            ..Default::default()
        })
        .unwrap();
        assert!(!p.chars().any(|c| "Il1O0o".contains(c)), "{p}");
    }
}

#[test]
fn password_generator_validates_input() {
    assert!(generate_password(&PasswordOptions { length: 3, ..Default::default() }).is_err());
    assert!(generate_password(&PasswordOptions { length: 5000, ..Default::default() }).is_err());
    assert!(generate_password(&PasswordOptions {
        uppercase: false,
        lowercase: false,
        digits: false,
        special: false,
        ..Default::default()
    })
    .is_err());
    assert!(generate_password(&PasswordOptions { length: 6, min_digits: 5, min_special: 5, ..Default::default() }).is_err());
}

#[test]
fn passwords_are_unique() {
    let set: HashSet<String> = (0..200)
        .map(|_| generate_password(&PasswordOptions::default()).unwrap())
        .collect();
    assert_eq!(set.len(), 200);
}

#[test]
fn passphrase_generator() {
    assert!(wordlist_len() >= 256);
    let p = generate_passphrase(&PassphraseOptions::default()).unwrap();
    assert_eq!(p.split('-').count(), 5);
    let p = generate_passphrase(&PassphraseOptions {
        words: 4,
        separator: ".".into(),
        capitalize: true,
        include_number: true,
    })
    .unwrap();
    let parts: Vec<&str> = p.split('.').collect();
    assert_eq!(parts.len(), 4);
    assert!(parts.iter().all(|w| w.chars().next().unwrap().is_uppercase()));
    assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);
    assert!(generate_passphrase(&PassphraseOptions { words: 2, ..Default::default() }).is_err());
    assert!(generate_passphrase(&PassphraseOptions { words: 21, ..Default::default() }).is_err());
}
