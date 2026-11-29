//! RFC 6238 TOTP (plus Steam Guard) implementation.

use crate::error::{Result, VwError};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret: Vec<u8>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub steam: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
}

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

fn decode_base32(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect::<String>()
        .to_uppercase();
    data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| VwError::invalid(format!("invalid base32 TOTP secret: {e}")))
}

impl TotpConfig {
    /// Parse a stored TOTP value: raw base32, `otpauth://totp/...` URI or `steam://SECRET`.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if let Some(rest) = input.strip_prefix("steam://") {
            return Ok(Self {
                secret: decode_base32(rest)?,
                algorithm: Algorithm::Sha1,
                digits: 5,
                period: 30,
                steam: true,
            });
        }
        if input.to_lowercase().starts_with("otpauth://") {
            let query = input.split_once('?').map(|x| x.1).unwrap_or("");
            let mut cfg = Self {
                secret: Vec::new(),
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
                steam: false,
            };
            let mut have_secret = false;
            for pair in query.split('&') {
                let Some((k, v)) = pair.split_once('=') else { continue };
                let v = percent_encoding::percent_decode_str(v)
                    .decode_utf8_lossy()
                    .to_string();
                match k.to_lowercase().as_str() {
                    "secret" => {
                        cfg.secret = decode_base32(&v)?;
                        have_secret = true;
                    }
                    "algorithm" => {
                        cfg.algorithm = match v.to_uppercase().as_str() {
                            "SHA1" => Algorithm::Sha1,
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            other => {
                                return Err(VwError::invalid(format!(
                                    "unsupported TOTP algorithm {other}"
                                )))
                            }
                        }
                    }
                    "digits" => {
                        cfg.digits = v
                            .parse()
                            .map_err(|_| VwError::invalid("invalid TOTP digits"))?;
                        if !(4..=10).contains(&cfg.digits) {
                            return Err(VwError::invalid("TOTP digits must be between 4 and 10"));
                        }
                    }
                    "period" => {
                        cfg.period = v
                            .parse()
                            .map_err(|_| VwError::invalid("invalid TOTP period"))?;
                        if cfg.period == 0 {
                            return Err(VwError::invalid("TOTP period must be > 0"));
                        }
                    }
                    "issuer" if v.eq_ignore_ascii_case("steam") => {
                        cfg.steam = true;
                        cfg.digits = 5;
                    }
                    _ => {}
                }
            }
            if !have_secret {
                return Err(VwError::invalid("otpauth URI is missing the secret parameter"));
            }
            return Ok(cfg);
        }
        Ok(Self {
            secret: decode_base32(input)?,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            steam: false,
        })
    }

    fn hmac(&self, counter: u64) -> Result<Vec<u8>> {
        let msg = counter.to_be_bytes();
        macro_rules! run {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as Mac>::new_from_slice(&self.secret)
                    .map_err(|e| VwError::crypto(format!("HMAC key error: {e}")))?;
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }};
        }
        Ok(match self.algorithm {
            Algorithm::Sha1 => run!(Sha1),
            Algorithm::Sha256 => run!(Sha256),
            Algorithm::Sha512 => run!(Sha512),
        })
    }

    /// Generate the code for a given UNIX timestamp (seconds).
    pub fn generate_at(&self, unix_time: u64) -> Result<TotpCode> {
        let counter = unix_time / self.period;
        let digest = self.hmac(counter)?;
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let bin = ((digest[offset] as u32 & 0x7f) << 24)
            | ((digest[offset + 1] as u32) << 16)
            | ((digest[offset + 2] as u32) << 8)
            | (digest[offset + 3] as u32);
        let code = if self.steam {
            let mut n = bin;
            let mut out = String::new();
            for _ in 0..5 {
                out.push(STEAM_ALPHABET[(n as usize) % STEAM_ALPHABET.len()] as char);
                n /= STEAM_ALPHABET.len() as u32;
            }
            out
        } else {
            let modulus = 10u64.pow(self.digits);
            format!("{:0width$}", (bin as u64) % modulus, width = self.digits as usize)
        };
        Ok(TotpCode {
            code,
            period: self.period,
            remaining_seconds: self.period - (unix_time % self.period),
        })
    }

    /// Generate the code for the current time.
    pub fn generate_now(&self) -> Result<TotpCode> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| VwError::crypto(format!("system clock error: {e}")))?
            .as_secs();
        self.generate_at(now)
    }
}

/// Convenience: parse a stored value and generate the current code.
pub fn current_code(stored: &str) -> Result<TotpCode> {
    TotpConfig::parse(stored)?.generate_now()
}
