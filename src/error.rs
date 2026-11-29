//! Unified error type for vwctl.

use thiserror::Error;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, VwError>;

#[derive(Debug, Error)]
pub enum VwError {
    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("authentication error: {0}")]
    Auth(String),

    /// The server asked for a two-factor code. Contains the list of provider ids offered.
    #[error("two-factor authentication required (providers: {0:?})")]
    TwoFactorRequired(Vec<u8>),

    #[error("server returned HTTP {status}: {message}")]
    Api { status: u16, message: String },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("ambiguous reference: {0}")]
    Ambiguous(String),

    #[error("blocked by access policy: {0}")]
    Policy(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid input: {0}")]
    Invalid(String),

    #[error("vault is locked: {0}")]
    Locked(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl VwError {
    pub fn crypto(msg: impl Into<String>) -> Self {
        VwError::Crypto(msg.into())
    }
    pub fn invalid(msg: impl Into<String>) -> Self {
        VwError::Invalid(msg.into())
    }
}
