//! vwctl – a Vaultwarden / Bitwarden CLI and MCP server.

pub mod api;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod error;
pub mod generator;
pub mod mcp;
pub mod models;
pub mod policy;
pub mod totp;
pub mod vault;

pub use error::{Result, VwError};
pub use vault::Vault;
