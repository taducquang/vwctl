//! Settings (flags / environment) and persisted state.

use crate::crypto::KdfParams;
use crate::error::{Result, VwError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Runtime settings gathered from CLI flags and environment variables.
#[derive(Clone, Default)]
pub struct Settings {
    pub server: Option<String>,
    pub email: Option<String>,
    pub master_password: Option<Zeroizing<String>>,
    pub client_id: Option<String>,
    pub client_secret: Option<Zeroizing<String>>,
    pub session: Option<Zeroizing<String>>,
    pub insecure: bool,
    pub config_dir: Option<PathBuf>,
}

impl Settings {
    /// Build settings purely from `VW_*` environment variables.
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Self {
            server: get("VW_SERVER"),
            email: get("VW_EMAIL"),
            master_password: get("VW_MASTER_PASSWORD").map(Zeroizing::new),
            client_id: get("VW_CLIENT_ID"),
            client_secret: get("VW_CLIENT_SECRET").map(Zeroizing::new),
            session: get("VW_SESSION").map(Zeroizing::new),
            insecure: matches!(
                get("VW_INSECURE").as_deref(),
                Some("1") | Some("true") | Some("TRUE") | Some("yes")
            ),
            config_dir: get("VW_CONFIG_DIR").map(PathBuf::from),
        }
    }

    pub fn dir(&self) -> Result<PathBuf> {
        if let Some(d) = &self.config_dir {
            return Ok(d.clone());
        }
        directories::ProjectDirs::from("com", "vwctl", "vwctl")
            .map(|p| p.config_dir().to_path_buf())
            .ok_or_else(|| VwError::Config("could not determine a configuration directory".into()))
    }
}

/// State persisted between invocations by `vwctl login`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub server: String,
    pub email: String,
    pub kdf: KdfParams,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub token_expires_at: Option<i64>,
    /// The user symmetric key encrypted with the random session key (`VW_SESSION`).
    pub session_blob: Option<String>,
    /// Last raw (encrypted) sync response.
    pub sync: Option<serde_json::Value>,
    pub last_sync: Option<String>,
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("state.json")
}

#[cfg(unix)]
fn restrict(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict(_path: &Path) {}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    restrict(path);
    Ok(())
}

impl State {
    pub fn load(dir: &Path) -> Result<Option<State>> {
        let p = state_path(dir);
        if !p.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&p)?;
        Ok(Some(serde_json::from_str(&text)?))
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        write_private(&state_path(dir), serde_json::to_string(self)?.as_bytes())
    }

    pub fn clear(dir: &Path) -> Result<()> {
        let p = state_path(dir);
        if p.exists() {
            std::fs::remove_file(p)?;
        }
        Ok(())
    }
}

/// Stable per-installation device identifier.
pub fn device_id(dir: &Path) -> Result<String> {
    let p = dir.join("device_id");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return Ok(s);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    write_private(&p, id.as_bytes())?;
    Ok(id)
}
