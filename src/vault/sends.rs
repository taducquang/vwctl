//! Send operations.

use super::{dec_str, enc_str, Vault};
use crate::api::ApiClient;
use crate::config::Settings;
use crate::crypto::keys::{decrypt_file_bytes, derive_send_key, encrypt_file_bytes, hash_send_password};
use crate::crypto::{random_bytes, EncString, SymmetricKey};
use crate::error::{Result, VwError};
use crate::models::api::{Send, SendFile, SendText};
use crate::models::vault::SendView;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use std::str::FromStr;

/// Parameters for creating or updating a Send.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct SendInput {
    /// `text` or `file` (required when creating).
    pub send_type: Option<String>,
    pub name: Option<String>,
    /// Text content (text sends).
    pub text: Option<String>,
    /// Path of the file to send (file sends).
    pub file_path: Option<String>,
    pub notes: Option<String>,
    /// Password required to open the Send.
    pub password: Option<String>,
    pub max_access_count: Option<u32>,
    /// Days until the Send is deleted automatically (1-31, default 7).
    pub delete_in_days: Option<u32>,
    /// Days until the Send expires (cannot be opened afterwards).
    pub expire_in_days: Option<u32>,
    pub disabled: Option<bool>,
    pub hide_email: Option<bool>,
    /// Hide the text by default in the web UI.
    pub hidden: Option<bool>,
}

/// A Send opened through its public link.
#[derive(Debug, Clone)]
pub struct ReceivedSend {
    pub name: String,
    pub text: Option<String>,
    pub file_name: Option<String>,
    pub file_bytes: Option<Vec<u8>>,
}

fn date_in_days(days: u32) -> String {
    (chrono::Utc::now() + chrono::Duration::days(days as i64)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn send_type_name(t: u8) -> &'static str {
    if t == 1 {
        "file"
    } else {
        "text"
    }
}

impl Vault {
    fn send_key_material(&self, s: &Send) -> Result<Vec<u8>> {
        let enc = s.key.as_deref().ok_or_else(|| VwError::crypto("send has no key"))?;
        Ok(EncString::from_str(enc)?.decrypt(&self.user_key)?.to_vec())
    }

    fn send_url(&self, access_id: &str, key_material: &[u8]) -> String {
        let server = self.client.server();
        let base = if server.contains("bitwarden.com") {
            "https://send.bitwarden.com".to_string()
        } else {
            server.to_string()
        };
        format!("{base}/#/send/{access_id}/{}", URL_SAFE_NO_PAD.encode(key_material))
    }

    fn decrypt_send(&self, s: &Send) -> Result<SendView> {
        let material = self.send_key_material(s)?;
        let key = derive_send_key(&material)?;
        let dec = |o: &Option<String>| -> Result<Option<String>> {
            match o {
                Some(v) => Ok(Some(dec_str(v, &key)?)),
                None => Ok(None),
            }
        };
        let mask = self.policy.mask_secrets;
        let text = s
            .text
            .as_ref()
            .and_then(|t| t.text.as_ref())
            .map(|t| dec_str(t, &key))
            .transpose()?
            .map(|t| if mask { crate::models::vault::MASK.to_string() } else { t });
        let access_id = s.access_id.clone();
        Ok(SendView {
            id: s.id.clone().unwrap_or_default(),
            url: if mask { None } else { access_id.as_deref().map(|a| self.send_url(a, &material)) },
            access_id,
            type_name: send_type_name(s.send_type).into(),
            name: dec(&s.name)?.unwrap_or_default(),
            notes: dec(&s.notes)?,
            text,
            file_name: s
                .file
                .as_ref()
                .and_then(|f| f.file_name.as_ref())
                .map(|f| dec_str(f, &key))
                .transpose()?,
            max_access_count: s.max_access_count,
            access_count: s.access_count.unwrap_or(0),
            disabled: s.disabled,
            hide_email: s.hide_email,
            deletion_date: s.deletion_date.clone(),
            expiration_date: s.expiration_date.clone(),
        })
    }

    pub fn list_sends(&self) -> Result<Vec<SendView>> {
        self.policy.audit("send_list", "-", true, "");
        let mut out = Vec::new();
        for s in &self.sync.sends {
            match self.decrypt_send(s) {
                Ok(v) => out.push(v),
                Err(e) => tracing::warn!("skipping send {}: {e}", s.id.as_deref().unwrap_or("?")),
            }
        }
        out.sort_by_key(|s| s.name.to_lowercase());
        Ok(out)
    }

    fn find_send(&self, reference: &str) -> Result<&Send> {
        let r = reference.trim();
        if let Some(s) = self.sync.sends.iter().find(|s| s.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(r))) {
            return Ok(s);
        }
        let named: Vec<&Send> = self
            .sync
            .sends
            .iter()
            .filter(|s| {
                self.decrypt_send(s)
                    .map(|v| v.name.eq_ignore_ascii_case(r))
                    .unwrap_or(false)
            })
            .collect();
        match named.len() {
            0 => Err(VwError::NotFound(format!("send '{r}'"))),
            1 => Ok(named[0]),
            _ => Err(VwError::Ambiguous(format!("send name '{r}' is ambiguous; use the id"))),
        }
    }

    pub fn get_send(&self, reference: &str) -> Result<SendView> {
        let s = self.find_send(reference)?;
        self.policy.audit("send_get", s.id.as_deref().unwrap_or("-"), true, "");
        self.decrypt_send(s)
    }

    pub async fn create_send(&mut self, input: &SendInput) -> Result<SendView> {
        self.policy.check_write("send_create")?;
        let kind = input
            .send_type
            .as_deref()
            .ok_or_else(|| VwError::invalid("sendType is required (text or file)"))?
            .to_lowercase();
        let name = input
            .name
            .clone()
            .filter(|n| !n.is_empty())
            .ok_or_else(|| VwError::invalid("name is required"))?;
        let delete_days = input.delete_in_days.unwrap_or(7);
        if !(1..=31).contains(&delete_days) {
            return Err(VwError::invalid("deleteInDays must be between 1 and 31"));
        }
        let material = random_bytes(16);
        let key: SymmetricKey = derive_send_key(&material)?;
        let mut send = Send {
            key: Some(EncString::encrypt(&material, &self.user_key)?.to_string()),
            name: Some(enc_str(&name, &key)?),
            notes: input.notes.as_deref().filter(|n| !n.is_empty()).map(|n| enc_str(n, &key)).transpose()?,
            password: input.password.as_deref().filter(|p| !p.is_empty()).map(|p| hash_send_password(p, &material)),
            max_access_count: input.max_access_count,
            deletion_date: Some(date_in_days(delete_days)),
            expiration_date: input.expire_in_days.map(date_in_days),
            disabled: input.disabled.unwrap_or(false),
            hide_email: input.hide_email.unwrap_or(false),
            ..Default::default()
        };
        let resp = match kind.as_str() {
            "text" => {
                let text = input
                    .text
                    .clone()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| VwError::invalid("text is required for text sends"))?;
                send.send_type = 0;
                send.text = Some(SendText {
                    text: Some(enc_str(&text, &key)?),
                    hidden: input.hidden.unwrap_or(false),
                });
                self.client.create_text_send(&send).await?
            }
            "file" => {
                let path = input
                    .file_path
                    .clone()
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| VwError::invalid("filePath is required for file sends"))?;
                let bytes = std::fs::read(&path)?;
                let file_name = std::path::Path::new(&path)
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".into());
                send.send_type = 1;
                send.file = Some(SendFile {
                    file_name: Some(enc_str(&file_name, &key)?),
                    size: Some(serde_json::json!(bytes.len())),
                    ..Default::default()
                });
                let encrypted = encrypt_file_bytes(&bytes, &key)?;
                self.client.create_file_send(&send, encrypted, &file_name).await?
            }
            other => return Err(VwError::invalid(format!("unknown send type '{other}' (use text or file)"))),
        };
        self.sync().await?;
        let id = resp.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        self.policy.audit("send_create", &id, true, "");
        self.get_send(&id)
    }

    pub async fn update_send(&mut self, reference: &str, input: &SendInput) -> Result<SendView> {
        self.policy.check_write("send_update")?;
        let existing = self.find_send(reference)?.clone();
        let id = existing.id.clone().ok_or_else(|| VwError::invalid("send has no id"))?;
        let material = self.send_key_material(&existing)?;
        let key = derive_send_key(&material)?;
        let mut s = existing.clone();
        s.password = input.password.as_deref().filter(|p| !p.is_empty()).map(|p| hash_send_password(p, &material));
        if let Some(n) = input.name.as_deref().filter(|n| !n.is_empty()) {
            s.name = Some(enc_str(n, &key)?);
        }
        if let Some(n) = &input.notes {
            s.notes = if n.is_empty() { None } else { Some(enc_str(n, &key)?) };
        }
        if let Some(t) = input.text.as_deref().filter(|t| !t.is_empty()) {
            if s.send_type != 0 {
                return Err(VwError::invalid("text can only be set on text sends"));
            }
            let hidden = input.hidden.unwrap_or_else(|| s.text.as_ref().is_some_and(|x| x.hidden));
            s.text = Some(SendText {
                text: Some(enc_str(t, &key)?),
                hidden,
            });
        } else if let (Some(h), Some(t)) = (input.hidden, s.text.as_mut()) {
            t.hidden = h;
        }
        if let Some(m) = input.max_access_count {
            s.max_access_count = Some(m);
        }
        if let Some(d) = input.delete_in_days {
            if !(1..=31).contains(&d) {
                return Err(VwError::invalid("deleteInDays must be between 1 and 31"));
            }
            s.deletion_date = Some(date_in_days(d));
        }
        if let Some(d) = input.expire_in_days {
            s.expiration_date = Some(date_in_days(d));
        }
        if let Some(d) = input.disabled {
            s.disabled = d;
        }
        if let Some(h) = input.hide_email {
            s.hide_email = h;
        }
        self.client.update_send(&id, &s).await?;
        self.sync().await?;
        self.policy.audit("send_update", &id, true, "");
        self.get_send(&id)
    }

    pub async fn delete_send(&mut self, reference: &str) -> Result<String> {
        self.policy.check_write("send_delete")?;
        let id = self.find_send(reference)?.id.clone().ok_or_else(|| VwError::invalid("send has no id"))?;
        self.client.delete_send(&id).await?;
        self.sync().await?;
        self.policy.audit("send_delete", &id, true, "");
        Ok(id)
    }

    pub async fn remove_send_password(&mut self, reference: &str) -> Result<SendView> {
        self.policy.check_write("send_remove_password")?;
        let id = self.find_send(reference)?.id.clone().ok_or_else(|| VwError::invalid("send has no id"))?;
        self.client.remove_send_password(&id).await?;
        self.sync().await?;
        self.policy.audit("send_remove_password", &id, true, "");
        self.get_send(&id)
    }
}

/// Parse a Send link into `(server, access_id, key_material)`.
pub fn parse_send_url(url: &str) -> Result<(String, String, Vec<u8>)> {
    let (base, rest) = url
        .split_once("#/send/")
        .or_else(|| url.split_once("/#/send/"))
        .ok_or_else(|| VwError::invalid("not a Send link (expected https://host/#/send/<id>/<key>)"))?;
    let (access_id, key) = rest
        .trim_end_matches('/')
        .split_once('/')
        .ok_or_else(|| VwError::invalid("Send link is missing the key"))?;
    let material = URL_SAFE_NO_PAD
        .decode(key.trim_end_matches('='))
        .map_err(|_| VwError::invalid("Send link contains an invalid key"))?;
    let mut server = base.trim_end_matches('/').to_string();
    if server.contains("send.bitwarden.com") {
        server = "https://vault.bitwarden.com".into();
    }
    Ok((server, access_id.to_string(), material))
}

/// Open a Send through its public link (no login required).
pub async fn receive_send(settings: &Settings, url: &str, password: Option<&str>) -> Result<ReceivedSend> {
    let (server, access_id, material) = parse_send_url(url)?;
    let dir = settings.dir()?;
    let client = ApiClient::new(&server, settings.insecure, crate::config::device_id(&dir)?)?;
    let key = derive_send_key(&material)?;
    let hashed = password.filter(|p| !p.is_empty()).map(|p| hash_send_password(p, &material));
    let password = hashed.as_deref();
    let v = client.access_send(&access_id, password).await?;
    let name = v
        .get("name")
        .and_then(|n| n.as_str())
        .map(|n| dec_str(n, &key))
        .transpose()?
        .unwrap_or_default();
    let text = v
        .get("text")
        .and_then(|t| t.get("text"))
        .and_then(|t| t.as_str())
        .map(|t| dec_str(t, &key))
        .transpose()?;
    let mut file_name = None;
    let mut file_bytes = None;
    if let Some(file) = v.get("file") {
        file_name = file
            .get("fileName")
            .and_then(|f| f.as_str())
            .map(|f| dec_str(f, &key))
            .transpose()?;
        if let (Some(send_id), Some(file_id)) = (
            v.get("id").and_then(|i| i.as_str()),
            file.get("id").and_then(|i| i.as_str()),
        ) {
            let enc = client.access_send_file(send_id, file_id, password).await?;
            file_bytes = Some(decrypt_file_bytes(&enc, &key)?);
        }
    }
    Ok(ReceivedSend {
        name,
        text,
        file_name,
        file_bytes,
    })
}
