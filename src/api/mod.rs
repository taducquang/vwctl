//! HTTP client for the Bitwarden / Vaultwarden REST API.

mod attachments;
mod auth;
mod ciphers;
mod emergency;
mod folders;
mod organizations;
mod sends;

use crate::error::{Result, VwError};
use reqwest::{Method, Response};
use serde_json::Value;
use tokio::sync::Mutex;

pub use auth::TwoFactor;

pub const CLIENT_NAME: &str = "cli";
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Bitwarden client version header advertised to the server (Vaultwarden >= 1.33 filters out
/// SSH key ciphers from `/api/sync` unless `Bitwarden-Client-Version >= 2024.12.0`).
pub const BITWARDEN_CLIENT_VERSION: &str = "2025.12.0";

#[derive(Debug, Clone, Default)]
pub struct Tokens {
    pub access: Option<String>,
    pub refresh: Option<String>,
    /// UNIX timestamp (seconds) when the access token expires.
    pub expires_at: Option<i64>,
}

#[derive(Clone)]
struct ApiCredentials {
    client_id: String,
    client_secret: String,
}

pub struct ApiClient {
    http: reqwest::Client,
    server: String,
    api_base: String,
    identity_base: String,
    device_id: String,
    tokens: Mutex<Tokens>,
    reauth: Option<ApiCredentials>,
}

/// Recursively lowercase the first letter of every JSON object key so that both PascalCase
/// (older servers) and camelCase payloads deserialize into the same models.
pub fn normalize_keys(v: Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let mut chars = k.chars();
                    let key = match chars.next() {
                        Some(c) if c.is_ascii_uppercase() => {
                            c.to_ascii_lowercase().to_string() + chars.as_str()
                        }
                        _ => k,
                    };
                    (key, normalize_keys(v))
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(normalize_keys).collect()),
        other => other,
    }
}

fn device_type() -> u8 {
    if cfg!(target_os = "windows") {
        23
    } else if cfg!(target_os = "macos") {
        24
    } else {
        25
    }
}

/// Map a server root URL to `(api_base, identity_base)`.
fn derive_bases(server: &str) -> (String, String) {
    let s = server.trim().trim_end_matches('/').to_string();
    let host = s
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_lowercase();
    if host == "vault.bitwarden.com" || host == "bitwarden.com" {
        return (
            "https://api.bitwarden.com".into(),
            "https://identity.bitwarden.com".into(),
        );
    }
    if host == "vault.bitwarden.eu" || host == "bitwarden.eu" {
        return (
            "https://api.bitwarden.eu".into(),
            "https://identity.bitwarden.eu".into(),
        );
    }
    (format!("{s}/api"), format!("{s}/identity"))
}

fn extract_message(v: &Value) -> Option<String> {
    for path in [
        &["errorModel", "message"][..],
        &["message"][..],
        &["error_description"][..],
        &["error"][..],
    ] {
        let mut cur = v;
        let mut ok = true;
        for p in path {
            match cur.get(p) {
                Some(n) => cur = n,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            if let Some(s) = cur.as_str() {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    if let Some(ve) = v.get("validationErrors") {
        return Some(ve.to_string());
    }
    None
}

pub(crate) async fn error_from_response(resp: Response) -> VwError {
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let message = serde_json::from_str::<Value>(&text)
        .ok()
        .map(normalize_keys)
        .and_then(|v| extract_message(&v))
        .unwrap_or_else(|| {
            if text.is_empty() {
                "empty response".to_string()
            } else {
                text.chars().take(300).collect()
            }
        });
    VwError::Api { status, message }
}

fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

impl ApiClient {
    pub fn new(server: &str, insecure: bool, device_id: String) -> Result<Self> {
        let server = server.trim().trim_end_matches('/').to_string();
        if !(server.starts_with("http://") || server.starts_with("https://")) {
            return Err(VwError::Config(format!(
                "server URL must start with http:// or https:// (got '{server}')"
            )));
        }
        let (api_base, identity_base) = derive_bases(&server);
        let http = reqwest::Client::builder()
            .user_agent(format!("vwctl/{CLIENT_VERSION}"))
            .danger_accept_invalid_certs(insecure)
            .timeout(std::time::Duration::from_secs(120))
            .build()?;
        Ok(Self {
            http,
            server,
            api_base,
            identity_base,
            device_id,
            tokens: Mutex::new(Tokens::default()),
            reauth: None,
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Provide API-key credentials so the client can transparently log in again when the
    /// access token expires (API-key logins have no refresh token).
    pub fn set_reauth(&mut self, client_id: String, client_secret: String) {
        self.reauth = Some(ApiCredentials {
            client_id,
            client_secret,
        });
    }

    pub async fn set_tokens(&self, t: Tokens) {
        *self.tokens.lock().await = t;
    }

    pub async fn tokens(&self) -> Tokens {
        self.tokens.lock().await.clone()
    }

    /// Resolve a possibly relative URL returned by the server against the server root.
    pub(crate) fn absolutize(&self, url: &str) -> String {
        if url.starts_with("http://") || url.starts_with("https://") {
            url.to_string()
        } else if url.starts_with("/api/") || url.starts_with("/identity/") {
            format!("{}{}", self.server, url)
        } else {
            format!("{}{}", self.api_base, if url.starts_with('/') { url.to_string() } else { format!("/{url}") })
        }
    }

    async fn ensure_fresh(&self) -> Result<()> {
        let needs = {
            let t = self.tokens.lock().await;
            match (&t.access, t.expires_at) {
                (None, _) => true,
                (Some(_), Some(exp)) => exp - now_ts() < 60,
                (Some(_), None) => false,
            }
        };
        if needs {
            self.refresh().await?;
        }
        Ok(())
    }

    async fn access_token(&self) -> Result<String> {
        self.tokens
            .lock()
            .await
            .access
            .clone()
            .ok_or_else(|| VwError::Locked("not logged in; run `vwctl login` first".into()))
    }

    fn prepare(&self, method: Method, url: &str, token: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, url)
            .bearer_auth(token)
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .header("Device-Type", device_type().to_string())
    }

    /// Perform an authenticated JSON request against the API base.
    pub async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        self.ensure_fresh().await?;
        let url = format!("{}{}", self.api_base, path);
        let mut retried = false;
        loop {
            let token = self.access_token().await?;
            let mut rb = self.prepare(method.clone(), &url, &token);
            if let Some(b) = body {
                rb = rb.json(b);
            }
            let resp = rb.send().await?;
            if resp.status().as_u16() == 401 && !retried {
                retried = true;
                self.refresh().await?;
                continue;
            }
            return Self::parse_json(resp).await;
        }
    }

    pub(crate) async fn parse_json(resp: Response) -> Result<Value> {
        if !resp.status().is_success() {
            return Err(error_from_response(resp).await);
        }
        let text = resp.text().await?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        let v: Value = serde_json::from_str(&text)?;
        Ok(normalize_keys(v))
    }

    pub(crate) async fn request_multipart(
        &self,
        method: Method,
        url: &str,
        form: reqwest::multipart::Form,
    ) -> Result<Value> {
        self.ensure_fresh().await?;
        let token = self.access_token().await?;
        let resp = self
            .prepare(method, &self.absolutize(url), &token)
            .multipart(form)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    /// Download raw bytes from an absolute URL (optionally authenticated).
    pub(crate) async fn download(&self, url: &str, authenticated: bool) -> Result<Vec<u8>> {
        let url = self.absolutize(url);
        let rb = if authenticated {
            self.ensure_fresh().await?;
            let token = self.access_token().await?;
            self.prepare(Method::GET, &url, &token)
        } else {
            self.http.get(&url)
        };
        let resp = rb.send().await?;
        if !resp.status().is_success() {
            return Err(error_from_response(resp).await);
        }
        Ok(resp.bytes().await?.to_vec())
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value> {
        self.request(Method::GET, path, None).await
    }
    pub(crate) async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.request(Method::POST, path, Some(body)).await
    }
    pub(crate) async fn put(&self, path: &str, body: &Value) -> Result<Value> {
        self.request(Method::PUT, path, Some(body)).await
    }
    pub(crate) async fn delete(&self, path: &str) -> Result<Value> {
        self.request(Method::DELETE, path, None).await
    }
}

/// Extract the list under `data` from a Bitwarden list response (or the value itself if it is an array).
pub fn list_data(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        Value::Object(mut m) => match m.remove("data") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}
