//! Authentication endpoints: prelogin, password / API-key / refresh-token grants.

use super::{device_type, error_from_response, now_ts, ApiClient, Tokens, BITWARDEN_CLIENT_VERSION, CLIENT_NAME};
use crate::crypto::{KdfParams, KdfType};
use crate::error::{Result, VwError};
use crate::models::api::{PreloginResponse, TokenResponse};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

/// Two-factor authentication data for a password login.
#[derive(Debug, Clone)]
pub struct TwoFactor {
    /// Provider id: 0 authenticator, 1 email, 2 duo, 3 yubikey, 7 webauthn, ...
    pub provider: u8,
    pub token: String,
    pub remember: bool,
}

impl ApiClient {
    fn identity_headers(&self, rb: reqwest::RequestBuilder, email: Option<&str>) -> reqwest::RequestBuilder {
        let rb = rb
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
            .header("Device-Type", device_type().to_string());
        match email {
            Some(e) => rb.header("Auth-Email", URL_SAFE_NO_PAD.encode(e.trim().to_lowercase())),
            None => rb,
        }
    }

    /// Fetch the account's KDF parameters.
    pub async fn prelogin(&self, email: &str) -> Result<KdfParams> {
        let resp = self
            .identity_headers(
                self.http
                    .post(format!("{}/accounts/prelogin", self.identity_base))
                    .json(&json!({ "email": email.trim().to_lowercase() })),
                None,
            )
            .send()
            .await?;
        let v = Self::parse_json(resp).await?;
        let p: PreloginResponse = serde_json::from_value(v)?;
        let kdf = KdfType::from_id(p.kdf)?;
        Ok(KdfParams {
            kdf,
            iterations: if p.kdf_iterations == 0 { 600_000 } else { p.kdf_iterations },
            memory: p.kdf_memory,
            parallelism: p.kdf_parallelism,
        })
    }

    async fn token_request(&self, form: Vec<(&str, String)>, email: Option<&str>) -> Result<TokenResponse> {
        let resp = self
            .identity_headers(
                self.http
                    .post(format!("{}/connect/token", self.identity_base))
                    .form(&form),
                email,
            )
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<Value>(&text).map(super::normalize_keys) {
                if let Some(Value::Array(providers)) = v.get("twoFactorProviders") {
                    let ids: Vec<u8> = providers
                        .iter()
                        .filter_map(|p| p.as_u64().map(|n| n as u8).or_else(|| p.as_str().and_then(|s| s.parse().ok())))
                        .collect();
                    return Err(VwError::TwoFactorRequired(ids));
                }
                if let Some(msg) = super::extract_message(&v) {
                    if status == 400 || status == 401 {
                        return Err(VwError::Auth(msg));
                    }
                    return Err(VwError::Api { status, message: msg });
                }
            }
            return Err(VwError::Api {
                status,
                message: text.chars().take(300).collect(),
            });
        }
        let v = Self::parse_json(resp).await?;
        let tr: TokenResponse = serde_json::from_value(v)?;
        let access = tr
            .access_token
            .clone()
            .ok_or_else(|| VwError::Auth("server response did not include an access token".into()))?;
        self.set_tokens(Tokens {
            access: Some(access),
            refresh: tr.refresh_token.clone(),
            expires_at: Some(now_ts() + if tr.expires_in > 0 { tr.expires_in } else { 3600 }),
        })
        .await;
        Ok(tr)
    }

    /// Log in with e-mail + derived master password hash.
    pub async fn login_password(
        &self,
        email: &str,
        master_password_hash: &str,
        two_factor: Option<&TwoFactor>,
    ) -> Result<TokenResponse> {
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".into()),
            ("username", email.trim().to_lowercase()),
            ("password", master_password_hash.to_string()),
            ("scope", "api offline_access".into()),
            ("client_id", CLIENT_NAME.into()),
            ("deviceType", device_type().to_string()),
            ("deviceIdentifier", self.device_id.clone()),
            ("deviceName", "vwctl".into()),
        ];
        if let Some(tf) = two_factor {
            form.push(("twoFactorToken", tf.token.clone()));
            form.push(("twoFactorProvider", tf.provider.to_string()));
            form.push(("twoFactorRemember", if tf.remember { "1" } else { "0" }.into()));
        }
        self.token_request(form, Some(email)).await
    }

    /// Log in with a personal API key (`user.<uuid>` + secret).
    pub async fn login_api_key(&self, client_id: &str, client_secret: &str) -> Result<TokenResponse> {
        let form: Vec<(&str, String)> = vec![
            ("grant_type", "client_credentials".into()),
            ("client_id", client_id.to_string()),
            ("client_secret", client_secret.to_string()),
            ("scope", "api".into()),
            ("deviceType", device_type().to_string()),
            ("deviceIdentifier", self.device_id.clone()),
            ("deviceName", "vwctl".into()),
        ];
        self.token_request(form, None).await
    }

    /// Renew the access token using the refresh token, or the API key as a fallback.
    pub async fn refresh(&self) -> Result<()> {
        let refresh = self.tokens.lock().await.refresh.clone();
        if let Some(rt) = refresh {
            let form: Vec<(&str, String)> = vec![
                ("grant_type", "refresh_token".into()),
                ("client_id", CLIENT_NAME.into()),
                ("refresh_token", rt.clone()),
            ];
            match self.token_request(form, None).await {
                Ok(tr) => {
                    // Some servers don't rotate the refresh token.
                    if tr.refresh_token.is_none() {
                        self.tokens.lock().await.refresh = Some(rt);
                    }
                    return Ok(());
                }
                Err(e) if self.reauth.is_none() => return Err(e),
                Err(_) => {}
            }
        }
        if let Some(c) = self.reauth.clone() {
            self.login_api_key(&c.client_id, &c.client_secret).await?;
            return Ok(());
        }
        Err(VwError::Auth(
            "session expired and cannot be renewed; run `vwctl login` again".into(),
        ))
    }

    /// Ask the server to e-mail a two-factor login code.
    pub async fn send_email_two_factor(&self, email: &str, master_password_hash: &str) -> Result<()> {
        let resp = self
            .identity_headers(
                self.http
                    .post(format!("{}/two-factor/send-email-login", self.api_base))
                    .json(&json!({
                        "email": email.trim().to_lowercase(),
                        "masterPasswordHash": master_password_hash,
                    })),
                None,
            )
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(error_from_response(resp).await);
        }
        Ok(())
    }

    /// `GET /accounts/profile`
    pub async fn profile(&self) -> Result<Value> {
        self.get("/accounts/profile").await
    }
}
