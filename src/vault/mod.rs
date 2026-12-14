//! High-level vault service: login, unlock, sync, decryption and lookups.

pub mod attachments;
pub mod audit;
pub mod emergency;
pub mod exec;
pub mod items;
pub mod orgs;
pub mod sends;
pub mod transfer;

use crate::api::{ApiClient, Tokens, TwoFactor};
use crate::config::{device_id, Settings, State};
use crate::crypto::kdf::{derive_master_key, master_password_hash, stretch_master_key};
use crate::crypto::keys::{decrypt_org_key, decrypt_private_key, decrypt_user_key};
use crate::crypto::{EncString, KdfParams, SymmetricKey};
use crate::error::{Result, VwError};
use crate::models::api::{Cipher, CipherField, SyncResponse};
use crate::models::api::field_type;
use crate::models::vault::{
    mask_cipher, org_role_name, org_status_name, CollectionView, FolderView, ItemSummary, ItemView, OrgView,
};
use crate::policy::AccessPolicy;
use base64::{engine::general_purpose::STANDARD, Engine};
use rsa::RsaPrivateKey;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use zeroize::Zeroizing;

/// A cipher in both wire (encrypted) and decrypted form.
#[derive(Debug, Clone)]
pub struct DecryptedItem {
    pub raw: Cipher,
    pub plain: Cipher,
}

#[derive(Debug, Clone)]
pub struct OrgInfo {
    pub id: String,
    pub name: String,
    pub role: u8,
    pub status: u8,
    pub enabled: bool,
}

pub struct Vault {
    pub(crate) client: ApiClient,
    pub(crate) dir: Option<PathBuf>,
    pub(crate) state: State,
    pub(crate) user_key: SymmetricKey,
    pub(crate) private_key: RsaPrivateKey,
    pub(crate) org_keys: HashMap<String, SymmetricKey>,
    pub(crate) sync: SyncResponse,
    pub(crate) items: Vec<DecryptedItem>,
    pub(crate) folders: Vec<FolderView>,
    pub(crate) orgs: Vec<OrgInfo>,
    pub(crate) collections: Vec<CollectionView>,
    pub policy: AccessPolicy,
}

/// Result of an interactive login.
pub struct LoginOutcome {
    pub vault: Vault,
    /// Base64 session key to be exported as `VW_SESSION` (unlocks the stored vault without the master password).
    pub session_key: String,
}

/// Filter used when listing items.
#[derive(Debug, Clone, Default)]
pub struct ItemFilter {
    pub search: Option<String>,
    pub url: Option<String>,
    pub folder: Option<String>,
    pub organization: Option<String>,
    pub collection: Option<String>,
    pub item_type: Option<u8>,
    pub favorites_only: bool,
    /// Only items in the trash.
    pub trash: bool,
}

// ---------------------------------------------------------------------------------------------
// cipher string visitor
// ---------------------------------------------------------------------------------------------

type Slot<'a> = &'a mut dyn FnMut(&mut Option<String>) -> Result<()>;

/// Apply `f` to every encrypted string slot of a cipher.
pub(crate) fn visit_cipher_strings(c: &mut Cipher, f: Slot<'_>) -> Result<()> {
    f(&mut c.name)?;
    f(&mut c.notes)?;
    if let Some(l) = c.login.as_mut() {
        f(&mut l.username)?;
        f(&mut l.password)?;
        f(&mut l.totp)?;
        for u in l.uris.iter_mut() {
            f(&mut u.uri)?;
        }
    }
    if let Some(card) = c.card.as_mut() {
        f(&mut card.cardholder_name)?;
        f(&mut card.brand)?;
        f(&mut card.number)?;
        f(&mut card.exp_month)?;
        f(&mut card.exp_year)?;
        f(&mut card.code)?;
    }
    if let Some(i) = c.identity.as_mut() {
        f(&mut i.title)?;
        f(&mut i.first_name)?;
        f(&mut i.middle_name)?;
        f(&mut i.last_name)?;
        f(&mut i.address1)?;
        f(&mut i.address2)?;
        f(&mut i.address3)?;
        f(&mut i.city)?;
        f(&mut i.state)?;
        f(&mut i.postal_code)?;
        f(&mut i.country)?;
        f(&mut i.company)?;
        f(&mut i.email)?;
        f(&mut i.phone)?;
        f(&mut i.ssn)?;
        f(&mut i.username)?;
        f(&mut i.passport_number)?;
        f(&mut i.license_number)?;
    }
    if let Some(k) = c.ssh_key.as_mut() {
        f(&mut k.private_key)?;
        f(&mut k.public_key)?;
        f(&mut k.key_fingerprint)?;
    }
    for fld in c.fields.iter_mut() {
        f(&mut fld.name)?;
        if fld.field_type != field_type::LINKED {
            f(&mut fld.value)?;
        }
    }
    for h in c.password_history.iter_mut() {
        f(&mut h.password)?;
    }
    for a in c.attachments.iter_mut() {
        f(&mut a.file_name)?;
    }
    Ok(())
}

pub(crate) fn decrypt_slot(key: &SymmetricKey) -> impl FnMut(&mut Option<String>) -> Result<()> + '_ {
    move |s| {
        if let Some(v) = s {
            let enc = EncString::from_str(v)?;
            *v = enc.decrypt_to_string(key)?;
        }
        Ok(())
    }
}

pub(crate) fn encrypt_slot(key: &SymmetricKey) -> impl FnMut(&mut Option<String>) -> Result<()> + '_ {
    move |s| {
        if let Some(v) = s {
            if v.is_empty() {
                *s = None;
            } else {
                *v = EncString::encrypt_str(v, key)?.to_string();
            }
        }
        Ok(())
    }
}

pub(crate) fn dec_str(enc: &str, key: &SymmetricKey) -> Result<String> {
    EncString::from_str(enc)?.decrypt_to_string(key)
}

pub(crate) fn enc_str(plain: &str, key: &SymmetricKey) -> Result<String> {
    Ok(EncString::encrypt_str(plain, key)?.to_string())
}

fn parse_session_key(s: &str) -> Result<SymmetricKey> {
    let bytes = STANDARD
        .decode(s.trim())
        .map_err(|_| VwError::Auth("invalid session key (not valid base64)".into()))?;
    SymmetricKey::from_bytes(&bytes).map_err(|_| VwError::Auth("invalid session key".into()))
}

async fn derive_stretched(password: &str, email: &str, kdf: &KdfParams) -> Result<(Zeroizing<[u8; 32]>, SymmetricKey)> {
    let password = Zeroizing::new(password.to_string());
    let email = email.to_string();
    let kdf = kdf.clone();
    tokio::task::spawn_blocking(move || {
        let mk = derive_master_key(&password, &email, &kdf)?;
        let stretched = stretch_master_key(&mk)?;
        Ok((mk, stretched))
    })
    .await
    .map_err(|e| VwError::crypto(format!("key derivation task failed: {e}")))?
}

fn unlock_from_sync(sync: &SyncResponse, stretched: &SymmetricKey) -> Result<SymmetricKey> {
    let protected = sync
        .profile
        .key
        .as_deref()
        .ok_or_else(|| VwError::crypto("sync response did not contain the account key"))?;
    decrypt_user_key(protected, stretched)
        .map_err(|_| VwError::Auth("invalid master password".into()))
}

fn parse_sync(raw: &Value) -> Result<SyncResponse> {
    Ok(serde_json::from_value(raw.clone())?)
}

impl Vault {
    // -----------------------------------------------------------------------------------------
    // construction
    // -----------------------------------------------------------------------------------------

    fn require_server(settings: &Settings) -> Result<String> {
        settings
            .server
            .clone()
            .ok_or_else(|| VwError::Config("no server configured; pass --server or set VW_SERVER".into()))
    }

    fn new_client(settings: &Settings, server: &str) -> Result<ApiClient> {
        let dir = settings.dir()?;
        let id = device_id(&dir)?;
        let mut client = ApiClient::new(server, settings.insecure, id)?;
        if let (Some(cid), Some(secret)) = (&settings.client_id, &settings.client_secret) {
            client.set_reauth(cid.clone(), secret.to_string());
        }
        Ok(client)
    }

    /// Ask the server to send a two-factor code by e-mail.
    pub async fn request_email_two_factor(settings: &Settings, email: &str, password: &str) -> Result<()> {
        let server = Self::require_server(settings)?;
        let client = Self::new_client(settings, &server)?;
        let kdf = client.prelogin(email).await?;
        let (mk, _) = derive_stretched(password, email, &kdf).await?;
        let hash = master_password_hash(&mk, password);
        client.send_email_two_factor(email, &hash).await
    }

    /// Log in with e-mail, master password and optional two-factor code. Persists state.
    pub async fn login_with_password(
        settings: &Settings,
        email: &str,
        password: &str,
        two_factor: Option<TwoFactor>,
        persist: bool,
    ) -> Result<LoginOutcome> {
        let server = Self::require_server(settings)?;
        let client = Self::new_client(settings, &server)?;
        let kdf = client.prelogin(email).await?;
        let (mk, stretched) = derive_stretched(password, email, &kdf).await?;
        let hash = master_password_hash(&mk, password);
        client.login_password(email, &hash, two_factor.as_ref()).await?;
        Self::finish_login(settings, client, server, email.trim().to_lowercase(), kdf, stretched, persist).await
    }

    /// Log in with a personal API key; the master password is still required to decrypt the vault.
    pub async fn login_with_api_key(
        settings: &Settings,
        client_id: &str,
        client_secret: &str,
        email: Option<&str>,
        password: &str,
        persist: bool,
    ) -> Result<LoginOutcome> {
        let server = Self::require_server(settings)?;
        let mut client = Self::new_client(settings, &server)?;
        client.set_reauth(client_id.to_string(), client_secret.to_string());
        client.login_api_key(client_id, client_secret).await?;
        let email = match email {
            Some(e) => e.trim().to_lowercase(),
            None => {
                let p = client.profile().await?;
                p.get("email")
                    .and_then(|e| e.as_str())
                    .map(|e| e.to_lowercase())
                    .ok_or_else(|| VwError::Config("could not determine account e-mail; pass --email".into()))?
            }
        };
        let kdf = client.prelogin(&email).await?;
        let (_, stretched) = derive_stretched(password, &email, &kdf).await?;
        Self::finish_login(settings, client, server, email, kdf, stretched, persist).await
    }

    async fn finish_login(
        settings: &Settings,
        client: ApiClient,
        server: String,
        email: String,
        kdf: KdfParams,
        stretched: SymmetricKey,
        persist: bool,
    ) -> Result<LoginOutcome> {
        let raw = client.sync_raw().await?;
        let sync = parse_sync(&raw)?;
        let user_key = unlock_from_sync(&sync, &stretched)?;
        let session = SymmetricKey::generate();
        let blob = EncString::encrypt(&user_key.to_bytes(), &session)?.to_string();
        let tokens = client.tokens().await;
        let state = State {
            server,
            email,
            kdf,
            access_token: tokens.access,
            refresh_token: tokens.refresh,
            token_expires_at: tokens.expires_at,
            session_blob: Some(blob),
            sync: Some(raw.clone()),
            last_sync: Some(chrono::Utc::now().to_rfc3339()),
        };
        let dir = if persist { Some(settings.dir()?) } else { None };
        let mut vault = Self::build(client, dir, state, user_key, sync, raw)?;
        vault.save()?;
        Ok(LoginOutcome {
            vault,
            session_key: STANDARD.encode(session.to_bytes().as_slice()),
        })
    }

    fn build(
        client: ApiClient,
        dir: Option<PathBuf>,
        state: State,
        user_key: SymmetricKey,
        sync: SyncResponse,
        _raw: Value,
    ) -> Result<Self> {
        let private_key = decrypt_private_key(
            sync.profile
                .private_key
                .as_deref()
                .ok_or_else(|| VwError::crypto("sync response did not contain the RSA private key"))?,
            &user_key,
        )?;
        let mut v = Vault {
            client,
            dir,
            state,
            user_key,
            private_key,
            org_keys: HashMap::new(),
            sync: SyncResponse::default(),
            items: Vec::new(),
            folders: Vec::new(),
            orgs: Vec::new(),
            collections: Vec::new(),
            policy: AccessPolicy::default(),
        };
        v.apply_sync(sync)?;
        Ok(v)
    }

    /// Open a previously logged-in vault (or log in from environment credentials).
    ///
    /// Unlock order: `VW_SESSION` → `VW_MASTER_PASSWORD` against stored state; if no state exists but
    /// `VW_SERVER` + `VW_MASTER_PASSWORD` + (`VW_CLIENT_ID`/`VW_CLIENT_SECRET` or `VW_EMAIL`) are set,
    /// a fresh in-memory login is performed.
    pub async fn open(settings: &Settings, policy: AccessPolicy, offline: bool) -> Result<Vault> {
        let dir = settings.dir()?;
        let state = State::load(&dir)?;
        let mut vault = match state {
            Some(state) => Self::open_state(settings, dir, state, offline).await?,
            None => Self::open_env(settings).await?,
        };
        vault.policy = policy;
        Ok(vault)
    }

    async fn open_state(settings: &Settings, dir: PathBuf, state: State, offline: bool) -> Result<Vault> {
        let cached = state
            .sync
            .clone()
            .ok_or_else(|| VwError::Locked("no cached vault data; run `vwctl login` again".into()))?;
        let cached_sync = parse_sync(&cached)?;
        let user_key = Self::unlock_state_key(settings, &state, &cached_sync).await?;
        let client = Self::new_client(settings, &state.server)?;
        client
            .set_tokens(Tokens {
                access: state.access_token.clone(),
                refresh: state.refresh_token.clone(),
                expires_at: state.token_expires_at,
            })
            .await;
        let (raw, sync) = if offline {
            (cached, cached_sync)
        } else {
            let raw = client.sync_raw().await?;
            let sync = parse_sync(&raw)?;
            (raw, sync)
        };
        let mut vault = Self::build(client, Some(dir), state, user_key, sync, raw.clone())?;
        if !offline {
            vault.state.sync = Some(raw);
            vault.state.last_sync = Some(chrono::Utc::now().to_rfc3339());
            vault.save_async().await?;
        }
        Ok(vault)
    }

    async fn unlock_state_key(settings: &Settings, state: &State, sync: &SyncResponse) -> Result<SymmetricKey> {
        if let (Some(sk), Some(blob)) = (&settings.session, &state.session_blob) {
            let session = parse_session_key(sk)?;
            let enc = EncString::from_str(blob)?;
            let bytes = enc
                .decrypt(&session)
                .map_err(|_| VwError::Auth("invalid session key; run `vwctl unlock` again".into()))?;
            return SymmetricKey::from_bytes(&bytes);
        }
        if let Some(pw) = &settings.master_password {
            let (_, stretched) = derive_stretched(pw, &state.email, &state.kdf).await?;
            return unlock_from_sync(sync, &stretched);
        }
        Err(VwError::Locked(
            "provide the master password (VW_MASTER_PASSWORD) or a session key (VW_SESSION / --session); \
             run `vwctl unlock` to obtain one"
                .into(),
        ))
    }

    async fn open_env(settings: &Settings) -> Result<Vault> {
        let Some(pw) = settings.master_password.clone() else {
            return Err(VwError::Locked(
                "not logged in; run `vwctl login` or set VW_SERVER, VW_CLIENT_ID, VW_CLIENT_SECRET and VW_MASTER_PASSWORD".into(),
            ));
        };
        let outcome = if let (Some(cid), Some(secret)) = (&settings.client_id, &settings.client_secret) {
            Self::login_with_api_key(settings, cid, secret, settings.email.as_deref(), &pw, false).await?
        } else if let Some(email) = &settings.email {
            Self::login_with_password(settings, email, &pw, None, false).await?
        } else {
            return Err(VwError::Locked(
                "not logged in; set VW_CLIENT_ID/VW_CLIENT_SECRET or VW_EMAIL together with VW_SERVER and VW_MASTER_PASSWORD".into(),
            ));
        };
        Ok(outcome.vault)
    }

    /// Re-derive a session key from the master password (used by `vwctl unlock`).
    pub async fn unlock_with_password(settings: &Settings, password: &str) -> Result<String> {
        let dir = settings.dir()?;
        let mut state = State::load(&dir)?.ok_or_else(|| VwError::Locked("not logged in".into()))?;
        let cached = state
            .sync
            .clone()
            .ok_or_else(|| VwError::Locked("no cached vault data; run `vwctl login` again".into()))?;
        let sync = parse_sync(&cached)?;
        let (_, stretched) = derive_stretched(password, &state.email, &state.kdf).await?;
        let user_key = unlock_from_sync(&sync, &stretched)?;
        let session = SymmetricKey::generate();
        state.session_blob = Some(EncString::encrypt(&user_key.to_bytes(), &session)?.to_string());
        state.save(&dir)?;
        Ok(STANDARD.encode(session.to_bytes().as_slice()))
    }

    /// Remove the stored session blob so the vault needs the master password again.
    pub fn lock(settings: &Settings) -> Result<()> {
        let dir = settings.dir()?;
        if let Some(mut st) = State::load(&dir)? {
            st.session_blob = None;
            st.save(&dir)?;
        }
        Ok(())
    }

    /// Delete all stored state.
    pub fn logout(settings: &Settings) -> Result<()> {
        State::clear(&settings.dir()?)
    }

    // -----------------------------------------------------------------------------------------
    // persistence & sync
    // -----------------------------------------------------------------------------------------

    fn save(&mut self) -> Result<()> {
        if let Some(dir) = &self.dir {
            self.state.save(dir)?;
        }
        Ok(())
    }

    /// Persist state including the latest tokens.
    pub async fn save_async(&mut self) -> Result<()> {
        let t = self.client.tokens().await;
        self.state.access_token = t.access;
        self.state.refresh_token = t.refresh;
        self.state.token_expires_at = t.expires_at;
        self.save()
    }

    /// Fetch the latest vault state from the server.
    pub async fn sync(&mut self) -> Result<()> {
        let raw = self.client.sync_raw().await?;
        let sync = parse_sync(&raw)?;
        self.state.sync = Some(raw);
        self.state.last_sync = Some(chrono::Utc::now().to_rfc3339());
        self.apply_sync(sync)?;
        self.save_async().await
    }

    /// Sync only when the last sync is older than `max_age_secs` (long-running processes).
    pub async fn sync_if_stale(&mut self, max_age_secs: i64) -> Result<()> {
        let age = self
            .state
            .last_sync
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds())
            .unwrap_or(i64::MAX);
        if age > max_age_secs {
            self.sync().await?;
        }
        Ok(())
    }

    pub(crate) fn apply_sync(&mut self, sync: SyncResponse) -> Result<()> {
        // organizations & keys
        self.org_keys.clear();
        self.orgs.clear();
        for o in &sync.profile.organizations {
            if let Some(k) = &o.key {
                match decrypt_org_key(k, &self.private_key) {
                    Ok(key) => {
                        self.org_keys.insert(o.id.clone(), key);
                    }
                    Err(e) => tracing::warn!("cannot decrypt key of organization {}: {e}", o.id),
                }
            }
            self.orgs.push(OrgInfo {
                id: o.id.clone(),
                name: o.name.clone().unwrap_or_default(),
                role: o.org_type,
                status: o.status,
                enabled: o.enabled,
            });
        }
        // folders
        self.folders = sync
            .folders
            .iter()
            .filter_map(|f| {
                let id = f.id.clone()?;
                let name = f
                    .name
                    .as_deref()
                    .and_then(|n| dec_str(n, &self.user_key).ok())
                    .unwrap_or_else(|| "<undecryptable>".into());
                Some(FolderView { id, name })
            })
            .collect();
        // collections
        self.collections = sync
            .collections
            .iter()
            .map(|c| {
                let name = match (&c.name, self.org_keys.get(&c.organization_id)) {
                    (Some(n), Some(k)) => dec_str(n, k).unwrap_or_else(|_| "<undecryptable>".into()),
                    _ => "<undecryptable>".into(),
                };
                CollectionView {
                    id: c.id.clone(),
                    organization_id: c.organization_id.clone(),
                    organization_name: self.orgs.iter().find(|o| o.id == c.organization_id).map(|o| o.name.clone()),
                    name,
                    read_only: c.read_only,
                    hide_passwords: c.hide_passwords,
                }
            })
            .collect();
        // items
        let mut items = Vec::with_capacity(sync.ciphers.len());
        for raw in &sync.ciphers {
            match self.decrypt_cipher(raw) {
                Ok(plain) => items.push(DecryptedItem {
                    raw: raw.clone(),
                    plain,
                }),
                Err(e) => tracing::warn!(
                    "skipping item {}: {e}",
                    raw.id.as_deref().unwrap_or("<no id>")
                ),
            }
        }
        self.items = items;
        self.sync = sync;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // crypto helpers
    // -----------------------------------------------------------------------------------------

    /// Key that wraps an item's data: the organization key for shared items, else the user key.
    pub(crate) fn owner_key(&self, org_id: Option<&str>) -> Result<&SymmetricKey> {
        match org_id {
            Some(o) => self
                .org_keys
                .get(o)
                .ok_or_else(|| VwError::crypto(format!("no key available for organization {o}"))),
            None => Ok(&self.user_key),
        }
    }

    /// Key used to encrypt the fields of a cipher (per-item key if present, else the owner key).
    pub(crate) fn item_key(&self, c: &Cipher) -> Result<SymmetricKey> {
        let owner = self.owner_key(c.organization_id.as_deref())?;
        match &c.key {
            Some(wrapped) => {
                let bytes = EncString::from_str(wrapped)?.decrypt(owner)?;
                SymmetricKey::from_bytes(&bytes)
            }
            None => Ok(owner.clone()),
        }
    }

    fn decrypt_cipher(&self, raw: &Cipher) -> Result<Cipher> {
        let key = self.item_key(raw)?;
        let mut plain = raw.clone();
        visit_cipher_strings(&mut plain, &mut decrypt_slot(&key))?;
        Ok(plain)
    }

    /// Encrypt a plaintext cipher for upload using its owner/item key. Attachments are not sent.
    pub(crate) fn encrypt_cipher(&self, plain: &Cipher) -> Result<Cipher> {
        let key = self.item_key(plain)?;
        let mut out = plain.clone();
        out.attachments.clear();
        out.encrypted_for = self.sync.profile.id.clone();
        visit_cipher_strings(&mut out, &mut encrypt_slot(&key))?;
        Ok(out)
    }

    // -----------------------------------------------------------------------------------------
    // lookups
    // -----------------------------------------------------------------------------------------

    pub fn folder_name(&self, id: &str) -> Option<String> {
        self.folders.iter().find(|f| f.id == id).map(|f| f.name.clone())
    }

    pub fn org_name(&self, id: &str) -> Option<String> {
        self.orgs.iter().find(|o| o.id == id).map(|o| o.name.clone())
    }

    /// Resolve a folder reference (id or name). `none`/empty means "no folder".
    pub fn resolve_folder(&self, reference: &str) -> Result<Option<String>> {
        let r = reference.trim();
        if r.is_empty() || r.eq_ignore_ascii_case("none") || r.eq_ignore_ascii_case("null") {
            return Ok(None);
        }
        if let Some(f) = self.folders.iter().find(|f| f.id.eq_ignore_ascii_case(r)) {
            return Ok(Some(f.id.clone()));
        }
        let matches: Vec<&FolderView> = self.folders.iter().filter(|f| f.name.eq_ignore_ascii_case(r)).collect();
        match matches.len() {
            0 => Err(VwError::NotFound(format!("folder '{r}'"))),
            1 => Ok(Some(matches[0].id.clone())),
            _ => Err(VwError::Ambiguous(format!(
                "folder name '{r}' matches several folders: {}",
                matches.iter().map(|f| f.id.as_str()).collect::<Vec<_>>().join(", ")
            ))),
        }
    }

    pub fn resolve_org(&self, reference: &str) -> Result<&OrgInfo> {
        let r = reference.trim();
        if let Some(o) = self.orgs.iter().find(|o| o.id.eq_ignore_ascii_case(r)) {
            return Ok(o);
        }
        let matches: Vec<&OrgInfo> = self.orgs.iter().filter(|o| o.name.eq_ignore_ascii_case(r)).collect();
        match matches.len() {
            0 => Err(VwError::NotFound(format!("organization '{r}'"))),
            1 => Ok(matches[0]),
            _ => Err(VwError::Ambiguous(format!("organization name '{r}' is ambiguous"))),
        }
    }

    pub fn resolve_collection(&self, org_id: &str, reference: &str) -> Result<String> {
        let r = reference.trim();
        let in_org: Vec<&CollectionView> = self.collections.iter().filter(|c| c.organization_id == org_id).collect();
        if let Some(c) = in_org.iter().find(|c| c.id.eq_ignore_ascii_case(r)) {
            return Ok(c.id.clone());
        }
        let matches: Vec<&&CollectionView> = in_org.iter().filter(|c| c.name.eq_ignore_ascii_case(r)).collect();
        match matches.len() {
            0 => Err(VwError::NotFound(format!("collection '{r}'"))),
            1 => Ok(matches[0].id.clone()),
            _ => Err(VwError::Ambiguous(format!("collection name '{r}' is ambiguous"))),
        }
    }

    /// Is an item reachable under the configured access policy?
    pub(crate) fn visible(&self, c: &Cipher) -> bool {
        if !self.policy.has_scope_restrictions() {
            return true;
        }
        let folder_name = c.folder_id.as_deref().and_then(|f| self.folder_name(f));
        let org_name = c.organization_id.as_deref().and_then(|o| self.org_name(o));
        self.policy.allows_item(
            c.folder_id.as_deref(),
            folder_name.as_deref(),
            c.organization_id.as_deref(),
            org_name.as_deref(),
        )
    }

    /// Find an item index by id, exact name or unique partial name.
    pub fn find_item(&self, reference: &str, include_deleted: bool) -> Result<usize> {
        let r = reference.trim();
        if r.is_empty() {
            return Err(VwError::invalid("item reference must not be empty"));
        }
        let candidates = |pred: &dyn Fn(&DecryptedItem) -> bool| -> Vec<usize> {
            self.items
                .iter()
                .enumerate()
                .filter(|(_, i)| (include_deleted || i.plain.deleted_date.is_none()) && self.visible(&i.plain) && pred(i))
                .map(|(idx, _)| idx)
                .collect()
        };
        let by_id = candidates(&|i| i.plain.id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(r)));
        if by_id.len() == 1 {
            return Ok(by_id[0]);
        }
        let exact = candidates(&|i| i.plain.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(r)));
        let found = if !exact.is_empty() {
            exact
        } else {
            let needle = r.to_lowercase();
            candidates(&|i| i.plain.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle)))
        };
        match found.len() {
            0 => Err(VwError::NotFound(format!("item '{r}'"))),
            1 => Ok(found[0]),
            _ => Err(VwError::Ambiguous(format!(
                "'{r}' matches {} items; use an id instead: {}",
                found.len(),
                found
                    .iter()
                    .take(10)
                    .map(|i| {
                        let p = &self.items[*i].plain;
                        format!("{} ({})", p.id.as_deref().unwrap_or("?"), p.name.as_deref().unwrap_or("?"))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    fn matches_filter(&self, c: &Cipher, f: &ItemFilter) -> Result<bool> {
        if f.trash != c.deleted_date.is_some() {
            return Ok(false);
        }
        if !self.visible(c) {
            return Ok(false);
        }
        if let Some(t) = f.item_type {
            if c.cipher_type != t {
                return Ok(false);
            }
        }
        if f.favorites_only && !c.favorite {
            return Ok(false);
        }
        if let Some(folder) = &f.folder {
            let want = self.resolve_folder(folder)?;
            if c.folder_id != want {
                return Ok(false);
            }
        }
        if let Some(org) = &f.organization {
            let o = self.resolve_org(org)?;
            if c.organization_id.as_deref() != Some(o.id.as_str()) {
                return Ok(false);
            }
            if let Some(col) = &f.collection {
                let cid = self.resolve_collection(&o.id, col)?;
                if !c.collection_ids.contains(&cid) {
                    return Ok(false);
                }
            }
        } else if let Some(col) = &f.collection {
            let matching: Vec<&CollectionView> = self
                .collections
                .iter()
                .filter(|x| x.id.eq_ignore_ascii_case(col) || x.name.eq_ignore_ascii_case(col))
                .collect();
            if matching.is_empty() {
                return Err(VwError::NotFound(format!("collection '{col}'")));
            }
            if !c.collection_ids.iter().any(|id| matching.iter().any(|m| &m.id == id)) {
                return Ok(false);
            }
        }
        if let Some(url) = &f.url {
            let needle = url.to_lowercase();
            let hit = c
                .login
                .as_ref()
                .map(|l| {
                    l.uris.iter().any(|u| {
                        u.uri.as_deref().is_some_and(|x| {
                            let x = x.to_lowercase();
                            x.contains(&needle) || needle.contains(&x)
                        })
                    })
                })
                .unwrap_or(false);
            if !hit {
                return Ok(false);
            }
        }
        if let Some(s) = &f.search {
            let needle = s.to_lowercase();
            let mut hit = c.name.as_deref().is_some_and(|n| n.to_lowercase().contains(&needle))
                || c.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(s));
            if let Some(l) = &c.login {
                hit = hit
                    || l.username.as_deref().is_some_and(|u| u.to_lowercase().contains(&needle))
                    || l.uris
                        .iter()
                        .any(|u| u.uri.as_deref().is_some_and(|x| x.to_lowercase().contains(&needle)));
            }
            if !hit {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// List decrypted ciphers matching a filter (policy-aware).
    pub fn list_ciphers(&self, filter: &ItemFilter) -> Result<Vec<&Cipher>> {
        let mut out = Vec::new();
        for i in &self.items {
            if self.matches_filter(&i.plain, filter)? {
                out.push(&i.plain);
            }
        }
        out.sort_by_key(|c| c.name.clone().unwrap_or_default().to_lowercase());
        Ok(out)
    }

    pub fn summary_of(&self, c: &Cipher) -> ItemSummary {
        ItemSummary::from_cipher(
            c,
            c.folder_id.as_deref().and_then(|f| self.folder_name(f)),
            c.organization_id.as_deref().and_then(|o| self.org_name(o)),
        )
    }

    pub fn list_summaries(&self, filter: &ItemFilter) -> Result<Vec<ItemSummary>> {
        let list = self.list_ciphers(filter)?;
        self.policy.audit("item_list", "-", true, "");
        Ok(list.into_iter().map(|c| self.summary_of(c)).collect())
    }

    /// Build a view of a cipher, applying the secret-masking policy.
    pub fn view_of(&self, c: &Cipher) -> ItemView {
        let mut cipher = c.clone();
        if self.policy.mask_secrets {
            mask_cipher(&mut cipher);
        }
        // never expose the wrapped per-item key
        cipher.key = None;
        ItemView {
            type_name: crate::models::api::cipher_type::name(c.cipher_type).to_string(),
            folder_name: c.folder_id.as_deref().and_then(|f| self.folder_name(f)),
            organization_name: c.organization_id.as_deref().and_then(|o| self.org_name(o)),
            collection_names: c
                .collection_ids
                .iter()
                .filter_map(|id| self.collections.iter().find(|x| &x.id == id).map(|x| x.name.clone()))
                .collect(),
            cipher,
        }
    }

    /// Fetch one item (by id or name) as a view.
    pub fn get_item(&self, reference: &str, include_deleted: bool) -> Result<ItemView> {
        let idx = self.find_item(reference, include_deleted)?;
        let c = &self.items[idx].plain;
        self.policy.audit("item_get", c.id.as_deref().unwrap_or("-"), true, "");
        Ok(self.view_of(c))
    }

    pub fn status(&self) -> Value {
        serde_json::json!({
            "server": self.state.server,
            "email": self.state.email,
            "lastSync": self.state.last_sync,
            "items": self.items.iter().filter(|i| self.visible(&i.plain) && i.plain.deleted_date.is_none()).count(),
            "trashed": self.items.iter().filter(|i| self.visible(&i.plain) && i.plain.deleted_date.is_some()).count(),
            "folders": self.folders.len(),
            "organizations": self.orgs.len(),
            "sends": self.sync.sends.len(),
            "policy": {
                "readOnly": self.policy.read_only,
                "maskSecrets": self.policy.mask_secrets,
                "allowFolders": self.policy.allow_folders,
                "allowOrgs": self.policy.allow_orgs,
                "disableExec": self.policy.disable_exec,
            },
        })
    }

    pub fn list_folders(&self) -> Vec<FolderView> {
        let mut f: Vec<FolderView> = self
            .folders
            .iter()
            .filter(|f| {
                self.policy.allow_folders.is_empty()
                    || self
                        .policy
                        .allow_folders
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&f.id) || a.eq_ignore_ascii_case(&f.name))
                    || !self.policy.allow_orgs.is_empty()
            })
            .cloned()
            .collect();
        f.sort_by_key(|x| x.name.to_lowercase());
        f
    }

    pub fn list_orgs(&self) -> Vec<OrgView> {
        self.orgs
            .iter()
            .filter(|o| {
                self.policy.allow_orgs.is_empty()
                    || self
                        .policy
                        .allow_orgs
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&o.id) || a.eq_ignore_ascii_case(&o.name))
                    || !self.policy.allow_folders.is_empty()
            })
            .map(|o| OrgView {
                id: o.id.clone(),
                name: o.name.clone(),
                role: org_role_name(o.role).into(),
                status: org_status_name(o.status).into(),
                enabled: o.enabled,
            })
            .collect()
    }

    pub fn list_collections(&self, org: Option<&str>) -> Result<Vec<CollectionView>> {
        let org_id = match org {
            Some(o) => Some(self.resolve_org(o)?.id.clone()),
            None => None,
        };
        let allowed_orgs: Vec<String> = self.list_orgs().into_iter().map(|o| o.id).collect();
        Ok(self
            .collections
            .iter()
            .filter(|c| org_id.as_ref().is_none_or(|o| &c.organization_id == o) && allowed_orgs.contains(&c.organization_id))
            .cloned()
            .collect())
    }

    /// Look up a custom field by name (case-insensitive) on a cipher.
    pub(crate) fn custom_field<'a>(c: &'a Cipher, name: &str) -> Option<&'a CipherField> {
        c.fields
            .iter()
            .find(|f| f.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(name)))
    }

    pub fn server(&self) -> &str {
        &self.state.server
    }

    pub fn email(&self) -> &str {
        &self.state.email
    }

    pub fn api(&self) -> &ApiClient {
        &self.client
    }
}
