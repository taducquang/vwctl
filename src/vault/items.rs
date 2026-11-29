//! Item (cipher) operations.

use super::{ItemFilter, Vault};
use crate::crypto::EncString;
use crate::error::{Result, VwError};
use crate::models::api::{
    cipher_type, field_type, Cipher, CipherCard, CipherField, CipherIdentity, CipherLogin, CipherSecureNote,
    CipherSshKey, LoginUri, PasswordHistory,
};
use crate::models::vault::{ItemView, MASK};
use crate::totp::{self, TotpCode, TotpConfig};
use serde::Deserialize;
use zeroize::Zeroizing;

/// A custom field to set on an item.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct FieldInput {
    /// Field name.
    pub name: String,
    /// Field value.
    pub value: String,
    /// Store the value as a hidden (secret) field.
    pub hidden: bool,
}

/// Declarative description of an item to create or of changes to apply to an existing item.
/// Only the fields that are set are applied when editing.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct ItemInput {
    /// Item type: `login`, `note`, `card`, `identity` or `ssh-key` (required when creating).
    pub item_type: Option<String>,
    /// Item name (required when creating).
    pub name: Option<String>,
    pub notes: Option<String>,
    pub favorite: Option<bool>,
    /// Require master-password re-prompt in official clients.
    pub reprompt: Option<bool>,
    /// Folder id or name. Use `none` to remove the item from its folder.
    pub folder: Option<String>,
    /// Organization id or name (when creating: share the new item with this organization).
    pub organization: Option<String>,
    /// Collection ids or names (requires `organization` when creating).
    pub collections: Option<Vec<String>>,
    // login
    pub username: Option<String>,
    pub password: Option<String>,
    /// TOTP secret (base32) or `otpauth://` URI.
    pub totp: Option<String>,
    /// Login URIs (replaces the existing list when set).
    pub uris: Option<Vec<String>>,
    // card
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
    // identity
    pub identity: Option<CipherIdentity>,
    // ssh key
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
    // custom fields
    /// Custom fields to add or update (matched by name).
    pub fields: Option<Vec<FieldInput>>,
    /// Names of custom fields to remove.
    pub remove_fields: Option<Vec<String>>,
}

fn set_opt(target: &mut Option<String>, value: &Option<String>) {
    if let Some(v) = value {
        *target = if v.is_empty() { None } else { Some(v.clone()) };
    }
}

fn merge_identity(target: &mut CipherIdentity, src: &CipherIdentity) {
    macro_rules! m {
        ($($f:ident),*) => { $( if src.$f.is_some() { target.$f = src.$f.clone(); } )* };
    }
    m!(
        title, first_name, middle_name, last_name, address1, address2, address3, city, state, postal_code,
        country, company, email, phone, ssn, username, passport_number, license_number
    );
    // allow clearing a value by passing an empty string
    macro_rules! c {
        ($($f:ident),*) => { $( if target.$f.as_deref() == Some("") { target.$f = None; } )* };
    }
    c!(
        title, first_name, middle_name, last_name, address1, address2, address3, city, state, postal_code,
        country, company, email, phone, ssn, username, passport_number, license_number
    );
}

/// Lowercase alphanumeric form used for flexible field-name matching.
fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase()
}

impl Vault {
    fn apply_input(&self, base: Cipher, input: &ItemInput, creating: bool) -> Result<Cipher> {
        let mut c = base;
        if creating {
            let t = input
                .item_type
                .as_deref()
                .ok_or_else(|| VwError::invalid("itemType is required when creating an item"))?;
            c.cipher_type = cipher_type::from_name(t)
                .ok_or_else(|| VwError::invalid(format!("unknown item type '{t}' (use login, note, card, identity or ssh-key)")))?;
            match c.cipher_type {
                cipher_type::LOGIN => c.login = Some(CipherLogin::default()),
                cipher_type::SECURE_NOTE => c.secure_note = Some(CipherSecureNote::default()),
                cipher_type::CARD => c.card = Some(CipherCard::default()),
                cipher_type::IDENTITY => c.identity = Some(CipherIdentity::default()),
                _ => c.ssh_key = Some(CipherSshKey::default()),
            }
            if input.name.as_deref().is_none_or(str::is_empty) {
                return Err(VwError::invalid("name is required when creating an item"));
            }
        } else if let Some(t) = input.item_type.as_deref() {
            if cipher_type::from_name(t) != Some(c.cipher_type) {
                return Err(VwError::invalid("the type of an existing item cannot be changed"));
            }
        }

        let t = c.cipher_type;
        let login_used = input.username.is_some() || input.password.is_some() || input.totp.is_some() || input.uris.is_some();
        let card_used = input.cardholder_name.is_some()
            || input.brand.is_some()
            || input.number.is_some()
            || input.exp_month.is_some()
            || input.exp_year.is_some()
            || input.code.is_some();
        let ssh_used = input.private_key.is_some() || input.public_key.is_some() || input.key_fingerprint.is_some();
        if login_used && t != cipher_type::LOGIN {
            return Err(VwError::invalid("username/password/totp/uris are only valid for login items"));
        }
        if card_used && t != cipher_type::CARD {
            return Err(VwError::invalid("card fields are only valid for card items"));
        }
        if input.identity.is_some() && t != cipher_type::IDENTITY {
            return Err(VwError::invalid("identity fields are only valid for identity items"));
        }
        if ssh_used && t != cipher_type::SSH_KEY {
            return Err(VwError::invalid("SSH key fields are only valid for ssh-key items"));
        }

        if let Some(n) = &input.name {
            if !n.is_empty() {
                c.name = Some(n.clone());
            }
        }
        set_opt(&mut c.notes, &input.notes);
        if let Some(f) = input.favorite {
            c.favorite = f;
        }
        if let Some(r) = input.reprompt {
            c.reprompt = u8::from(r);
        }
        if let Some(folder) = &input.folder {
            c.folder_id = self.resolve_folder(folder)?;
        }

        if let Some(l) = c.login.as_mut() {
            if let Some(new_pw) = &input.password {
                let old = l.password.clone().filter(|p| !p.is_empty());
                if let Some(old) = old {
                    if &old != new_pw {
                        c.password_history.insert(
                            0,
                            PasswordHistory {
                                password: Some(old),
                                last_used_date: Some(chrono::Utc::now().to_rfc3339()),
                            },
                        );
                        c.password_history.truncate(5);
                        l.password_revision_date = Some(chrono::Utc::now().to_rfc3339());
                    }
                }
            }
            set_opt(&mut l.username, &input.username);
            set_opt(&mut l.password, &input.password);
            if let Some(tp) = &input.totp {
                if !tp.is_empty() {
                    TotpConfig::parse(tp)?;
                }
                set_opt(&mut l.totp, &input.totp);
            }
            if let Some(uris) = &input.uris {
                l.uris = uris
                    .iter()
                    .filter(|u| !u.is_empty())
                    .map(|u| LoginUri {
                        uri: Some(u.clone()),
                        match_type: None,
                    })
                    .collect();
            }
        }
        if let Some(card) = c.card.as_mut() {
            set_opt(&mut card.cardholder_name, &input.cardholder_name);
            set_opt(&mut card.brand, &input.brand);
            set_opt(&mut card.number, &input.number);
            set_opt(&mut card.exp_month, &input.exp_month);
            set_opt(&mut card.exp_year, &input.exp_year);
            set_opt(&mut card.code, &input.code);
        }
        if let (Some(id), Some(src)) = (c.identity.as_mut(), input.identity.as_ref()) {
            merge_identity(id, src);
        }
        if let Some(k) = c.ssh_key.as_mut() {
            set_opt(&mut k.private_key, &input.private_key);
            set_opt(&mut k.public_key, &input.public_key);
            set_opt(&mut k.key_fingerprint, &input.key_fingerprint);
        }

        if let Some(fields) = &input.fields {
            for fi in fields {
                if fi.name.is_empty() {
                    return Err(VwError::invalid("custom field name must not be empty"));
                }
                let ft = if fi.hidden { field_type::HIDDEN } else { field_type::TEXT };
                match c.fields.iter_mut().find(|f| f.name.as_deref() == Some(fi.name.as_str())) {
                    Some(existing) => {
                        existing.value = Some(fi.value.clone());
                        existing.field_type = ft;
                    }
                    None => c.fields.push(CipherField {
                        name: Some(fi.name.clone()),
                        value: Some(fi.value.clone()),
                        field_type: ft,
                        linked_id: None,
                    }),
                }
            }
        }
        if let Some(remove) = &input.remove_fields {
            c.fields
                .retain(|f| !remove.iter().any(|r| f.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(r))));
        }
        Ok(c)
    }

    fn check_scope(&self, c: &Cipher, action: &str) -> Result<()> {
        if !self.visible(c) {
            self.policy.audit(action, c.id.as_deref().unwrap_or("-"), false, "outside allowed scope");
            return Err(VwError::Policy(
                "the item is outside the folders/organizations this session is allowed to access".into(),
            ));
        }
        Ok(())
    }

    /// Create a new item.
    pub async fn create_item(&mut self, input: &ItemInput) -> Result<ItemView> {
        self.policy.check_write("item_create")?;
        let mut plain = self.apply_input(Cipher::default(), input, true)?;
        let mut collection_ids: Vec<String> = Vec::new();
        if let Some(org) = &input.organization {
            let org_id = self.resolve_org(org)?.id.clone();
            let cols = input.collections.clone().unwrap_or_default();
            if cols.is_empty() {
                return Err(VwError::invalid("at least one collection is required to create an organization item"));
            }
            for col in &cols {
                collection_ids.push(self.resolve_collection(&org_id, col)?);
            }
            plain.organization_id = Some(org_id);
            plain.collection_ids = collection_ids.clone();
        } else if input.collections.as_ref().is_some_and(|c| !c.is_empty()) {
            return Err(VwError::invalid("collections can only be used together with an organization"));
        }
        self.check_scope(&plain, "item_create")?;
        let enc = self.encrypt_cipher(&plain)?;
        let resp = if plain.organization_id.is_some() {
            self.client.create_org_cipher(&enc, &collection_ids).await?
        } else {
            self.client.create_cipher(&enc).await?
        };
        let id = resp
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| VwError::Api {
                status: 500,
                message: "server response did not include the new item id".into(),
            })?;
        self.sync().await?;
        self.policy.audit("item_create", &id, true, "");
        self.get_item(&id, false)
    }

    /// Edit an existing item; only fields set in `input` change.
    pub async fn edit_item(&mut self, reference: &str, input: &ItemInput) -> Result<ItemView> {
        self.policy.check_write("item_update")?;
        let idx = self.find_item(reference, false)?;
        let base = self.items[idx].plain.clone();
        let id = base.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        if let Some(org) = &input.organization {
            if base.organization_id.as_deref() != Some(self.resolve_org(org)?.id.as_str()) {
                return Err(VwError::invalid("use the share command to move an item into an organization"));
            }
        }
        let mut plain = self.apply_input(base.clone(), input, false)?;
        let mut new_collections: Option<Vec<String>> = None;
        if let Some(cols) = &input.collections {
            let org_id = plain
                .organization_id
                .clone()
                .ok_or_else(|| VwError::invalid("only organization items can be assigned to collections"))?;
            let ids = cols
                .iter()
                .map(|c| self.resolve_collection(&org_id, c))
                .collect::<Result<Vec<_>>>()?;
            plain.collection_ids = ids.clone();
            new_collections = Some(ids);
        }
        self.check_scope(&plain, "item_update")?;
        let enc = self.encrypt_cipher(&plain)?;
        self.client.update_cipher(&id, &enc).await?;
        if let Some(ids) = new_collections {
            self.client.update_cipher_collections(&id, &ids).await?;
        }
        self.sync().await?;
        self.policy.audit("item_update", &id, true, "");
        self.get_item(&id, false)
    }

    /// Move an item to the trash, or delete it permanently.
    pub async fn delete_item(&mut self, reference: &str, permanent: bool) -> Result<String> {
        self.policy.check_write("item_delete")?;
        let idx = self.find_item(reference, permanent)?;
        let c = &self.items[idx].plain;
        let id = c.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        if permanent {
            self.client.delete_cipher(&id).await?;
        } else {
            self.client.soft_delete_cipher(&id).await?;
        }
        self.sync().await?;
        self.policy.audit("item_delete", &id, true, if permanent { "permanent" } else { "trash" });
        Ok(id)
    }

    /// Restore an item from the trash.
    pub async fn restore_item(&mut self, reference: &str) -> Result<ItemView> {
        self.policy.check_write("item_restore")?;
        let idx = self.find_item(reference, true)?;
        let id = self.items[idx].plain.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        self.client.restore_cipher(&id).await?;
        self.sync().await?;
        self.policy.audit("item_restore", &id, true, "");
        self.get_item(&id, false)
    }

    /// Move an item into a folder (`none` removes it from its folder).
    pub async fn move_item(&mut self, reference: &str, folder: &str) -> Result<ItemView> {
        self.policy.check_write("item_move")?;
        let idx = self.find_item(reference, false)?;
        let id = self.items[idx].plain.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        let folder_id = self.resolve_folder(folder)?;
        let mut probe = self.items[idx].plain.clone();
        probe.folder_id = folder_id.clone();
        self.check_scope(&probe, "item_move")?;
        self.client.move_ciphers(std::slice::from_ref(&id), folder_id.as_deref()).await?;
        self.sync().await?;
        self.policy.audit("item_move", &id, true, "");
        self.get_item(&id, false)
    }

    /// Share a personal item with an organization (re-encrypts it with the organization key).
    pub async fn share_item(&mut self, reference: &str, organization: &str, collections: &[String]) -> Result<ItemView> {
        self.policy.check_write("item_share")?;
        let idx = self.find_item(reference, false)?;
        let plain = self.items[idx].plain.clone();
        let id = plain.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        if plain.organization_id.is_some() {
            return Err(VwError::invalid("the item already belongs to an organization"));
        }
        if !plain.attachments.is_empty() {
            return Err(VwError::invalid(
                "items with attachments cannot be shared with vwctl yet; remove or re-upload the attachments first",
            ));
        }
        if collections.is_empty() {
            return Err(VwError::invalid("at least one collection is required"));
        }
        let org_id = self.resolve_org(organization)?.id.clone();
        let col_ids = collections
            .iter()
            .map(|c| self.resolve_collection(&org_id, c))
            .collect::<Result<Vec<_>>>()?;
        let org_key = self.owner_key(Some(&org_id))?.clone();
        let old_item_key = self.item_key(&plain)?;
        let mut p = plain.clone();
        p.organization_id = Some(org_id);
        p.collection_ids = col_ids.clone();
        if plain.key.is_some() {
            p.key = Some(EncString::encrypt(&old_item_key.to_bytes(), &org_key)?.to_string());
        }
        self.check_scope(&p, "item_share")?;
        let enc = self.encrypt_cipher(&p)?;
        self.client.share_cipher(&id, &enc, &col_ids).await?;
        self.sync().await?;
        self.policy.audit("item_share", &id, true, "");
        self.get_item(&id, false)
    }

    /// Delete every item in the vault. Irreversible.
    pub async fn purge(&mut self, master_password: &str) -> Result<()> {
        self.policy.check_write("vault_purge")?;
        let (mk, _) = {
            let kdf = self.state.kdf.clone();
            let email = self.state.email.clone();
            let pw = Zeroizing::new(master_password.to_string());
            tokio::task::spawn_blocking(move || {
                let mk = crate::crypto::kdf::derive_master_key(&pw, &email, &kdf)?;
                Ok::<_, VwError>((mk, ()))
            })
            .await
            .map_err(|e| VwError::crypto(e.to_string()))??
        };
        let hash = crate::crypto::kdf::master_password_hash(&mk, master_password);
        self.client.purge_vault(&hash).await?;
        self.sync().await
    }

    // -----------------------------------------------------------------------------------------
    // field access
    // -----------------------------------------------------------------------------------------

    /// Return `(value, is_secret)` for a named field of a cipher.
    pub(crate) fn field_value(c: &Cipher, field: &str) -> Result<(String, bool)> {
        let want = norm(field);
        let some = |o: &Option<String>| o.clone().unwrap_or_default();
        match want.as_str() {
            "id" => return Ok((some(&c.id), false)),
            "name" => return Ok((some(&c.name), false)),
            "notes" => return Ok((some(&c.notes), c.cipher_type == cipher_type::SECURE_NOTE)),
            _ => {}
        }
        match c.cipher_type {
            cipher_type::LOGIN => {
                if let Some(l) = &c.login {
                    match want.as_str() {
                        "username" | "user" | "login" => return Ok((some(&l.username), false)),
                        "password" | "pass" => return Ok((some(&l.password), true)),
                        "totp" | "totpsecret" => return Ok((some(&l.totp), true)),
                        "totpcode" | "otp" => {
                            let secret = l
                                .totp
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| VwError::NotFound("this item has no TOTP secret".into()))?;
                            return Ok((totp::current_code(secret)?.code, true));
                        }
                        "uri" | "url" => {
                            return Ok((l.uris.first().and_then(|u| u.uri.clone()).unwrap_or_default(), false))
                        }
                        "uris" | "urls" => {
                            return Ok((
                                l.uris.iter().filter_map(|u| u.uri.clone()).collect::<Vec<_>>().join("\n"),
                                false,
                            ))
                        }
                        _ => {}
                    }
                }
            }
            cipher_type::CARD => {
                if let Some(card) = &c.card {
                    match want.as_str() {
                        "cardholdername" | "holder" => return Ok((some(&card.cardholder_name), false)),
                        "brand" => return Ok((some(&card.brand), false)),
                        "number" | "cardnumber" => return Ok((some(&card.number), true)),
                        "expmonth" => return Ok((some(&card.exp_month), false)),
                        "expyear" => return Ok((some(&card.exp_year), false)),
                        "code" | "cvv" | "cvc" => return Ok((some(&card.code), true)),
                        _ => {}
                    }
                }
            }
            cipher_type::IDENTITY => {
                if let Some(id) = &c.identity {
                    if let serde_json::Value::Object(m) = serde_json::to_value(id)? {
                        for (k, v) in m {
                            if norm(&k) == want {
                                let secret = matches!(want.as_str(), "ssn" | "passportnumber" | "licensenumber");
                                return Ok((v.as_str().unwrap_or_default().to_string(), secret));
                            }
                        }
                    }
                }
            }
            cipher_type::SSH_KEY => {
                if let Some(k) = &c.ssh_key {
                    match want.as_str() {
                        "privatekey" | "private" => return Ok((some(&k.private_key), true)),
                        "publickey" | "public" => return Ok((some(&k.public_key), false)),
                        "keyfingerprint" | "fingerprint" => return Ok((some(&k.key_fingerprint), false)),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if let Some(f) = Vault::custom_field(c, field) {
            return Ok((
                f.value.clone().unwrap_or_default(),
                f.field_type == field_type::HIDDEN,
            ));
        }
        Err(VwError::NotFound(format!("field '{field}' on this item")))
    }

    /// Unmasked field value for internal use (process injection, templates, CLI with explicit consent).
    pub(crate) fn get_field_raw(&self, reference: &str, field: &str) -> Result<Zeroizing<String>> {
        let idx = self.find_item(reference, false)?;
        let (v, _) = Self::field_value(&self.items[idx].plain, field)?;
        Ok(Zeroizing::new(v))
    }

    /// Read a single field. With `mask_secrets` enabled, secret fields are masked.
    pub fn get_field(&self, reference: &str, field: &str) -> Result<String> {
        let idx = self.find_item(reference, false)?;
        let c = &self.items[idx].plain;
        let (v, secret) = Self::field_value(c, field)?;
        let id = c.id.as_deref().unwrap_or("-");
        if secret && self.policy.mask_secrets {
            self.policy.audit("item_get_field", id, true, "masked");
            return Ok(if v.is_empty() { v } else { MASK.to_string() });
        }
        self.policy.audit("item_get_field", id, true, field);
        Ok(v)
    }

    /// Current TOTP code of an item.
    pub fn get_totp(&self, reference: &str) -> Result<TotpCode> {
        let idx = self.find_item(reference, false)?;
        let c = &self.items[idx].plain;
        let id = c.id.as_deref().unwrap_or("-");
        if self.policy.mask_secrets {
            self.policy.audit("item_totp", id, false, "masking enabled");
            return Err(VwError::Policy(
                "TOTP codes are hidden because secret masking is enabled".into(),
            ));
        }
        let secret = c
            .login
            .as_ref()
            .and_then(|l| l.totp.as_deref())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VwError::NotFound("this item has no TOTP secret".into()))?;
        self.policy.audit("item_totp", id, true, "");
        totp::current_code(secret)
    }

    /// Items currently in the trash.
    pub fn list_trash(&self) -> Result<Vec<crate::models::vault::ItemSummary>> {
        self.list_summaries(&ItemFilter {
            trash: true,
            ..Default::default()
        })
    }
}
