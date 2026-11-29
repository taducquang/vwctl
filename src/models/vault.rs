//! Decrypted, user-facing views of vault objects.

use super::api::{cipher_type, field_type, Cipher};
use serde::Serialize;

pub const MASK: &str = "********";

/// A fully decrypted vault item (Bitwarden-compatible JSON plus a few convenience fields).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemView {
    #[serde(flatten)]
    pub cipher: Cipher,
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_name: Option<String>,
    pub collection_names: Vec<String>,
}

/// Metadata-only summary of an item. Contains no secrets.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummary {
    pub id: String,
    pub name: String,
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_name: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub has_attachments: bool,
    pub custom_field_names: Vec<String>,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_date: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderView {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgView {
    pub id: String,
    pub name: String,
    pub role: String,
    pub status: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionView {
    pub id: String,
    pub organization_id: String,
    pub organization_name: Option<String>,
    pub name: String,
    pub read_only: bool,
    pub hide_passwords: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendView {
    pub id: String,
    pub access_id: Option<String>,
    pub type_name: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_access_count: Option<u32>,
    pub access_count: u32,
    pub disabled: bool,
    pub hide_email: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentView {
    pub id: String,
    pub file_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_name: Option<String>,
}

pub fn org_role_name(t: u8) -> &'static str {
    match t {
        0 => "owner",
        1 => "admin",
        2 => "user",
        3 => "manager",
        4 => "custom",
        _ => "unknown",
    }
}

pub fn org_status_name(s: u8) -> &'static str {
    match s {
        0 => "invited",
        1 => "accepted",
        2 => "confirmed",
        _ => "unknown",
    }
}

fn mask_opt(v: &mut Option<String>) {
    if v.as_ref().is_some_and(|s| !s.is_empty()) {
        *v = Some(MASK.to_string());
    }
}

/// Replace every secret value in a decrypted cipher with a mask.
pub fn mask_cipher(c: &mut Cipher) {
    if let Some(l) = c.login.as_mut() {
        mask_opt(&mut l.password);
        mask_opt(&mut l.totp);
    }
    if let Some(card) = c.card.as_mut() {
        mask_opt(&mut card.number);
        mask_opt(&mut card.code);
    }
    if let Some(i) = c.identity.as_mut() {
        mask_opt(&mut i.ssn);
        mask_opt(&mut i.passport_number);
        mask_opt(&mut i.license_number);
    }
    if let Some(k) = c.ssh_key.as_mut() {
        mask_opt(&mut k.private_key);
    }
    for f in c.fields.iter_mut() {
        if f.field_type == field_type::HIDDEN {
            mask_opt(&mut f.value);
        }
    }
    for h in c.password_history.iter_mut() {
        mask_opt(&mut h.password);
    }
    if c.cipher_type == cipher_type::SECURE_NOTE {
        mask_opt(&mut c.notes);
    }
}

impl ItemSummary {
    pub fn from_cipher(
        c: &Cipher,
        folder_name: Option<String>,
        organization_name: Option<String>,
    ) -> Self {
        Self {
            id: c.id.clone().unwrap_or_default(),
            name: c.name.clone().unwrap_or_default(),
            type_name: cipher_type::name(c.cipher_type).to_string(),
            username: c.login.as_ref().and_then(|l| l.username.clone()),
            uris: c
                .login
                .as_ref()
                .map(|l| l.uris.iter().filter_map(|u| u.uri.clone()).collect())
                .unwrap_or_default(),
            folder_id: c.folder_id.clone(),
            folder_name,
            organization_id: c.organization_id.clone(),
            organization_name,
            favorite: c.favorite,
            has_totp: c
                .login
                .as_ref()
                .and_then(|l| l.totp.as_ref())
                .is_some_and(|t| !t.is_empty()),
            has_attachments: !c.attachments.is_empty(),
            custom_field_names: c.fields.iter().filter_map(|f| f.name.clone()).collect(),
            deleted: c.deleted_date.is_some(),
            revision_date: c.revision_date.clone(),
        }
    }
}
