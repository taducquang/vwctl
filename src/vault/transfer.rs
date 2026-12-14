//! Export and import in the Bitwarden unencrypted JSON format.

use super::{encrypt_slot, visit_cipher_strings, ItemFilter, Vault};
use crate::error::{Result, VwError};
use crate::models::api::{cipher_type, Cipher};
use serde_json::{json, Value};

impl Vault {
    /// Export all visible items as Bitwarden-compatible, **unencrypted** JSON.
    pub fn export_json(&self, include_trash: bool) -> Result<Value> {
        if self.policy.mask_secrets {
            self.policy.audit("vault_export", "-", false, "masking enabled");
            return Err(VwError::Policy("export is disabled because secret masking is enabled".into()));
        }
        let mut ciphers: Vec<&Cipher> = self.list_ciphers(&ItemFilter::default())?;
        if include_trash {
            ciphers.extend(self.list_ciphers(&ItemFilter {
                trash: true,
                ..Default::default()
            })?);
        }
        let items: Vec<Value> = ciphers
            .into_iter()
            .map(|c| {
                let mut c = c.clone();
                c.key = None;
                c.attachments.clear();
                serde_json::to_value(&c)
            })
            .collect::<std::result::Result<_, _>>()?;
        self.policy.audit("vault_export", "-", true, "");
        Ok(json!({
            "encrypted": false,
            "folders": self.folders.iter().map(|f| json!({"id": f.id, "name": f.name})).collect::<Vec<_>>(),
            "items": items,
        }))
    }

    /// Import items from Bitwarden-compatible unencrypted JSON. Returns the number of imported items.
    pub async fn import_json(&mut self, data: &Value) -> Result<usize> {
        self.policy.check_write("vault_import")?;
        if !self.policy.allow_folders.is_empty() || !self.policy.allow_orgs.is_empty() {
            return Err(VwError::Policy("import is not allowed when access is limited to specific scopes".into()));
        }
        if data.get("encrypted").and_then(|e| e.as_bool()).unwrap_or(false) {
            return Err(VwError::invalid("encrypted exports are not supported; export as unencrypted JSON"));
        }
        let items = data
            .get("items")
            .and_then(|i| i.as_array())
            .ok_or_else(|| VwError::invalid("import file has no 'items' array"))?;

        // folders
        let mut folder_index: std::collections::HashMap<String, usize> = Default::default();
        let mut enc_folders = Vec::new();
        for f in data.get("folders").and_then(|f| f.as_array()).into_iter().flatten() {
            let (Some(id), Some(name)) = (f.get("id").and_then(|v| v.as_str()), f.get("name").and_then(|v| v.as_str())) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            folder_index.insert(id.to_string(), enc_folders.len());
            enc_folders.push(json!({ "name": super::enc_str(name, &self.user_key)? }));
        }

        let mut ciphers = Vec::new();
        let mut relations = Vec::new();
        for item in items {
            let mut v = item.clone();
            if let Some(t) = v.get("type").and_then(|t| t.as_str()).map(str::to_string) {
                match cipher_type::from_name(&t) {
                    Some(n) => v["type"] = json!(n),
                    None => continue,
                }
            }
            let mut c: Cipher = serde_json::from_value(v)?;
            if !(1..=5).contains(&c.cipher_type) {
                continue;
            }
            let folder_ref = c.folder_id.take();
            c.id = None;
            c.key = None;
            c.encrypted_for = self.sync.profile.id.clone();
            c.organization_id = None;
            c.collection_ids.clear();
            c.attachments.clear();
            c.deleted_date = None;
            c.revision_date = None;
            c.creation_date = None;
            if c.name.as_deref().is_none_or(str::is_empty) {
                c.name = Some("(unnamed)".into());
            }
            visit_cipher_strings(&mut c, &mut encrypt_slot(&self.user_key))?;
            if let Some(idx) = folder_ref.as_ref().and_then(|f| folder_index.get(f)) {
                relations.push(json!({ "key": ciphers.len(), "value": idx }));
            }
            ciphers.push(c);
        }
        if ciphers.is_empty() {
            return Ok(0);
        }
        let count = ciphers.len();
        let body = json!({
            "ciphers": ciphers,
            "folders": enc_folders,
            "folderRelationships": relations,
        });
        self.client.import_ciphers(&body).await?;
        self.sync().await?;
        self.policy.audit("vault_import", "-", true, &format!("{count} items"));
        Ok(count)
    }
}
