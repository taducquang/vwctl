//! Attachment operations.

use super::{enc_str, Vault};
use crate::crypto::keys::{decrypt_file_bytes, encrypt_file_bytes};
use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Result, VwError};
use crate::models::vault::AttachmentView;
use std::str::FromStr;

impl Vault {
    pub fn list_attachments(&self, reference: &str) -> Result<Vec<AttachmentView>> {
        let idx = self.find_item(reference, false)?;
        let c = &self.items[idx].plain;
        self.policy.audit("attachment_list", c.id.as_deref().unwrap_or("-"), true, "");
        Ok(c
            .attachments
            .iter()
            .map(|a| AttachmentView {
                id: a.id.clone().unwrap_or_default(),
                file_name: a.file_name.clone().unwrap_or_default(),
                size: a.size.as_ref().map(|s| s.as_str().map(str::to_string).unwrap_or_else(|| s.to_string())),
                size_name: a.size_name.clone(),
            })
            .collect())
    }

    /// Encrypt and upload a file to an item. Returns the attachment's file name.
    pub async fn add_attachment(&mut self, reference: &str, path: &str, name: Option<&str>) -> Result<String> {
        self.policy.check_write("attachment_add")?;
        let idx = self.find_item(reference, false)?;
        let c = self.items[idx].plain.clone();
        let id = c.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        let bytes = std::fs::read(path)?;
        let file_name = match name {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => std::path::Path::new(path)
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .ok_or_else(|| VwError::invalid("could not determine the file name"))?,
        };
        let item_key = self.item_key(&c)?;
        let att_key = SymmetricKey::generate();
        let enc_key = EncString::encrypt(&att_key.to_bytes(), &item_key)?.to_string();
        let enc_name = enc_str(&file_name, &item_key)?;
        let data = encrypt_file_bytes(&bytes, &att_key)?;
        self.client.upload_attachment(&id, &enc_key, &enc_name, data).await?;
        self.sync().await?;
        self.policy.audit("attachment_add", &id, true, "");
        Ok(file_name)
    }

    fn find_attachment(&self, idx: usize, reference: &str) -> Result<usize> {
        let c = &self.items[idx].plain;
        let r = reference.trim();
        let by_id = c
            .attachments
            .iter()
            .position(|a| a.id.as_deref().is_some_and(|i| i.eq_ignore_ascii_case(r)));
        if let Some(p) = by_id {
            return Ok(p);
        }
        let named: Vec<usize> = c
            .attachments
            .iter()
            .enumerate()
            .filter(|(_, a)| a.file_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(r)))
            .map(|(i, _)| i)
            .collect();
        match named.len() {
            0 => Err(VwError::NotFound(format!("attachment '{r}'"))),
            1 => Ok(named[0]),
            _ => Err(VwError::Ambiguous(format!("attachment name '{r}' is ambiguous; use the id"))),
        }
    }

    /// Download and decrypt an attachment. Returns `(file_name, bytes)`.
    pub async fn download_attachment(&self, reference: &str, attachment: &str) -> Result<(String, Vec<u8>)> {
        if self.policy.mask_secrets {
            self.policy.audit("attachment_download", "-", false, "masking enabled");
            return Err(VwError::Policy(
                "attachment downloads are disabled because secret masking is enabled".into(),
            ));
        }
        let idx = self.find_item(reference, false)?;
        let aidx = self.find_attachment(idx, attachment)?;
        let item = &self.items[idx];
        let cipher_id = item.plain.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        let att = &item.plain.attachments[aidx];
        let att_id = att.id.clone().ok_or_else(|| VwError::invalid("attachment has no id"))?;
        let name = att.file_name.clone().unwrap_or_else(|| att_id.clone());
        let item_key = self.item_key(&item.raw)?;
        let key = match att.key.as_deref() {
            Some(k) => {
                let bytes = EncString::from_str(k)?.decrypt(&item_key)?;
                SymmetricKey::from_bytes(&bytes)?
            }
            None => item_key,
        };
        let enc = self.client.download_attachment(&cipher_id, &att_id).await?;
        let data = decrypt_file_bytes(&enc, &key)?;
        self.policy.audit("attachment_download", &cipher_id, true, "");
        Ok((name, data))
    }

    pub async fn delete_attachment(&mut self, reference: &str, attachment: &str) -> Result<()> {
        self.policy.check_write("attachment_delete")?;
        let idx = self.find_item(reference, false)?;
        let aidx = self.find_attachment(idx, attachment)?;
        let item = &self.items[idx];
        let cipher_id = item.plain.id.clone().ok_or_else(|| VwError::invalid("item has no id"))?;
        let att_id = item.plain.attachments[aidx]
            .id
            .clone()
            .ok_or_else(|| VwError::invalid("attachment has no id"))?;
        self.client.delete_attachment(&cipher_id, &att_id).await?;
        self.sync().await?;
        self.policy.audit("attachment_delete", &cipher_id, true, "");
        Ok(())
    }
}
