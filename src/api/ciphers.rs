//! Sync and cipher endpoints.

use super::ApiClient;
use crate::error::Result;
use crate::models::api::Cipher;
use serde_json::{json, Value};

impl ApiClient {
    /// `GET /sync` – returns the raw (key-normalized) JSON so it can be cached verbatim.
    pub async fn sync_raw(&self) -> Result<Value> {
        self.get("/sync?excludeDomains=true").await
    }

    /// `GET /accounts/revision-date` – milliseconds since epoch of the last vault change.
    pub async fn revision_date(&self) -> Result<Value> {
        self.get("/accounts/revision-date").await
    }

    pub async fn get_cipher(&self, id: &str) -> Result<Value> {
        self.get(&format!("/ciphers/{id}")).await
    }

    /// Create a personal cipher.
    pub async fn create_cipher(&self, cipher: &Cipher) -> Result<Value> {
        self.post("/ciphers", &serde_json::to_value(cipher)?).await
    }

    /// Create an organization cipher assigned to collections.
    pub async fn create_org_cipher(&self, cipher: &Cipher, collection_ids: &[String]) -> Result<Value> {
        self.post(
            "/ciphers/create",
            &json!({ "cipher": cipher, "collectionIds": collection_ids }),
        )
        .await
    }

    pub async fn update_cipher(&self, id: &str, cipher: &Cipher) -> Result<Value> {
        self.put(&format!("/ciphers/{id}"), &serde_json::to_value(cipher)?).await
    }

    pub async fn update_cipher_collections(&self, id: &str, collection_ids: &[String]) -> Result<Value> {
        self.post(
            &format!("/ciphers/{id}/collections"),
            &json!({ "collectionIds": collection_ids }),
        )
        .await
    }

    /// Move to trash (soft delete).
    pub async fn soft_delete_cipher(&self, id: &str) -> Result<()> {
        self.put(&format!("/ciphers/{id}/delete"), &json!({})).await?;
        Ok(())
    }

    /// Permanently delete.
    pub async fn delete_cipher(&self, id: &str) -> Result<()> {
        self.delete(&format!("/ciphers/{id}")).await?;
        Ok(())
    }

    pub async fn restore_cipher(&self, id: &str) -> Result<Value> {
        self.put(&format!("/ciphers/{id}/restore"), &json!({})).await
    }

    pub async fn move_ciphers(&self, ids: &[String], folder_id: Option<&str>) -> Result<()> {
        self.put("/ciphers/move", &json!({ "ids": ids, "folderId": folder_id })).await?;
        Ok(())
    }

    /// Share a (re-encrypted) cipher with an organization.
    pub async fn share_cipher(&self, id: &str, cipher: &Cipher, collection_ids: &[String]) -> Result<Value> {
        self.put(
            &format!("/ciphers/{id}/share"),
            &json!({ "cipher": cipher, "collectionIds": collection_ids }),
        )
        .await
    }

    /// Delete **all** vault items (requires master password hash).
    pub async fn purge_vault(&self, master_password_hash: &str) -> Result<()> {
        self.post("/ciphers/purge", &json!({ "masterPasswordHash": master_password_hash })).await?;
        Ok(())
    }

    /// Bulk import (`{ciphers, folders, folderRelationships}`).
    pub async fn import_ciphers(&self, body: &Value) -> Result<()> {
        self.post("/ciphers/import", body).await?;
        Ok(())
    }
}
