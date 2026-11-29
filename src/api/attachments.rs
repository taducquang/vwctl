//! Attachment endpoints.

use super::ApiClient;
use crate::error::{Result, VwError};
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

impl ApiClient {
    /// Upload an encrypted attachment (v2 flow). Returns the raw server response of the create step.
    pub async fn upload_attachment(
        &self,
        cipher_id: &str,
        enc_key: &str,
        enc_file_name: &str,
        encrypted_bytes: Vec<u8>,
    ) -> Result<Value> {
        let created = self
            .post(
                &format!("/ciphers/{cipher_id}/attachment/v2"),
                &json!({
                    "key": enc_key,
                    "fileName": enc_file_name,
                    "fileSize": encrypted_bytes.len(),
                    "adminRequest": false,
                }),
            )
            .await?;
        let attachment_id = created
            .get("attachmentId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VwError::Api {
                status: 500,
                message: "server did not return an attachment id".into(),
            })?
            .to_string();
        let url = created
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("/ciphers/{cipher_id}/attachment/{attachment_id}"));
        let part = Part::bytes(encrypted_bytes).file_name(enc_file_name.to_string());
        let form = Form::new().part("data", part);
        self.request_multipart(reqwest::Method::POST, &url, form).await?;
        Ok(created)
    }

    /// Download the encrypted bytes of an attachment.
    pub async fn download_attachment(&self, cipher_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        let meta = self
            .get(&format!("/ciphers/{cipher_id}/attachment/{attachment_id}"))
            .await?;
        let url = meta
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VwError::Api {
                status: 500,
                message: "server did not return an attachment URL".into(),
            })?
            .to_string();
        // Vaultwarden URLs carry a token; try unauthenticated first, then authenticated.
        match self.download(&url, false).await {
            Ok(b) => Ok(b),
            Err(_) => self.download(&url, true).await,
        }
    }

    pub async fn delete_attachment(&self, cipher_id: &str, attachment_id: &str) -> Result<()> {
        self.delete(&format!("/ciphers/{cipher_id}/attachment/{attachment_id}")).await?;
        Ok(())
    }
}
