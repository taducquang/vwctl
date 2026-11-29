//! Send endpoints.

use super::{list_data, ApiClient};
use crate::error::{Result, VwError};
use crate::models::api::Send;
use reqwest::multipart::{Form, Part};
use serde_json::{json, Value};

impl ApiClient {
    pub async fn list_sends(&self) -> Result<Vec<Value>> {
        Ok(list_data(self.get("/sends").await?))
    }

    pub async fn create_text_send(&self, send: &Send) -> Result<Value> {
        self.post("/sends", &serde_json::to_value(send)?).await
    }

    /// Create a file Send (v2 flow): returns the created send; the encrypted bytes are uploaded here.
    pub async fn create_file_send(&self, send: &Send, encrypted_file: Vec<u8>, file_name: &str) -> Result<Value> {
        let mut body = serde_json::to_value(send)?;
        body["fileLength"] = json!(encrypted_file.len());
        let created = self.post("/sends/file/v2", &body).await?;
        let url = created
            .get("url")
            .and_then(|u| u.as_str())
            .ok_or_else(|| VwError::Api {
                status: 500,
                message: "server did not return a file upload URL".into(),
            })?
            .to_string();
        let part = Part::bytes(encrypted_file).file_name(file_name.to_string());
        let form = Form::new().part("data", part);
        self.request_multipart(reqwest::Method::POST, &url, form).await?;
        Ok(created.get("sendResponse").cloned().unwrap_or(created))
    }

    pub async fn update_send(&self, id: &str, send: &Send) -> Result<Value> {
        self.put(&format!("/sends/{id}"), &serde_json::to_value(send)?).await
    }

    pub async fn delete_send(&self, id: &str) -> Result<()> {
        self.delete(&format!("/sends/{id}")).await?;
        Ok(())
    }

    pub async fn remove_send_password(&self, id: &str) -> Result<Value> {
        self.put(&format!("/sends/{id}/remove-password"), &json!({})).await
    }

    /// Anonymous access to a Send by its access id (public endpoint).
    pub async fn access_send(&self, access_id: &str, password: Option<&str>) -> Result<Value> {
        let body = match password {
            Some(p) => json!({ "password": p }),
            None => json!({}),
        };
        let resp = self
            .http
            .post(format!("{}/sends/access/{access_id}", self.api_base))
            .json(&body)
            .send()
            .await?;
        Self::parse_json(resp).await
    }

    /// Anonymous file download URL for a file Send.
    pub async fn access_send_file(&self, send_id: &str, file_id: &str, password: Option<&str>) -> Result<Vec<u8>> {
        let body = match password {
            Some(p) => json!({ "password": p }),
            None => json!({}),
        };
        let resp = self
            .http
            .post(format!("{}/sends/{send_id}/access/file/{file_id}", self.api_base))
            .json(&body)
            .send()
            .await?;
        let v = Self::parse_json(resp).await?;
        let url = v
            .get("url")
            .and_then(|u| u.as_str())
            .ok_or_else(|| VwError::Api {
                status: 500,
                message: "server did not return a download URL".into(),
            })?;
        self.download(url, false).await
    }
}
