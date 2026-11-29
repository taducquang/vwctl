//! Folder, collection, member and policy operations.

use super::{enc_str, Vault};
use crate::crypto::keys::parse_public_key;
use crate::crypto::EncString;
use crate::error::{Result, VwError};
use crate::models::vault::{CollectionView, FolderView};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

/// Collection assignment for an invited member.
#[derive(Debug, Clone)]
pub struct MemberCollection {
    pub collection: String,
    pub read_only: bool,
    pub hide_passwords: bool,
}

pub fn parse_role(s: &str) -> Result<u8> {
    match s.trim().to_lowercase().as_str() {
        "owner" | "0" => Ok(0),
        "admin" | "1" => Ok(1),
        "user" | "2" => Ok(2),
        "manager" | "3" => Ok(3),
        other => Err(VwError::invalid(format!(
            "unknown role '{other}' (use owner, admin, manager or user)"
        ))),
    }
}

impl Vault {
    fn check_folder_scope(&self, folder: &FolderView, action: &str) -> Result<()> {
        if self.policy.allow_folders.is_empty() {
            return Ok(());
        }
        let ok = self
            .policy
            .allow_folders
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&folder.id) || a.eq_ignore_ascii_case(&folder.name));
        if !ok {
            self.policy.audit(action, &folder.id, false, "outside allowed scope");
            return Err(VwError::Policy("folder is outside the allowed scope".into()));
        }
        Ok(())
    }

    fn check_org_scope(&self, org_id: &str, action: &str) -> Result<()> {
        let org = self.orgs.iter().find(|o| o.id == org_id);
        if !self.policy.allow_orgs.is_empty() {
            let ok = self.policy.allow_orgs.iter().any(|a| {
                a.eq_ignore_ascii_case(org_id) || org.is_some_and(|o| o.name.eq_ignore_ascii_case(a))
            });
            if !ok {
                self.policy.audit(action, org_id, false, "outside allowed scope");
                return Err(VwError::Policy("organization is outside the allowed scope".into()));
            }
        } else if !self.policy.allow_folders.is_empty() {
            self.policy.audit(action, org_id, false, "organization access not allowed");
            return Err(VwError::Policy(
                "organization operations are not allowed when access is limited to specific folders".into(),
            ));
        }
        Ok(())
    }

    // ---- folders ----------------------------------------------------------------------------

    pub async fn create_folder(&mut self, name: &str) -> Result<FolderView> {
        self.policy.check_write("folder_create")?;
        if name.trim().is_empty() {
            return Err(VwError::invalid("folder name must not be empty"));
        }
        if !self.policy.allow_folders.is_empty() {
            self.policy.audit("folder_create", "-", false, "folder scope active");
            return Err(VwError::Policy("creating folders is not allowed when access is limited to specific folders".into()));
        }
        let resp = self.client.create_folder(&enc_str(name, &self.user_key)?).await?;
        let id = resp.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        self.sync().await?;
        self.policy.audit("folder_create", &id, true, "");
        Ok(FolderView { id, name: name.to_string() })
    }

    pub async fn rename_folder(&mut self, reference: &str, new_name: &str) -> Result<FolderView> {
        self.policy.check_write("folder_update")?;
        let id = self
            .resolve_folder(reference)?
            .ok_or_else(|| VwError::invalid("a folder is required"))?;
        let folder = self.folders.iter().find(|f| f.id == id).cloned().ok_or_else(|| VwError::NotFound(format!("folder '{reference}'")))?;
        self.check_folder_scope(&folder, "folder_update")?;
        if new_name.trim().is_empty() {
            return Err(VwError::invalid("folder name must not be empty"));
        }
        self.client.update_folder(&id, &enc_str(new_name, &self.user_key)?).await?;
        self.sync().await?;
        self.policy.audit("folder_update", &id, true, "");
        Ok(FolderView { id, name: new_name.to_string() })
    }

    pub async fn delete_folder(&mut self, reference: &str) -> Result<String> {
        self.policy.check_write("folder_delete")?;
        let id = self
            .resolve_folder(reference)?
            .ok_or_else(|| VwError::invalid("a folder is required"))?;
        let folder = self.folders.iter().find(|f| f.id == id).cloned().ok_or_else(|| VwError::NotFound(format!("folder '{reference}'")))?;
        self.check_folder_scope(&folder, "folder_delete")?;
        self.client.delete_folder(&id).await?;
        self.sync().await?;
        self.policy.audit("folder_delete", &id, true, "");
        Ok(id)
    }

    // ---- collections ------------------------------------------------------------------------

    pub async fn create_collection(&mut self, org: &str, name: &str) -> Result<CollectionView> {
        self.policy.check_write("collection_create")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "collection_create")?;
        if name.trim().is_empty() {
            return Err(VwError::invalid("collection name must not be empty"));
        }
        let key = self.owner_key(Some(&org_id))?.clone();
        let resp = self.client.create_collection(&org_id, &enc_str(name, &key)?).await?;
        let id = resp.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        self.sync().await?;
        self.policy.audit("collection_create", &id, true, "");
        self.collections
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .ok_or_else(|| VwError::NotFound("the new collection was not returned by the server".into()))
    }

    pub async fn rename_collection(&mut self, org: &str, reference: &str, new_name: &str) -> Result<String> {
        self.policy.check_write("collection_update")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "collection_update")?;
        let cid = self.resolve_collection(&org_id, reference)?;
        let key = self.owner_key(Some(&org_id))?.clone();
        self.client.update_collection(&org_id, &cid, &enc_str(new_name, &key)?).await?;
        self.sync().await?;
        self.policy.audit("collection_update", &cid, true, "");
        Ok(cid)
    }

    pub async fn delete_collection(&mut self, org: &str, reference: &str) -> Result<String> {
        self.policy.check_write("collection_delete")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "collection_delete")?;
        let cid = self.resolve_collection(&org_id, reference)?;
        self.client.delete_collection(&org_id, &cid).await?;
        self.sync().await?;
        self.policy.audit("collection_delete", &cid, true, "");
        Ok(cid)
    }

    // ---- members & policies -----------------------------------------------------------------

    pub async fn org_members(&self, org: &str) -> Result<Vec<Value>> {
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_members")?;
        self.policy.audit("org_members", &org_id, true, "");
        let members = self.client.org_members(&org_id).await?;
        Ok(members
            .into_iter()
            .map(|m| {
                json!({
                    "id": m.get("id"),
                    "userId": m.get("userId"),
                    "name": m.get("name"),
                    "email": m.get("email"),
                    "role": m.get("type").and_then(|t| t.as_u64()).map(|t| crate::models::vault::org_role_name(t as u8)),
                    "status": m.get("status").and_then(|t| t.as_i64()).map(|t| crate::models::vault::org_status_name(t.clamp(0, 255) as u8)),
                    "accessAll": m.get("accessAll"),
                    "twoFactorEnabled": m.get("twoFactorEnabled"),
                })
            })
            .collect())
    }

    pub async fn org_policies(&self, org: &str) -> Result<Vec<Value>> {
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_policies")?;
        self.policy.audit("org_policies", &org_id, true, "");
        self.client.org_policies(&org_id).await
    }

    pub async fn invite_member(
        &mut self,
        org: &str,
        emails: &[String],
        role: &str,
        access_all: bool,
        collections: &[MemberCollection],
    ) -> Result<()> {
        self.policy.check_write("org_invite")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_invite")?;
        if emails.is_empty() {
            return Err(VwError::invalid("at least one e-mail address is required"));
        }
        let role = parse_role(role)?;
        let cols = collections
            .iter()
            .map(|c| {
                Ok(json!({
                    "id": self.resolve_collection(&org_id, &c.collection)?,
                    "readOnly": c.read_only,
                    "hidePasswords": c.hide_passwords,
                }))
            })
            .collect::<Result<Vec<Value>>>()?;
        self.client.invite_member(&org_id, emails, role, access_all, &cols).await?;
        self.policy.audit("org_invite", &org_id, true, "");
        Ok(())
    }

    async fn find_member(&self, org_id: &str, reference: &str) -> Result<Value> {
        let members = self.client.org_members(org_id).await?;
        members
            .into_iter()
            .find(|m| {
                m.get("id").and_then(|v| v.as_str()).is_some_and(|x| x.eq_ignore_ascii_case(reference))
                    || m.get("email").and_then(|v| v.as_str()).is_some_and(|x| x.eq_ignore_ascii_case(reference))
            })
            .ok_or_else(|| VwError::NotFound(format!("organization member '{reference}'")))
    }

    pub async fn remove_member(&mut self, org: &str, member: &str) -> Result<()> {
        self.policy.check_write("org_remove_member")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_remove_member")?;
        let m = self.find_member(&org_id, member).await?;
        let id = m.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        self.client.remove_member(&org_id, &id).await?;
        self.policy.audit("org_remove_member", &id, true, "");
        Ok(())
    }

    pub async fn reinvite_member(&mut self, org: &str, member: &str) -> Result<()> {
        self.policy.check_write("org_reinvite")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_reinvite")?;
        let m = self.find_member(&org_id, member).await?;
        let id = m.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        self.client.reinvite_member(&org_id, &id).await?;
        self.policy.audit("org_reinvite", &id, true, "");
        Ok(())
    }

    /// Confirm an accepted member by wrapping the organization key with their public key.
    pub async fn confirm_member(&mut self, org: &str, member: &str) -> Result<()> {
        self.policy.check_write("org_confirm_member")?;
        let org_id = self.resolve_org(org)?.id.clone();
        self.check_org_scope(&org_id, "org_confirm_member")?;
        let m = self.find_member(&org_id, member).await?;
        let id = m.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
        let user_id = m
            .get("userId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VwError::invalid("member has not accepted the invitation yet"))?
            .to_string();
        let pk = self.client.user_public_key(&user_id).await?;
        let pk_b64 = pk
            .get("publicKey")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VwError::NotFound("public key of the member".into()))?;
        let der = STANDARD
            .decode(pk_b64)
            .map_err(|e| VwError::crypto(format!("invalid public key encoding: {e}")))?;
        let public = parse_public_key(&der)?;
        let org_key = self.owner_key(Some(&org_id))?.clone();
        let enc = EncString::encrypt_rsa(&org_key.to_bytes(), &public)?.to_string();
        self.client.confirm_member(&org_id, &id, &enc).await?;
        self.policy.audit("org_confirm_member", &id, true, "");
        Ok(())
    }
}
