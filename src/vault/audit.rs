//! Client-side vault health audit. Reports never contain secret values.

use super::{ItemFilter, Vault};
use crate::error::Result;
use crate::models::api::cipher_type;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditIssue {
    pub id: String,
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReusedGroup {
    pub count: usize,
    pub items: Vec<AuditIssue>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub total_items: usize,
    pub total_logins: usize,
    pub weak_passwords: Vec<AuditIssue>,
    pub reused_passwords: Vec<ReusedGroup>,
    pub missing_totp: Vec<AuditIssue>,
    pub insecure_uris: Vec<AuditIssue>,
    pub expired_cards: Vec<AuditIssue>,
    pub items_without_password: Vec<AuditIssue>,
}

fn password_weakness(p: &str) -> Option<String> {
    let len = p.chars().count();
    let classes = [
        p.chars().any(|c| c.is_lowercase()),
        p.chars().any(|c| c.is_uppercase()),
        p.chars().any(|c| c.is_ascii_digit()),
        p.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if len < 12 {
        Some(format!("only {len} characters (12+ recommended)"))
    } else if classes < 3 {
        Some(format!("uses only {classes} character class(es)"))
    } else {
        None
    }
}

fn card_expired(month: Option<&str>, year: Option<&str>) -> bool {
    let (Some(m), Some(y)) = (month, year) else { return false };
    let (Ok(m), Ok(mut y)) = (m.trim().parse::<u32>(), y.trim().parse::<i32>()) else { return false };
    if y < 100 {
        y += 2000;
    }
    let now = chrono::Utc::now();
    use chrono::Datelike;
    (y, m) < (now.year(), now.month())
}

impl Vault {
    pub fn audit(&self) -> Result<AuditReport> {
        let ciphers = self.list_ciphers(&ItemFilter::default())?;
        let issue = |c: &crate::models::api::Cipher, detail: String| AuditIssue {
            id: c.id.clone().unwrap_or_default(),
            name: c.name.clone().unwrap_or_default(),
            detail,
        };
        let mut report = AuditReport {
            total_items: ciphers.len(),
            total_logins: 0,
            weak_passwords: vec![],
            reused_passwords: vec![],
            missing_totp: vec![],
            insecure_uris: vec![],
            expired_cards: vec![],
            items_without_password: vec![],
        };
        let mut by_hash: HashMap<[u8; 32], Vec<AuditIssue>> = HashMap::new();
        for c in &ciphers {
            match c.cipher_type {
                cipher_type::LOGIN => {
                    report.total_logins += 1;
                    let Some(l) = &c.login else { continue };
                    match l.password.as_deref().filter(|p| !p.is_empty()) {
                        Some(p) => {
                            if let Some(w) = password_weakness(p) {
                                report.weak_passwords.push(issue(c, w));
                            }
                            let digest: [u8; 32] = Sha256::digest(p.as_bytes()).into();
                            by_hash.entry(digest).or_default().push(issue(c, "shares its password with other items".into()));
                        }
                        None => report.items_without_password.push(issue(c, "login has no password".into())),
                    }
                    if l.totp.as_deref().is_none_or(str::is_empty) && l.uris.iter().any(|u| u.uri.is_some()) {
                        report.missing_totp.push(issue(c, "no TOTP secret stored".into()));
                    }
                    for u in &l.uris {
                        if let Some(uri) = &u.uri {
                            if uri.to_lowercase().starts_with("http://") {
                                report.insecure_uris.push(issue(c, format!("uses unencrypted URI {uri}")));
                            }
                        }
                    }
                }
                cipher_type::CARD => {
                    if let Some(card) = &c.card {
                        if card_expired(card.exp_month.as_deref(), card.exp_year.as_deref()) {
                            report.expired_cards.push(issue(c, "card has expired".into()));
                        }
                    }
                }
                _ => {}
            }
        }
        for (_, items) in by_hash {
            if items.len() > 1 {
                report.reused_passwords.push(ReusedGroup { count: items.len(), items });
            }
        }
        report.reused_passwords.sort_by_key(|a| std::cmp::Reverse(a.count));
        self.policy.audit("vault_audit", "-", true, "");
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weakness_rules() {
        assert!(password_weakness("short1!").is_some());
        assert!(password_weakness("alllowercaseletters").is_some());
        assert!(password_weakness("Str0ng-Passw0rd!x").is_none());
    }

    #[test]
    fn card_expiry() {
        assert!(card_expired(Some("1"), Some("2001")));
        assert!(!card_expired(Some("12"), Some("2999")));
        assert!(!card_expired(None, Some("2001")));
    }
}
