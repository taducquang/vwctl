//! In-process mock Vaultwarden server used by the integration tests.
#![allow(dead_code)]

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use vwctl::config::Settings;
use vwctl::crypto::kdf::{derive_master_key, master_password_hash, stretch_master_key};
use vwctl::crypto::{EncString, KdfParams, SymmetricKey};
use zeroize::Zeroizing;

pub const EMAIL: &str = "alice@example.com";
pub const PASSWORD: &str = "correct horse battery staple";
pub const KDF_ITERATIONS: u32 = 5000;
pub const API_CLIENT_ID: &str = "user.11111111-2222-3333-4444-555555555555";
pub const API_CLIENT_SECRET: &str = "api-secret-value";
pub const ORG_ID: &str = "org-0001";
pub const COLLECTION_ID: &str = "col-0001";
pub const FOLDER_WORK: &str = "folder-work";

pub type Shared = Arc<Mutex<St>>;

pub struct St {
    pub base: String,
    pub user_key: SymmetricKey,
    pub org_key: SymmetricKey,
    pub protected_key: String,
    pub private_key_enc: String,
    pub public_key_der: Vec<u8>,
    pub org_key_enc: String,
    pub password_hash: String,
    pub require_2fa: bool,
    pub expire_once: bool,
    pub tokens: HashSet<String>,
    pub refresh_tokens: HashSet<String>,
    pub counter: u32,
    pub folders: Vec<Value>,
    pub collections: Vec<Value>,
    pub ciphers: Vec<Value>,
    pub sends: Vec<Value>,
    pub files: HashMap<String, Vec<u8>>,
    pub invites: Vec<Value>,
    pub confirmed: Vec<Value>,
    pub removed_members: Vec<String>,
    pub calls: Vec<String>,
    pub bodies: Vec<String>,
}

pub struct Mock {
    pub base: String,
    pub st: Shared,
}

fn rsa_der() -> &'static (Vec<u8>, Vec<u8>) {
    static KEYS: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let private = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
        let public = RsaPublicKey::from(&private);
        (
            private.to_pkcs8_der().unwrap().as_bytes().to_vec(),
            public.to_public_key_der().unwrap().as_bytes().to_vec(),
        )
    })
}

pub fn enc(plain: &str, key: &SymmetricKey) -> String {
    EncString::encrypt_str(plain, key).unwrap().to_string()
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

fn uid() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Mock {
    pub async fn start() -> Mock {
        let params = KdfParams::pbkdf2(KDF_ITERATIONS);
        let mk = derive_master_key(PASSWORD, EMAIL, &params).unwrap();
        let stretched = stretch_master_key(&mk).unwrap();
        let user_key = SymmetricKey::generate();
        let org_key = SymmetricKey::generate();
        let (priv_der, pub_der) = rsa_der().clone();
        let public = vwctl::crypto::keys::parse_public_key(&pub_der).unwrap();
        let st = St {
            base: String::new(),
            protected_key: EncString::encrypt(&user_key.to_bytes(), &stretched).unwrap().to_string(),
            private_key_enc: EncString::encrypt(&priv_der, &user_key).unwrap().to_string(),
            org_key_enc: EncString::encrypt_rsa(&org_key.to_bytes(), &public).unwrap().to_string(),
            public_key_der: pub_der,
            password_hash: master_password_hash(&mk, PASSWORD),
            user_key,
            org_key,
            require_2fa: false,
            expire_once: false,
            tokens: HashSet::new(),
            refresh_tokens: HashSet::new(),
            counter: 0,
            folders: vec![],
            collections: vec![],
            ciphers: vec![],
            sends: vec![],
            files: HashMap::new(),
            invites: vec![],
            confirmed: vec![],
            removed_members: vec![],
            calls: vec![],
            bodies: vec![],
        };
        let shared: Shared = Arc::new(Mutex::new(st));
        seed(&mut shared.lock().unwrap());

        let app = Router::new().fallback(handler).with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        shared.lock().unwrap().base = base.clone();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Mock { base, st: shared }
    }

    pub fn settings(&self, dir: &std::path::Path) -> Settings {
        Settings {
            server: Some(self.base.clone()),
            email: Some(EMAIL.to_string()),
            master_password: Some(Zeroizing::new(PASSWORD.to_string())),
            config_dir: Some(dir.to_path_buf()),
            ..Default::default()
        }
    }

    pub fn api_key_settings(&self, dir: &std::path::Path) -> Settings {
        Settings {
            server: Some(self.base.clone()),
            email: None,
            master_password: Some(Zeroizing::new(PASSWORD.to_string())),
            client_id: Some(API_CLIENT_ID.to_string()),
            client_secret: Some(Zeroizing::new(API_CLIENT_SECRET.to_string())),
            config_dir: Some(dir.to_path_buf()),
            ..Default::default()
        }
    }

    pub fn user_key(&self) -> SymmetricKey {
        self.st.lock().unwrap().user_key.clone()
    }

    pub fn org_key(&self) -> SymmetricKey {
        self.st.lock().unwrap().org_key.clone()
    }

    pub fn calls(&self) -> Vec<String> {
        self.st.lock().unwrap().calls.clone()
    }

    pub fn all_bodies(&self) -> String {
        self.st.lock().unwrap().bodies.join("\n")
    }

    pub fn cipher(&self, id: &str) -> Option<Value> {
        self.st.lock().unwrap().ciphers.iter().find(|c| c["id"] == id).cloned()
    }

    pub fn cipher_by_name(&self, name: &str) -> Option<Value> {
        let st = self.st.lock().unwrap();
        st.ciphers
            .iter()
            .find(|c| {
                let key = if c["organizationId"].is_string() { &st.org_key } else { &st.user_key };
                c["name"].as_str().and_then(|n| n.parse::<EncString>().ok()).and_then(|e| e.decrypt_to_string(key).ok()).as_deref() == Some(name)
            })
            .cloned()
    }

    pub fn cipher_count(&self) -> usize {
        self.st.lock().unwrap().ciphers.len()
    }
}

/// Seed one of every item type plus an organization item with a per-item key.
fn seed(st: &mut St) {
    let uk = st.user_key.clone();
    let ok = st.org_key.clone();
    st.folders.push(json!({"id": FOLDER_WORK, "name": enc("Work", &uk), "revisionDate": now(), "object": "folder"}));
    st.folders.push(json!({"id": "folder-personal", "name": enc("Personal", &uk), "revisionDate": now(), "object": "folder"}));
    st.collections.push(json!({
        "id": COLLECTION_ID, "organizationId": ORG_ID, "name": enc("Engineering", &ok),
        "readOnly": false, "hidePasswords": false, "object": "collection"
    }));
    let mut push = |c: Value| {
        let mut c = c;
        c["id"] = json!(format!("cipher-{}", st.ciphers.len() + 1));
        c["revisionDate"] = json!(now());
        c["creationDate"] = json!(now());
        c["object"] = json!("cipher");
        st.ciphers.push(c);
    };
    push(json!({
        "type": 1, "name": enc("GitHub", &uk), "folderId": FOLDER_WORK, "favorite": true, "reprompt": 0,
        "login": {
            "username": enc("alice", &uk), "password": enc("Gh-Pass-1!", &uk), "totp": enc("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &uk),
            "uris": [{"uri": enc("https://github.com/login", &uk), "match": null}]
        },
        "fields": [{"name": enc("api token", &uk), "value": enc("ghp_supersecrettoken", &uk), "type": 1}],
        "attachments": null, "collectionIds": null
    }));
    push(json!({
        "type": 2, "name": enc("Wifi", &uk), "notes": enc("ssid: home / pass: wifi-secret-123", &uk),
        "secureNote": {"type": 0}, "favorite": false, "reprompt": 0, "attachments": null, "fields": null
    }));
    push(json!({
        "type": 3, "name": enc("Visa", &uk), "favorite": false, "reprompt": 0,
        "card": {"cardholderName": enc("Alice A", &uk), "brand": enc("Visa", &uk), "number": enc("4111111111111111", &uk),
                 "expMonth": enc("1", &uk), "expYear": enc("2001", &uk), "code": enc("123", &uk)},
        "attachments": null
    }));
    push(json!({
        "type": 4, "name": enc("Me", &uk), "favorite": false, "reprompt": 0,
        "identity": {"firstName": enc("Alice", &uk), "lastName": enc("Anderson", &uk), "ssn": enc("078-05-1120", &uk), "email": enc("alice@example.com", &uk)},
        "attachments": null
    }));
    push(json!({
        "type": 5, "name": enc("Deploy key", &uk), "favorite": false, "reprompt": 0,
        "sshKey": {"privateKey": enc("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", &uk),
                   "publicKey": enc("ssh-ed25519 AAAA test", &uk), "keyFingerprint": enc("SHA256:abc", &uk)},
        "attachments": null
    }));
    // organization item protected by a per-item key
    let item_key = SymmetricKey::generate();
    let wrapped = EncString::encrypt(&item_key.to_bytes(), &ok).unwrap().to_string();
    push(json!({
        "type": 1, "organizationId": ORG_ID, "name": enc("Shared DB", &item_key), "favorite": false, "reprompt": 0,
        "key": wrapped, "collectionIds": [COLLECTION_ID],
        "login": {"username": enc("dbadmin", &item_key), "password": enc("Gh-Pass-1!", &item_key),
                  "uris": [{"uri": enc("http://db.internal:5432", &item_key)}]},
        "attachments": null
    }));
    // trashed item
    push(json!({
        "type": 1, "name": enc("Old account", &uk), "favorite": false, "reprompt": 0, "deletedDate": now(),
        "login": {"username": enc("old", &uk), "password": enc("Old-Pass-9!", &uk)}, "attachments": null
    }));
}

fn json_resp(status: u16, v: Value) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        [("content-type", "application/json")],
        v.to_string(),
    )
        .into_response()
}

fn bytes_resp(b: Vec<u8>) -> Response {
    (StatusCode::OK, [("content-type", "application/octet-stream")], b).into_response()
}

fn err(status: u16, msg: &str) -> Response {
    json_resp(status, json!({"message": msg, "errorModel": {"message": msg}}))
}

async fn handler(State(sh): State<Shared>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let mut st = sh.lock().unwrap();
    let path = uri.path().to_string();
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    st.calls.push(format!("{method} {path}"));
    st.bodies.push(String::from_utf8_lossy(&body).to_string());
    route(&mut st, method.as_str(), &seg, &headers, &body)
}

fn new_tokens(st: &mut St, with_refresh: bool) -> Value {
    st.counter += 1;
    let access = format!("access-{}", st.counter);
    st.tokens.insert(access.clone());
    let mut v = json!({
        "access_token": access, "expires_in": 3600, "token_type": "Bearer",
        "Key": st.protected_key, "PrivateKey": st.private_key_enc, "Kdf": 0, "KdfIterations": KDF_ITERATIONS
    });
    if with_refresh {
        let refresh = format!("refresh-{}", st.counter);
        st.refresh_tokens.insert(refresh.clone());
        v["refresh_token"] = json!(refresh);
    }
    v
}

fn multipart_data(headers: &HeaderMap, body: &[u8]) -> Vec<u8> {
    let ct = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    let boundary = ct.split("boundary=").nth(1).unwrap_or("").trim_matches('"').to_string();
    let start = body.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(0);
    let closing = format!("\r\n--{boundary}");
    let end = body
        .windows(closing.len())
        .rposition(|w| w == closing.as_bytes())
        .unwrap_or(body.len());
    body[start..end].to_vec()
}

fn org_members(st: &St) -> Value {
    json!({"object": "list", "data": [
        {"id": "member-1", "userId": "user-1", "name": "Alice", "email": EMAIL, "type": 0, "status": 2, "accessAll": true, "twoFactorEnabled": true},
        {"id": "member-2", "userId": "user-2", "name": "Bob", "email": "bob@example.com", "type": 2, "status": 1, "accessAll": false},
        {"id": "member-3", "userId": null, "name": null, "email": "carol@example.com", "type": 2, "status": 0, "accessAll": false}
    ], "base": st.base})
}

fn route(st: &mut St, method: &str, seg: &[&str], headers: &HeaderMap, body: &[u8]) -> Response {
    let j: Value = serde_json::from_slice(body).unwrap_or(Value::Null);

    // ---- unauthenticated endpoints ----
    match (method, seg) {
        ("POST", ["identity", "accounts", "prelogin"]) => {
            return json_resp(200, json!({"Kdf": 0, "KdfIterations": KDF_ITERATIONS}));
        }
        ("POST", ["identity", "connect", "token"]) => {
            let form: HashMap<String, String> = serde_urlencoded::from_bytes(body).unwrap_or_default();
            match form.get("grant_type").map(String::as_str) {
                Some("password") => {
                    if form.get("username").map(String::as_str) != Some(EMAIL)
                        || form.get("password") != Some(&st.password_hash)
                    {
                        return json_resp(400, json!({"error": "invalid_grant", "error_description": "invalid_username_or_password",
                            "ErrorModel": {"Message": "Username or password is incorrect. Try again."}}));
                    }
                    if st.require_2fa {
                        match form.get("twoFactorToken") {
                            None => {
                                return json_resp(400, json!({"error": "invalid_grant", "error_description": "Two factor required.",
                                    "TwoFactorProviders": [0], "TwoFactorProviders2": {"0": null}}))
                            }
                            Some(t) if t != "123456" => {
                                return json_resp(400, json!({"error": "invalid_grant", "error_description": "Two-step token is invalid. Try again."}))
                            }
                            _ => {}
                        }
                    }
                    return json_resp(200, new_tokens(st, true));
                }
                Some("client_credentials") => {
                    if form.get("client_id").map(String::as_str) != Some(API_CLIENT_ID)
                        || form.get("client_secret").map(String::as_str) != Some(API_CLIENT_SECRET)
                    {
                        return json_resp(400, json!({"error": "invalid_client", "error_description": "client_id or client_secret is incorrect."}));
                    }
                    return json_resp(200, new_tokens(st, false));
                }
                Some("refresh_token") => {
                    let rt = form.get("refresh_token").cloned().unwrap_or_default();
                    if !st.refresh_tokens.remove(&rt) {
                        return json_resp(400, json!({"error": "invalid_grant", "error_description": "invalid refresh token"}));
                    }
                    return json_resp(200, new_tokens(st, true));
                }
                _ => return err(400, "unsupported grant"),
            }
        }
        ("POST", ["api", "two-factor", "send-email-login"]) => return json_resp(200, json!({})),
        ("POST", ["api", "sends", "access", access_id]) => {
            return match st.sends.iter().find(|s| s["accessId"] == *access_id) {
                Some(s) => {
                    if s["hasPassword"] == true && j["password"] != s["password"] {
                        return err(401, "Invalid password");
                    }
                    json_resp(200, json!({
                        "id": s["id"], "type": s["type"], "name": s["name"], "text": s["text"], "file": s["file"], "object": "send-access"
                    }))
                }
                None => err(404, "Send not found"),
            };
        }
        ("POST", ["api", "sends", sid, "access", "file", fid]) => {
            return json_resp(200, json!({"url": format!("{}/sendfiles/{}/{}", st.base, sid, fid), "object": "send-fileDownload"}));
        }
        ("GET", ["sendfiles", sid, fid]) => {
            return match st.files.get(&format!("send/{sid}/{fid}")) {
                Some(b) => bytes_resp(b.clone()),
                None => err(404, "file not found"),
            };
        }
        ("GET", ["files", cid, aid]) => {
            return match st.files.get(&format!("{cid}/{aid}")) {
                Some(b) => bytes_resp(b.clone()),
                None => err(404, "file not found"),
            };
        }
        _ => {}
    }

    // ---- authentication ----
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string();
    if st.expire_once {
        st.expire_once = false;
        st.tokens.clear();
        return err(401, "token expired");
    }
    if !st.tokens.contains(&token) {
        return err(401, "invalid token");
    }

    let find = |st: &St, id: &str| st.ciphers.iter().position(|c| c["id"] == id);

    match (method, seg) {
        ("GET", ["api", "sync"]) => {
            let show_ssh = headers
                .get("bitwarden-client-version")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v >= "2024.12.0");
            let ciphers: Vec<Value> = st
                .ciphers
                .iter()
                .filter(|c| show_ssh || c["type"] != json!(5))
                .cloned()
                .collect();
            json_resp(200, json!({
                "profile": {
                    "id": "user-1", "name": "Alice", "email": EMAIL, "key": st.protected_key, "privateKey": st.private_key_enc,
                    "organizations": [{"id": ORG_ID, "name": "Acme Corp", "key": st.org_key_enc, "type": 0, "status": 2, "enabled": true}]
                },
                "folders": st.folders, "collections": st.collections, "ciphers": ciphers, "sends": st.sends,
                "policies": [], "object": "sync"
            }))
        }
        ("GET", ["api", "accounts", "profile"]) => json_resp(200, json!({"email": EMAIL, "id": "user-1"})),
        ("GET", ["api", "accounts", "revision-date"]) => json_resp(200, json!(1700000000000i64)),

        // ---- ciphers ----
        ("POST", ["api", "ciphers"]) => {
            if j.get("encryptedFor").and_then(|v| v.as_str()) != Some("user-1") {
                return err(422, "Missing or invalid encryptedFor");
            }
            let mut c = j.clone();
            c["id"] = json!(uid());
            c["revisionDate"] = json!(now());
            c["creationDate"] = json!(now());
            c["object"] = json!("cipher");
            c["attachments"] = Value::Null;
            st.ciphers.push(c.clone());
            json_resp(200, c)
        }
        ("POST", ["api", "ciphers", "create"]) => {
            if j["cipher"].get("encryptedFor").and_then(|v| v.as_str()) != Some("user-1") {
                return err(422, "Missing or invalid encryptedFor");
            }
            let mut c = j["cipher"].clone();
            c["id"] = json!(uid());
            c["revisionDate"] = json!(now());
            c["creationDate"] = json!(now());
            c["object"] = json!("cipher");
            c["collectionIds"] = j["collectionIds"].clone();
            c["attachments"] = Value::Null;
            st.ciphers.push(c.clone());
            json_resp(200, c)
        }
        ("PUT", ["api", "ciphers", "move"]) => {
            let ids: Vec<String> = j["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
            for c in st.ciphers.iter_mut() {
                if ids.iter().any(|i| c["id"] == i.as_str()) {
                    c["folderId"] = j["folderId"].clone();
                }
            }
            json_resp(200, json!({}))
        }
        ("POST", ["api", "ciphers", "purge"]) => {
            if j["masterPasswordHash"] != json!(st.password_hash) {
                return err(400, "Invalid password");
            }
            st.ciphers.retain(|c| c["organizationId"].is_string());
            json_resp(200, json!({}))
        }
        ("POST", ["api", "ciphers", "import"]) => {
            let folders = j["folders"].as_array().cloned().unwrap_or_default();
            let mut ids = vec![];
            for f in folders {
                let id = uid();
                st.folders.push(json!({"id": id, "name": f["name"], "revisionDate": now()}));
                ids.push(id);
            }
            let mut ciphers = j["ciphers"].as_array().cloned().unwrap_or_default();
            if ciphers.iter().any(|c| c.get("encryptedFor").and_then(|v| v.as_str()) != Some("user-1")) {
                return err(422, "Missing or invalid encryptedFor");
            }
            for r in j["folderRelationships"].as_array().cloned().unwrap_or_default() {
                let (k, v) = (r["key"].as_u64().unwrap() as usize, r["value"].as_u64().unwrap() as usize);
                ciphers[k]["folderId"] = json!(ids[v]);
            }
            for mut c in ciphers {
                c["id"] = json!(uid());
                c["revisionDate"] = json!(now());
                c["attachments"] = Value::Null;
                st.ciphers.push(c);
            }
            json_resp(200, json!({}))
        }
        ("GET", ["api", "ciphers", id]) => match find(st, id) {
            Some(i) => json_resp(200, st.ciphers[i].clone()),
            None => err(404, "Cipher doesn't exist"),
        },
        ("PUT", ["api", "ciphers", id]) => match find(st, id) {
            Some(i) => {
                if j.get("encryptedFor").and_then(|v| v.as_str()) != Some("user-1") {
                    return err(422, "Missing or invalid encryptedFor");
                }
                let old = st.ciphers[i].clone();
                let mut c = j.clone();
                for k in ["id", "attachments", "collectionIds", "deletedDate", "creationDate", "organizationId"] {
                    c[k] = old[k].clone();
                }
                c["revisionDate"] = json!(now());
                c["object"] = json!("cipher");
                st.ciphers[i] = c.clone();
                json_resp(200, c)
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("POST", ["api", "ciphers", id, "collections"]) => match find(st, id) {
            Some(i) => {
                st.ciphers[i]["collectionIds"] = j["collectionIds"].clone();
                json_resp(200, json!({}))
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("PUT", ["api", "ciphers", id, "delete"]) => match find(st, id) {
            Some(i) => {
                st.ciphers[i]["deletedDate"] = json!(now());
                json_resp(200, json!({}))
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("PUT", ["api", "ciphers", id, "restore"]) => match find(st, id) {
            Some(i) => {
                st.ciphers[i]["deletedDate"] = Value::Null;
                json_resp(200, st.ciphers[i].clone())
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("PUT", ["api", "ciphers", id, "share"]) => match find(st, id) {
            Some(i) => {
                let old = st.ciphers[i].clone();
                let mut c = j["cipher"].clone();
                c["id"] = old["id"].clone();
                c["collectionIds"] = j["collectionIds"].clone();
                c["attachments"] = old["attachments"].clone();
                st.ciphers[i] = c.clone();
                json_resp(200, c)
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("DELETE", ["api", "ciphers", id]) => match find(st, id) {
            Some(i) => {
                st.ciphers.remove(i);
                json_resp(200, json!({}))
            }
            None => err(404, "Cipher doesn't exist"),
        },

        // ---- attachments ----
        ("POST", ["api", "ciphers", id, "attachment", "v2"]) => match find(st, id) {
            Some(i) => {
                let aid = uid();
                let att = json!({"id": aid, "fileName": j["fileName"], "key": j["key"], "size": j["fileSize"].to_string(),
                                 "sizeName": format!("{} Bytes", j["fileSize"]), "object": "attachment"});
                let mut list = st.ciphers[i]["attachments"].as_array().cloned().unwrap_or_default();
                list.push(att);
                st.ciphers[i]["attachments"] = json!(list);
                json_resp(200, json!({"attachmentId": aid, "url": format!("/ciphers/{id}/attachment/{aid}"), "fileUploadType": 0,
                                      "cipherResponse": st.ciphers[i]}))
            }
            None => err(404, "Cipher doesn't exist"),
        },
        ("POST", ["api", "ciphers", id, "attachment", aid]) => {
            st.files.insert(format!("{id}/{aid}"), multipart_data(headers, body));
            json_resp(200, json!({}))
        }
        ("GET", ["api", "ciphers", id, "attachment", aid]) => {
            json_resp(200, json!({"id": aid, "url": format!("{}/files/{}/{}", st.base, id, aid), "object": "attachment"}))
        }
        ("DELETE", ["api", "ciphers", id, "attachment", aid]) => match find(st, id) {
            Some(i) => {
                let list: Vec<Value> = st.ciphers[i]["attachments"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|a| a["id"] != *aid)
                    .collect();
                st.ciphers[i]["attachments"] = if list.is_empty() { Value::Null } else { json!(list) };
                st.files.remove(&format!("{id}/{aid}"));
                json_resp(200, json!({}))
            }
            None => err(404, "Cipher doesn't exist"),
        },

        // ---- folders ----
        ("POST", ["api", "folders"]) => {
            let f = json!({"id": uid(), "name": j["name"], "revisionDate": now(), "object": "folder"});
            st.folders.push(f.clone());
            json_resp(200, f)
        }
        ("PUT", ["api", "folders", id]) => match st.folders.iter_mut().find(|f| f["id"] == *id) {
            Some(f) => {
                f["name"] = j["name"].clone();
                json_resp(200, f.clone())
            }
            None => err(404, "Folder doesn't exist"),
        },
        ("DELETE", ["api", "folders", id]) => {
            st.folders.retain(|f| f["id"] != *id);
            for c in st.ciphers.iter_mut() {
                if c["folderId"] == *id {
                    c["folderId"] = Value::Null;
                }
            }
            json_resp(200, json!({}))
        }

        // ---- organizations ----
        ("GET", ["api", "organizations", _, "collections"]) => json_resp(200, json!({"object": "list", "data": st.collections})),
        ("POST", ["api", "organizations", org, "collections"]) => {
            let c = json!({"id": uid(), "organizationId": org, "name": j["name"], "readOnly": false, "hidePasswords": false, "object": "collection"});
            st.collections.push(c.clone());
            json_resp(200, c)
        }
        ("PUT", ["api", "organizations", _, "collections", cid]) => match st.collections.iter_mut().find(|c| c["id"] == *cid) {
            Some(c) => {
                c["name"] = j["name"].clone();
                json_resp(200, c.clone())
            }
            None => err(404, "Collection not found"),
        },
        ("DELETE", ["api", "organizations", _, "collections", cid]) => {
            st.collections.retain(|c| c["id"] != *cid);
            json_resp(200, json!({}))
        }
        ("GET", ["api", "organizations", _, "users"]) => json_resp(200, org_members(st)),
        ("POST", ["api", "organizations", _, "users", "invite"]) => {
            st.invites.push(j.clone());
            json_resp(200, json!({}))
        }
        ("POST", ["api", "organizations", _, "users", mid, "confirm"]) => {
            st.confirmed.push(json!({"member": mid, "key": j["key"]}));
            json_resp(200, json!({}))
        }
        ("POST", ["api", "organizations", _, "users", _, "reinvite"]) => json_resp(200, json!({})),
        ("DELETE", ["api", "organizations", _, "users", mid]) => {
            st.removed_members.push(mid.to_string());
            json_resp(200, json!({}))
        }
        ("GET", ["api", "organizations", _, "policies"]) => {
            json_resp(200, json!({"object": "list", "data": [{"type": 1, "enabled": true, "data": null}]}))
        }
        ("GET", ["api", "users", _, "public-key"]) => json_resp(200, json!({"publicKey": STANDARD.encode(&st.public_key_der)})),

        // ---- sends ----
        ("GET", ["api", "sends"]) => json_resp(200, json!({"object": "list", "data": st.sends})),
        ("POST", ["api", "sends"]) | ("POST", ["api", "sends", "file", "v2"]) => {
            let mut s = j.clone();
            let id = uid();
            s["id"] = json!(id);
            s["accessId"] = json!(URL_SAFE_NO_PAD.encode(id.as_bytes()));
            s["accessCount"] = json!(0);
            s["revisionDate"] = json!(now());
            if let Some(pw) = s["password"].take().as_str() {
                s["password"] = json!(pw);
                s["hasPassword"] = json!(true);
            } else {
                s["password"] = Value::Null;
                s["hasPassword"] = json!(false);
            }
            if seg.len() == 4 {
                let fid = uid();
                s["file"]["id"] = json!(fid);
                st.sends.push(s.clone());
                return json_resp(200, json!({"fileUploadType": 0, "url": format!("/sends/{id}/file/{fid}"), "sendResponse": public_send(&s), "object": "send-fileUpload"}));
            }
            st.sends.push(s.clone());
            json_resp(200, public_send(&s))
        }
        ("POST", ["api", "sends", sid, "file", fid]) => {
            st.files.insert(format!("send/{sid}/{fid}"), multipart_data(headers, body));
            json_resp(200, json!({}))
        }
        ("PUT", ["api", "sends", id]) => match st.sends.iter().position(|s| s["id"] == *id) {
            Some(i) => {
                let old = st.sends[i].clone();
                let mut s = j.clone();
                for k in ["id", "accessId", "accessCount", "hasPassword"] {
                    s[k] = old[k].clone();
                }
                if let Some(pw) = j["password"].as_str() {
                    s["password"] = json!(pw);
                    s["hasPassword"] = json!(true);
                } else {
                    s["password"] = old["password"].clone();
                }
                st.sends[i] = s.clone();
                json_resp(200, public_send(&s))
            }
            None => err(404, "Send not found"),
        },
        ("PUT", ["api", "sends", id, "remove-password"]) => match st.sends.iter_mut().find(|s| s["id"] == *id) {
            Some(s) => {
                s["password"] = Value::Null;
                s["hasPassword"] = json!(false);
                json_resp(200, public_send(s))
            }
            None => err(404, "Send not found"),
        },
        ("DELETE", ["api", "sends", id]) => {
            st.sends.retain(|s| s["id"] != *id);
            json_resp(200, json!({}))
        }

        // ---- emergency access ----
        ("GET", ["api", "emergency-access", "trusted"]) => json_resp(200, json!({"object": "list", "data": [{"id": "ea-1", "email": "bob@example.com", "type": 0, "status": 2}]})),
        ("GET", ["api", "emergency-access", "granted"]) => json_resp(200, json!({"object": "list", "data": []})),
        ("POST", ["api", "emergency-access", "invite"]) => {
            st.invites.push(json!({"emergency": j}));
            json_resp(200, json!({}))
        }
        ("DELETE", ["api", "emergency-access", _]) => json_resp(200, json!({})),
        ("POST", ["api", "emergency-access", _, _]) => json_resp(200, json!({})),

        _ => err(404, &format!("no mock route for {method} /{}", seg.join("/"))),
    }
}

/// The server never echoes the send password back.
fn public_send(s: &Value) -> Value {
    let mut s = s.clone();
    s["password"] = Value::Null;
    s["object"] = json!("send");
    s
}
