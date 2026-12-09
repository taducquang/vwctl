//! End-to-end tests that run the real `vwctl` binary against the in-process mock server.

mod common;

use common::*;
use serde_json::{json, Value};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const BIN: &str = env!("CARGO_BIN_EXE_vwctl");

fn base_cmd(mock: &Mock, dir: &std::path::Path) -> Command {
    let mut c = Command::new(BIN);
    for (k, _) in std::env::vars() {
        if k.starts_with("VW_") {
            c.env_remove(k);
        }
    }
    c.env("VW_SERVER", &mock.base).env("VW_CONFIG_DIR", dir);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

async fn run(mut c: Command, stdin: Option<&str>) -> Out {
    if stdin.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        let mut si = child.stdin.take().unwrap();
        si.write_all(s.as_bytes()).await.unwrap();
        drop(si);
    }
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await.unwrap().unwrap();
    Out {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    }
}

#[tokio::test]
async fn cli_login_unlock_and_item_commands() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();

    // login with the master password on stdin; prints only the session key with --raw
    let mut c = base_cmd(&mock, dir.path());
    c.env("VW_EMAIL", EMAIL).args(["login", "--password-stdin", "--raw"]);
    let out = run(c, Some(&format!("{PASSWORD}\n"))).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let session = out.stdout.clone();
    assert!(session.len() > 40 && !session.contains(' '), "{session}");
    assert!(out.stderr.contains("Logged in as alice@example.com"));

    let with_session = |args: &[&str]| {
        let mut c = base_cmd(&mock, dir.path());
        c.env("VW_SESSION", &session).args(args);
        c
    };

    let out = run(with_session(&["item", "field", "GitHub", "password"]), None).await;
    assert_eq!((out.code, out.stdout.as_str()), (0, "Gh-Pass-1!"), "{}", out.stderr);
    let out = run(with_session(&["item", "totp", "GitHub"]), None).await;
    assert_eq!(out.stdout.len(), 6, "{}", out.stderr);

    let out = run(with_session(&["--format", "json", "item", "list", "--search", "git"]), None).await;
    let list: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "GitHub");
    assert!(!out.stdout.contains("Gh-Pass-1!"), "list output is metadata only");

    let out = run(with_session(&["item", "list"]), None).await;
    assert!(out.stdout.contains("NAME") && out.stdout.contains("Shared DB"), "{}", out.stdout);

    // create with generated password, read it back, trash and restore
    let out = run(
        with_session(&["--format", "json", "item", "create", "CLI made", "--username", "cli", "--generate-password", "--length", "30", "--uri", "https://cli.example"]),
        None,
    )
    .await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let created: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(created["login"]["password"].as_str().unwrap().len(), 30);
    let out = run(with_session(&["item", "delete", "CLI made"]), None).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    let out = run(with_session(&["item", "trash"]), None).await;
    assert!(out.stdout.contains("CLI made"));

    // run a program with an injected secret
    let (prog, args): (&str, Vec<String>) = if cfg!(windows) {
        ("cmd", vec!["/C".into(), "echo %PW%".into()])
    } else {
        ("sh", vec!["-c".into(), "echo $PW".into()])
    };
    let mut a = vec!["run", "-e", "PW=GitHub/password", "--", prog];
    a.extend(args.iter().map(String::as_str));
    let out = run(with_session(&a), None).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_eq!(out.stdout, "Gh-Pass-1!");

    // env export
    let out = run(with_session(&["env", "GitHub", "--shell", "powershell"]), None).await;
    assert!(out.stdout.contains("$env:GITHUB_PASSWORD='Gh-Pass-1!'"), "{}", out.stdout);
    let out = run(with_session(&["env", "GitHub", "--shell", "bash"]), None).await;
    assert!(out.stdout.contains("export GITHUB_USERNAME='alice'"));

    // errors exit non-zero with a readable message
    let out = run(with_session(&["item", "get", "does-not-exist"]), None).await;
    assert_eq!(out.code, 1);
    assert!(out.stderr.starts_with("error: not found"), "{}", out.stderr);

    // wrong / missing session
    let mut c = base_cmd(&mock, dir.path());
    c.env("VW_SESSION", "AAAA").args(["item", "list"]);
    assert_eq!(run(c, None).await.code, 1);
    let c = {
        let mut c = base_cmd(&mock, dir.path());
        c.args(["item", "list"]);
        c
    };
    let out = run(c, None).await;
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("vault is locked"), "{}", out.stderr);

    // lock, unlock, logout
    assert_eq!(run(with_session(&["lock"]), None).await.code, 0);
    assert_eq!(run(with_session(&["item", "list"]), None).await.code, 1);
    let mut c = base_cmd(&mock, dir.path());
    c.args(["unlock", "--password-stdin", "--raw"]);
    let out = run(c, Some(&format!("{PASSWORD}\n"))).await;
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert_ne!(out.stdout, session);
    assert_eq!(run(with_session(&["logout"]), None).await.code, 0);
    assert!(!dir.path().join("state.json").exists());
}

#[tokio::test]
async fn cli_generators_work_offline() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let out = run({
        let mut c = base_cmd(&mock, dir.path());
        c.args(["generate", "password", "--length", "24", "--no-special"]);
        c
    }, None)
    .await;
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout.len(), 24);
    assert!(out.stdout.chars().all(|c| c.is_ascii_alphanumeric()));
    let out = run({
        let mut c = base_cmd(&mock, dir.path());
        c.args(["generate", "passphrase", "--words", "4", "--separator", "_"]);
        c
    }, None)
    .await;
    assert_eq!(out.stdout.split('_').count(), 4);
    let out = run({
        let mut c = base_cmd(&mock, dir.path());
        c.arg("--help");
        c
    }, None)
    .await;
    assert!(out.stdout.contains("mcp") && out.stdout.contains("login"));
}

// ---------------------------------------------------------------------------------------------
// MCP over stdio
// ---------------------------------------------------------------------------------------------

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<ChildStdout>,
    next: u64,
}

impl Mcp {
    async fn start(mock: &Mock, dir: &std::path::Path, extra: &[&str], with_creds: bool) -> Mcp {
        let mut c = base_cmd(mock, dir);
        if with_creds {
            c.env("VW_CLIENT_ID", API_CLIENT_ID)
                .env("VW_CLIENT_SECRET", API_CLIENT_SECRET)
                .env("VW_MASTER_PASSWORD", PASSWORD);
        }
        c.arg("mcp").args(extra).stdin(Stdio::piped()).kill_on_drop(true);
        let mut child = c.spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut m = Mcp { child, stdin, reader, next: 1 };
        let init = m
            .request(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "0"}}),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "vwctl");
        assert_eq!(init["result"]["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
        assert!(init["result"]["instructions"].as_str().is_some_and(|s| s.contains("item_list")));
        m.notify("notifications/initialized").await;
        m
    }

    async fn send(&mut self, v: Value) {
        self.stdin.write_all(format!("{v}\n").as_bytes()).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn notify(&mut self, method: &str) {
        self.send(json!({"jsonrpc": "2.0", "method": method})).await;
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).await;
        loop {
            let mut line = String::new();
            let n = tokio::time::timeout(Duration::from_secs(30), self.reader.read_line(&mut line))
                .await
                .expect("timed out waiting for the MCP server")
                .unwrap();
            assert!(n > 0, "MCP server closed stdout");
            let v: Value = serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("non-JSON on stdout: {line:?} ({e})"));
            if v["id"] == json!(id) {
                return v;
            }
        }
    }

    /// Call a tool; returns `(is_error, text)`.
    async fn tool(&mut self, name: &str, args: Value) -> (bool, String) {
        let r = self.request("tools/call", json!({"name": name, "arguments": args})).await;
        assert!(r.get("error").is_none(), "protocol error: {r}");
        let text = r["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string();
        (r["result"]["isError"].as_bool().unwrap_or(false), text)
    }

    async fn finish(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_secs(10), self.child.wait()).await;
    }
}

#[tokio::test]
async fn mcp_lists_tools_and_generates_passwords_without_a_vault() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut m = Mcp::start(&mock, dir.path(), &[], false).await;
    let tools = m.request("tools/list", json!({})).await;
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    for expected in [
        "vault_status", "vault_sync", "vault_audit", "item_list", "item_get", "item_get_field", "item_totp",
        "item_create", "item_update", "item_delete", "item_restore", "item_move", "item_share", "folder_list",
        "folder_create", "folder_update", "folder_delete", "org_list", "org_collections", "org_collection_create",
        "org_collection_delete", "org_members", "org_policies", "send_list", "send_get", "send_create",
        "send_delete", "attachment_list", "attachment_download", "attachment_upload", "attachment_delete",
        "emergency_access_list", "generate_password", "run_with_secrets",
    ] {
        assert!(names.contains(&expected.to_string()), "missing tool {expected}");
    }
    for t in tools["result"]["tools"].as_array().unwrap() {
        assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()), "{} lacks a description", t["name"]);
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    let (err, text) = m.tool("generate_password", json!({"length": 32, "special": false})).await;
    assert!(!err);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["password"].as_str().unwrap().len(), 32);
    let (err, text) = m.tool("generate_password", json!({"mode": "passphrase", "words": 4})).await;
    assert!(!err);
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["passphrase"].as_str().unwrap().split('-').count(), 4);

    // vault tools fail with a helpful message instead of crashing the server
    let (err, text) = m.tool("item_list", json!({})).await;
    assert!(err);
    assert!(text.contains("VW_"), "{text}");
    let (err, _) = m.tool("generate_password", json!({"length": 1})).await;
    assert!(err, "invalid parameters are reported as tool errors");
    m.finish().await;
}

#[tokio::test]
async fn mcp_full_vault_workflow() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut m = Mcp::start(&mock, dir.path(), &[], true).await;

    let (err, text) = m.tool("item_list", json!({"search": "git"})).await;
    assert!(!err, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["total"], 1);
    assert_eq!(v["items"][0]["name"], "GitHub");
    assert_eq!(v["items"][0]["hasTotp"], true);
    assert!(!text.contains("Gh-Pass-1!"), "item_list must not return secrets");

    let (err, text) = m.tool("item_get_field", json!({"item": "GitHub", "field": "password"})).await;
    assert!(!err);
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["value"], "Gh-Pass-1!");
    let (_, text) = m.tool("item_totp", json!({"item": "GitHub"})).await;
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["code"].as_str().unwrap().len(), 6);

    // create / update / delete through MCP
    let (err, text) = m
        .tool("item_create", json!({"itemType": "login", "name": "MCP made", "username": "agent", "password": "Agent-Pw-123!", "folder": "Work"}))
        .await;
    assert!(!err, "{text}");
    let created: Value = serde_json::from_str(&text).unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["folderName"], "Work");
    let (err, text) = m.tool("item_update", json!({"item": id, "notes": "updated by agent"})).await;
    assert!(!err, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["notes"], "updated by agent");
    let (err, _) = m.tool("item_delete", json!({"item": id})).await;
    assert!(!err);
    let (err, text) = m.tool("item_get", json!({"item": id})).await;
    assert!(err && text.contains("not found"), "{text}");
    let (err, _) = m.tool("item_restore", json!({"item": id})).await;
    assert!(!err);
    assert!(!mock.all_bodies().contains("Agent-Pw-123!"));

    // other tool families
    let (_, text) = m.tool("folder_list", json!({})).await;
    assert!(text.contains("Work") && text.contains("Personal"));
    let (_, text) = m.tool("org_list", json!({})).await;
    assert!(text.contains("Acme Corp"));
    let (_, text) = m.tool("org_members", json!({"organization": "Acme Corp"})).await;
    assert!(text.contains("bob@example.com"));
    let (_, text) = m.tool("emergency_access_list", json!({})).await;
    assert!(text.contains("ea-1"));
    let (_, text) = m.tool("vault_audit", json!({})).await;
    assert!(text.contains("weakPasswords") && !text.contains("Gh-Pass-1!"));
    let (err, text) = m.tool("send_create", json!({"sendType": "text", "name": "from agent", "text": "hello"})).await;
    assert!(!err, "{text}");
    assert!(text.contains("/#/send/"));
    let (_, text) = m.tool("send_list", json!({})).await;
    assert!(text.contains("from agent"));
    let (err, _) = m.tool("send_delete", json!({"send": "from agent"})).await;
    assert!(!err);

    // run a program with secrets: output is scrubbed
    let (prog, args): (&str, Vec<&str>) = if cfg!(windows) { ("cmd", vec!["/C", "echo %PW%"]) } else { ("sh", vec!["-c", "echo $PW"]) };
    let (err, text) = m
        .tool("run_with_secrets", json!({"program": prog, "args": args, "env": [{"name": "PW", "item": "GitHub"}]}))
        .await;
    assert!(!err, "{text}");
    assert!(text.contains("[REDACTED]") && !text.contains("Gh-Pass-1!"), "{text}");

    // attachments through files on disk
    let file = dir.path().join("note.txt");
    std::fs::write(&file, "attachment text").unwrap();
    let (err, text) = m
        .tool("attachment_upload", json!({"item": "Visa", "filePath": file.to_string_lossy()}))
        .await;
    assert!(!err, "{text}");
    let out = dir.path().join("downloaded.txt");
    let (err, text) = m
        .tool("attachment_download", json!({"item": "Visa", "attachment": "note.txt", "outputPath": out.to_string_lossy()}))
        .await;
    assert!(!err, "{text}");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "attachment text");
    let (err, text) = m
        .tool("attachment_download", json!({"item": "Visa", "attachment": "note.txt", "outputPath": out.to_string_lossy()}))
        .await;
    assert!(err && text.contains("already exists"), "{text}");

    let (_, text) = m.tool("vault_status", json!({})).await;
    assert!(text.contains("alice@example.com"));
    let (err, _) = m.tool("vault_sync", json!({})).await;
    assert!(!err);
    m.finish().await;
}

#[tokio::test]
async fn mcp_guardrail_flags() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();

    // read-only + masked secrets
    let log = dir.path().join("audit.jsonl");
    let mut m = Mcp::start(
        &mock,
        dir.path(),
        &["--read-only", "--mask-secrets", "--audit-log", &log.to_string_lossy()],
        true,
    )
    .await;
    let (err, text) = m.tool("item_get_field", json!({"item": "GitHub", "field": "password"})).await;
    assert!(!err);
    assert!(text.contains("********") && !text.contains("Gh-Pass-1!"), "{text}");
    let (err, text) = m.tool("item_get", json!({"item": "GitHub"})).await;
    assert!(!err && !text.contains("Gh-Pass-1!") && !text.contains("ghp_supersecrettoken"), "{text}");
    let (err, text) = m.tool("item_create", json!({"itemType": "note", "name": "blocked"})).await;
    assert!(err && text.contains("read-only"), "{text}");
    let (err, _) = m.tool("folder_create", json!({"name": "blocked"})).await;
    assert!(err);
    let (err, _) = m.tool("item_totp", json!({"item": "GitHub"})).await;
    assert!(err, "totp is hidden while masking");
    let (_, status) = m.tool("vault_status", json!({})).await;
    let st: Value = serde_json::from_str(&status).unwrap();
    assert_eq!(st["policy"]["readOnly"], true);
    assert_eq!(st["policy"]["maskSecrets"], true);
    m.finish().await;
    let audit = std::fs::read_to_string(&log).unwrap();
    assert!(audit.contains("\"allowed\":false"));
    assert!(!audit.contains("Gh-Pass-1!"));
    assert!(mock.cipher_by_name("blocked").is_none());

    // folder scope + exec disabled
    let mut m = Mcp::start(&mock, dir.path(), &["--allow-folder", "Work", "--disable-exec"], true).await;
    let (_, text) = m.tool("item_list", json!({})).await;
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["total"], 1);
    assert_eq!(v["items"][0]["name"], "GitHub");
    let (err, _) = m.tool("item_get", json!({"item": "Visa"})).await;
    assert!(err);
    let (err, text) = m.tool("run_with_secrets", json!({"program": "echo", "args": ["hi"]})).await;
    assert!(err && text.contains("disabled"), "{text}");
    m.finish().await;
}

// ---------------------------------------------------------------------------------------------
// MCP over Streamable HTTP
// ---------------------------------------------------------------------------------------------

fn parse_mcp_http_payload(content_type: &str, body: &str) -> Value {
    if content_type.contains("text/event-stream") {
        let mut last = None;
        for line in body.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                let trimmed = data.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        last = Some(v);
                    }
                }
            }
        }
        last.unwrap_or_else(|| panic!("no JSON-RPC event found in SSE stream: {body}"))
    } else {
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"))
    }
}

#[tokio::test]
async fn mcp_http_rejects_unauthenticated_non_loopback() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut c = base_cmd(&mock, dir.path());
    c.args(["mcp", "--http", "0.0.0.0:0"]);
    let out = run(c, None).await;
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("without --auth-token"), "{}", out.stderr);
}

#[tokio::test]
async fn mcp_http_streamable_stateful_and_stateless() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let settings = vwctl::config::Settings {
        server: Some(mock.base.clone()),
        email: Some(EMAIL.into()),
        master_password: Some(zeroize::Zeroizing::new(PASSWORD.into())),
        config_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let policy = vwctl::policy::AccessPolicy {
        read_only: true,
        disable_exec: true,
        allow_folders: vec!["Work".into()],
        ..Default::default()
    };

    // 1. Stateful Streamable HTTP with Bearer auth
    let http_cfg = vwctl::mcp::HttpConfig {
        bind: "127.0.0.1:0".into(),
        path: "/mcp".into(),
        auth_token: Some(zeroize::Zeroizing::new("secret-mcp-token".into())),
        allow_unauthenticated: false,
        allowed_hosts: vec!["*".into()],
        stateless: false,
    };
    let (router, ct) = vwctl::mcp::build_http_router(settings.clone(), policy.clone(), false, &http_cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // /health is unauthenticated
    let health = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    let health_json: Value = health.json().await.unwrap();
    assert_eq!(health_json["status"], "ok");

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-http", "version": "1.0" }
        }
    });

    // Missing auth -> 401
    let r = client
        .post(format!("{base}/mcp"))
        .header("Accept", "application/json, text/event-stream")
        .json(&init_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Wrong auth -> 401
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer wrong-token")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // Valid Bearer auth -> initialize
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer secret-mcp-token")
        .header("Accept", "application/json, text/event-stream")
        .json(&init_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let session_id = r
        .headers()
        .get("mcp-session-id")
        .expect("stateful mode returns mcp-session-id")
        .to_str()
        .unwrap()
        .to_string();
    let ctype = r
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let init_resp = parse_mcp_http_payload(&ctype, &r.text().await.unwrap());
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "vwctl");

    // notifications/initialized
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer secret-mcp-token")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);

    // tools/call item_list -> scoped to Work folder, metadata only
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer secret-mcp-token")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "item_list", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let list_resp = parse_mcp_http_payload(&ctype, &r.text().await.unwrap());
    let list_text = list_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("GitHub") && !list_text.contains("Visa") && !list_text.contains("Gh-Pass-1!"));

    // tools/call item_create -> blocked by --read-only
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer secret-mcp-token")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "item_create", "arguments": { "itemType": "note", "name": "nope" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let create_resp = parse_mcp_http_payload(&ctype, &r.text().await.unwrap());
    assert_eq!(create_resp["result"]["isError"], true);

    // tools/call run_with_secrets -> blocked by --disable-exec
    let r = client
        .post(format!("{base}/mcp"))
        .header("Authorization", "Bearer secret-mcp-token")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "run_with_secrets", "arguments": { "program": "echo", "args": ["hi"] } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let exec_resp = parse_mcp_http_payload(&ctype, &r.text().await.unwrap());
    assert_eq!(exec_resp["result"]["isError"], true);

    ct.cancel();
    handle.abort();

    // 2. Stateless Streamable HTTP with X-API-Key header & JSON response
    let stateless_cfg = vwctl::mcp::HttpConfig {
        bind: "127.0.0.1:0".into(),
        path: "/mcp".into(),
        auth_token: Some(zeroize::Zeroizing::new("api-key-token".into())),
        allow_unauthenticated: false,
        allowed_hosts: vec!["*".into()],
        stateless: true,
    };
    let (router, ct2) = vwctl::mcp::build_http_router(settings, policy, false, &stateless_cfg).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle2 = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://{addr}");
    let r = client
        .post(format!("{base}/mcp"))
        .header("X-API-Key", "api-key-token")
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "item_get_field", "arguments": { "item": "GitHub", "field": "password" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let ctype = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    assert!(ctype.contains("application/json"), "expected JSON response, got {ctype}");
    let field_resp: Value = r.json().await.unwrap();
    let field_text = field_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(field_text.contains("Gh-Pass-1!"), "{field_text}");

    // Ensure no plaintext secrets were ever transmitted to the mock Vaultwarden server
    let bodies = mock.all_bodies();
    assert!(!bodies.contains("Gh-Pass-1!"));
    assert!(!bodies.contains("ghp_supersecrettoken"));

    ct2.cancel();
    handle2.abort();
}
