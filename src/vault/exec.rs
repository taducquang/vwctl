//! Safe secret injection into child processes and template rendering.

use super::Vault;
use crate::error::{Result, VwError};
use crate::models::api::{cipher_type, Cipher};
use serde::Deserialize;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use zeroize::Zeroizing;

const MAX_OUTPUT: usize = 256 * 1024;
const REDACTED: &str = "[REDACTED]";

/// Map one vault field to one environment variable.
#[derive(Debug, Clone, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct EnvMapping {
    /// Environment variable name, e.g. `DB_PASSWORD`.
    pub name: String,
    /// Item id or name.
    pub item: String,
    /// Field to read (default `password`).
    pub field: Option<String>,
}

impl EnvMapping {
    /// Parse `NAME=item[/field]`; the field is taken after the last `/`.
    pub fn parse(spec: &str) -> Result<Self> {
        let (name, rest) = spec
            .split_once('=')
            .ok_or_else(|| VwError::invalid(format!("invalid mapping '{spec}' (expected NAME=item[/field])")))?;
        let (item, field) = match rest.rsplit_once('/') {
            Some((i, f)) if !i.is_empty() && !f.is_empty() => (i.to_string(), Some(f.to_string())),
            _ => (rest.to_string(), None),
        };
        Ok(Self {
            name: name.trim().to_string(),
            item,
            field,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<EnvMapping>,
    /// Inject every field of these items as `{ITEM}_{FIELD}` variables.
    pub inject_items: Vec<String>,
    pub cwd: Option<String>,
    /// Capture stdout/stderr (otherwise the child inherits the terminal).
    pub capture: bool,
    pub timeout_secs: Option<u64>,
    /// Replace injected secret values in captured output with `[REDACTED]`.
    pub scrub: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub output_truncated: bool,
}

/// Convert an arbitrary name into an environment-variable-safe uppercase identifier.
pub fn env_ident(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .collect();
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

fn valid_env_name(n: &str) -> bool {
    !n.is_empty()
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !n.chars().next().unwrap_or('0').is_ascii_digit()
}

/// Redact secret values (length >= 4) from text.
pub fn scrub_secrets(text: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut sorted: Vec<&str> = secrets.iter().map(|s| s.as_str()).filter(|s| s.len() >= 4).collect();
    sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = text.to_string();
    for s in sorted {
        out = out.replace(s, REDACTED);
    }
    out
}

fn injectable_fields(c: &Cipher) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    fn add(v: &mut Vec<(String, String)>, k: &str, val: &Option<String>) {
        if let Some(x) = val.as_ref().filter(|s| !s.is_empty()) {
            v.push((k.to_string(), x.clone()));
        }
    }
    match c.cipher_type {
        cipher_type::LOGIN => {
            if let Some(l) = &c.login {
                add(&mut v, "USERNAME", &l.username);
                add(&mut v, "PASSWORD", &l.password);
                add(&mut v, "URI", &l.uris.first().and_then(|u| u.uri.clone()));
                if let Some(code) = l.totp.as_deref().filter(|s| !s.is_empty()).and_then(|s| crate::totp::current_code(s).ok()) {
                    v.push(("TOTP".into(), code.code));
                }
            }
        }
        cipher_type::CARD => {
            if let Some(card) = &c.card {
                add(&mut v, "HOLDER", &card.cardholder_name);
                add(&mut v, "BRAND", &card.brand);
                add(&mut v, "NUMBER", &card.number);
                add(&mut v, "EXP_MONTH", &card.exp_month);
                add(&mut v, "EXP_YEAR", &card.exp_year);
                add(&mut v, "CODE", &card.code);
            }
        }
        cipher_type::IDENTITY => {
            if let Some(id) = &c.identity {
                if let Ok(serde_json::Value::Object(m)) = serde_json::to_value(id) {
                    for (k, val) in m {
                        if let Some(s) = val.as_str().filter(|s| !s.is_empty()) {
                            let mut name = String::new();
                            for ch in k.chars() {
                                if ch.is_ascii_uppercase() {
                                    name.push('_');
                                }
                                name.push(ch.to_ascii_uppercase());
                            }
                            v.push((name, s.to_string()));
                        }
                    }
                }
            }
        }
        cipher_type::SSH_KEY => {
            if let Some(k) = &c.ssh_key {
                add(&mut v, "PRIVATE_KEY", &k.private_key);
                add(&mut v, "PUBLIC_KEY", &k.public_key);
            }
        }
        _ => {}
    }
    add(&mut v, "NOTES", &c.notes);
    for f in &c.fields {
        if let (Some(n), Some(val)) = (&f.name, &f.value) {
            if !val.is_empty() && !n.is_empty() {
                v.push((env_ident(n), val.clone()));
            }
        }
    }
    v
}

async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut r: R) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if buf.len() < MAX_OUTPUT {
                    let take = n.min(MAX_OUTPUT - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (buf, truncated)
}

impl Vault {
    /// Resolve `{ITEM}_{FIELD}` variables for whole items.
    pub fn env_for_items(&self, items: &[String]) -> Result<Vec<(String, Zeroizing<String>)>> {
        if self.policy.mask_secrets {
            return Err(VwError::Policy("secret injection is disabled because secret masking is enabled".into()));
        }
        let mut out = Vec::new();
        for r in items {
            let idx = self.find_item(r, false)?;
            let c = &self.items[idx].plain;
            let prefix = env_ident(c.name.as_deref().unwrap_or("ITEM"));
            for (k, val) in injectable_fields(c) {
                out.push((format!("{prefix}_{k}"), Zeroizing::new(val)));
            }
            self.policy.audit("env_for_items", c.id.as_deref().unwrap_or("-"), true, "");
        }
        Ok(out)
    }

    fn resolve_env(&self, opts: &ExecOptions) -> Result<Vec<(String, Zeroizing<String>)>> {
        let mut envs = Vec::new();
        for m in &opts.env {
            if !valid_env_name(&m.name) {
                return Err(VwError::invalid(format!("invalid environment variable name '{}'", m.name)));
            }
            let field = m.field.as_deref().unwrap_or("password");
            let val = self.get_field_raw(&m.item, field)?;
            if let Ok(idx) = self.find_item(&m.item, false) {
                self.policy.audit("run_with_secrets", self.items[idx].plain.id.as_deref().unwrap_or("-"), true, field);
            }
            envs.push((m.name.clone(), val));
        }
        let mut pre = self.env_for_items_unchecked(&opts.inject_items)?;
        envs.append(&mut pre);
        Ok(envs)
    }

    fn env_for_items_unchecked(&self, items: &[String]) -> Result<Vec<(String, Zeroizing<String>)>> {
        let mut out = Vec::new();
        for r in items {
            let idx = self.find_item(r, false)?;
            let c = &self.items[idx].plain;
            let prefix = env_ident(c.name.as_deref().unwrap_or("ITEM"));
            for (k, val) in injectable_fields(c) {
                out.push((format!("{prefix}_{k}"), Zeroizing::new(val)));
            }
            self.policy.audit("run_with_secrets", c.id.as_deref().unwrap_or("-"), true, "inject");
        }
        Ok(out)
    }

    /// Run a program with vault secrets injected as environment variables. No shell is involved.
    pub async fn run_with_secrets(&self, opts: &ExecOptions) -> Result<ExecResult> {
        self.policy.check_exec("run_with_secrets")?;
        if opts.program.trim().is_empty() {
            return Err(VwError::invalid("program must not be empty"));
        }
        let envs = self.resolve_env(opts)?;
        let secrets: Vec<Zeroizing<String>> = envs.iter().map(|(_, v)| v.clone()).collect();

        let mut cmd = tokio::process::Command::new(&opts.program);
        cmd.args(&opts.args).kill_on_drop(true);
        for (k, v) in &envs {
            cmd.env(k, v.as_str());
        }
        if let Some(cwd) = &opts.cwd {
            cmd.current_dir(cwd);
        }
        if !opts.capture {
            let status = cmd
                .status()
                .await
                .map_err(|e| VwError::invalid(format!("failed to start '{}': {e}", opts.program)))?;
            return Ok(ExecResult {
                exit_code: status.code(),
                ..Default::default()
            });
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| VwError::invalid(format!("failed to start '{}': {e}", opts.program)))?;
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let timeout = Duration::from_secs(opts.timeout_secs.unwrap_or(60).clamp(1, 600));
        let work = async {
            let ((out, t1), (err, t2)) = tokio::join!(read_capped(stdout), read_capped(stderr));
            let status = child.wait().await;
            (out, err, t1 || t2, status)
        };
        match tokio::time::timeout(timeout, work).await {
            Ok((out, err, truncated, status)) => {
                let finish = |b: Vec<u8>| {
                    let s = String::from_utf8_lossy(&b).to_string();
                    if opts.scrub {
                        scrub_secrets(&s, &secrets)
                    } else {
                        s
                    }
                };
                Ok(ExecResult {
                    exit_code: status.ok().and_then(|s| s.code()),
                    stdout: finish(out),
                    stderr: finish(err),
                    timed_out: false,
                    output_truncated: truncated,
                })
            }
            Err(_) => Ok(ExecResult {
                exit_code: None,
                stdout: String::new(),
                stderr: format!("process killed after {} seconds", timeout.as_secs()),
                timed_out: true,
                output_truncated: false,
            }),
        }
    }

    /// Replace `{{ vw("item", "field") }}` placeholders with vault values.
    pub fn render_template(&self, template: &str) -> Result<Zeroizing<String>> {
        if self.policy.mask_secrets {
            return Err(VwError::Policy("templates are disabled because secret masking is enabled".into()));
        }
        let mut out = Zeroizing::new(String::new());
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after
                .find("}}")
                .ok_or_else(|| VwError::invalid("unterminated '{{' in template"))?;
            let (item, field) = parse_placeholder(after[..end].trim())?;
            let val = self.get_field_raw(&item, field.as_deref().unwrap_or("password"))?;
            out.push_str(&val);
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }
}

/// Parse `vw("item")` or `vw("item", "field")` (single or double quotes).
pub fn parse_placeholder(expr: &str) -> Result<(String, Option<String>)> {
    let inner = expr
        .strip_prefix("vw")
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix('('))
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| VwError::invalid(format!("invalid placeholder '{expr}' (expected vw(\"item\", \"field\"))")))?;
    let mut args: Vec<String> = Vec::new();
    let mut chars = inner.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&q) = chars.peek() else { break };
        if q != '"' && q != '\'' {
            return Err(VwError::invalid(format!("placeholder arguments must be quoted strings: '{expr}'")));
        }
        chars.next();
        let mut s = String::new();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(n) = chars.next() {
                    s.push(n);
                }
            } else if c == q {
                closed = true;
                break;
            } else {
                s.push(c);
            }
        }
        if !closed {
            return Err(VwError::invalid(format!("unterminated string in placeholder '{expr}'")));
        }
        args.push(s);
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        match chars.next() {
            None => break,
            Some(',') => continue,
            Some(_) => return Err(VwError::invalid(format!("unexpected character in placeholder '{expr}'"))),
        }
    }
    match args.len() {
        1 => Ok((args.remove(0), None)),
        2 => {
            let f = args.remove(1);
            Ok((args.remove(0), Some(f)))
        }
        _ => Err(VwError::invalid(format!("placeholder needs one or two arguments: '{expr}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_parsing() {
        assert_eq!(parse_placeholder("vw(\"a b\", \"username\")").unwrap(), ("a b".into(), Some("username".into())));
        assert_eq!(parse_placeholder("vw('x')").unwrap(), ("x".into(), None));
        assert!(parse_placeholder("foo(\"x\")").is_err());
        assert!(parse_placeholder("vw(x)").is_err());
        assert!(parse_placeholder("vw(\"a\", \"b\", \"c\")").is_err());
    }

    #[test]
    fn mapping_parsing() {
        let m = EnvMapping::parse("DB=prod/username").unwrap();
        assert_eq!((m.name.as_str(), m.item.as_str(), m.field.as_deref()), ("DB", "prod", Some("username")));
        let m = EnvMapping::parse("DB=prod").unwrap();
        assert_eq!(m.field, None);
        assert!(EnvMapping::parse("nope").is_err());
    }

    #[test]
    fn scrubbing() {
        let s = vec![Zeroizing::new("hunter22".to_string()), Zeroizing::new("ab".to_string())];
        assert_eq!(scrub_secrets("pw=hunter22 ab", &s), "pw=[REDACTED] ab");
    }

    #[test]
    fn env_idents() {
        assert_eq!(env_ident("My DB-1"), "MY_DB_1");
        assert_eq!(env_ident("1abc"), "_1ABC");
    }
}
