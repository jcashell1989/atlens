use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

use crate::pds::PdsClient;

pub const DEFAULT_SESSION_COLLECTION: &str = "org.example.agent.session";

#[derive(Debug, Clone)]
pub struct PushSessionArgs {
    pub space_uri: String,
    pub collection: String,
    pub file: String,
    pub title: Option<String>,
    pub harness: String,
    pub machine: String,
    pub project: Option<String>,
    pub repository: Option<String>,
    pub branch: Option<String>,
    pub model: Option<String>,
    pub td_ticket: Option<String>,
    pub tags: Vec<String>,
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PushSessionResult {
    pub uri: String,
    pub cid: String,
    pub rkey: String,
    pub blob_cid: String,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub message_count: usize,
}

/// Reads a coding-agent session file (ATIF JSON, JSONL, or Markdown), applies
/// baseline secret redaction, compresses the transcript with zstd, uploads it as
/// a Space blob, and writes a session record into the PDS.
pub async fn push_session(
    pds: &PdsClient,
    args: &PushSessionArgs,
) -> Result<PushSessionResult> {
    let repo_did = pds
        .did
        .as_deref()
        .ok_or_else(|| anyhow!("PDS client must be logged in"))?;

    let path = Path::new(&args.file);
    let raw_text =
        fs::read_to_string(path).with_context(|| format!("Failed to read {}", path.display()))?;
    let redacted = basic_redact(&raw_text);

    let (transcript_format, message_count, user_count, assistant_count, inferred_title) =
        analyze_transcript(&redacted, path);

    let compressed =
        zstd::encode_all(redacted.as_bytes(), 3).context("Failed to zstd-compress transcript")?;
    let blob_obj = pds
        .upload_blob(compressed.clone(), "application/zstd")
        .await?;
    let blob_cid = blob_obj["ref"]["$link"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Deterministic rkey from machine + source file path so re-pushing updates in place
    let canonical_id = format!("{}:{}", args.machine, path.display());
    let mut hasher = Sha256::new();
    hasher.update(canonical_id.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let rkey = format!("sess-{}", &hash_hex[..20]);

    let now = Utc::now().to_rfc3339();
    let title = args
        .title
        .clone()
        .or(inferred_title)
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Untitled Session")
                .to_string()
        });

    let collection = if args.collection.trim().is_empty() {
        DEFAULT_SESSION_COLLECTION
    } else {
        args.collection.trim()
    };

    let mut record = json!({
        "$type": collection,
        "sourceSessionId": canonical_id,
        "title": title,
        "harness": args.harness,
        "machine": args.machine,
        "sourcePath": path.display().to_string(),
        "startedAt": now,
        "messageCount": message_count,
        "userMessageCount": user_count,
        "assistantMessageCount": assistant_count,
        "redactionVersion": "atlens-basic-v1",
        "transcriptFormat": format!("{transcript_format}+zstd"),
        "transcriptBlob": blob_obj,
        "createdAt": now,
    });

    if let Some(p) = &args.project {
        record["project"] = json!(p);
    }
    if let Some(r) = &args.repository {
        record["repository"] = json!(r);
    }
    if let Some(b) = &args.branch {
        record["branch"] = json!(b);
    }
    if let Some(m) = &args.model {
        record["model"] = json!(m);
    }
    if let Some(t) = &args.td_ticket {
        record["tdTicket"] = json!(t);
    }
    if !args.tags.is_empty() {
        record["tags"] = json!(args.tags);
    }
    if let Some(s) = &args.summary {
        record["summary"] = json!(s);
    }

    let written = pds
        .put_space_record(&args.space_uri, repo_did, collection, &rkey, &record)
        .await?;

    Ok(PushSessionResult {
        uri: written.uri,
        cid: written.cid,
        rkey,
        blob_cid,
        raw_bytes: redacted.len(),
        compressed_bytes: compressed.len(),
        message_count,
    })
}

fn analyze_transcript(
    text: &str,
    path: &Path,
) -> (&'static str, usize, usize, usize, Option<String>) {
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(steps) = val.get("steps").and_then(Value::as_array)
    {
        let mut users = 0usize;
        let mut agents = 0usize;
        let mut first_user: Option<String> = None;
        for step in steps {
            let role = step
                .get("source")
                .or_else(|| step.get("role"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match role {
                "user" | "human" => {
                    users += 1;
                    if first_user.is_none() {
                        first_user = step
                            .get("message")
                            .or_else(|| step.get("content"))
                            .and_then(Value::as_str)
                            .map(|s| s.lines().next().unwrap_or(s).chars().take(120).collect());
                    }
                }
                "agent" | "assistant" => agents += 1,
                _ => {}
            }
        }
        return ("atif-v1", steps.len(), users, agents, first_user);
    }

    if path.extension().and_then(|e| e.to_str()) == Some("jsonl")
        || trimmed.lines().take(2).all(|l| l.trim().starts_with('{'))
    {
        let mut total = 0usize;
        let mut users = 0usize;
        let mut agents = 0usize;
        let mut first_user: Option<String> = None;
        for line in trimmed.lines() {
            if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
                total += 1;
                let role = val
                    .get("role")
                    .or_else(|| val.get("source"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match role {
                    "user" | "human" => {
                        users += 1;
                        if first_user.is_none() {
                            first_user = val
                                .get("content")
                                .or_else(|| val.get("message"))
                                .and_then(Value::as_str)
                                .map(|s| s.lines().next().unwrap_or(s).chars().take(120).collect());
                        }
                    }
                    "assistant" | "agent" => agents += 1,
                    _ => {}
                }
            }
        }
        return ("jsonl-v1", total, users, agents, first_user);
    }

    let first_line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|s| s.trim_start_matches('#').trim().chars().take(120).collect());
    ("markdown-v1", 1, 0, 0, first_line)
}

/// Lightweight defense-in-depth redaction for obvious secret blocks / bearer tokens.
/// Preserves valid JSON / JSONL syntax by redacting string values recursively before
/// falling back to line-based redaction for plain text and Markdown.
/// For production lab corpora, pair with your full source-side redactor (`detect-secrets`).
pub fn basic_redact(input: &str) -> String {
    let trimmed = input.trim();
    // 1. Single JSON document or top-level JSON array (e.g. ATIF or message list)
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut val) = serde_json::from_str::<Value>(trimmed)
    {
        redact_json_value(&mut val);
        if let Ok(serialized) = serde_json::to_string_pretty(&val) {
            return serialized;
        }
    }
    // 2. JSONL / NDJSON
    if trimmed
        .lines()
        .take(3)
        .all(|l| l.trim().is_empty() || l.trim().starts_with('{'))
    {
        let mut parsed_any = false;
        let mut out_lines = Vec::new();
        for line in trimmed.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<Value>(t) {
                parsed_any = true;
                redact_json_value(&mut val);
                if let Ok(s) = serde_json::to_string(&val) {
                    out_lines.push(s);
                    continue;
                }
            }
            out_lines.push(redact_text_lines(line));
        }
        if parsed_any {
            return out_lines.join("\n");
        }
    }
    // 3. Plain text / Markdown
    redact_text_lines(input)
}

fn is_sensitive_json_key(key: &str) -> bool {
    let normalized: String = key
        .trim()
        .chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "apppassword"
            | "pdsaccountpassword"
            | "postgrespassword"
            | "accessjwt"
            | "refreshjwt"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "authtoken"
            | "sessiontoken"
            | "clientsecret"
            | "apikey"
            | "embedapikey"
            | "openaiapikey"
            | "anthropicapikey"
            | "atlensapitoken"
            | "atlensapitokens"
            | "xapikey"
            | "xauthtoken"
            | "authorization"
            | "proxyauthorization"
            | "cookie"
            | "setcookie"
            | "privatekey"
            | "secretkey"
            | "awssecretaccesskey"
    )
}

fn redact_all_strings(val: &mut Value) {
    match val {
        Value::String(s) => {
            if !s.trim().is_empty() && !s.contains("[REDACTED") {
                *s = "[REDACTED CREDENTIAL]".to_string();
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_all_strings(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_all_strings(v);
            }
        }
        _ => {}
    }
}

fn redact_json_value(val: &mut Value) {
    match val {
        Value::String(s) => {
            *s = redact_text_lines(s);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_json_key(k) {
                    redact_all_strings(v);
                    continue;
                }
                redact_json_value(v);
            }
        }
        _ => {}
    }
}

fn is_base64url_segment(s: &str, min_len: usize) -> bool {
    s.len() >= min_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Detects standard 3-part signed JWTs (`eyJ<header>.eyJ<payload>.<sig>`), such as
/// ATProto `accessJwt` / `refreshJwt` and OAuth bearer tokens, in linear O(N) time.
fn contains_jwt(line: &str) -> bool {
    let mut rest = line;
    while let Some(pos) = rest.find("eyJ") {
        let candidate_start = &rest[pos..];
        let token_end = candidate_start
            .find(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            })
            .unwrap_or(candidate_start.len());
        let token = &candidate_start[..token_end];
        let mut parts = token.split('.');
        if let (Some(h), Some(p), Some(sig), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.starts_with("eyJ")
            && p.starts_with("eyJ")
            && is_base64url_segment(h, 8)
            && is_base64url_segment(p, 8)
            && is_base64url_segment(sig, 8)
        {
            return true;
        }
        // Advance past the current dot-delimited segment (or entire non-JWT run) to avoid O(N^2) rescanning
        let step = token
            .find('.')
            .map(|d| d + 1)
            .unwrap_or(token_end)
            .max(3);
        rest = &candidate_start[step..];
    }
    false
}

fn looks_like_secret_line(line: &str) -> bool {
    if line.contains("[REDACTED") {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let lower_patterns = [
        "authorization: bearer ",
        "authorization: basic ",
        "authorization: dpop ",
        "authorization: token ",
        "proxy-authorization:",
        "x-api-key:",
        "x-auth-token:",
        "atlens_",
        "sk-ant-",
        "sk-proj-",
        "sk-live-",
        "sk-test-",
        "sk-svcacct-",
        "rk_live_",
        "rk_test_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "age-secret-key-1",
        "aws_secret_access_key",
        "pds_account_password=",
        "postgres_password=",
        "atlens_api_token=",
        "openai_api_key=",
        "anthropic_api_key=",
        "embed_api_key=",
    ];
    if lower_patterns.iter().any(|p| lower.contains(p)) {
        return true;
    }
    if line.contains('=')
        && (lower.contains("set-cookie:")
            || lower.trim_start().starts_with("cookie:")
            || lower.contains("\"cookie:")
            || lower.contains("'cookie:"))
    {
        return true;
    }
    if contains_jwt(line) {
        return true;
    }
    // Case-sensitive cloud / package-registry key prefixes
    if contains_prefixed_token(
        line,
        "AKIA",
        16,
        |c| c.is_ascii_uppercase() || c.is_ascii_digit(),
    ) || contains_prefixed_token(line, "AIza", 20, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
    }) || contains_prefixed_token(line, "hf_", 24, |c| c.is_ascii_alphabetic())
        || contains_prefixed_token(line, "npm_", 24, |c| c.is_ascii_alphanumeric())
        || contains_prefixed_token(line, "pypi-", 32, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
        })
    {
        return true;
    }
    // Connection URLs with embedded passwords (e.g. postgres://user:pass@host, https://user:token@host)
    for scheme in [
        "postgres://",
        "postgresql://",
        "mysql://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
        "mongodb://",
        "mongodb+srv://",
        "http://",
        "https://",
    ] {
        let mut search = lower.as_str();
        while let Some(idx) = search.find(scheme) {
            let after = &search[idx + scheme.len()..];
            let authority = after
                .split(['/', '?', '#', ' ', '"', '\'', '\t', ')', ']', '>'])
                .next()
                .unwrap_or("");
            if let Some(at_pos) = authority.find('@')
                && authority[..at_pos].contains(':')
            {
                return true;
            }
            search = after;
        }
    }
    false
}

fn contains_prefixed_token<F>(line: &str, prefix: &str, min_tail: usize, pred: F) -> bool
where
    F: Fn(char) -> bool,
{
    let mut rest = line;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if after.chars().take(min_tail).filter(|&c| pred(c)).count() >= min_tail {
            return true;
        }
        rest = after;
    }
    false
}

fn redact_text_lines(input: &str) -> String {
    let mut out = Vec::new();
    let mut in_private_key = false;
    for line in input.lines() {
        if line.contains("BEGIN") && line.contains("PRIVATE KEY") {
            in_private_key = true;
            out.push("[REDACTED PRIVATE KEY BLOCK]".to_string());
            continue;
        }
        if in_private_key {
            if line.contains("END") && line.contains("PRIVATE KEY") {
                in_private_key = false;
            }
            continue;
        }
        if looks_like_secret_line(line) {
            out.push("[REDACTED CREDENTIAL LINE]".to_string());
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_while_preserving_atif_json() {
        let raw = serde_json::json!({
            "schema_version": "ATIF-v1.0",
            "steps": [
                { "source": "user", "message": "Check proxy policy" },
                { "source": "agent", "message": "Line 1\nAuthorization: Bearer secret123\nLine 3" }
            ]
        })
        .to_string();
        let redacted = basic_redact(&raw);
        assert!(!redacted.contains("secret123"));
        assert!(redacted.contains("[REDACTED CREDENTIAL LINE]"));
        let (fmt, count, users, agents, title) =
            analyze_transcript(&redacted, Path::new("test.atif.json"));
        assert_eq!(fmt, "atif-v1");
        assert_eq!(count, 2);
        assert_eq!(users, 1);
        assert_eq!(agents, 1);
        assert_eq!(title.as_deref(), Some("Check proxy policy"));
    }

    #[test]
    fn redacts_common_tokens_and_db_urls_without_false_positives() {
        let input = [
            "normal log line about postgresql://localhost/db without password",
            "DATABASE_URL=postgres://atlens:supersecret@127.0.0.1:5439/atlens",
            "token: atlens_0123456789abcdef0123456789abcdef",
            "aws: AKIAIOSFODNN7EXAMPLE",
            "gh: github_pat_11ABCDEF0123456789",
            "slack: xoxb-123456-789012-abcdef",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
            "-----END OPENSSH PRIVATE KEY-----",
            "after key block",
        ]
        .join("\n");
        let out = basic_redact(&input);
        assert!(out.contains("normal log line about postgresql://localhost/db without password"));
        assert!(out.contains("after key block"));
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("atlens_012345"));
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.contains("github_pat_11ABCDEF"));
        assert!(!out.contains("xoxb-123456"));
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(out.contains("[REDACTED PRIVATE KEY BLOCK]"));
    }

    #[test]
    fn redacts_structured_json_credential_keys_jwts_cookies_and_url_passwords() {
        let raw_json = serde_json::json!({
            "handle": "alice.example.com",
            "input_tokens": 1024,
            "max_tokens": 4096,
            "accessJwt": "plain-custom-session-token",
            "refreshJwt": "plain-refresh-token",
            "headers": {
                "authorization": "my-opaque-token",
                "cookie": "session_id=abc123xyz"
            },
            "password": "xxxx-xxxx-xxxx-xxxx"
        })
        .to_string();
        let redacted_json = basic_redact(&raw_json);
        assert!(redacted_json.contains("alice.example.com"));
        assert!(redacted_json.contains("1024"));
        assert!(!redacted_json.contains("plain-custom-session-token"));
        assert!(!redacted_json.contains("plain-refresh-token"));
        assert!(!redacted_json.contains("my-opaque-token"));
        assert!(!redacted_json.contains("abc123xyz"));
        assert!(!redacted_json.contains("xxxx-xxxx-xxxx-xxxx"));

        let text = [
            "safe repo url: https://julian.levhicks.com@tangled.org/atlens",
            "safe path url: https://example.com:8080/items@latest",
            "safe prose: note on cookie: see RFC 6265",
            "jwt: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkaWQ6cGxjOjEyMzQ1NiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            "Cookie: pds_session=secretcookie999",
            "Set-Cookie: sid=topsecret; HttpOnly",
            "git clone https://user:my_git_password@git.example.com/org/repo.git",
            "hf: hf_abcdefghijklmnopqrstuvwxyzABCD",
            "age: AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            "PDS_ACCOUNT_PASSWORD=abcd-efgh-ijkl-mnop",
        ]
        .join("\n");
        let redacted_text = basic_redact(&text);
        assert!(redacted_text.contains("https://julian.levhicks.com@tangled.org/atlens"));
        assert!(redacted_text.contains("https://example.com:8080/items@latest"));
        assert!(redacted_text.contains("safe prose: note on cookie: see RFC 6265"));
        assert!(!redacted_text.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));
        assert!(!redacted_text.contains("secretcookie999"));
        assert!(!redacted_text.contains("topsecret"));
        assert!(!redacted_text.contains("my_git_password"));
        assert!(!redacted_text.contains("hf_abcdefghijklmnopqrstuvwxyzABCD"));
        assert!(!redacted_text.contains("AGE-SECRET-KEY-1"));
        assert!(!redacted_text.contains("abcd-efgh-ijkl-mnop"));
    }

    #[test]
    fn redacts_json_arrays_camelcase_keys_multi_urls_and_handles_long_eyj_linearly() {
        let arr_json = serde_json::json!([
            {
                "role": "user",
                "clientSecret": "my-oauth-client-secret",
                "accessToken": "my-access-token",
                "headers": {
                    "set-cookie": ["sid=cookie_in_array_secret; HttpOnly"]
                }
            }
        ])
        .to_string();
        let out_arr = basic_redact(&arr_json);
        assert!(!out_arr.contains("my-oauth-client-secret"));
        assert!(!out_arr.contains("my-access-token"));
        assert!(!out_arr.contains("cookie_in_array_secret"));
        // Verify JSON array syntax remains valid
        assert!(serde_json::from_str::<Value>(&out_arr).unwrap().is_array());

        let multi_url = "Fetched https://example.com/ok then pushed https://user:second_url_secret@git.example.com/repo";
        assert!(!basic_redact(multi_url).contains("second_url_secret"));

        let dpop_and_basic = "Authorization: DPoP dpop_proof_token\nAuthorization: Basic dXNlcjpwYXNz";
        let out_auth = basic_redact(dpop_and_basic);
        assert!(!out_auth.contains("dpop_proof_token"));
        assert!(!out_auth.contains("dXNlcjpwYXNz"));

        // Linear-time regression check on pathological repeated `eyJ` strings without JWT dots
        let long_eyj = "eyJ".repeat(25_000);
        assert!(!contains_jwt(&long_eyj));
    }
}
