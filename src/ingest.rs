use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, TimeZone, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

use crate::extract::{extract_message_text, extract_role_and_text};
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
    let canonical_path = canonicalize_session_path(path);
    let file_mtime = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from);
    let raw_text =
        fs::read_to_string(path).with_context(|| format!("Failed to read {}", path.display()))?;

    // Parse and redact once, then analyze the already-parsed JSON/JSONL structure directly
    let prefer_compact_jsonl = matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("jsonl" | "ndjson")
    );
    let redacted_doc = redact_and_parse_with_hint(&raw_text, prefer_compact_jsonl);
    let analysis = analyze_redacted_transcript(&redacted_doc, path);
    let redacted = redacted_doc.into_text();

    let compressed =
        zstd::encode_all(redacted.as_bytes(), 3).context("Failed to zstd-compress transcript")?;
    let blob_obj = pds
        .upload_space_blob(&args.space_uri, compressed.clone(), "application/zstd")
        .await?;
    let blob_cid = blob_obj["ref"]["$link"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Deterministic rkey from machine + canonical source file path so re-pushing updates in place
    let (canonical_id, rkey) = session_identity(&args.machine, &canonical_path);

    let now = Utc::now();
    let started_at = analysis.started_at.or(file_mtime).unwrap_or(now);
    let ended_at = analysis.ended_at.filter(|&end| end >= started_at);
    let duration_seconds = ended_at.map(|end| (end - started_at).num_seconds().max(0));

    let title = args
        .title
        .clone()
        .or(analysis.inferred_title)
        .unwrap_or_else(|| {
            canonical_path
                .file_stem()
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
        "sourcePath": canonical_path.display().to_string(),
        "startedAt": started_at.to_rfc3339(),
        "messageCount": analysis.message_count,
        "userMessageCount": analysis.user_count,
        "assistantMessageCount": analysis.assistant_count,
        "redactionVersion": "atlens-basic-v1",
        "transcriptFormat": format!("{}+zstd", analysis.format),
        "transcriptBlob": blob_obj,
        "createdAt": started_at.to_rfc3339(),
    });

    if let Some(end) = ended_at {
        record["endedAt"] = json!(end.to_rfc3339());
    }
    if let Some(dur) = duration_seconds {
        record["durationSeconds"] = json!(dur);
    }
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
        message_count: analysis.message_count,
    })
}

fn canonicalize_session_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn session_identity(machine: &str, canonical_path: &Path) -> (String, String) {
    let canonical_id = format!("{machine}:{}", canonical_path.display());
    let mut hasher = Sha256::new();
    hasher.update(canonical_id.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let rkey = format!("sess-{}", &hash_hex[..20]);
    (canonical_id, rkey)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TranscriptAnalysis {
    format: &'static str,
    message_count: usize,
    user_count: usize,
    assistant_count: usize,
    inferred_title: Option<String>,
    started_at: Option<DateTime<Utc>>,
    ended_at: Option<DateTime<Utc>>,
}

enum RedactedTranscript {
    Json { serialized: String, value: Value },
    Jsonl { serialized: String, values: Vec<Value> },
    Plain { text: String },
}

impl RedactedTranscript {
    fn into_text(self) -> String {
        match self {
            Self::Json { serialized, .. } | Self::Jsonl { serialized, .. } => serialized,
            Self::Plain { text } => text,
        }
    }
}

fn parse_timestamp_value(v: &Value) -> Option<DateTime<Utc>> {
    // Bounded Unix epoch ranges (~2001-09-09 .. ~2286-11-20) so arbitrary large IDs
    // or nanosecond values cannot produce corrupt multi-millennium RFC3339 timestamps.
    const MIN_SECS: i64 = 1_000_000_000;
    const MAX_SECS: i64 = 10_000_000_000;
    const MIN_MILLIS: i64 = MIN_SECS * 1_000;
    const MAX_MILLIS: i64 = MAX_SECS * 1_000;
    const MIN_MICROS: i64 = MIN_SECS * 1_000_000;
    const MAX_MICROS: i64 = MAX_SECS * 1_000_000;

    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if (MIN_SECS..MAX_SECS).contains(&i) {
                    Utc.timestamp_opt(i, 0).single()
                } else if (MIN_MILLIS..MAX_MILLIS).contains(&i) {
                    Utc.timestamp_millis_opt(i).single()
                } else if (MIN_MICROS..MAX_MICROS).contains(&i) {
                    Utc.timestamp_micros(i).single()
                } else {
                    None
                }
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f >= MIN_SECS as f64
            {
                let secs = if f < MAX_SECS as f64 {
                    f
                } else if f >= MIN_MILLIS as f64 && f < MAX_MILLIS as f64 {
                    f / 1_000.0
                } else if f >= MIN_MICROS as f64 && f < MAX_MICROS as f64 {
                    f / 1_000_000.0
                } else {
                    return None;
                };
                let mut whole = secs.trunc() as i64;
                let mut nanos = (secs.fract().max(0.0) * 1e9).round() as u32;
                if nanos >= 1_000_000_000 {
                    whole = whole.checked_add(1)?;
                    nanos = 0;
                }
                Utc.timestamp_opt(whole, nanos).single()
            } else {
                None
            }
        }
        _ => None,
    }
}

fn record_timestamp_bounds(
    val: &Value,
    min_ts: &mut Option<DateTime<Utc>>,
    max_ts: &mut Option<DateTime<Utc>>,
) {
    let Some(obj) = val.as_object() else {
        return;
    };
    const TS_FIELDS: &[&str] = &[
        "startedAt",
        "started_at",
        "createdAt",
        "created_at",
        "timestamp",
        "time",
        "endedAt",
        "ended_at",
        "updatedAt",
        "updated_at",
        "date",
    ];
    for field in TS_FIELDS {
        if let Some(dt) = obj.get(*field).and_then(parse_timestamp_value) {
            *min_ts = Some(match *min_ts {
                Some(cur) => cur.min(dt),
                None => dt,
            });
            *max_ts = Some(match *max_ts {
                Some(cur) => cur.max(dt),
                None => dt,
            });
        }
    }
    for nested_key in ["message", "payload", "metadata"] {
        if let Some(nested) = obj.get(nested_key)
            && nested.is_object()
        {
            record_timestamp_bounds(nested, min_ts, max_ts);
        }
    }
}

fn first_title_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|s| s.chars().take(120).collect())
}

fn classify_role(role: &str) -> Option<bool> {
    match role.trim().to_ascii_lowercase().as_str() {
        "user" | "human" => Some(true),
        "agent" | "assistant" | "model" => Some(false),
        _ => None,
    }
}

fn analyze_message_entries(
    entries: &[Value],
    format: &'static str,
    root: Option<&Value>,
) -> TranscriptAnalysis {
    let mut users = 0usize;
    let mut agents = 0usize;
    let mut first_user: Option<String> = None;
    let mut min_ts: Option<DateTime<Utc>> = None;
    let mut max_ts: Option<DateTime<Utc>> = None;

    if let Some(r) = root {
        record_timestamp_bounds(r, &mut min_ts, &mut max_ts);
    }

    for entry in entries {
        record_timestamp_bounds(entry, &mut min_ts, &mut max_ts);

        let extracted = extract_role_and_text(entry);
        let role = extracted
            .as_ref()
            .map(|(r, _)| r.as_str())
            .or_else(|| {
                entry
                    .get("source")
                    .or_else(|| entry.get("role"))
                    .or_else(|| entry.get("message").and_then(|m| m.get("role")))
                    .or_else(|| entry.get("payload").and_then(|p| p.get("role")))
                    .and_then(Value::as_str)
            })
            .unwrap_or("");

        match classify_role(role) {
            Some(true) => {
                users += 1;
                if first_user.is_none() {
                    let msg_text = extracted
                        .as_ref()
                        .map(|(_, t)| t.clone())
                        .or_else(|| {
                            ["message", "content", "text", "parts"]
                                .into_iter()
                                .filter_map(|k| entry.get(k))
                                .filter(|v| !v.is_null())
                                .map(extract_message_text)
                                .find(|t| !t.trim().is_empty())
                        })
                        .unwrap_or_default();
                    first_user = first_title_line(&msg_text);
                }
            }
            Some(false) => agents += 1,
            None => {}
        }
    }

    TranscriptAnalysis {
        format,
        message_count: entries.len(),
        user_count: users,
        assistant_count: agents,
        inferred_title: first_user,
        started_at: min_ts,
        ended_at: max_ts,
    }
}

fn analyze_redacted_transcript(doc: &RedactedTranscript, path: &Path) -> TranscriptAnalysis {
    match doc {
        RedactedTranscript::Json { value, .. } => {
            if let Some(steps) = value.get("steps").and_then(Value::as_array) {
                return analyze_message_entries(steps, "atif-v1", Some(value));
            }
            if let Some(items) = value.as_array() {
                return analyze_message_entries(items, "json-v1", None);
            }
            if path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                return analyze_message_entries(std::slice::from_ref(value), "jsonl-v1", None);
            }
            analyze_message_entries(std::slice::from_ref(value), "json-v1", None)
        }
        RedactedTranscript::Jsonl { values, .. } => {
            analyze_message_entries(values, "jsonl-v1", None)
        }
        RedactedTranscript::Plain { text } => {
            let trimmed = text.trim();
            let first_line = trimmed
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|s| s.trim_start_matches('#').trim().chars().take(120).collect());
            TranscriptAnalysis {
                format: "markdown-v1",
                message_count: 1,
                user_count: 0,
                assistant_count: 0,
                inferred_title: first_line,
                started_at: None,
                ended_at: None,
            }
        }
    }
}

/// Lightweight defense-in-depth redaction for obvious secret blocks / bearer tokens.
/// Preserves valid JSON / JSONL syntax by redacting string values recursively before
/// falling back to line-based redaction for plain text and Markdown.
/// For production lab corpora, pair with your full source-side redactor (`detect-secrets`).
pub fn basic_redact(input: &str) -> String {
    redact_and_parse(input).into_text()
}

fn redact_and_parse(input: &str) -> RedactedTranscript {
    redact_and_parse_with_hint(input, false)
}

fn redact_and_parse_with_hint(input: &str, prefer_compact_jsonl: bool) -> RedactedTranscript {
    let trimmed = input.trim();
    // 1. Single JSON document or top-level JSON array (e.g. ATIF or message list)
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(mut val) = serde_json::from_str::<Value>(trimmed)
    {
        redact_json_value(&mut val);
        // Preserve compact single-line NDJSON when a `.jsonl`/`.ndjson` file has one record.
        if prefer_compact_jsonl && val.is_object() && val.get("steps").is_none() {
            if let Ok(serialized) = serde_json::to_string(&val) {
                return RedactedTranscript::Jsonl {
                    serialized,
                    values: vec![val],
                };
            }
        }
        if let Ok(serialized) = serde_json::to_string_pretty(&val) {
            return RedactedTranscript::Json {
                serialized,
                value: val,
            };
        }
    }
    // 2. JSONL / NDJSON
    if trimmed
        .lines()
        .take(3)
        .all(|l| l.trim().is_empty() || l.trim().starts_with('{'))
    {
        let mut parsed_values = Vec::new();
        let mut out_lines = Vec::new();
        for line in trimmed.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<Value>(t) {
                redact_json_value(&mut val);
                if let Ok(s) = serde_json::to_string(&val) {
                    parsed_values.push(val);
                    out_lines.push(s);
                    continue;
                }
            }
            out_lines.push(redact_text_lines(line));
        }
        if !parsed_values.is_empty() {
            return RedactedTranscript::Jsonl {
                serialized: out_lines.join("\n"),
                values: parsed_values,
            };
        }
    }
    // 3. Plain text / Markdown
    RedactedTranscript::Plain {
        text: redact_text_lines(input),
    }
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
        let redacted_doc = redact_and_parse(&raw);
        let analysis = analyze_redacted_transcript(&redacted_doc, Path::new("test.atif.json"));
        let redacted = redacted_doc.into_text();
        assert!(!redacted.contains("secret123"));
        assert!(redacted.contains("[REDACTED CREDENTIAL LINE]"));
        assert_eq!(analysis.format, "atif-v1");
        assert_eq!(analysis.message_count, 2);
        assert_eq!(analysis.user_count, 1);
        assert_eq!(analysis.assistant_count, 1);
        assert_eq!(analysis.inferred_title.as_deref(), Some("Check proxy policy"));
    }

    #[test]
    fn analyzes_nested_jsonl_content_blocks_and_extracts_timestamps() {
        let jsonl = [
            serde_json::json!({
                "type": "user",
                "timestamp": "2026-12-01T10:00:00Z",
                "message": {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Fix reverse proxy timeout\nMore details here" }
                    ]
                }
            })
            .to_string(),
            serde_json::json!({
                "type": "assistant",
                "timestamp": "2026-12-01T10:05:30Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": "Checking upstream config." },
                        { "type": "tool_use", "name": "read_file", "input": { "path": "nginx.conf" } }
                    ]
                }
            })
            .to_string(),
        ]
        .join("\n");

        let redacted_doc = redact_and_parse(&jsonl);
        let analysis = analyze_redacted_transcript(&redacted_doc, Path::new("session.jsonl"));
        assert_eq!(analysis.format, "jsonl-v1");
        assert_eq!(analysis.message_count, 2);
        assert_eq!(analysis.user_count, 1);
        assert_eq!(analysis.assistant_count, 1);
        assert_eq!(
            analysis.inferred_title.as_deref(),
            Some("Fix reverse proxy timeout")
        );
        let started = analysis.started_at.expect("started_at extracted");
        let ended = analysis.ended_at.expect("ended_at extracted");
        assert_eq!(started.to_rfc3339(), "2026-12-01T10:00:00+00:00");
        assert_eq!(ended.to_rfc3339(), "2026-12-01T10:05:30+00:00");
        assert_eq!((ended - started).num_seconds(), 330);
    }

    #[test]
    fn canonicalizes_relative_and_absolute_paths_to_same_rkey() {
        let tmp = std::env::temp_dir().join(format!(
            "atlens-issue-9-canon-{}.jsonl",
            std::process::id()
        ));
        fs::write(&tmp, "{\"role\":\"user\",\"content\":\"hi\"}\n").unwrap();
        let abs_canon = canonicalize_session_path(&tmp);
        let rel_with_dots = tmp
            .parent()
            .unwrap()
            .join(".")
            .join(tmp.file_name().unwrap());
        let rel_canon = canonicalize_session_path(&rel_with_dots);
        let (id1, rkey1) = session_identity("devbox", &abs_canon);
        let (id2, rkey2) = session_identity("devbox", &rel_canon);
        let _ = fs::remove_file(&tmp);

        assert_eq!(id1, id2);
        assert_eq!(rkey1, rkey2);
    }

    #[test]
    fn preserves_compact_single_line_jsonl_and_bounds_numeric_timestamps() {
        // Single-line `.jsonl` must stay compact single-line NDJSON
        let single_line = serde_json::json!({
            "role": "user",
            "timestamp": 1_733_047_200_000_i64,
            "content": "Single line session"
        })
        .to_string();
        let doc = redact_and_parse_with_hint(&single_line, true);
        let analysis = analyze_redacted_transcript(&doc, Path::new("one.jsonl"));
        let out = doc.into_text();
        assert_eq!(analysis.format, "jsonl-v1");
        assert_eq!(out.lines().count(), 1);
        assert!(serde_json::from_str::<Value>(&out).is_ok());

        // Unix seconds, millis, micros, and float rounding near 1.0 never emit `:60`
        let ts_sec = parse_timestamp_value(&serde_json::json!(1_733_047_200_i64)).unwrap();
        let ts_ms = parse_timestamp_value(&serde_json::json!(1_733_047_200_000_i64)).unwrap();
        let ts_us = parse_timestamp_value(&serde_json::json!(1_733_047_200_000_000_i64)).unwrap();
        assert_eq!(ts_sec, ts_ms);
        assert_eq!(ts_ms, ts_us);

        let ts_float_edge = parse_timestamp_value(&serde_json::json!(1_733_047_200.9999999999_f64))
            .unwrap();
        assert!(!ts_float_edge.to_rfc3339().contains(":60"));

        // Out-of-range numbers (small integers, nanoseconds) are rejected
        assert!(parse_timestamp_value(&serde_json::json!(42)).is_none());
        assert!(parse_timestamp_value(&serde_json::json!(1_733_047_200_000_000_000_i64)).is_none());

        // Out-of-order timestamps still yield true min/max bounds
        let out_of_order = [
            serde_json::json!({"role":"assistant","timestamp":"2026-12-01T10:10:00Z","content":"later"}).to_string(),
            serde_json::json!({"role":"user","timestamp":"2026-12-01T10:00:00Z","content":"earlier"}).to_string(),
        ]
        .join("\n");
        let ooo_doc = redact_and_parse_with_hint(&out_of_order, true);
        let ooo = analyze_redacted_transcript(&ooo_doc, Path::new("ooo.jsonl"));
        assert_eq!(
            ooo.started_at.unwrap().to_rfc3339(),
            "2026-12-01T10:00:00+00:00"
        );
        assert_eq!(
            ooo.ended_at.unwrap().to_rfc3339(),
            "2026-12-01T10:10:00+00:00"
        );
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
