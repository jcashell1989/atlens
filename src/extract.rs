use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::io::Read;

/// Strips PostgreSQL-incompatible NUL (`\0`) characters without allocating when absent.
pub fn strip_nul(s: &str) -> Cow<'_, str> {
    if s.contains('\0') {
        Cow::Owned(s.replace('\0', ""))
    } else {
        Cow::Borrowed(s)
    }
}

/// Returns `true` if any JSON string value or object key contains a NUL (`\0`) character.
pub fn json_has_nul(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains('\0'),
        Value::Array(arr) => arr.iter().any(json_has_nul),
        Value::Object(map) => map
            .iter()
            .any(|(k, val)| k.contains('\0') || json_has_nul(val)),
        _ => false,
    }
}

/// Recursively strips NUL (`\0`) characters from JSON keys and string values so the
/// result is safe to persist into PostgreSQL `JSONB`. Borrows without cloning when clean.
pub fn sanitize_json_nuls(value: &Value) -> Cow<'_, Value> {
    if !json_has_nul(value) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(strip_json_nuls_owned(value))
}

fn strip_json_nuls_owned(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(s.replace('\0', "")),
        Value::Array(arr) => Value::Array(arr.iter().map(strip_json_nuls_owned).collect()),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                clean.insert(k.replace('\0', ""), strip_json_nuls_owned(v));
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

const MAX_RECORD_SEARCH_CHARS: usize = 180_000;
const MAX_BLOB_TEXT_CHARS: usize = 450_000;
/// Hard cap on decompressed blob bytes to guard against zstd/gzip decompression bombs.
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    pub cid: String,
    pub mime_type: Option<String>,
    pub size: Option<i64>,
}

/// Priority-ordered top-level keys extracted first so lead chunks and snippets
/// always start with human-readable titles, summaries, and context rather than
/// boilerplate metadata.
const PRIORITY_KEYS: &[&str] = &[
    "title",
    "name",
    "shortName",
    "subject",
    "summary",
    "description",
    "excerpt",
    "collectionName",
    "domain",
    "project",
    "tags",
    "ancestors",
    "path",
    "body",
    "text",
    "content",
];

fn is_boilerplate_key(key: &str) -> bool {
    matches!(
        key,
        "$type"
            | "$link"
            | "mimeType"
            | "cid"
            | "rev"
            | "createdAt"
            | "updatedAt"
            | "publishedAt"
            | "archivedAt"
            | "startedAt"
            | "endedAt"
            | "redactedWith"
            | "redactionVersion"
            | "outlineId"
            | "parentOutlineId"
            | "urlId"
            | "collectionRef"
            | "parentRef"
            | "projectRef"
            | "sourceBucket"
    )
}

fn is_boilerplate_value(key: Option<&str>, trimmed: &str) -> bool {
    if key.is_some_and(|k| {
        k.ends_with("Ref") && (trimmed.starts_with("at:") || trimmed.starts_with("at://"))
    }) {
        return true;
    }
    if (trimmed.starts_with("at:space/")
        || trimmed.starts_with("at://did:")
        || trimmed.starts_with("did:plc:"))
        && !trimmed.contains(char::is_whitespace)
    {
        return true;
    }
    false
}

/// Schema-agnostic string extraction from any ATProto record JSON.
/// Emits high-signal fields (`title`, `summary`, `tags`, `body`) first, skips
/// protocol & timestamp boilerplate, and produces clean searchable text for
/// Postgres FTS, trigram matching, and dense embeddings.
pub fn extract_search_text(value: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut total_chars = 0usize;
    if let Value::Object(map) = value {
        for &pk in PRIORITY_KEYS {
            if let Some(v) = map.get(pk) {
                collect_strings(v, Some(pk), &mut parts, &mut total_chars);
            }
        }
        for (k, v) in map {
            if PRIORITY_KEYS.contains(&k.as_str()) {
                continue;
            }
            collect_strings(v, Some(k.as_str()), &mut parts, &mut total_chars);
        }
    } else {
        collect_strings(value, None, &mut parts, &mut total_chars);
    }
    parts.join("\n")
}

fn collect_strings(
    value: &Value,
    key: Option<&str>,
    out: &mut Vec<String>,
    total_chars: &mut usize,
) {
    if *total_chars >= MAX_RECORD_SEARCH_CHARS {
        return;
    }
    match value {
        Value::String(s) => {
            if key.is_some_and(is_boilerplate_key) {
                return;
            }
            let clean = strip_nul(s);
            let trimmed = clean.trim();
            if trimmed.is_empty() || is_boilerplate_value(key, trimmed) {
                return;
            }
            let remaining = MAX_RECORD_SEARCH_CHARS.saturating_sub(*total_chars);
            let taken: String = trimmed.chars().take(remaining).collect();
            *total_chars += taken.chars().count() + 1;
            out.push(taken);
        }
        Value::Array(items) => {
            for item in items {
                collect_strings(item, key, out, total_chars);
            }
        }
        Value::Object(map) => {
            if map.get("$type").and_then(Value::as_str) == Some("blob") {
                return;
            }
            for (k, v) in map {
                collect_strings(v, Some(k.as_str()), out, total_chars);
            }
        }
        _ => {}
    }
}

/// Recursively finds all ATProto blob objects (`{"$type":"blob","ref":{"$link":"..."}}`).
pub fn extract_blob_refs(value: &Value) -> Vec<BlobRef> {
    let mut refs = Vec::new();
    collect_blobs(value, &mut refs);
    refs
}

fn collect_blobs(value: &Value, out: &mut Vec<BlobRef>) {
    match value {
        Value::Object(map) => {
            if map.get("$type").and_then(Value::as_str) == Some("blob")
                && let Some(cid) = map
                    .get("ref")
                    .and_then(|r| r.get("$link"))
                    .and_then(Value::as_str)
            {
                out.push(BlobRef {
                    cid: cid.to_string(),
                    mime_type: map
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    size: map.get("size").and_then(Value::as_i64),
                });
                return;
            }
            for v in map.values() {
                collect_blobs(v, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_blobs(item, out);
            }
        }
        _ => {}
    }
}

/// Best-effort timestamp extraction across arbitrary ATProto Lexicons.
pub fn extract_created_at(value: &Value) -> Option<DateTime<Utc>> {
    let obj = value.as_object()?;
    for field in [
        "startedAt",
        "createdAt",
        "publishedAt",
        "timestamp",
        "updatedAt",
        "date",
    ] {
        if let Some(s) = obj.get(field).and_then(Value::as_str)
            && let Ok(dt) = DateTime::parse_from_rfc3339(s)
        {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

/// Decompresses (zstd/gzip) up to `max_bytes` to guard against decompression bombs.
fn decompress_with_limit(bytes: &[u8], mime: &str, max_bytes: u64) -> Option<Vec<u8>> {
    if mime.contains("zstd") || bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        let decoder = zstd::stream::read::Decoder::new(bytes).ok()?;
        let mut out = Vec::new();
        decoder.take(max_bytes + 1).read_to_end(&mut out).ok()?;
        if out.len() as u64 > max_bytes {
            tracing::warn!(
                max_bytes,
                "Skipping zstd blob exceeding decompressed size limit"
            );
            return None;
        }
        Some(out)
    } else if mime.contains("gzip") || bytes.starts_with(&[0x1F, 0x8B]) {
        let decoder = GzDecoder::new(bytes);
        let mut out = Vec::new();
        decoder.take(max_bytes + 1).read_to_end(&mut out).ok()?;
        if out.len() as u64 > max_bytes {
            tracing::warn!(
                max_bytes,
                "Skipping gzip blob exceeding decompressed size limit"
            );
            return None;
        }
        Some(out)
    } else if bytes.len() as u64 > max_bytes {
        tracing::warn!(
            max_bytes,
            size = bytes.len(),
            "Skipping raw blob exceeding text size limit"
        );
        None
    } else {
        Some(bytes.to_vec())
    }
}

/// Decompresses (zstd/gzip) and extracts readable text from text, Markdown, JSON,
/// JSONL, or ATIF transcript blobs. Returns `None` for binary/non-text blobs.
pub fn extract_blob_text(bytes: &[u8], mime_type: Option<&str>) -> Option<String> {
    let mime = mime_type
        .unwrap_or("application/octet-stream")
        .to_lowercase();

    // Skip obvious binary media blobs
    if mime.starts_with("image/")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || mime == "application/pdf"
    {
        return None;
    }

    // 1. Decompress if zstd or gzip (check magic bytes too), capped against zip bombs
    let raw = decompress_with_limit(bytes, &mime, MAX_DECOMPRESSED_BYTES)?;

    let raw_text = String::from_utf8(raw).ok()?;
    let text = if raw_text.contains('\0') {
        raw_text.replace('\0', "")
    } else {
        raw_text
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 2. If single JSON document or message array (e.g., ATIF session snapshot), extract readable text cleanly
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        let extracted = extract_transcript_or_json_text(&val);
        let clean = strip_nul(&extracted);
        if !clean.trim().is_empty() {
            return Some(truncate_chars(clean.into_owned(), MAX_BLOB_TEXT_CHARS));
        }
    }

    // 3. If JSONL / NDJSON (e.g., agent session transcript lines), parse line-by-line
    if trimmed.lines().take(3).all(|l| {
        let t = l.trim();
        t.is_empty() || t.starts_with('{')
    }) {
        let mut lines_out = Vec::new();
        let mut chars = 0usize;
        for line in trimmed.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(t) {
                let s = extract_transcript_or_json_text(&val);
                let clean = strip_nul(&s);
                if !clean.trim().is_empty() {
                    let line_str = clean.into_owned();
                    chars += line_str.chars().count() + 1;
                    lines_out.push(line_str);
                    if chars >= MAX_BLOB_TEXT_CHARS {
                        break;
                    }
                }
            }
        }
        if !lines_out.is_empty() {
            return Some(truncate_chars(lines_out.join("\n"), MAX_BLOB_TEXT_CHARS));
        }
    }

    // 4. Plain text / Markdown
    Some(truncate_chars(text, MAX_BLOB_TEXT_CHARS))
}

/// Recursively extracts readable text from a message payload value: plain strings,
/// JSON-encoded strings, content-block arrays (`[{"type":"text","text":"..."},
/// {"type":"tool_use","name":"bash","input":{...}}, ...]`), or nested message objects.
pub fn extract_message_text(value: &Value) -> String {
    match value {
        Value::String(s) => {
            let clean = strip_nul(s);
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            if trimmed.starts_with('{')
                && let Ok(inner) = serde_json::from_str::<Value>(trimmed)
            {
                let nested = extract_message_text(&inner);
                if !nested.trim().is_empty() {
                    return nested;
                }
            }
            trimmed.to_string()
        }
        Value::Array(items) => {
            let mut parts = Vec::new();
            for item in items {
                let piece = extract_content_block_text(item);
                let piece = piece.trim();
                if !piece.is_empty() {
                    parts.push(piece.to_string());
                }
            }
            parts.join("\n")
        }
        Value::Object(map) => {
            for field in ["content", "message", "text", "parts"] {
                if let Some(v) = map.get(field) {
                    let extracted = extract_message_text(v);
                    if !extracted.trim().is_empty() {
                        return extracted;
                    }
                }
            }
            extract_search_text(value)
        }
        _ => String::new(),
    }
}

fn extract_content_block_text(block: &Value) -> String {
    match block {
        Value::String(_) | Value::Array(_) => extract_message_text(block),
        Value::Object(map) => {
            let block_type = map.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(block_type, "tool_use" | "tool_call" | "function_call") {
                let mut parts = Vec::new();
                if let Some(name) = map.get("name").and_then(Value::as_str) {
                    let clean_name = strip_nul(name);
                    if !clean_name.trim().is_empty() {
                        parts.push(format!("[tool:{}]", clean_name.trim()));
                    }
                }
                for field in ["input", "arguments", "args"] {
                    if let Some(arg_val) = map.get(field) {
                        let arg_text = match arg_val {
                            Value::String(_) | Value::Array(_) => extract_message_text(arg_val),
                            Value::Object(_) => extract_search_text(arg_val),
                            _ => String::new(),
                        };
                        if !arg_text.trim().is_empty() {
                            parts.push(arg_text.trim().to_string());
                        }
                    }
                }
                if !parts.is_empty() {
                    return parts.join(" ");
                }
            }

            let mut parts = Vec::new();
            for field in ["text", "content", "thinking", "message", "output", "result"] {
                if let Some(v) = map.get(field) {
                    let piece = extract_message_text(v);
                    if !piece.trim().is_empty() {
                        parts.push(piece.trim().to_string());
                    }
                }
            }
            if !parts.is_empty() {
                return parts.join("\n");
            }
            extract_search_text(block)
        }
        _ => String::new(),
    }
}

/// Extracts `(role, text)` from a message object or nested envelope such as
/// Claude Code (`{"type":"user","message":{"role":"user","content":[...]}}`),
/// Codex (`{"type":"response_item","payload":{"role":"assistant","content":[...]}}`),
/// or standard OpenAI/Anthropic/ATIF message objects.
pub fn extract_role_and_text(val: &Value) -> Option<(String, String)> {
    let obj = val.as_object()?;
    let nested = obj
        .get("message")
        .filter(|v| v.is_object())
        .or_else(|| obj.get("payload").filter(|v| v.is_object()));

    let raw_role = nested
        .and_then(|n| {
            n.get("role")
                .or_else(|| n.get("source"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            obj.get("role")
                .or_else(|| obj.get("source"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            obj.get("type").and_then(Value::as_str).filter(|t| {
                matches!(
                    *t,
                    "user" | "human" | "assistant" | "agent" | "system" | "tool"
                )
            })
        })?;
    let role = strip_nul(raw_role).trim().to_string();
    if role.is_empty() {
        return None;
    }

    for container in nested.into_iter().chain(std::iter::once(val)) {
        for field in ["content", "message", "text", "parts"] {
            if let Some(candidate) = container.get(field)
                && !candidate.is_null()
            {
                let text = extract_message_text(candidate);
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Some((role, trimmed.to_string()));
                }
            }
        }
    }
    None
}

fn extract_transcript_or_json_text(val: &Value) -> String {
    // Handle top-level JSON array of messages
    if let Some(items) = val.as_array() {
        let mut out = Vec::new();
        for item in items {
            let line = extract_transcript_or_json_text(item);
            if !line.trim().is_empty() {
                out.push(line);
            }
        }
        if !out.is_empty() {
            return out.join("\n\n");
        }
    }

    // Handle ATIF (`steps: [{ source/role, message/content/text }]`), including
    // steps whose `message`/`content` is a JSON-encoded string, content-block array,
    // or nested object.
    if let Some(steps) = val.get("steps").and_then(Value::as_array) {
        let mut out = Vec::new();
        for step in steps {
            let raw_role = step
                .get("source")
                .or_else(|| step.get("role"))
                .or_else(|| {
                    step.get("message")
                        .and_then(|m| m.get("role").or_else(|| m.get("source")))
                })
                .and_then(Value::as_str)
                .unwrap_or("step");
            let role = strip_nul(raw_role);

            for field in ["message", "content", "text", "parts"] {
                let Some(msg_val) = step.get(field) else {
                    continue;
                };
                if msg_val.is_null() {
                    continue;
                }

                // If step message is a JSON-encoded string object, preserve inner role if present
                if let Some(raw_str) = msg_val.as_str() {
                    let clean = strip_nul(raw_str);
                    let trimmed = clean.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.starts_with('{')
                        && let Ok(inner) = serde_json::from_str::<Value>(trimmed)
                    {
                        if let Some((inner_role, inner_text)) = extract_role_and_text(&inner) {
                            out.push(format!("[{inner_role}] {inner_text}"));
                            break;
                        }
                        let raw_inner_role = inner
                            .get("role")
                            .or_else(|| inner.get("source"))
                            .or_else(|| inner.get("type"))
                            .and_then(Value::as_str)
                            .unwrap_or(role.as_ref());
                        let inner_role = strip_nul(raw_inner_role);
                        let inner_text = extract_search_text(&inner);
                        if !inner_text.trim().is_empty() {
                            out.push(format!("[{inner_role}] {}", inner_text.trim()));
                            break;
                        }
                        continue;
                    }
                    out.push(format!("[{role}] {trimmed}"));
                    break;
                }

                let extracted = extract_message_text(msg_val);
                if !extracted.trim().is_empty() {
                    out.push(format!("[{role}] {}", extracted.trim()));
                    break;
                }
            }
        }
        if !out.is_empty() {
            return out.join("\n\n");
        }
    }

    if let Some((role, content)) = extract_role_and_text(val) {
        return format!("[{role}] {content}");
    }

    extract_search_text(val)
}

fn truncate_chars(s: String, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s
    } else {
        s.chars().take(max_chars).collect()
    }
}

/// Splits text into overlapping passages (`~target_chars` with `overlap_chars`) on
/// paragraph/line/whitespace boundaries so FTS `ts_headline` runs in milliseconds
/// and every passage fits cleanly into embedding model context windows.
pub fn chunk_text(text: &str, target_chars: usize, overlap_chars: usize) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= target_chars {
        return vec![trimmed.to_string()];
    }

    let mut chunks = Vec::new();
    let mut start = 0usize;
    let max_chunks = 400usize; // cap extreme single blobs (~600 KB of text)

    while start < chars.len() && chunks.len() < max_chunks {
        let hard_end = (start + target_chars).min(chars.len());
        let mut end = hard_end;
        if hard_end < chars.len() {
            // Prefer splitting on newline or whitespace within the final 25% of the window
            let search_floor = start + (target_chars * 3) / 4;
            if let Some(pos) = (search_floor..hard_end).rev().find(|&i| chars[i] == '\n') {
                end = pos;
            } else if let Some(pos) = (search_floor..hard_end)
                .rev()
                .find(|&i| chars[i].is_whitespace())
            {
                end = pos;
            }
        }
        let slice: String = chars[start..end].iter().collect();
        let piece = slice.trim();
        if !piece.is_empty() {
            chunks.push(piece.to_string());
        }
        if end >= chars.len() {
            break;
        }
        let step = end
            .saturating_sub(start)
            .saturating_sub(overlap_chars)
            .max(1);
        start += step;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use serde_json::json;
    use std::io::Write;

    #[test]
    fn extracts_text_and_blobs_schema_agnostically() {
        let rec = json!({
            "$type": "org.example.agent.session",
            "title": "Debug reverse proxy timeout",
            "harness": "codex",
            "tags": ["networking", "proxy"],
            "startedAt": "2026-12-01T15:30:00Z",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": "bafkreitestcid123" },
                "mimeType": "application/zstd",
                "size": 4096
            }
        });
        let text = extract_search_text(&rec);
        assert!(text.contains("Debug reverse proxy timeout"));
        assert!(text.starts_with("Debug reverse proxy timeout"));
        assert!(text.contains("codex"));
        assert!(!text.contains("bafkreitestcid123"));
        assert!(!text.contains("2026-12-01T15:30:00Z"));
    }

    #[test]
    fn strips_boilerplate_uris_and_orders_title_first() {
        let rec = json!({
            "$type": "org.example.wiki.page",
            "createdAt": "2026-06-26T17:56:47Z",
            "redactedWith": "example-redactor-1.0.0",
            "collectionRef": "at:space/did:plc:example00000000000000001/org.example.vault/personal/did:plc:example00000000000000001/org.example.wiki.collection/notes",
            "title": "PostgreSQL Indexing Notes",
            "body": "Comparing GIN jsonb_path_ops and pg_trgm indexes."
        });
        let text = extract_search_text(&rec);
        assert!(text.starts_with("PostgreSQL Indexing Notes"));
        assert!(text.contains("Comparing GIN jsonb_path_ops"));
        assert!(!text.contains("example-redactor"));
        assert!(!text.contains("at:space/did:plc:"));
        assert!(!text.contains("2026-06-26T17:56:47Z"));
    }

    #[test]
    fn extracts_blob_refs_and_created_at() {
        let rec = json!({
            "$type": "org.example.agent.session",
            "title": "Debug reverse proxy timeout",
            "startedAt": "2026-12-01T15:30:00Z",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": "bafkreitestcid123" },
                "mimeType": "application/zstd",
                "size": 4096
            }
        });
        let blobs = extract_blob_refs(&rec);
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].cid, "bafkreitestcid123");
        assert_eq!(blobs[0].mime_type.as_deref(), Some("application/zstd"));

        let dt = extract_created_at(&rec).unwrap();
        assert_eq!(dt.to_rfc3339(), "2026-12-01T15:30:00+00:00");
    }

    #[test]
    fn extracts_zstd_atif_blob() {
        let atif = json!({
            "schema_version": "ATIF-v1.0",
            "steps": [
                { "source": "user", "message": "Why is the proxy dropping port 8080?" },
                { "source": "agent", "message": "Check NetworkPolicy egress rules on the app namespace." }
            ]
        });
        let compressed = zstd::encode_all(atif.to_string().as_bytes(), 3).unwrap();
        let text = extract_blob_text(&compressed, Some("application/zstd")).unwrap();
        assert!(text.contains("[user] Why is the proxy dropping port 8080?"));
        assert!(text.contains("NetworkPolicy egress rules"));
    }

    #[test]
    fn rejects_decompression_bombs_above_limit() {
        let payload = vec![b'A'; 4096];
        let zstd_compressed = zstd::encode_all(payload.as_slice(), 3).unwrap();
        assert!(decompress_with_limit(&zstd_compressed, "application/zstd", 1024).is_none());
        assert_eq!(
            decompress_with_limit(&zstd_compressed, "application/zstd", 4096)
                .unwrap()
                .len(),
            4096
        );

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&payload).unwrap();
        let gz_compressed = gz.finish().unwrap();
        assert!(decompress_with_limit(&gz_compressed, "application/gzip", 1024).is_none());
        assert_eq!(
            decompress_with_limit(&gz_compressed, "application/gzip", 4096)
                .unwrap()
                .len(),
            4096
        );
    }

    #[test]
    fn strips_nul_bytes_from_record_text_and_json() {
        let rec = json!({
            "title": "Binary\u{0000}Probe",
            "bad\u{0000}key": ["alpha\u{0000}beta", { "nested": "ok\u{0000}!" }],
            "empty_after_strip": "\u{0000}\u{0000}"
        });
        let text = extract_search_text(&rec);
        assert!(!text.contains('\0'));
        assert!(text.contains("BinaryProbe"));
        assert!(text.contains("alphabeta"));
        assert!(text.contains("ok!"));

        let clean = sanitize_json_nuls(&rec);
        assert!(!json_has_nul(&clean));
        assert_eq!(clean["title"], "BinaryProbe");
        assert_eq!(clean["badkey"][0], "alphabeta");
        assert_eq!(clean["badkey"][1]["nested"], "ok!");

        // Clean JSON borrows without cloning
        let already_clean = json!({ "title": "Clean" });
        assert!(matches!(
            sanitize_json_nuls(&already_clean),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn strips_nul_bytes_from_zstd_atif_jsonl_and_plain_blobs() {
        // 1. zstd-compressed ATIF JSON containing JSON `\u0000` escapes
        let atif_raw = r#"{"schema_version":"ATIF-v1.0","steps":[{"source":"user\u0000","message":"find -print0 output: foo\u0000bar"},{"source":"agent","message":"\u0000\u0000"},{"source":"agent","message":"cleaned\u0000response"}]}"#;
        let atif_zstd = zstd::encode_all(atif_raw.as_bytes(), 3).unwrap();
        let atif_text = extract_blob_text(&atif_zstd, Some("application/zstd")).unwrap();
        assert!(!atif_text.contains('\0'));
        assert!(atif_text.contains("[user] find -print0 output: foobar"));
        assert!(atif_text.contains("[agent] cleanedresponse"));
        assert!(!atif_text.contains("[agent] \n"));

        // 2. zstd-compressed JSONL containing JSON `\u0000` escapes
        let jsonl_raw = "{\"role\":\"user\",\"content\":\"hello\\u0000world\"}\n{\"role\":\"assistant\",\"content\":\"done\\u0000\"}\n";
        let jsonl_zstd = zstd::encode_all(jsonl_raw.as_bytes(), 3).unwrap();
        let jsonl_text = extract_blob_text(&jsonl_zstd, Some("application/zstd")).unwrap();
        assert!(!jsonl_text.contains('\0'));
        assert!(jsonl_text.contains("[user] helloworld"));
        assert!(jsonl_text.contains("[assistant] done"));

        // 3. Plain text with raw NUL bytes and NUL-only payload
        let plain = extract_blob_text(b"line1\0line2\n", Some("text/plain")).unwrap();
        assert_eq!(plain, "line1line2\n");
        assert!(extract_blob_text(b"\0\0\0", Some("text/plain")).is_none());
    }

    #[test]
    fn extracts_structured_content_blocks_and_nested_jsonl_envelopes() {
        // 1. ATIF with content-block arrays and tool_use blocks
        let atif = json!({
            "schema_version": "ATIF-v1.0",
            "steps": [
                {
                    "source": "user",
                    "content": [
                        { "type": "text", "text": "Inspect the failing migration" }
                    ]
                },
                {
                    "source": "agent",
                    "message": [
                        { "type": "text", "text": "Checking migrations directory." },
                        { "type": "tool_use", "name": "bash", "input": { "command": "ls migrations" } }
                    ]
                }
            ]
        });
        let atif_text =
            extract_blob_text(atif.to_string().as_bytes(), Some("application/json")).unwrap();
        assert!(atif_text.contains("[user] Inspect the failing migration"));
        assert!(atif_text.contains("[agent] Checking migrations directory."));
        assert!(atif_text.contains("[tool:bash] ls migrations"));

        // 2. Claude Code / Codex nested JSONL envelopes with content-block arrays
        let jsonl = [
            json!({
                "type": "user",
                "timestamp": "2026-12-01T10:00:00Z",
                "message": {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Fix the HNSW index query" }
                    ]
                }
            })
            .to_string(),
            json!({
                "type": "assistant",
                "timestamp": "2026-12-01T10:02:30Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": "Enabling iterative scan." },
                        { "type": "tool_use", "name": "edit_file", "input": { "path": "src/store.rs" } }
                    ]
                }
            })
            .to_string(),
        ]
        .join("\n");
        let jsonl_text = extract_blob_text(jsonl.as_bytes(), Some("application/x-ndjson")).unwrap();
        assert!(jsonl_text.contains("[user] Fix the HNSW index query"));
        assert!(jsonl_text.contains("[assistant] Enabling iterative scan."));
        assert!(jsonl_text.contains("[tool:edit_file] src/store.rs"));

        // 3. Null/empty primary fields fall back to subsequent fields and extract tool_result blocks
        let null_fallback = json!({
            "steps": [
                {
                    "source": "agent",
                    "message": null,
                    "content": [
                        { "type": "tool_result", "content": "plain tool output" },
                        { "type": "tool_result", "content": [{ "type": "text", "text": "nested tool output" }] }
                    ]
                },
                {
                    "source": "user",
                    "message": "",
                    "text": "Recovered from text field"
                }
            ]
        });
        let fallback_text = extract_blob_text(
            null_fallback.to_string().as_bytes(),
            Some("application/json"),
        )
        .unwrap();
        assert!(fallback_text.contains("[agent] plain tool output"));
        assert!(fallback_text.contains("nested tool output"));
        assert!(fallback_text.contains("[user] Recovered from text field"));

        let null_content_msg = json!({
            "role": "assistant",
            "content": null,
            "text": "Fallback when content is null"
        });
        let (role, text) = extract_role_and_text(&null_content_msg).unwrap();
        assert_eq!(role, "assistant");
        assert_eq!(text, "Fallback when content is null");
    }

    #[test]
    fn counts_unicode_characters_rather_than_utf8_bytes() {
        // Each '日' is 3 UTF-8 bytes; 70,000 chars = 210,000 bytes (> MAX_RECORD_SEARCH_CHARS=180,000 bytes)
        // but well within 180,000 characters, so nothing should be truncated.
        let cjk = "日".repeat(70_000);
        let rec = json!({
            "title": cjk,
            "body": "tail-marker-preserved"
        });
        let text = extract_search_text(&rec);
        assert!(text.contains("tail-marker-preserved"));
        assert_eq!(text.chars().filter(|&c| c == '日').count(), 70_000);
    }
}
