use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde_json::Value;
use std::io::Read;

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
    if key.is_some_and(|k| k.ends_with("Ref") && (trimmed.starts_with("at:") || trimmed.starts_with("at://"))) {
        return true;
    }
    if (trimmed.starts_with("at:space/") || trimmed.starts_with("at://did:") || trimmed.starts_with("did:plc:"))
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
            let trimmed = s.trim();
            if trimmed.is_empty() || is_boilerplate_value(key, trimmed) {
                return;
            }
            let remaining = MAX_RECORD_SEARCH_CHARS.saturating_sub(*total_chars);
            let taken: String = trimmed.chars().take(remaining).collect();
            *total_chars += taken.len() + 1;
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
    let mime = mime_type.unwrap_or("application/octet-stream").to_lowercase();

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

    let text = String::from_utf8(raw).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 2. If single JSON document (e.g., ATIF session snapshot), extract readable text cleanly
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        let extracted = extract_transcript_or_json_text(&val);
        if !extracted.is_empty() {
            return Some(truncate_chars(extracted, MAX_BLOB_TEXT_CHARS));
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
                if !s.is_empty() {
                    chars += s.len() + 1;
                    lines_out.push(s);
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

fn extract_transcript_or_json_text(val: &Value) -> String {
    // Handle ATIF (`steps: [{ source/role, message/content/text }]`), including
    // snapshots where each step's `message` holds JSON-encoded records.
    if let Some(steps) = val.get("steps").and_then(Value::as_array) {
        let mut out = Vec::new();
        for step in steps {
            let role = step
                .get("source")
                .or_else(|| step.get("role"))
                .and_then(Value::as_str)
                .unwrap_or("step");
            let msg = step
                .get("message")
                .or_else(|| step.get("content"))
                .or_else(|| step.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if msg.is_empty() {
                continue;
            }
            // If step message is itself a JSON object, unwrap readable text cleanly
            if msg.starts_with('{')
                && let Ok(inner) = serde_json::from_str::<Value>(msg)
            {
                let inner_role = inner
                    .get("role")
                    .or_else(|| inner.get("source"))
                    .or_else(|| inner.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or(role);
                let inner_text = extract_search_text(&inner);
                if !inner_text.trim().is_empty() {
                    out.push(format!("[{inner_role}] {}", inner_text.trim()));
                }
            } else {
                out.push(format!("[{role}] {msg}"));
            }
        }
        if !out.is_empty() {
            return out.join("\n\n");
        }
    }
    if let Some(role) = val.get("role").or_else(|| val.get("source")).and_then(Value::as_str)
        && let Some(content) = val
            .get("content")
            .or_else(|| val.get("message"))
            .or_else(|| val.get("text"))
            .and_then(Value::as_str)
    {
        return format!("[{role}] {}", content.trim());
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
            if let Some(pos) = (search_floor..hard_end)
                .rev()
                .find(|&i| chars[i] == '\n')
            {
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
        let step = end.saturating_sub(start).saturating_sub(overlap_chars).max(1);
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
}
