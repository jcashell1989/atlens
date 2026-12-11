# Security Model

## Authentication & Scopes

- HTTP bearer tokens are stored as salted **Argon2id** PHC hashes in `ATLENS_API_TOKENS` (semicolon- or newline-separated `name:scope:$argon2id$...` entries).
- Supported scopes:
  - `read` — status, collections, query, aggregate, record retrieval, and non-SQL MCP tools
  - `sql` (or `read+sql`) — everything in `read`, plus `POST /sql` and the `sql_query` MCP tool
- Verified tokens are cached in memory for 300s under an ephemeral per-process **keyed-BLAKE3** digest; cache misses run Argon2id on Tokio's blocking thread pool so invalid-token traffic cannot stall async worker threads.

## Safe Bind & CORS Defaults

- **Loopback guard:** `atlens serve` refuses to bind non-loopback addresses (e.g., `0.0.0.0:3100`) without configured tokens unless `--allow-unauthenticated` (`ATLENS_ALLOW_UNAUTHENTICATED=true`) is explicitly passed (for example, behind a trusted authenticating reverse proxy).
- **CORS disabled by default:** No wildcard CORS headers are emitted unless specific origins are opted in via `--cors-origin` (`ATLENS_CORS_ORIGINS`), preventing arbitrary browser tabs from querying a local loopback instance.

## Read-Only SQL Sandboxing

`atlens sql`, `POST /sql`, and the `sql_query` MCP tool:

1. Validate queries as a single `SELECT` or `WITH ... SELECT` statement with balanced parentheses and no unquoted semicolons, SQL comments (`--`, `/* */`), or dollar-quoted strings.
2. Wrap execution in `SET TRANSACTION READ ONLY`, `SET LOCAL statement_timeout = '5000ms'`, `SET LOCAL lock_timeout = '2000ms'`, and a `LIMIT` cap (default 100, max 500), followed by an unconditional `ROLLBACK`.
3. Can be disabled completely via `--disable-sql`.

## Bounded Blob Fetching & Decompression

- Blob downloads from the PDS stream in chunks and abort early if `Content-Length` or cumulative bytes exceed `--max-blob-bytes` (default 16 MiB).
- `zstd` and `gzip` decompression is hard-capped at 64 MiB to protect against decompression bombs before text extraction and truncation.

## Transcript Redaction (`push-session`)

`atlens push-session` performs lightweight defense-in-depth redaction (PEM/OpenSSH private key blocks, `Authorization: Bearer`, `x-api-key`, `atlens_`, common cloud/VCS/AI API key prefixes, and database URLs with embedded passwords) while preserving valid JSON/JSONL syntax.

For sensitive corpora, pair `push-session` with a dedicated source-side secret scanner (such as `detect-secrets` or `gitleaks`) before uploading.
