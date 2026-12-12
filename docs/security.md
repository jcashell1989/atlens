# Security Model

## Authentication & Scopes

- HTTP bearer tokens are stored as salted **Argon2id** PHC hashes in `ATLENS_API_TOKENS` or a secret file via `--api-tokens-file` / `ATLENS_API_TOKENS_FILE` (semicolon- or newline-separated `name:scope:$argon2id$...` entries). When placing PHC entries in a Docker Compose `.env` file, wrap the value in single quotes (`'...'`) so Compose does not interpolate `$argon2id$...`.
- Supported scopes:
  - `read` — status, collections, query, aggregate, record retrieval, and non-SQL MCP tools
  - `sql` (or `read+sql`) — everything in `read`, plus `POST /sql` and the `sql_query` MCP tool
- Verified tokens are cached in memory for 300s (capped at 1,024 entries) under an ephemeral per-process **keyed-BLAKE3** digest. Bearer headers exceeding 512 bytes are rejected upfront, and Argon2id cache misses run on Tokio's blocking thread pool behind a bounded concurrency semaphore (failing fast with `429 Too Many Requests` under invalid-token floods so memory and CPU stay bounded).
- HTTP responses verify bearer authentication before reading or deserializing request bodies, emit `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, cap JSON request bodies at 256 KiB (and MCP JSON-RPC batches at 64 items), and sanitize unexpected `500` internal/database errors so connection strings or upstream credentials are never echoed to clients.

## Safe Bind & CORS Defaults

- **Loopback guard:** `atlens serve` refuses to bind non-loopback addresses (e.g., `0.0.0.0:3100`) without configured tokens unless `--allow-unauthenticated` (`ATLENS_ALLOW_UNAUTHENTICATED=true`) is explicitly passed (for example, behind a trusted authenticating reverse proxy).
- **CORS disabled by default:** No wildcard CORS headers are emitted unless specific origins are opted in via `--cors-origin` (`ATLENS_CORS_ORIGINS`), preventing arbitrary browser tabs from querying a local loopback instance.

## Read-Only SQL Sandboxing

`atlens sql`, `POST /sql`, and the `sql_query` MCP tool:

1. Validate queries as a single `SELECT` or `WITH ... SELECT` statement with balanced parentheses and no unquoted semicolons, SQL comments (`--`, `/* */`), dollar-quoted strings, prefixed/C-escape or Unicode-escaped literals (`E'...'`, `U&'...'` / `U&"..."`), data-modifying CTE keywords, or dangerous PostgreSQL session/SPI/filesystem/admin functions and catalogs (`set_config`, `current_setting`, `*_to_xml*`, `ts_stat`, `crosstab*`, `pg_show_all_settings`, `pg_stat_get_*`, `pg_read_*`, `pg_ls_*`, `pg_stat_file`, `pg_sleep*`, `pg_advisory_*`, `pg_terminate_backend`, `lo_*`, `dblink*`, `pg_authid`, `pg_shadow`, `pg_settings`, `pg_stat_activity`, etc.).
2. Drop superuser/owner privileges inside the transaction via `SET LOCAL ROLE atlens_sql_sandbox` (or connect directly via an optional dedicated `ATLENS_READONLY_DATABASE_URL` pool), alongside `SET TRANSACTION READ ONLY`, `SET LOCAL standard_conforming_strings = on`, `SET LOCAL statement_timeout = '5000ms'`, `SET LOCAL lock_timeout = '2000ms'`, `SET LOCAL idle_in_transaction_session_timeout = '5000ms'`, `SET LOCAL search_path = pg_catalog, public`, and a `LIMIT` cap (default 100, max 500), followed by an unconditional `ROLLBACK`.
3. Can be disabled completely via `--disable-sql`.

## Bounded Blob Fetching & Decompression

- Blob downloads from the PDS stream in chunks and abort early if `Content-Length` or cumulative bytes exceed `--max-blob-bytes` (default 16 MiB).
- `zstd` and `gzip` decompression is hard-capped at 64 MiB to protect against decompression bombs before text extraction and truncation.

## Transcript Redaction (`push-session`)

`atlens push-session` performs lightweight defense-in-depth redaction (structured JSON credential keys such as `password`/`accessJwt`/`refreshJwt`/`authorization`/`apiKey`/`cookie`, signed 3-part JWTs `eyJ...`, PEM/OpenSSH private key blocks, `AGE-SECRET-KEY-1`, `Authorization: Bearer`, `Cookie`/`Set-Cookie`, `x-api-key`, `atlens_`, common cloud/VCS/AI/registry token prefixes, and HTTP/database URLs with embedded `user:pass@host` credentials) while preserving valid JSON/JSONL syntax.

For sensitive corpora, pair `push-session` with a dedicated source-side secret scanner (such as `detect-secrets` or `gitleaks`) before uploading.
