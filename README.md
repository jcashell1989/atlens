# atlens

A **schema-agnostic PostgreSQL query engine, Space blob indexer, HTTP API, and MCP server** for ATProto Personal Data Servers (PDSs) and `personalspace` vaults — built in Rust as a single binary.

## Why `atlens`?

ATProto Spaces (`com.atproto.personalspace`) makes a PDS genuinely useful for private, multi-app, "protean" personal data (coding-agent sessions, bookmarks, links, notes, drafts).

However, a PDS deliberately only supports key-range `listRecords` / `listRepoOps`—not filtering, full-text search, aggregations, or cross-collection joins. For small browser apps, client-side IndexedDB sync works fine; for **large personal corpora** (gigabytes of compressed transcripts/blobs) and **stateless/headless consumers** (AI agents over MCP, CLIs, analytics dashboards), you want a warm, schema-agnostic index.

`atlens` syncs your PDS Spaces (via `com.atproto.space.listRepoOps`) and optional public repo into PostgreSQL:
- **Zero schema configuration:** Every record lands in `atproto_records` as `JSONB` indexed with `GIN (jsonb_path_ops)`, auto-extracted `tsvector` full-text search, `pg_trgm` exact substring/code-symbol search, and auto-detected timestamps.
- **Compressed Space blob indexing:** Automatically fetches referenced Space blobs (`com.atproto.space.getBlob`), streams/decompresses `zstd` / `gzip` text, Markdown, JSONL, or ATIF transcripts with strict download and decompression size caps, and full-text indexes their contents into `atproto_blobs` and `atproto_chunks`.
- **Protean schema discovery:** `collections --describe <nsid>` (and the `describe_collection` MCP tool) infers field names, types, and sample values on the fly.
- **Optional semantic + hybrid search:** Computes `pgvector` embeddings via any OpenAI-compatible `/v1/embeddings` endpoint (TEI, Ollama, OpenAI, etc.) and fuses lexical + vector results with Reciprocal Rank Fusion (RRF).
- **Headless-first interfaces:** CLI, stateless HTTP/JSON + Streamable HTTP MCP server (`serve`), and a built-in **MCP stdio server** (`mcp`) with safe `READ ONLY` SQL support for cross-collection joins.

## Prerequisites

- **Rust 1.85+** (edition 2024)
- **PostgreSQL 16+ with `pgvector` and `pg_trgm`** (migrations require `CREATE EXTENSION vector` and `CREATE EXTENSION pg_trgm`)
- An **ATProto PDS** account (with Spaces enabled for `personalspace` sync, or standard public repo sync)

Start a fresh local Postgres + `pgvector` instance with Docker:

```bash
docker run -d --name atlens-postgres \
  -e POSTGRES_USER=atlens \
  -e POSTGRES_PASSWORD=atlens_dev_password \
  -e POSTGRES_DB=atlens \
  -p 127.0.0.1:5439:5432 \
  pgvector/pgvector:pg17
```

Migrations run automatically on first connect.

## Quickstart

```bash
# 1. Build
cargo build --release --locked

# 2. Configure Postgres and your PDS account
export DATABASE_URL="postgres://atlens:atlens_dev_password@127.0.0.1:5439/atlens"
export PDS_URL="http://127.0.0.1:3000"
export PDS_ACCOUNT_HANDLE="you.pds.example.com"
export PDS_ACCOUNT_PASSWORD="..."

# 3. Sync all Spaces + public repo into Postgres (with zstd/gzip blob indexing)
./target/release/atlens sync

# 4. Discover collections and inferred schemas
./target/release/atlens collections
./target/release/atlens collections --describe org.example.agent.session

# 5. Optional: compute pgvector embeddings (any OpenAI-compatible /v1/embeddings endpoint)
export EMBED_URL="http://127.0.0.1:8088/v1"
export EMBED_MODEL="BAAI/bge-small-en-v1.5"
./target/release/atlens embed --batch-size 32

# 6. Query across JSONB metadata + chunked FTS + pgvector + hybrid RRF + exact symbols
./target/release/atlens query --collection org.example.agent.session --contains '{"harness":"codex"}' -q "reverse proxy timeout" --mode hybrid
./target/release/atlens query --mode hybrid -q "PROJ-123"
./target/release/atlens query --substring "NetworkPolicy"

# 7. Faceted aggregations over any JSON field
./target/release/atlens aggregate --collection org.example.agent.session --group-by project --sum-field messageCount

# 8. Cross-collection read-only SQL joins
./target/release/atlens sql "SELECT collection, count(*) FROM atproto_records WHERE deleted_at IS NULL GROUP BY 1"

# 9. Mint Argon2id-hashed scoped tokens & run HTTP API (or MCP stdio server)
./target/release/atlens mint-token --name reader --scope read
./target/release/atlens serve --bind 127.0.0.1:3100 --sync-interval-secs 30
./target/release/atlens mcp
```

### MCP Client Config (Claude Code / Codex / T3 Code)

```json
{
  "mcpServers": {
    "atlens": {
      "command": "/path/to/atlens",
      "args": ["mcp"],
      "env": {
        "DATABASE_URL": "postgres://atlens:atlens_dev_password@127.0.0.1:5439/atlens",
        "EMBED_URL": "http://127.0.0.1:8088/v1",
        "EMBED_MODEL": "BAAI/bge-small-en-v1.5"
      }
    }
  }
}
```

## Security Model

- **Authentication:** HTTP bearer tokens are stored as salted **Argon2id** PHC hashes (`ATLENS_API_TOKENS="name:scope:$argon2id$..."`, semicolon- or newline-separated, with `read` or `sql` scope) and verified via an ephemeral per-process **keyed-BLAKE3** RAM cache (300s TTL) with Argon2id offloaded to a blocking thread pool.
- **Safe bind defaults:** `atlens serve` refuses to bind non-loopback addresses (such as `0.0.0.0:3100`) without configured tokens unless `--allow-unauthenticated` (`ATLENS_ALLOW_UNAUTHENTICATED=true`) is explicitly set.
- **CORS:** Disabled by default so arbitrary browser tabs cannot reach a local loopback instance; opt in to specific origins with `--cors-origin` (`ATLENS_CORS_ORIGINS`).
- **Read-only SQL:** `atlens sql`, `POST /sql`, and the `sql_query` MCP tool validate queries as single `SELECT`/`WITH` statements and execute inside `SET TRANSACTION READ ONLY` with `statement_timeout = 5000ms`, `lock_timeout = 2000ms`, and an automatic `ROLLBACK`. Use `--disable-sql` to turn off SQL endpoints entirely.
- **Bounded blob fetching & decompression:** Blob downloads stream with a `--max-blob-bytes` cap (default 16 MiB) and `zstd`/`gzip` decompression is capped (64 MiB) to guard against decompression bombs.

## MCP Tools Exposed (`atlens mcp` & `POST /mcp`)

- `vault_status` — record/blob/chunk counts, collections, sync cursors
- `list_collections` — all indexed collections across `public` and Spaces
- `describe_collection` — inferred fields, types, and sample values for any collection
- `query_records` — JSONB `@>` containment + FTS / vector / hybrid RRF (records & Space blobs) + `pg_trgm` substring + date ranges
- `aggregate_records` — group-by & count/sum/avg over any dot-separated JSON path
- `get_record` — full record JSON + decompressed blob text
- `sql_query` — read-only Postgres SQL (`SET TRANSACTION READ ONLY`, 5s timeout)

## Pushing Coding-Agent Sessions

`atlens push-session` applies baseline secret redaction (private key blocks, bearer/API keys, database URLs with credentials), compresses an ATIF/JSONL/Markdown transcript with `zstd`, uploads it as a blob, and writes a session record into your `personalspace`:

```bash
atlens push-session \
  --space "$PDS_PERSONAL_SPACE" \
  --collection org.example.agent.session \
  --file ./session.atif.json \
  --harness codex \
  --machine dev \
  --project my-app \
  --tags networking,postgres
```

> **Note:** `push-session` provides lightweight defense-in-depth redaction; for sensitive corpora, pair it with a dedicated source-side secret scanner before uploading.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
