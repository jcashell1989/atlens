# Quickstart & CLI Guide

## Option A: Docker Compose (Fastest)

```bash
cp .env.example .env
# Edit .env with your PDS_URL, PDS_ACCOUNT_HANDLE, PDS_ACCOUNT_PASSWORD (use an App Password on public PDSs)

# Mint an Argon2id API token entry and paste it into ATLENS_API_TOKENS in .env (wrapped in single quotes: '...')
docker compose run --no-deps --rm atlens mint-token --name reader --scope read

# Start Postgres (pgvector) + atlens HTTP/MCP server with background sync
docker compose up -d
```

## Option B: Build from Source

### Prerequisites

- **Rust 1.85+** (edition 2024) — or **Nix** (`nix develop` / `nix build`)
- **PostgreSQL 16+ with `pgvector` and `pg_trgm`** (migrations require `CREATE EXTENSION vector` and `CREATE EXTENSION pg_trgm`)
- An **ATProto PDS** account (Spaces-enabled PDS for `personalspace`, or any standard ATProto PDS with an App Password for public repo sync)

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

## Build & Sync

```bash
cargo build --release --locked

export DATABASE_URL="postgres://atlens:atlens_dev_password@127.0.0.1:5439/atlens"
export PDS_URL="http://127.0.0.1:3000"
export PDS_ACCOUNT_HANDLE="you.pds.example.com"
export PDS_ACCOUNT_PASSWORD="..."

# Sync all Spaces + public repo into Postgres (with zstd/gzip blob indexing)
./target/release/atlens sync

# Or poll continuously
./target/release/atlens sync --watch --interval-secs 15
```

## Discover Collections & Schemas

```bash
./target/release/atlens status
./target/release/atlens collections
./target/release/atlens collections --describe org.example.agent.session
```

## Optional: `pgvector` Embeddings & Hybrid Search

Point `atlens` at any OpenAI-compatible `/v1/embeddings` endpoint (TEI, Ollama, OpenAI, etc.):

```bash
export EMBED_URL="http://127.0.0.1:8088/v1"
export EMBED_MODEL="BAAI/bge-small-en-v1.5"

./target/release/atlens embed --batch-size 32
```

When running `atlens serve`, you can also enable periodic background embedding via `--embed-interval-secs` (or `ATLENS_EMBED_INTERVAL_SECS`).

## Query, Aggregate & Read-Only SQL

```bash
# JSONB containment + hybrid RRF search
./target/release/atlens query \
  --collection org.example.agent.session \
  --contains '{"harness":"codex"}' \
  -q "reverse proxy timeout" \
  --mode hybrid

# Identifier / ticket search and exact substring matching (pg_trgm)
./target/release/atlens query --mode hybrid -q "PROJ-123"
./target/release/atlens query --substring "NetworkPolicy"

# Faceted aggregations over any dot-separated JSON path
./target/release/atlens aggregate \
  --collection org.example.agent.session \
  --group-by project \
  --sum-field messageCount

# Cross-collection read-only SQL
./target/release/atlens sql "SELECT collection, count(*) FROM atproto_records WHERE deleted_at IS NULL GROUP BY 1"
```

## Pushing Coding-Agent Sessions

`atlens push-session` applies baseline secret redaction, compresses an ATIF/JSONL/Markdown transcript with `zstd`, uploads it as a blob, and writes a session record into your `personalspace`:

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

Set `ATLENS_SESSION_COLLECTION` to override the default collection NSID across invocations.
