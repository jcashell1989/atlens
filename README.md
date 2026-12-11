# atlens

A schema-agnostic PostgreSQL query engine, Space blob indexer, HTTP API, and MCP server for ATProto Personal Data Servers (PDSs) and `personalspace` vaults — built in Rust as a single binary.

## Why

ATProto Spaces (`com.atproto.personalspace`) make a PDS a great home for private, multi-app personal data—coding-agent sessions, notes, bookmarks, wikis, and drafts.

By design, a PDS only exposes key-range `listRecords` and `listRepoOps`—not filtering, full-text search, semantic search, aggregations, or cross-collection joins. `atlens` sits beside your PDS as a warm, schema-agnostic PostgreSQL index built for large personal corpora and headless consumers like AI agents, CLIs, and dashboards.

## What it does

- **Schema-agnostic indexing:** Syncs PDS Spaces and public repos into PostgreSQL `JSONB` with `GIN`, full-text (`tsvector`), and exact-substring (`pg_trgm`) indexes—no Lexicon schema configuration required.
- **Compressed blob indexing:** Streams and decompresses `zstd`/`gzip` Space blobs (plain text, Markdown, JSONL, ATIF transcripts) into chunked passages for search and retrieval.
- **Hybrid semantic search:** Optionally computes `pgvector` embeddings via any OpenAI-compatible `/v1/embeddings` endpoint and fuses lexical + vector matches with Reciprocal Rank Fusion (RRF).
- **Schema discovery & analytics:** Infers collection fields on the fly, aggregates over arbitrary JSON paths, and supports sandboxed read-only SQL across collections.
- **Agent-ready interfaces:** Ships as a CLI, a stateless HTTP/JSON + Streamable HTTP MCP server (`serve`), and a stdio MCP server (`mcp`).

## Getting started

You need **Rust 1.85+**, **PostgreSQL 16+ with `pgvector`**, and an **ATProto PDS** account.

```bash
cargo build --release --locked
export DATABASE_URL="postgres://atlens:...@127.0.0.1:5439/atlens"
export PDS_URL="http://127.0.0.1:3000"
export PDS_ACCOUNT_HANDLE="you.pds.example.com"
export PDS_ACCOUNT_PASSWORD="..."

./target/release/atlens sync
./target/release/atlens serve   # HTTP API + Streamable HTTP MCP on 127.0.0.1:3100
./target/release/atlens mcp     # MCP over stdio
```

## Documentation

- [Quickstart & CLI Guide](docs/quickstart.md) — local `pgvector` setup, syncing, embeddings, queries, aggregations, and pushing sessions
- [HTTP API & MCP Reference](docs/interfaces.md) — HTTP routes, Streamable HTTP & stdio MCP setup, and exposed tools
- [Security Model](docs/security.md) — Argon2id bearer tokens, bind/CORS defaults, read-only SQL sandboxing, blob limits, and redaction

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
