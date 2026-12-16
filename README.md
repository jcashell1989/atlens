<p align="center">
  <img src="assets/logo-lockup.svg" alt="atlens" height="96" />
</p>

<p align="center">
  A Rust + PostgreSQL sidecar for querying ATProto PDS repositories and <code>personalspace</code> vaults — with full-text search, hybrid vector search, blob indexing, and MCP.
</p>

## Why

ATProto Spaces (`com.atproto.personalspace`) turn a PDS into a private, multi-app personal vault for notes, bookmarks, wikis, drafts, and coding-agent transcripts.

By design, a PDS only supports key-range listing (`listRecords` / `listRepoOps`), not search, filtering, aggregations, or joins across collections. `atlens` runs alongside your PDS as a single binary that maintains a warm, schema-agnostic PostgreSQL index for headless consumers—AI agents, CLIs, and dashboards.

```text
ATProto PDS (Spaces + public repo + compressed blobs)
        │  incremental sync
        ▼
     atlens  ──▶  PostgreSQL (JSONB · FTS · pg_trgm · pgvector)
        │
        ├── CLI (`query`, `record`, `aggregate`, `collections`, `sql`)
        ├── HTTP API + Streamable HTTP MCP (`serve`)
        └── Stdio MCP server (`mcp`)
```

## Highlights

- **Zero schema setup** — indexes arbitrary ATProto Lexicons into `JSONB` and infers collection schemas on the fly.
- **Compressed blob search** — streams and decompresses `zstd`/`gzip` text, Markdown, JSONL, and ATIF transcripts into searchable passages.
- **Lexical + semantic search** — combines Postgres FTS, exact-symbol `pg_trgm` matching, and optional `pgvector` embeddings via Reciprocal Rank Fusion (RRF).
- **Cross-collection analytics** — faceted aggregations over any JSON path plus sandboxed read-only SQL.
- **Built for agents** — exposes the same query and discovery tools over stdio MCP, Streamable HTTP MCP, and JSON HTTP endpoints with Argon2id-hashed scoped tokens.

## Quickstart

Requires **Rust 1.85+**, **PostgreSQL 16+ with `pgvector`**, and an **ATProto PDS** account (or just Docker Compose).

```bash
cp .env.example .env          # add your PDS URL, handle, App Password, and API token
docker compose up -d          # starts pgvector/pgvector:pg17 + atlens on 127.0.0.1:3100
```

Or build and run locally with Cargo / Nix:

```bash
cargo build --release --locked
./target/release/atlens sync
./target/release/atlens serve   # HTTP API + Streamable HTTP MCP (127.0.0.1:3100)
./target/release/atlens mcp     # MCP over stdio
```

## Documentation

- [Quickstart & CLI Guide](docs/quickstart.md) — local setup, syncing, embeddings, queries, and pushing sessions
- [PDS & Spaces Compatibility](docs/pds-compatibility.md) — supported PDS modes, App Passwords, and XRPC endpoints used
- [HTTP API & MCP Reference](docs/interfaces.md) — routes, client config, and MCP tools
- [Security Model](docs/security.md) & [SECURITY.md](SECURITY.md) — auth tokens, bind/CORS defaults, SQL sandboxing, and disclosure

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
