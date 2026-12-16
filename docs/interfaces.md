# HTTP API & MCP Reference

## Running the HTTP Server (`atlens serve`)

```bash
# Mint a scoped Argon2id-hashed bearer token (scope: read | sql)
./target/release/atlens mint-token --name reader --scope read

# Start HTTP API + Streamable HTTP MCP (with optional background sync)
export ATLENS_API_TOKENS='reader:read:$argon2id$...'
./target/release/atlens serve --bind 127.0.0.1:3100 --sync-interval-secs 30
```

### HTTP Endpoints

| Method | Path | Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health`, `/healthz` | Public | Liveness check |
| `GET` | `/readyz` | Public | Readiness check (`SELECT 1` DB connectivity + background sync health) |
| `GET` | `/status` | `read` | Record/blob/chunk counts, collections, sync cursors |
| `GET` | `/collections` | `read` | List indexed collections across `public` and Spaces |
| `GET` | `/collections/{collection}` | `read` | Infer schema for a collection (`?space=...`) |
| `POST` | `/query` | `read` | JSONB containment, FTS / vector / hybrid RRF, substring, date range |
| `POST` | `/aggregate` | `read` | Group-by and optional numeric sum/avg over a JSON path |
| `GET` | `/record` | `read` | Fetch full record + extracted blob text (`?collection=&rkey=` plus optional `&space=&did=`) |
| `POST` | `/sql` | `sql` | Sandboxed read-only SQL (disable with `--disable-sql`) |
| `POST` | `/mcp` | `read` / `sql` | Stateless Streamable HTTP MCP endpoint (`sql_query` requires `sql` scope) |

Pass bearer tokens via `Authorization: Bearer <token>`.

## MCP Stdio Server (`atlens mcp`)

For local MCP clients (Claude Code, Codex, T3 Code, etc.):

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

Pass `--disable-sql` to omit the `sql_query` tool.

## Exposed MCP Tools

Both `atlens mcp` (stdio) and `POST /mcp` (Streamable HTTP) expose the same tools:

- `vault_status` — record/blob/chunk counts, collections, sync cursors
- `list_collections` — all indexed collections across `public` and Spaces
- `describe_collection` — inferred fields, types, and sample values for any collection
- `query_records` — JSONB `@>` containment + FTS / vector / hybrid RRF (records & Space blobs) + `pg_trgm` substring + date ranges
- `aggregate_records` — group-by & count/sum/avg over any dot-separated JSON path
- `get_record` — full record JSON + decompressed blob text
- `sql_query` — read-only Postgres SQL (`SET TRANSACTION READ ONLY`, 5s timeout)
