use anyhow::Result;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::error;

use crate::embed::Embedder;
use crate::store::{AggregateParams, InputError, QueryParams, Store};

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdio.
/// Exposes schema-agnostic discovery, structured + FTS + vector + hybrid RRF search,
/// aggregations, full record/blob retrieval, and read-only SQL over the PDS vault.
pub async fn run_stdio(store: Store, enable_sql: bool, embedder: Option<Embedder>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Some(line) = reader.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                write_line(&mut stdout, &resp).await?;
                continue;
            }
        };

        if let Some(response) = handle_message(&store, enable_sql, embedder.as_ref(), req).await {
            write_line(&mut stdout, &response).await?;
        }
    }

    Ok(())
}

/// Handles a single JSON-RPC 2.0 MCP message (used by both stdio and Streamable HTTP `/mcp`).
/// Returns `None` for notifications (messages with no `id`).
pub async fn handle_message(
    store: &Store,
    enable_sql: bool,
    embedder: Option<&Embedder>,
    req: Value,
) -> Option<Value> {
    let id = req.get("id").cloned()?;
    if id.is_null() {
        return None;
    }
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    let response = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-03-26");
            let version = match requested {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => requested,
                _ => "2025-03-26",
            };
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "atlens",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions(enable_sql)
            }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(store, enable_sql, embedder, name, args).await {
                Ok(value) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": serde_json::to_string_pretty(&value).unwrap_or_default()
                            }
                        ]
                    }
                }),
                Err(err) => {
                    let msg = if let Some(input_err) = err.downcast_ref::<InputError>() {
                        format!("Tool error: {input_err}")
                    } else {
                        error!(tool = name, error = ?err, "MCP tool failed with internal error");
                        "Tool error: internal server error".to_string()
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [
                                {
                                    "type": "text",
                                    "text": msg
                                }
                            ]
                        }
                    })
                }
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };

    Some(response)
}

async fn write_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<()> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    stdout.write_all(line.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

fn tool_definitions(enable_sql: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "vault_status",
            "description": "Report total indexed records, indexed Space/repo blobs, collections, and sync cursors.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "list_collections",
            "description": "List all ATProto collections indexed across public repos and personalspaces, with active counts and date spans.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "describe_collection",
            "description": "Inspect the inferred schema (field names, JSON types, non-null counts, sample values) of any protean ATProto collection.",
            "inputSchema": {
                "type": "object",
                "required": ["collection"],
                "properties": {
                    "collection": { "type": "string", "description": "Collection NSID, e.g. org.example.agent.session" },
                    "space_uri": { "type": "string", "description": "Optional space URI filter ('public' or 'at:space/...')" }
                }
            }
        }),
        json!({
            "name": "query_records",
            "description": "Search and filter records schema-agnostically across record JSONB metadata (GIN @>), full-text search (records + compressed Space blobs), exact substring/code symbols (pg_trgm), and date ranges.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "space_uri": { "type": "string" },
                    "collection": { "type": "string" },
                    "contains": { "type": "object", "description": "JSONB containment filter (e.g. {\"harness\": \"codex\", \"project\": \"my-app\"})" },
                    "q": { "type": "string", "description": "Search query (uses `mode`: fts | vector | hybrid)" },
                    "mode": { "type": "string", "enum": ["fts", "vector", "hybrid"], "description": "Search mode: hybrid (default when embeddings are configured; falls back to fts if unreachable), fts (chunked BM25/ts_rank), or vector (pgvector cosine)" },
                    "substring": { "type": "string", "description": "Case-insensitive exact substring/symbol match (great for error codes, filenames, ticket IDs)" },
                    "search_blobs": { "type": "boolean", "description": "Include extracted text from Space blobs (default true)" },
                    "since": { "type": "string", "description": "ISO-8601 lower bound on record_created_at" },
                    "until": { "type": "string", "description": "ISO-8601 upper bound on record_created_at" },
                    "limit": { "type": "integer", "default": 20 },
                    "offset": { "type": "integer", "default": 0 }
                }
            }
        }),
        json!({
            "name": "aggregate_records",
            "description": "Group and aggregate records by any dot-separated JSON field path (e.g. 'harness', 'project', 'machine'), with optional numeric sum/avg.",
            "inputSchema": {
                "type": "object",
                "required": ["group_by"],
                "properties": {
                    "group_by": { "type": "string" },
                    "collection": { "type": "string" },
                    "space_uri": { "type": "string" },
                    "contains": { "type": "object" },
                    "q": { "type": "string" },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "sum_field": { "type": "string", "description": "Optional numeric field path to sum & average (e.g. 'durationSeconds', 'messageCount')" },
                    "limit": { "type": "integer", "default": 50 }
                }
            }
        }),
        json!({
            "name": "get_record",
            "description": "Fetch a single record and any extracted text from its referenced blobs (e.g. full redacted session transcript).",
            "inputSchema": {
                "type": "object",
                "required": ["space_uri", "repo_did", "collection", "rkey"],
                "properties": {
                    "space_uri": { "type": "string" },
                    "repo_did": { "type": "string" },
                    "collection": { "type": "string" },
                    "rkey": { "type": "string" }
                }
            }
        }),
    ];

    if enable_sql {
        tools.push(json!({
            "name": "sql_query",
            "description": "Execute a safe read-only PostgreSQL SELECT query across atproto_records, atproto_blobs, atproto_chunks, sync_cursors, and v_collection_stats (runs in READ ONLY transaction with 5s timeout). Use atproto_chunks (search_vec / content) for full-text and substring SQL queries.",
            "inputSchema": {
                "type": "object",
                "required": ["sql"],
                "properties": {
                    "sql": { "type": "string" },
                    "max_rows": { "type": "integer", "default": 100 }
                }
            }
        }));
    }

    tools
}

fn input_err(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(InputError(msg.into()))
}

async fn dispatch_tool(
    store: &Store,
    enable_sql: bool,
    embedder: Option<&Embedder>,
    name: &str,
    args: Value,
) -> Result<Value> {
    match name {
        "vault_status" => store.status().await,
        "list_collections" => Ok(json!({ "collections": store.list_collections().await? })),
        "describe_collection" => {
            let collection = args["collection"]
                .as_str()
                .ok_or_else(|| input_err("Missing required field: collection"))?;
            let space_uri = args["space_uri"].as_str();
            let desc = store.describe_collection(collection, space_uri).await?;
            Ok(serde_json::to_value(desc)?)
        }
        "query_records" => {
            let params: QueryParams = serde_json::from_value(args)
                .map_err(|e| input_err(format!("Invalid query_records arguments: {e}")))?;
            let hits = store.query_records(&params, embedder).await?;
            Ok(json!({ "count": hits.len(), "records": hits }))
        }
        "aggregate_records" => {
            let params: AggregateParams = serde_json::from_value(args)
                .map_err(|e| input_err(format!("Invalid aggregate_records arguments: {e}")))?;
            let buckets = store.aggregate_records(&params).await?;
            Ok(json!({ "buckets": buckets }))
        }
        "get_record" => {
            let space_uri = args["space_uri"]
                .as_str()
                .ok_or_else(|| input_err("Missing space_uri"))?;
            let repo_did = args["repo_did"]
                .as_str()
                .ok_or_else(|| input_err("Missing repo_did"))?;
            let collection = args["collection"]
                .as_str()
                .ok_or_else(|| input_err("Missing collection"))?;
            let rkey = args["rkey"]
                .as_str()
                .ok_or_else(|| input_err("Missing rkey"))?;
            let detail = store
                .get_record(space_uri, repo_did, collection, rkey)
                .await?;
            Ok(serde_json::to_value(detail)?)
        }
        "sql_query" => {
            if !enable_sql {
                return Err(input_err("sql_query is disabled"));
            }
            let sql = args["sql"]
                .as_str()
                .ok_or_else(|| input_err("Missing sql"))?;
            let max_rows = args["max_rows"].as_u64().unwrap_or(100) as usize;
            store.read_only_sql(sql, max_rows).await
        }
        other => Err(input_err(format!("Unknown tool: {other}"))),
    }
}
