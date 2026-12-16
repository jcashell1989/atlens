use anyhow::Result;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::error;

use crate::embed::Embedder;
use crate::store::{AggregateParams, InputError, QueryParams, Store};

pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];
pub const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdio.
/// Exposes schema-agnostic discovery, structured + FTS + vector + hybrid RRF search,
/// aggregations, full record/blob retrieval, and read-only SQL over the PDS vault.
pub async fn run_stdio(store: Store, enable_sql: bool, embedder: Option<Embedder>) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    run_stdio_with_io(stdin, stdout, store, enable_sql, embedder).await
}

pub async fn run_stdio_with_io<R, W>(
    reader: R,
    mut writer: W,
    store: Store,
    enable_sql: bool,
    embedder: Option<Embedder>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();

    while let Some(line) = lines.next_line().await? {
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
                write_line(&mut writer, &resp).await?;
                continue;
            }
        };

        if let Some(response) = handle_message(&store, enable_sql, embedder.as_ref(), req).await {
            write_line(&mut writer, &response).await?;
        }
    }

    Ok(())
}

fn invalid_request(id: Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32600, "message": message.into() }
    })
}

fn invalid_params(id: Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32602, "message": message.into() }
    })
}

fn is_valid_request_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

/// Handles a single JSON-RPC 2.0 MCP message (used by both stdio and Streamable HTTP `/mcp`).
/// Returns `None` only for valid notifications (JSON-RPC objects omitting `"id"`).
/// Malformed envelopes (including `"id": null`) return JSON-RPC `-32600 Invalid Request`.
pub async fn handle_message(
    store: &Store,
    enable_sql: bool,
    embedder: Option<&Embedder>,
    req: Value,
) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(invalid_request(
            Value::Null,
            "Invalid Request: expected JSON-RPC object",
        ));
    };

    let has_id = obj.contains_key("id");
    let valid_id = obj.get("id").filter(|v| is_valid_request_id(v)).cloned();

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(invalid_request(
            valid_id.unwrap_or(Value::Null),
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    if has_id && valid_id.is_none() {
        return Some(invalid_request(
            Value::Null,
            "Invalid Request: id must be a string or integer (null is not allowed)",
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
    else {
        return Some(invalid_request(
            valid_id.unwrap_or(Value::Null),
            "Invalid Request: method must be a non-empty string",
        ));
    };

    let params = match obj.get("params") {
        None | Some(Value::Null) => Value::Null,
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Some(invalid_request(
                valid_id.unwrap_or(Value::Null),
                "Invalid Request: params must be an object",
            ));
        }
    };

    // Valid notification (no `id` member): no JSON-RPC response is emitted.
    let id = valid_id?;

    let response = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LATEST_PROTOCOL_VERSION);
            let version = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                LATEST_PROTOCOL_VERSION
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
            let Some(name) = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Some(invalid_params(
                    id,
                    "Invalid params: tools/call requires non-empty string 'name'",
                ));
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return Some(invalid_params(
                        id,
                        "Invalid params: tools/call 'arguments' must be an object",
                    ));
                }
            };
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

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> Result<()> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

pub fn tool_definitions(enable_sql: bool) -> Vec<Value> {
    let read_only_annotations = json!({ "readOnlyHint": true });
    let mut tools = vec![
        json!({
            "name": "vault_status",
            "description": "Report total indexed records, indexed Space/repo blobs, collections, and sync cursors.",
            "annotations": read_only_annotations,
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "list_collections",
            "description": "List all ATProto collections indexed across public repos and personalspaces, with active counts and date spans.",
            "annotations": read_only_annotations,
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "describe_collection",
            "description": "Inspect the inferred schema (field names, JSON types, non-null counts, sample values) of any protean ATProto collection.",
            "annotations": read_only_annotations,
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
            "annotations": read_only_annotations,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "space_uri": { "type": "string" },
                    "repo_did": { "type": "string", "description": "Optional repository DID filter (e.g. did:plc:...)" },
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
            "annotations": read_only_annotations,
            "inputSchema": {
                "type": "object",
                "required": ["group_by"],
                "properties": {
                    "group_by": { "type": "string" },
                    "collection": { "type": "string" },
                    "space_uri": { "type": "string" },
                    "repo_did": { "type": "string", "description": "Optional repository DID filter (e.g. did:plc:...)" },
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
            "description": "Fetch a single record and any extracted text from its referenced blobs (e.g. full redacted session transcript). `space_uri` and `repo_did` may be omitted when `(collection, rkey)` is unambiguous.",
            "annotations": read_only_annotations,
            "inputSchema": {
                "type": "object",
                "required": ["collection", "rkey"],
                "properties": {
                    "space_uri": { "type": "string", "description": "Optional space URI ('public' or 'at:space/...') when unambiguous" },
                    "repo_did": { "type": "string", "description": "Optional repository DID when unambiguous" },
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
            "annotations": read_only_annotations,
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

fn optional_str_arg<'a>(args: &'a Value, field: &str) -> Result<Option<&'a str>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(input_err(format!("Field '{field}' must be a string"))),
    }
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
            let space_uri = optional_str_arg(&args, "space_uri")?;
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
            let space_uri = optional_str_arg(&args, "space_uri")?;
            let repo_did = optional_str_arg(&args, "repo_did")?;
            let collection = args
                .get("collection")
                .and_then(Value::as_str)
                .ok_or_else(|| input_err("Missing collection"))?;
            let rkey = args
                .get("rkey")
                .and_then(Value::as_str)
                .ok_or_else(|| input_err("Missing rkey"))?;
            let detail = store
                .get_record_optional(space_uri, repo_did, collection, rkey)
                .await?
                .ok_or_else(|| input_err("Record not found"))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_definitions_include_readonly_annotations_and_updated_schemas() {
        let tools = tool_definitions(true);
        assert_eq!(tools.len(), 7);
        for tool in &tools {
            assert_eq!(
                tool["annotations"]["readOnlyHint"],
                Value::Bool(true),
                "tool {} should declare readOnlyHint: true",
                tool["name"]
            );
        }

        let query_tool = tools.iter().find(|t| t["name"] == "query_records").unwrap();
        assert!(query_tool["inputSchema"]["properties"]["repo_did"].is_object());

        let agg_tool = tools
            .iter()
            .find(|t| t["name"] == "aggregate_records")
            .unwrap();
        assert!(agg_tool["inputSchema"]["properties"]["repo_did"].is_object());
        assert!(agg_tool["inputSchema"]["properties"]["since"].is_object());
        assert!(agg_tool["inputSchema"]["properties"]["until"].is_object());

        let get_tool = tools.iter().find(|t| t["name"] == "get_record").unwrap();
        assert_eq!(
            get_tool["inputSchema"]["required"],
            json!(["collection", "rkey"])
        );

        let sql_tool = tools.iter().find(|t| t["name"] == "sql_query").unwrap();
        assert!(
            sql_tool["description"]
                .as_str()
                .unwrap()
                .contains("atproto_chunks")
        );

        let tools_no_sql = tool_definitions(false);
        assert_eq!(tools_no_sql.len(), 6);
        assert!(tools_no_sql.iter().all(|t| t["name"] != "sql_query"));
    }

    #[tokio::test]
    async fn stdio_framing_handles_initialize_tools_disable_sql_and_errors() {
        let store = Store::connect_lazy_unreachable_for_test();
        let input = [
            "",
            "not valid json",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sql_query","arguments":{"sql":"SELECT 1"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"unknown/method"}"#,
        ]
        .join("\n");

        let mut output: Vec<u8> = Vec::new();
        run_stdio_with_io(input.as_bytes(), &mut output, store.clone(), false, None)
            .await
            .unwrap();

        let out_str = String::from_utf8(output).unwrap();
        let responses: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // 6 responses: blank line skipped, notification emits no response
        assert_eq!(responses.len(), 6);

        // 1. Parse error (-32700)
        assert_eq!(responses[0]["error"]["code"], -32700);
        assert_eq!(responses[0]["id"], Value::Null);

        // 2. initialize negotiates 2025-06-18
        assert_eq!(responses[1]["id"], 1);
        assert_eq!(responses[1]["result"]["protocolVersion"], "2025-06-18");

        // 3. tools/list with enable_sql=false omits sql_query
        assert_eq!(responses[2]["id"], 2);
        let tools = responses[2]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 6);
        assert!(tools.iter().all(|t| t["name"] != "sql_query"));

        // 4. tools/call sql_query with enable_sql=false returns isError
        assert_eq!(responses[3]["id"], 3);
        assert_eq!(responses[3]["result"]["isError"], true);
        assert!(
            responses[3]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("disabled")
        );

        // 5. ping succeeds
        assert_eq!(responses[4]["id"], 4);
        assert_eq!(responses[4]["result"], json!({}));

        // 6. unknown method returns -32601
        assert_eq!(responses[5]["id"], 5);
        assert_eq!(responses[5]["error"]["code"], -32601);

        // Verify tools/list with enable_sql=true includes sql_query
        let list_enabled = handle_message(
            &store,
            true,
            None,
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}),
        )
        .await
        .unwrap();
        let tools_enabled = list_enabled["result"]["tools"].as_array().unwrap();
        assert_eq!(tools_enabled.len(), 7);
        assert!(tools_enabled.iter().any(|t| t["name"] == "sql_query"));
    }

    #[tokio::test]
    async fn validates_jsonrpc_envelopes_and_get_record_ergonomics() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();

        // 1. Invalid JSON-RPC envelopes must return -32600 instead of None
        for bad in [
            json!(42),
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "2.0", "id": {"nested": 1}, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": [1, 2]}),
        ] {
            let resp = handle_message(&store, false, None, bad.clone())
                .await
                .unwrap_or_else(|| panic!("expected -32600 response for {bad}"));
            assert_eq!(resp["error"]["code"], -32600, "for payload {bad}");
        }

        // 2. Valid notification (absent `id`) returns None
        assert!(
            handle_message(
                &store,
                false,
                None,
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .await
            .is_none()
        );

        // 3. `initialize` negotiates 2025-06-18
        let init = handle_message(
            &store,
            false,
            None,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

        // 3b. `tools/call` invalid params (-32602) and `"arguments": null` normalization
        for bad_call in [
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": 123}}),
            json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "vault_status", "arguments": [1, 2]}}),
        ] {
            let resp = handle_message(&store, false, None, bad_call.clone())
                .await
                .unwrap();
            assert_eq!(resp["error"]["code"], -32602, "for payload {bad_call}");
        }
        let null_args_query = handle_message(
            &store,
            false,
            None,
            json!({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "query_records", "arguments": null}}),
        )
        .await
        .unwrap();
        assert!(null_args_query["result"].get("isError").is_none());

        // 4. `get_record` miss returns `isError: true` with `"Record not found"`,
        //    and non-string optional filters are rejected rather than widened
        let bad_filter = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "get_record",
                    "arguments": {
                        "space_uri": 123,
                        "collection": "org.example.missing",
                        "rkey": "x"
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(bad_filter["result"]["isError"], true);
        assert!(
            bad_filter["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("space_uri")
        );

        let miss = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "get_record",
                    "arguments": {
                        "collection": "org.example.missing",
                        "rkey": "does-not-exist-issue-13"
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(miss["result"]["isError"], true);
        assert!(
            miss["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Record not found")
        );

        // 5. Unambiguous & ambiguous `get_record` omitting `space_uri`/`repo_did`
        let space1 = "at:space/test/issue-13-s1";
        let space2 = "at:space/test/issue-13-s2";
        let did = "did:plc:testissue13mcp";
        let col = "org.example.mcp.note";
        let rkey_unique = "rkey-unique-13";
        let rkey_shared = "rkey-shared-13";

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE repo_did = $1");
            sqlx::query(&sql).bind(did).execute(&pool).await.unwrap();
        }

        store
            .upsert_record(
                space1,
                did,
                col,
                rkey_unique,
                "cid-u1",
                None,
                &json!({"title": "Unique record", "createdAt": "2026-06-15T00:00:00Z"}),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space1,
                did,
                col,
                rkey_shared,
                "cid-s1",
                None,
                &json!({"title": "Shared s1", "createdAt": "2026-06-15T00:00:00Z"}),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space2,
                did,
                col,
                rkey_shared,
                "cid-s2",
                None,
                &json!({"title": "Shared s2"}),
            )
            .await
            .unwrap();

        // Unambiguous lookup without space_uri / repo_did succeeds
        let found = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "get_record",
                    "arguments": { "collection": col, "rkey": rkey_unique }
                }
            }),
        )
        .await
        .unwrap();
        assert!(found["result"].get("isError").is_none());
        let body: Value =
            serde_json::from_str(found["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["space_uri"], space1);
        assert_eq!(body["repo_did"], did);

        // Ambiguous lookup without space_uri returns isError: true
        let ambig = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "get_record",
                    "arguments": { "collection": col, "rkey": rkey_shared }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(ambig["result"]["isError"], true);
        assert!(
            ambig["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Ambiguous")
        );

        // 6. MCP `aggregate_records` validates arguments and supports repo_did/since/until
        let bad_agg = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "aggregate_records",
                    "arguments": { "group_by": "title", "since": "not-a-timestamp" }
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(bad_agg["result"]["isError"], true);
        assert!(
            bad_agg["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Invalid aggregate_records arguments")
        );

        let good_agg = handle_message(
            &store,
            false,
            None,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "aggregate_records",
                    "arguments": {
                        "group_by": "title",
                        "space_uri": space1,
                        "repo_did": did,
                        "collection": col,
                        "since": "2020-01-01T00:00:00Z",
                        "until": "2099-01-01T00:00:00Z"
                    }
                }
            }),
        )
        .await
        .unwrap();
        assert!(good_agg["result"].get("isError").is_none());
        let agg_body: Value =
            serde_json::from_str(good_agg["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(agg_body["buckets"].as_array().unwrap().len(), 2);

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE repo_did = $1");
            sqlx::query(&sql).bind(did).execute(&pool).await.unwrap();
        }
    }
}
