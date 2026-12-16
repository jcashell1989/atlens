use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use chrono::DateTime;
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Mutex;

use atlens::{
    embed::Embedder,
    http::{AppState, HashedToken, SyncHealth, TokenScope, TokenVerifier, router},
    store::{AggregateParams, QueryParams, SearchMode, Store},
};

static PG_INTEGRATION_LOCK: Mutex<()> = Mutex::const_new(());

fn database_url_or_skip() -> Option<String> {
    std::env::var("DATABASE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn cleanup_repo(url: &str, did: &str) {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(url)
        .await
        .unwrap();
    for tbl in [
        "atproto_chunks",
        "atproto_blobs",
        "atproto_records",
        "sync_cursors",
    ] {
        let sql = format!("DELETE FROM {tbl} WHERE repo_did = $1");
        sqlx::query(&sql).bind(did).execute(&pool).await.unwrap();
    }
}

async fn spawn_mock_embedder() -> (Embedder, tokio::task::JoinHandle<()>) {
    async fn mock_embeddings(Json(body): Json<Value>) -> Response {
        let inputs = body["input"].as_array().cloned().unwrap_or_default();
        let data: Vec<Value> = inputs
            .iter()
            .enumerate()
            .map(|(idx, val)| {
                let s = val.as_str().unwrap_or("").to_ascii_lowercase();
                let vec = if s.contains("quantum") {
                    vec![1.0_f32, 0.0, 0.0, 0.0]
                } else if s.contains("postgres") {
                    vec![0.0_f32, 1.0, 0.0, 0.0]
                } else {
                    vec![0.2_f32, 0.2, 0.9, 0.0]
                };
                json!({ "index": idx, "embedding": vec })
            })
            .collect();
        Json(json!({ "data": data })).into_response()
    }

    let app = Router::new().route("/v1/embeddings", post(mock_embeddings));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let emb = Embedder::new(&format!("http://{addr}/v1"), "integration-mock-4d", None).unwrap();
    (emb, server)
}

#[tokio::test]
async fn store_migrations_chunks_rrf_aggregate_and_readonly_sql() {
    let Some(url) = database_url_or_skip() else {
        return;
    };
    let _guard = PG_INTEGRATION_LOCK.lock().await;

    let did = "did:plc:integrationstore16";
    let space = "at:space/test/integration-store-16";
    let col = "org.example.integration.doc";

    let store = Store::connect(&url).await.unwrap();
    cleanup_repo(&url, did).await;

    // 1. Upsert records + replace chunks on in-place update
    store
        .upsert_record(
            space,
            did,
            col,
            "doc-quantum",
            "cid-q1",
            Some("rev-1"),
            &json!({
                "$type": col,
                "title": "Quantum entanglement notes",
                "topic": "physics",
                "createdAt": "2026-01-10T12:00:00Z",
                "body": "Old obsoletetoken16 content before update"
            }),
        )
        .await
        .unwrap();

    // Update in place with a new CID: old chunk text must be replaced
    store
        .upsert_record(
            space,
            did,
            col,
            "doc-quantum",
            "cid-q2",
            Some("rev-2"),
            &json!({
                "$type": col,
                "title": "Quantum entanglement notes",
                "topic": "physics",
                "createdAt": "2026-01-10T12:00:00Z",
                "body": "Updated quantum superposition freshcontent16"
            }),
        )
        .await
        .unwrap();

    store
        .upsert_record(
            space,
            did,
            col,
            "doc-postgres",
            "cid-p1",
            Some("rev-2"),
            &json!({
                "$type": col,
                "title": "Postgres pgvector guide",
                "topic": "databases",
                "createdAt": "2026-02-15T12:00:00Z",
                "body": "Hybrid RRF ranking over Postgres chunks"
            }),
        )
        .await
        .unwrap();

    // Verify stale chunk text was purged on update
    let stale_hits = store
        .query_records(
            &QueryParams {
                space_uri: Some(space.to_string()),
                repo_did: Some(did.to_string()),
                collection: Some(col.to_string()),
                q: Some("obsoletetoken16".to_string()),
                mode: Some(SearchMode::Fts),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        stale_hits.is_empty(),
        "old chunk text must be purged on update"
    );

    let fresh_hits = store
        .query_records(
            &QueryParams {
                space_uri: Some(space.to_string()),
                repo_did: Some(did.to_string()),
                collection: Some(col.to_string()),
                q: Some("freshcontent16".to_string()),
                mode: Some(SearchMode::Fts),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(fresh_hits.len(), 1);
    assert_eq!(fresh_hits[0].rkey, "doc-quantum");

    // 2. Embed chunks via mock embedder & verify Vector + Hybrid RRF search
    let (embedder, emb_server) = spawn_mock_embedder().await;
    let emb_report = store
        .embed_pending_chunks(&embedder, 8, None, 1, false)
        .await
        .unwrap();
    assert!(emb_report.chunks_embedded >= 2);

    let vec_hits = store
        .query_records(
            &QueryParams {
                space_uri: Some(space.to_string()),
                repo_did: Some(did.to_string()),
                collection: Some(col.to_string()),
                q: Some("quantum".to_string()),
                mode: Some(SearchMode::Vector),
                limit: Some(5),
                ..Default::default()
            },
            Some(&embedder),
        )
        .await
        .unwrap();
    assert!(!vec_hits.is_empty());
    assert_eq!(vec_hits[0].rkey, "doc-quantum");

    let hybrid_hits = store
        .query_records(
            &QueryParams {
                space_uri: Some(space.to_string()),
                repo_did: Some(did.to_string()),
                collection: Some(col.to_string()),
                q: Some("postgres".to_string()),
                mode: Some(SearchMode::Hybrid),
                limit: Some(5),
                ..Default::default()
            },
            Some(&embedder),
        )
        .await
        .unwrap();
    assert!(!hybrid_hits.is_empty());
    assert_eq!(hybrid_hits[0].rkey, "doc-postgres");

    // 3. Aggregate with group_by + since/until + repo_did
    let agg_all = store
        .aggregate_records(&AggregateParams {
            group_by: "topic".to_string(),
            space_uri: Some(space.to_string()),
            repo_did: Some(did.to_string()),
            collection: Some(col.to_string()),
            contains: None,
            q: None,
            since: None,
            until: None,
            sum_field: None,
            limit: Some(10),
        })
        .await
        .unwrap();
    let total_all: i64 = agg_all.iter().map(|b| b.count).sum();
    assert_eq!(total_all, 2);

    let feb_start = DateTime::parse_from_rfc3339("2026-02-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let agg_feb = store
        .aggregate_records(&AggregateParams {
            group_by: "topic".to_string(),
            space_uri: Some(space.to_string()),
            repo_did: Some(did.to_string()),
            collection: Some(col.to_string()),
            contains: None,
            q: None,
            since: Some(feb_start),
            until: None,
            sum_field: None,
            limit: Some(10),
        })
        .await
        .unwrap();
    assert_eq!(agg_feb.len(), 1);
    assert_eq!(agg_feb[0].key, "databases");
    assert_eq!(agg_feb[0].count, 1);

    // 4. Read-only SQL allows SELECT and blocks mutating statements
    let sql_ok = store
        .read_only_sql(
            &format!(
                "SELECT rkey FROM atproto_records WHERE repo_did = '{did}' AND deleted_at IS NULL ORDER BY rkey"
            ),
            10,
        )
        .await
        .unwrap();
    assert_eq!(sql_ok["rowCount"], 2);
    assert_eq!(sql_ok["rows"][0]["rkey"], "doc-postgres");
    assert_eq!(sql_ok["rows"][1]["rkey"], "doc-quantum");

    // Verify Postgres itself is running the query inside SET TRANSACTION READ ONLY:
    // `nextval(...)` passes static read-only SQL validation and must be rejected by
    // Postgres's read-only transaction guard at execution time.
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    sqlx::query("CREATE SEQUENCE IF NOT EXISTS atlens_test_ro_seq_16")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("GRANT USAGE ON SEQUENCE atlens_test_ro_seq_16 TO PUBLIC")
        .execute(&pool)
        .await
        .unwrap();
    let ro_res = store
        .read_only_sql("SELECT nextval('atlens_test_ro_seq_16') AS v", 10)
        .await;
    let _ = sqlx::query("DROP SEQUENCE IF EXISTS atlens_test_ro_seq_16")
        .execute(&pool)
        .await;
    let ro_err = ro_res.expect_err("SET TRANSACTION READ ONLY must reject nextval() in Postgres");
    assert!(
        ro_err
            .to_string()
            .to_ascii_lowercase()
            .contains("read-only transaction"),
        "expected Postgres read-only transaction error, got: {ro_err}"
    );

    for forbidden in [
        format!("DELETE FROM atproto_records WHERE repo_did = '{did}'"),
        "CREATE TABLE should_fail_16 (id int)".to_string(),
        format!(
            "WITH d AS (DELETE FROM atproto_records WHERE repo_did = '{did}' RETURNING rkey) SELECT * FROM d"
        ),
    ] {
        assert!(
            store.read_only_sql(&forbidden, 10).await.is_err(),
            "read_only_sql must reject: {forbidden}"
        );
    }

    // 5. Deletion tombstone hides record from queries
    store
        .tombstone_record(space, did, col, "doc-quantum", Some("rev-3"))
        .await
        .unwrap();
    assert!(
        store
            .get_record(space, did, col, "doc-quantum")
            .await
            .unwrap()
            .is_none()
    );

    emb_server.abort();
    cleanup_repo(&url, did).await;
    let _ = sqlx::query("DROP INDEX IF EXISTS idx_atproto_chunks_hnsw_4")
        .execute(&pool)
        .await;
}

#[tokio::test]
async fn http_router_end_to_end_with_postgres_and_auth_scopes() {
    let Some(url) = database_url_or_skip() else {
        return;
    };
    let _guard = PG_INTEGRATION_LOCK.lock().await;

    let did = "did:plc:integrationhttp16";
    let space = "at:space/test/integration-http-16";
    let col = "org.example.integration.note";

    let store = Store::connect(&url).await.unwrap();
    cleanup_repo(&url, did).await;

    store
        .upsert_record(
            space,
            did,
            col,
            "note-alpha",
            "cid-a1",
            Some("rev-1"),
            &json!({
                "$type": col,
                "title": "Alpha deployment checklist",
                "env": "prod",
                "createdAt": "2026-03-01T10:00:00Z"
            }),
        )
        .await
        .unwrap();

    let (embedder, emb_server) = spawn_mock_embedder().await;
    let read_token =
        HashedToken::from_plaintext("reader", TokenScope::Read, "int-read-token-16").unwrap();
    let sql_token =
        HashedToken::from_plaintext("analyst", TokenScope::Sql, "int-sql-token-16").unwrap();
    let sync_health = SyncHealth::new(60);
    sync_health.record_success();

    let app = router(
        AppState {
            store: store.clone(),
            enable_sql: true,
            verifier: TokenVerifier::new(vec![read_token, sql_token]),
            embedder: Some(embedder),
            sync_health: Some(sync_health),
        },
        &["https://console.example.com".to_string()],
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // /readyz -> 200 OK
    let readyz = client.get(format!("{base}/readyz")).send().await.unwrap();
    assert_eq!(readyz.status(), StatusCode::OK);
    let ready_body: Value = readyz.json().await.unwrap();
    assert_eq!(ready_body["ok"], true);
    assert_eq!(ready_body["database"], "ok");

    // /status, /collections, /collections/{col}
    let st = client
        .get(format!("{base}/status"))
        .header("authorization", "Bearer int-read-token-16")
        .send()
        .await
        .unwrap();
    assert_eq!(st.status(), StatusCode::OK);

    let cols = client
        .get(format!("{base}/collections"))
        .header("authorization", "Bearer int-read-token-16")
        .send()
        .await
        .unwrap();
    assert_eq!(cols.status(), StatusCode::OK);

    let schema = client
        .get(format!("{base}/collections/{col}?space={space}"))
        .header("authorization", "Bearer int-read-token-16")
        .send()
        .await
        .unwrap();
    assert_eq!(schema.status(), StatusCode::OK);
    let schema_body: Value = schema.json().await.unwrap();
    assert_eq!(schema_body["collection"], col);

    // POST /query
    let query = client
        .post(format!("{base}/query"))
        .header("authorization", "Bearer int-read-token-16")
        .header("origin", "https://console.example.com")
        .json(&json!({
            "space_uri": space,
            "repo_did": did,
            "collection": col,
            "q": "Alpha deployment",
            "mode": "fts"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(query.status(), StatusCode::OK);
    assert_eq!(
        query
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://console.example.com")
    );
    let query_body: Value = query.json().await.unwrap();
    assert_eq!(query_body["count"], 1);
    assert_eq!(query_body["records"][0]["rkey"], "note-alpha");

    // POST /aggregate
    let agg = client
        .post(format!("{base}/aggregate"))
        .header("authorization", "Bearer int-read-token-16")
        .json(&json!({
            "space_uri": space,
            "repo_did": did,
            "collection": col,
            "group_by": "env"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(agg.status(), StatusCode::OK);
    let agg_body: Value = agg.json().await.unwrap();
    assert_eq!(agg_body["buckets"].as_array().unwrap().len(), 1);
    assert_eq!(agg_body["buckets"][0]["key"], "prod");
    assert_eq!(agg_body["buckets"][0]["count"], 1);

    // GET /record
    let rec = client
        .get(format!("{base}/record?collection={col}&rkey=note-alpha"))
        .header("authorization", "Bearer int-read-token-16")
        .send()
        .await
        .unwrap();
    assert_eq!(rec.status(), StatusCode::OK);
    let rec_body: Value = rec.json().await.unwrap();
    assert_eq!(rec_body["cid"], "cid-a1");

    // POST /sql: read token -> 403, sql token SELECT -> 200, sql token DELETE -> 400
    let sql_read_denied = client
        .post(format!("{base}/sql"))
        .header("authorization", "Bearer int-read-token-16")
        .json(&json!({ "sql": "SELECT 1 AS ok" }))
        .send()
        .await
        .unwrap();
    assert_eq!(sql_read_denied.status(), StatusCode::FORBIDDEN);

    let sql_ok = client
        .post(format!("{base}/sql"))
        .header("authorization", "Bearer int-sql-token-16")
        .json(&json!({
            "sql": format!("SELECT rkey FROM atproto_records WHERE repo_did = '{did}'")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sql_ok.status(), StatusCode::OK);
    let sql_body: Value = sql_ok.json().await.unwrap();
    assert_eq!(sql_body["rows"][0]["rkey"], "note-alpha");

    let sql_write_blocked = client
        .post(format!("{base}/sql"))
        .header("authorization", "Bearer int-sql-token-16")
        .json(&json!({ "sql": format!("DELETE FROM atproto_records WHERE repo_did = '{did}'") }))
        .send()
        .await
        .unwrap();
    assert_eq!(sql_write_blocked.status(), StatusCode::BAD_REQUEST);

    // POST /mcp: read token gets query_records but not sql_query; sql token gets sql_query
    let mcp_read_query = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer int-read-token-16")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "get_record",
                "arguments": { "collection": col, "rkey": "note-alpha" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_read_query.status(), StatusCode::OK);
    let mcp_read_body: Value = mcp_read_query.json().await.unwrap();
    assert!(mcp_read_body.get("error").is_none());
    assert!(mcp_read_body["result"].is_object());
    assert!(mcp_read_body["result"].get("isError").is_none());
    let mcp_read_payload: Value = serde_json::from_str(
        mcp_read_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_read_payload["cid"], "cid-a1");
    assert_eq!(mcp_read_payload["rkey"], "note-alpha");

    let mcp_read_sql = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer int-read-token-16")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sql_query",
                "arguments": { "sql": "SELECT 1" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_read_sql.status(), StatusCode::OK);
    let mcp_read_sql_body: Value = mcp_read_sql.json().await.unwrap();
    assert_eq!(mcp_read_sql_body["result"]["isError"], true);

    let mcp_sql_ok = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer int-sql-token-16")
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "sql_query",
                "arguments": {
                    "sql": format!("SELECT rkey FROM atproto_records WHERE repo_did = '{did}'")
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_sql_ok.status(), StatusCode::OK);
    let mcp_sql_body: Value = mcp_sql_ok.json().await.unwrap();
    assert!(mcp_sql_body.get("error").is_none());
    assert!(mcp_sql_body["result"].is_object());
    assert!(mcp_sql_body["result"].get("isError").is_none());
    let mcp_sql_payload: Value = serde_json::from_str(
        mcp_sql_body["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mcp_sql_payload["rowCount"], 1);
    assert_eq!(mcp_sql_payload["rows"][0]["rkey"], "note-alpha");

    server.abort();
    emb_server.abort();
    cleanup_repo(&url, did).await;
}
