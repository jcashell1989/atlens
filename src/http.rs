use anyhow::{Context, Result, anyhow, bail};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tower_http::cors::CorsLayer;
use tracing::info;

use crate::embed::Embedder;
use crate::mcp;
use crate::store::{AggregateParams, QueryParams, Store};

const VERIFY_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScope {
    Read,
    Sql,
}

#[derive(Debug, Clone)]
pub struct HashedToken {
    pub name: String,
    pub scope: TokenScope,
    /// Standard Argon2id PHC string (`$argon2id$v=19$...`).
    pub phc_hash: String,
}

impl HashedToken {
    /// Parse comma-separated `name:scope:$argon2id$...` entries.
    /// Note: Argon2id PHC strings contain commas (`m=...,t=...,p=...`), so multiple
    /// entries are separated by `;` (semicolon) or newlines.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>> {
        let mut out = Vec::new();
        for entry in raw
            .split([';', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut parts = entry.splitn(3, ':');
            let name = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("Missing token name (expected name:scope:$argon2id$...)"))?
                .to_string();
            let scope_str = parts
                .next()
                .map(str::trim)
                .ok_or_else(|| anyhow!("Missing token scope for '{name}'"))?;
            let phc = parts
                .next()
                .map(str::trim)
                .ok_or_else(|| anyhow!("Missing Argon2id PHC hash for '{name}'"))?;

            let scope = match scope_str {
                "read" => TokenScope::Read,
                "sql" | "read+sql" => TokenScope::Sql,
                other => bail!("Invalid token scope '{other}' (expected 'read' or 'sql')"),
            };

            let parsed = PasswordHash::new(phc)
                .map_err(|e| anyhow!("Invalid Argon2id PHC hash for '{name}': {e}"))?;
            if parsed.algorithm.as_str() != "argon2id" {
                bail!(
                    "Unsupported hash algorithm '{}' for '{name}' (only argon2id is accepted)",
                    parsed.algorithm
                );
            }

            out.push(Self {
                name,
                scope,
                phc_hash: phc.to_string(),
            });
        }
        Ok(out)
    }

    /// Hash a plaintext token with Argon2id and a fresh CSPRNG salt.
    pub fn from_plaintext(name: &str, scope: TokenScope, token: &str) -> Result<Self> {
        let phc_hash = hash_token_argon2id(token)?;
        Ok(Self {
            name: name.to_string(),
            scope,
            phc_hash,
        })
    }
}

pub fn hash_token_argon2id(token: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(token.as_bytes(), &salt)
        .map_err(|e| anyhow!("Argon2id hashing failed: {e}"))?
        .to_string();
    Ok(hash)
}

/// Generate a fresh 256-bit CSPRNG opaque token (`atlens_<64 hex chars>`) and its Argon2id PHC hash.
pub fn mint_token() -> Result<(String, String)> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let raw = format!("atlens_{}", hex::encode(bytes));
    let phc = hash_token_argon2id(&raw)?;
    Ok((raw, phc))
}

#[derive(Clone)]
struct CachedAuth {
    name: String,
    scope: TokenScope,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct TokenVerifier {
    tokens: Arc<Vec<HashedToken>>,
    /// Per-process random 256-bit BLAKE3 key for indexing the hot verification cache in RAM.
    cache_key: [u8; 32],
    cache: Arc<RwLock<HashMap<[u8; 32], CachedAuth>>>,
}

impl TokenVerifier {
    pub fn new(tokens: Vec<HashedToken>) -> Self {
        let mut cache_key = [0u8; 32];
        OsRng.fill_bytes(&mut cache_key);
        Self {
            tokens: Arc::new(tokens),
            cache_key,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn is_open(&self) -> bool {
        self.tokens.is_empty()
    }

    fn verify(&self, raw_token: &str) -> Option<(String, TokenScope)> {
        let key_digest: [u8; 32] = *blake3::keyed_hash(&self.cache_key, raw_token.as_bytes()).as_bytes();
        let now = Instant::now();

        // 1. Fast path: ephemeral keyed-BLAKE3 in-memory cache
        if let Ok(guard) = self.cache.read()
            && let Some(entry) = guard.get(&key_digest)
            && entry.expires_at > now
        {
            return Some((entry.name.clone(), entry.scope));
        }

        // 2. Slow path: full Argon2id verification against configured PHC hashes
        let argon2 = Argon2::default();
        for tok in self.tokens.iter() {
            if let Ok(parsed) = PasswordHash::new(&tok.phc_hash)
                && argon2.verify_password(raw_token.as_bytes(), &parsed).is_ok()
            {
                if let Ok(mut guard) = self.cache.write() {
                    guard.retain(|_, v| v.expires_at > now);
                    guard.insert(
                        key_digest,
                        CachedAuth {
                            name: tok.name.clone(),
                            scope: tok.scope,
                            expires_at: now + VERIFY_CACHE_TTL,
                        },
                    );
                }
                return Some((tok.name.clone(), tok.scope));
            }
        }
        None
    }

    /// Async verification that checks the in-memory BLAKE3 cache immediately and
    /// offloads CPU-bound Argon2id verification to Tokio's blocking thread pool.
    async fn verify_async(&self, raw_token: &str) -> Option<(String, TokenScope)> {
        let key_digest: [u8; 32] =
            *blake3::keyed_hash(&self.cache_key, raw_token.as_bytes()).as_bytes();
        let now = Instant::now();
        if let Ok(guard) = self.cache.read()
            && let Some(entry) = guard.get(&key_digest)
            && entry.expires_at > now
        {
            return Some((entry.name.clone(), entry.scope));
        }

        let verifier = self.clone();
        let owned = raw_token.to_string();
        tokio::task::spawn_blocking(move || verifier.verify(&owned))
            .await
            .ok()
            .flatten()
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let header = headers.get("authorization")?.to_str().ok()?.trim();
    if header.len() >= 7 && header[..7].eq_ignore_ascii_case("bearer ") {
        let tok = header[7..].trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

pub fn ensure_bind_auth_policy(
    addr: &SocketAddr,
    is_open: bool,
    allow_unauthenticated: bool,
) -> Result<()> {
    if is_open && !addr.ip().is_loopback() && !allow_unauthenticated {
        bail!(
            "Refusing to bind non-loopback address {addr} without authentication tokens. \
             Configure ATLENS_API_TOKENS (via `atlens mint-token`), bind a loopback address \
             (e.g. 127.0.0.1:3100), or pass --allow-unauthenticated if running behind a trusted auth proxy."
        );
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub enable_sql: bool,
    pub verifier: TokenVerifier,
    pub embedder: Option<Embedder>,
}

impl AppState {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<(String, TokenScope), Response> {
        if self.verifier.is_open() {
            return Ok(("open".to_string(), TokenScope::Sql));
        }
        let Some(raw_token) = extract_bearer_token(headers) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Missing Bearer token" })),
            )
                .into_response());
        };
        match self.verifier.verify_async(raw_token).await {
            None => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid Bearer token" })),
            )
                .into_response()),
            Some((name, scope)) => Ok((name, scope)),
        }
    }

    async fn authorize(&self, headers: &HeaderMap, required: TokenScope) -> Result<(), Response> {
        let (name, scope) = self.authenticate(headers).await?;
        if required == TokenScope::Sql && scope != TokenScope::Sql {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": format!("Token '{name}' lacks 'sql' scope") })),
            )
                .into_response());
        }
        Ok(())
    }
}

struct ApiError(anyhow::Error);

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}

#[derive(Deserialize)]
struct DescribeQuery {
    space: Option<String>,
}

#[derive(Deserialize)]
struct GetRecordQuery {
    space: String,
    did: String,
    collection: String,
    rkey: String,
}

#[derive(Deserialize)]
struct SqlRequest {
    sql: String,
    max_rows: Option<usize>,
}

pub fn router(state: AppState, cors_origins: &[String]) -> Result<Router> {
    let mut app = Router::new()
        .route("/healthz", get(health))
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/collections", get(list_collections))
        .route("/collections/{collection}", get(describe_collection))
        .route("/query", post(query_records))
        .route("/aggregate", post(aggregate_records))
        .route("/record", get(get_record))
        .route("/sql", post(run_sql))
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
        .with_state(state);

    if !cors_origins.is_empty() {
        let parsed: Vec<HeaderValue> = cors_origins
            .iter()
            .map(|o| {
                HeaderValue::from_str(o.trim())
                    .with_context(|| format!("Invalid CORS origin: '{o}'"))
            })
            .collect::<Result<Vec<_>>>()?;
        let cors = CorsLayer::new()
            .allow_origin(parsed)
            .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
        app = app.layer(cors);
    }

    Ok(app)
}

#[allow(clippy::too_many_arguments)]
pub async fn serve(
    bind: &str,
    store: Store,
    enable_sql: bool,
    tokens: Vec<HashedToken>,
    embedder: Option<Embedder>,
    allow_unauthenticated: bool,
    cors_origins: Vec<String>,
) -> Result<()> {
    let addr: SocketAddr = bind.parse().context("Invalid bind address")?;
    let verifier = TokenVerifier::new(tokens);
    ensure_bind_auth_policy(&addr, verifier.is_open(), allow_unauthenticated)?;
    let auth_mode = if verifier.is_open() {
        if addr.ip().is_loopback() {
            "open (loopback only)"
        } else {
            "open (--allow-unauthenticated)"
        }
    } else {
        "argon2id+blake3-cache"
    };
    let app = router(
        AppState {
            store,
            enable_sql,
            verifier,
            embedder,
        },
        &cors_origins,
    )?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, auth_mode, "atlens HTTP query server listening");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "service": "atlens" }))
}

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    Ok(Json(state.store.status().await?).into_response())
}

async fn list_collections(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    let cols = state.store.list_collections().await?;
    Ok(Json(json!({ "collections": cols })).into_response())
}

async fn describe_collection(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(collection): Path<String>,
    Query(q): Query<DescribeQuery>,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    let desc = state
        .store
        .describe_collection(&collection, q.space.as_deref())
        .await?;
    Ok(Json(serde_json::to_value(desc).unwrap_or(Value::Null)).into_response())
}

async fn query_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(params): Json<QueryParams>,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    let hits = state
        .store
        .query_records(&params, state.embedder.as_ref())
        .await?;
    Ok(Json(json!({ "count": hits.len(), "records": hits })).into_response())
}

async fn aggregate_records(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(params): Json<AggregateParams>,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    let buckets = state.store.aggregate_records(&params).await?;
    Ok(Json(json!({ "buckets": buckets })).into_response())
}

async fn get_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GetRecordQuery>,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Read).await {
        return Ok(resp);
    }
    match state
        .store
        .get_record(&q.space, &q.did, &q.collection, &q.rkey)
        .await?
    {
        Some(detail) => Ok(Json(detail).into_response()),
        None => Ok((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Record not found" })),
        )
            .into_response()),
    }
}

async fn run_sql(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SqlRequest>,
) -> Result<Response, ApiError> {
    if let Err(resp) = state.authorize(&headers, TokenScope::Sql).await {
        return Ok(resp);
    }
    if !state.enable_sql {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Read-only SQL endpoint is disabled" })),
        )
            .into_response());
    }
    let out = state
        .store
        .read_only_sql(&req.sql, req.max_rows.unwrap_or(100))
        .await?;
    Ok(Json(out).into_response())
}

/// Stateless Streamable HTTP MCP endpoint (`POST /mcp`), compatible with
/// MCP 2024-11-05 / 2025-03-26 / 2025-06-18 Streamable HTTP clients.
async fn mcp_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    let (_name, scope) = match state.authenticate(&headers).await {
        Ok(auth) => auth,
        Err(resp) => return Ok(resp),
    };
    let allow_sql = state.enable_sql && scope == TokenScope::Sql;

    match payload {
        Value::Array(batch) => {
            let mut responses = Vec::new();
            for item in batch {
                if let Some(resp) =
                    mcp::handle_message(&state.store, allow_sql, state.embedder.as_ref(), item)
                        .await
                {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                Ok(StatusCode::ACCEPTED.into_response())
            } else {
                Ok(Json(Value::Array(responses)).into_response())
            }
        }
        single => {
            match mcp::handle_message(&state.store, allow_sql, state.embedder.as_ref(), single).await
            {
                Some(resp) => Ok(Json(resp).into_response()),
                None => Ok(StatusCode::ACCEPTED.into_response()),
            }
        }
    }
}

async fn mcp_get() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "error": "Stateless Streamable HTTP MCP server: use POST /mcp" })),
    )
        .into_response()
}

async fn mcp_delete() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mints_parses_and_verifies_argon2id_tokens_with_blake3_cache() {
        let (read_raw, read_phc) = mint_token().unwrap();
        let (sql_raw, sql_phc) = mint_token().unwrap();
        let spec = format!("reader:read:{read_phc};admin:sql:{sql_phc}");
        let parsed = HashedToken::parse_list(&spec).unwrap();
        assert_eq!(parsed.len(), 2);

        let verifier = TokenVerifier::new(parsed);
        // Cold Argon2id check
        assert_eq!(
            verifier.verify(&read_raw),
            Some(("reader".to_string(), TokenScope::Read))
        );
        // Warm keyed-BLAKE3 cache hit
        assert_eq!(
            verifier.verify(&read_raw),
            Some(("reader".to_string(), TokenScope::Read))
        );
        assert_eq!(
            verifier.verify(&sql_raw),
            Some(("admin".to_string(), TokenScope::Sql))
        );
        assert_eq!(verifier.verify("wrong-token"), None);
    }

    #[test]
    fn rejects_unauthenticated_non_loopback_bind_unless_explicit() {
        let loopback: SocketAddr = "127.0.0.1:3100".parse().unwrap();
        let all_ifaces: SocketAddr = "0.0.0.0:3100".parse().unwrap();

        assert!(ensure_bind_auth_policy(&loopback, true, false).is_ok());
        assert!(ensure_bind_auth_policy(&all_ifaces, false, false).is_ok());
        assert!(ensure_bind_auth_policy(&all_ifaces, true, false).is_err());
        assert!(ensure_bind_auth_policy(&all_ifaces, true, true).is_ok());
    }

    #[test]
    fn extracts_bearer_token_case_insensitively() {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("bearer my_tok"));
        assert_eq!(extract_bearer_token(&h), Some("my_tok"));

        h.insert("authorization", HeaderValue::from_static("Bearer my_tok_2"));
        assert_eq!(extract_bearer_token(&h), Some("my_tok_2"));

        h.insert("authorization", HeaderValue::from_static("Basic abc"));
        assert_eq!(extract_bearer_token(&h), None);
    }
}
