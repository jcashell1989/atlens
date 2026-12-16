use anyhow::{Context, Result, anyhow, bail};
use argon2::{
    Argon2,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

use crate::embed::Embedder;
use crate::mcp;
use crate::store::{AggregateParams, InputError, QueryParams, Store};

const VERIFY_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_VERIFY_CACHE_ENTRIES: usize = 1024;
const MAX_BEARER_TOKEN_BYTES: usize = 512;
const ARGON2_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
const MAX_MCP_BATCH_SIZE: usize = 64;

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
        for line in raw.lines() {
            let trimmed_line = line.trim();
            if trimmed_line.is_empty() || trimmed_line.starts_with('#') {
                continue;
            }
            for entry in trimmed_line
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut parts = entry.splitn(3, ':');
                let name = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        anyhow!("Missing token name (expected name:scope:$argon2id$...)")
                    })?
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

/// Validate a token label and format a `name:scope:$argon2id$...` entry as a
/// single-quoted `.env` assignment so Docker Compose and dotenv loaders do not
/// interpolate `$argon2id`, `$v`, `$m`, etc.
pub fn validate_token_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        bail!("Token name cannot be empty");
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | ';' | '#' | '\'' | '"'))
    {
        bail!(
            "Invalid token name '{trimmed}': must not contain whitespace, control characters, quotes, ':', ';', or '#'"
        );
    }
    Ok(trimmed.to_string())
}

/// Format a `name:scope:$argon2id$...` entry as a single-quoted `.env` assignment.
pub fn format_dotenv_token_entry(entry: &str) -> Result<String> {
    if entry.chars().any(|c| matches!(c, '\'' | '\n' | '\r')) {
        bail!("Token entry cannot contain single quotes or newlines for .env formatting");
    }
    Ok(format!("ATLENS_API_TOKENS='{entry}'"))
}

#[derive(Clone)]
struct CachedAuth {
    name: String,
    scope: TokenScope,
    expires_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VerifyOutcome {
    Valid(String, TokenScope),
    Invalid,
    RateLimited,
}

#[derive(Clone)]
pub struct TokenVerifier {
    tokens: Arc<Vec<HashedToken>>,
    /// Per-process random 256-bit BLAKE3 key for indexing the hot verification cache in RAM.
    cache_key: [u8; 32],
    cache: Arc<RwLock<HashMap<[u8; 32], CachedAuth>>>,
    /// Bounds concurrent CPU/memory-heavy Argon2id cache-miss checks (~19 MiB each).
    verify_semaphore: Arc<Semaphore>,
}

impl TokenVerifier {
    pub fn new(tokens: Vec<HashedToken>) -> Self {
        let default_permits = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4);
        Self::with_max_concurrent_verifications(tokens, default_permits)
    }

    pub fn with_max_concurrent_verifications(
        tokens: Vec<HashedToken>,
        max_concurrent: usize,
    ) -> Self {
        let mut cache_key = [0u8; 32];
        OsRng.fill_bytes(&mut cache_key);
        Self {
            tokens: Arc::new(tokens),
            cache_key,
            cache: Arc::new(RwLock::new(HashMap::new())),
            verify_semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn is_open(&self) -> bool {
        self.tokens.is_empty()
    }

    fn check_cache(&self, key_digest: &[u8; 32]) -> Option<(String, TokenScope)> {
        let now = Instant::now();
        if let Ok(guard) = self.cache.read()
            && let Some(entry) = guard.get(key_digest)
            && entry.expires_at > now
        {
            return Some((entry.name.clone(), entry.scope));
        }
        None
    }

    fn verify(&self, raw_token: &str) -> Option<(String, TokenScope)> {
        if raw_token.is_empty() || raw_token.len() > MAX_BEARER_TOKEN_BYTES {
            return None;
        }
        let key_digest: [u8; 32] =
            *blake3::keyed_hash(&self.cache_key, raw_token.as_bytes()).as_bytes();

        // 1. Fast path: ephemeral keyed-BLAKE3 in-memory cache
        if let Some(hit) = self.check_cache(&key_digest) {
            return Some(hit);
        }

        // 2. Slow path: full Argon2id verification against configured PHC hashes
        let argon2 = Argon2::default();
        for tok in self.tokens.iter() {
            if let Ok(parsed) = PasswordHash::new(&tok.phc_hash)
                && argon2
                    .verify_password(raw_token.as_bytes(), &parsed)
                    .is_ok()
            {
                let now = Instant::now();
                if let Ok(mut guard) = self.cache.write() {
                    guard.retain(|_, v| v.expires_at > now);
                    if guard.len() >= MAX_VERIFY_CACHE_ENTRIES {
                        guard.clear();
                    }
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
    /// gates CPU/memory-bound Argon2id cache misses behind a bounded semaphore.
    async fn verify_async(&self, raw_token: &str) -> VerifyOutcome {
        if raw_token.is_empty() || raw_token.len() > MAX_BEARER_TOKEN_BYTES {
            return VerifyOutcome::Invalid;
        }
        let key_digest: [u8; 32] =
            *blake3::keyed_hash(&self.cache_key, raw_token.as_bytes()).as_bytes();
        if let Some((name, scope)) = self.check_cache(&key_digest) {
            return VerifyOutcome::Valid(name, scope);
        }

        let Ok(Ok(permit)) = tokio::time::timeout(
            ARGON2_ACQUIRE_TIMEOUT,
            self.verify_semaphore.clone().acquire_owned(),
        )
        .await
        else {
            return VerifyOutcome::RateLimited;
        };

        if let Some((name, scope)) = self.check_cache(&key_digest) {
            return VerifyOutcome::Valid(name, scope);
        }

        let verifier = self.clone();
        let owned = raw_token.to_string();
        // Move `permit` into the blocking closure so cancelled HTTP requests cannot release
        // the semaphore slot while the OS thread is still computing Argon2id.
        match tokio::task::spawn_blocking(move || {
            let _held_permit = permit;
            verifier.verify(&owned)
        })
        .await
        {
            Ok(Some((name, scope))) => VerifyOutcome::Valid(name, scope),
            _ => VerifyOutcome::Invalid,
        }
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let header = headers.get("authorization")?.to_str().ok()?.trim();
    if header.len() >= 7 && header[..7].eq_ignore_ascii_case("bearer ") {
        let tok = header[7..].trim();
        if !tok.is_empty() && tok.len() <= MAX_BEARER_TOKEN_BYTES {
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

#[derive(Debug, Default)]
struct SyncHealthInner {
    interval_secs: u64,
    last_success_at: Option<DateTime<Utc>>,
    last_error_at: Option<DateTime<Utc>>,
    consecutive_failures: u32,
}

/// Thread-safe tracker for background sync loop health surfaced by `/readyz`.
/// Intentionally stores only timestamps and failure counts (never raw error text)
/// so unauthenticated readiness probes cannot leak upstream URLs or credentials.
#[derive(Clone, Debug)]
pub struct SyncHealth {
    inner: Arc<RwLock<SyncHealthInner>>,
}

impl SyncHealth {
    pub fn new(interval_secs: u64) -> Self {
        Self {
            inner: Arc::new(RwLock::new(SyncHealthInner {
                interval_secs,
                ..Default::default()
            })),
        }
    }

    pub fn record_success(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.last_success_at = Some(Utc::now());
            guard.consecutive_failures = 0;
        }
    }

    pub fn record_failure(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.last_error_at = Some(Utc::now());
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        }
    }

    fn snapshot(&self) -> Value {
        if let Ok(guard) = self.inner.read() {
            let stale = guard.interval_secs > 0
                && guard.last_success_at.is_some_and(|ts| {
                    let max_age_secs = i64::try_from(guard.interval_secs.saturating_mul(3).max(60))
                        .unwrap_or(i64::MAX);
                    (Utc::now() - ts).num_seconds() > max_age_secs
                });
            let healthy = guard.consecutive_failures == 0 && !stale;
            json!({
                "enabled": true,
                "healthy": healthy,
                "stale": stale,
                "intervalSecs": guard.interval_secs,
                "consecutiveFailures": guard.consecutive_failures,
                "lastSuccessAt": guard.last_success_at,
                "lastErrorAt": guard.last_error_at,
            })
        } else {
            json!({ "enabled": true, "healthy": false })
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub enable_sql: bool,
    pub verifier: TokenVerifier,
    pub embedder: Option<Embedder>,
    pub sync_health: Option<SyncHealth>,
}

impl AppState {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<(String, TokenScope), Response> {
        if self.verifier.is_open() {
            return Ok(("open".to_string(), TokenScope::Sql));
        }
        let Some(raw_token) = extract_bearer_token(headers) else {
            let has_auth_header = headers.contains_key("authorization");
            let msg = if has_auth_header {
                "Invalid Bearer token"
            } else {
                "Missing Bearer token"
            };
            return Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response());
        };
        match self.verifier.verify_async(raw_token).await {
            VerifyOutcome::Valid(name, scope) => Ok((name, scope)),
            VerifyOutcome::Invalid => Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid Bearer token" })),
            )
                .into_response()),
            VerifyOutcome::RateLimited => Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "Too many concurrent authentication attempts" })),
            )
                .into_response()),
        }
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
        if let Some(input_err) = self.0.downcast_ref::<InputError>() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": input_err.to_string() })),
            )
                .into_response();
        }
        error!(error = ?self.0, "HTTP handler failed with internal error");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Internal server error" })),
        )
            .into_response()
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct DescribeQuery {
    space: Option<String>,
}

#[derive(Deserialize)]
struct GetRecordQuery {
    space: Option<String>,
    did: Option<String>,
    collection: String,
    rkey: String,
}

#[derive(Deserialize)]
struct SqlRequest {
    sql: String,
    max_rows: Option<usize>,
}

#[derive(Clone, Debug)]
struct AuthenticatedClient {
    name: String,
    scope: TokenScope,
}

async fn require_authenticated(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    match state.authenticate(req.headers()).await {
        Ok((name, scope)) => {
            req.extensions_mut()
                .insert(AuthenticatedClient { name, scope });
            next.run(req).await
        }
        Err(resp) => resp,
    }
}

pub fn router(state: AppState, cors_origins: &[String]) -> Result<Router> {
    let public_routes = Router::new()
        .route("/healthz", get(health))
        .route("/health", get(health))
        .route("/readyz", get(ready));

    let protected_routes = Router::new()
        .route("/status", get(status))
        .route("/collections", get(list_collections))
        .route("/collections/{collection}", get(describe_collection))
        .route("/query", post(query_records))
        .route("/aggregate", post(aggregate_records))
        .route("/record", get(get_record))
        .route("/sql", post(run_sql))
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_authenticated,
        ));

    let mut app = public_routes
        .merge(protected_routes)
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
        .layer(middleware::from_fn(security_headers))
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
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                HeaderName::from_static("mcp-protocol-version"),
            ]);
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
    serve_with_shutdown(
        bind,
        store,
        enable_sql,
        tokens,
        embedder,
        allow_unauthenticated,
        cors_origins,
        None,
        std::future::pending::<()>(),
    )
    .await
}

/// A validated and bound HTTP server ready to accept traffic.
/// Separating [`BoundServer::bind`] from [`BoundServer::serve_with_shutdown`] lets callers
/// validate bind addresses, auth policy, CORS origins, and port availability *before*
/// spawning background sync or embedding tasks.
pub struct BoundServer {
    listener: tokio::net::TcpListener,
    app: Router,
    addr: SocketAddr,
    auth_mode: &'static str,
}

impl BoundServer {
    #[allow(clippy::too_many_arguments)]
    pub async fn bind(
        bind: &str,
        store: Store,
        enable_sql: bool,
        tokens: Vec<HashedToken>,
        embedder: Option<Embedder>,
        allow_unauthenticated: bool,
        cors_origins: Vec<String>,
        sync_health: Option<SyncHealth>,
    ) -> Result<Self> {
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
                sync_health,
            },
            &cors_origins,
        )?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let bound_addr = listener.local_addr().unwrap_or(addr);
        Ok(Self {
            listener,
            app,
            addr: bound_addr,
            auth_mode,
        })
    }

    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        info!(addr = %self.addr, auth_mode = self.auth_mode, "atlens HTTP query server listening");
        axum::serve(self.listener, self.app)
            .with_graceful_shutdown(shutdown)
            .await?;
        info!("atlens HTTP query server shut down cleanly");
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_with_shutdown<F>(
    bind: &str,
    store: Store,
    enable_sql: bool,
    tokens: Vec<HashedToken>,
    embedder: Option<Embedder>,
    allow_unauthenticated: bool,
    cors_origins: Vec<String>,
    sync_health: Option<SyncHealth>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    BoundServer::bind(
        bind,
        store,
        enable_sql,
        tokens,
        embedder,
        allow_unauthenticated,
        cors_origins,
        sync_health,
    )
    .await?
    .serve_with_shutdown(shutdown)
    .await
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "service": "atlens" }))
}

async fn ready(State(state): State<AppState>) -> Response {
    let db_ok = tokio::time::timeout(Duration::from_secs(2), state.store.ping())
        .await
        .map(|res| res.is_ok())
        .unwrap_or(false);

    let bg_sync = match &state.sync_health {
        Some(h) => h.snapshot(),
        None => json!({ "enabled": false }),
    };

    let status = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ok": db_ok,
            "service": "atlens",
            "database": if db_ok { "ok" } else { "error" },
            "backgroundSync": bg_sync,
        })),
    )
        .into_response()
}

async fn status(State(state): State<AppState>) -> Result<Response, ApiError> {
    Ok(Json(state.store.status().await?).into_response())
}

async fn list_collections(State(state): State<AppState>) -> Result<Response, ApiError> {
    let cols = state.store.list_collections().await?;
    Ok(Json(json!({ "collections": cols })).into_response())
}

async fn describe_collection(
    State(state): State<AppState>,
    Path(collection): Path<String>,
    Query(q): Query<DescribeQuery>,
) -> Result<Response, ApiError> {
    let desc = state
        .store
        .describe_collection(&collection, q.space.as_deref())
        .await?;
    Ok(Json(serde_json::to_value(desc).unwrap_or(Value::Null)).into_response())
}

async fn query_records(
    State(state): State<AppState>,
    Json(params): Json<QueryParams>,
) -> Result<Response, ApiError> {
    let hits = state
        .store
        .query_records(&params, state.embedder.as_ref())
        .await?;
    Ok(Json(json!({ "count": hits.len(), "records": hits })).into_response())
}

async fn aggregate_records(
    State(state): State<AppState>,
    Json(params): Json<AggregateParams>,
) -> Result<Response, ApiError> {
    let buckets = state.store.aggregate_records(&params).await?;
    Ok(Json(json!({ "buckets": buckets })).into_response())
}

async fn get_record(
    State(state): State<AppState>,
    Query(q): Query<GetRecordQuery>,
) -> Result<Response, ApiError> {
    match state
        .store
        .get_record_optional(q.space.as_deref(), q.did.as_deref(), &q.collection, &q.rkey)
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
    Extension(client): Extension<AuthenticatedClient>,
    Json(req): Json<SqlRequest>,
) -> Result<Response, ApiError> {
    if client.scope != TokenScope::Sql {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": format!("Token '{}' lacks 'sql' scope", client.name) })),
        )
            .into_response());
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
    Extension(client): Extension<AuthenticatedClient>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    let mut version_headers = headers.get_all("mcp-protocol-version").iter();
    let protocol_version = match (version_headers.next(), version_headers.next()) {
        (Some(_), Some(_)) => {
            return Err(ApiError(anyhow::Error::new(InputError(
                "Duplicate MCP-Protocol-Version header".to_string(),
            ))));
        }
        (Some(raw), None) => {
            let v = raw.to_str().map(str::trim).map_err(|_| {
                ApiError(anyhow::Error::new(InputError(
                    "Invalid MCP-Protocol-Version header".to_string(),
                )))
            })?;
            if !mcp::SUPPORTED_PROTOCOL_VERSIONS.contains(&v) {
                return Err(ApiError(anyhow::Error::new(InputError(format!(
                    "Unsupported MCP-Protocol-Version '{v}' (supported: {})",
                    mcp::SUPPORTED_PROTOCOL_VERSIONS.join(", ")
                )))));
            }
            Some(v)
        }
        (None, _) => None,
    };

    let allow_sql = state.enable_sql && client.scope == TokenScope::Sql;

    match payload {
        Value::Array(batch) => {
            if protocol_version == Some("2025-06-18") {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32600,
                            "message": "JSON-RPC batch requests are not supported under MCP protocol version 2025-06-18"
                        }
                    })),
                )
                    .into_response());
            }
            if batch.is_empty() {
                return Ok((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "Invalid Request: empty JSON-RPC batch" }
                    })),
                )
                    .into_response());
            }
            if batch.len() > MAX_MCP_BATCH_SIZE {
                return Err(ApiError(anyhow::Error::new(InputError(format!(
                    "MCP batch size {} exceeds maximum of {MAX_MCP_BATCH_SIZE}",
                    batch.len()
                )))));
            }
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
            match mcp::handle_message(&state.store, allow_sql, state.embedder.as_ref(), single)
                .await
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

        let oversized = format!("Bearer {}", "a".repeat(MAX_BEARER_TOKEN_BYTES + 1));
        h.insert("authorization", HeaderValue::from_str(&oversized).unwrap());
        assert_eq!(extract_bearer_token(&h), None);
    }

    #[tokio::test]
    async fn rate_limits_concurrent_argon2id_cache_misses_while_allowing_cached_tokens() {
        let (read_raw, read_phc) = mint_token().unwrap();
        let parsed = HashedToken::parse_list(&format!("reader:read:{read_phc}")).unwrap();
        let verifier = TokenVerifier::with_max_concurrent_verifications(parsed, 1);

        // Warm the keyed-BLAKE3 cache for the valid token
        assert_eq!(
            verifier.verify_async(&read_raw).await,
            VerifyOutcome::Valid("reader".to_string(), TokenScope::Read)
        );

        // Hold the single Argon2id slow-path permit to simulate an active flood
        let _held = verifier
            .verify_semaphore
            .clone()
            .acquire_owned()
            .await
            .unwrap();

        // Cached valid token bypasses the semaphore and returns immediately
        assert_eq!(
            verifier.verify_async(&read_raw).await,
            VerifyOutcome::Valid("reader".to_string(), TokenScope::Read)
        );

        // Uncached invalid token times out cleanly with RateLimited instead of spawning unbounded Argon2id threads
        assert_eq!(
            verifier.verify_async("invalid-flood-token").await,
            VerifyOutcome::RateLimited
        );
    }

    #[tokio::test]
    async fn sanitizes_internal_errors_while_preserving_input_validation_errors() {
        let bad_req = ApiError(anyhow::Error::new(InputError(
            "Only SELECT or WITH ... SELECT queries are allowed".to_string(),
        )))
        .into_response();
        assert_eq!(bad_req.status(), StatusCode::BAD_REQUEST);

        let internal = ApiError(anyhow::anyhow!(
            "pool timed out connecting to postgres://atlens:supersecret@db:5432/atlens"
        ))
        .into_response();
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body_bytes = axum::body::to_bytes(internal.into_body(), 4096)
            .await
            .unwrap();
        let body_str = String::from_utf8_lossy(&body_bytes);
        assert!(!body_str.contains("supersecret"));
        assert!(body_str.contains("Internal server error"));
    }

    #[test]
    fn parses_tokens_file_with_comments_and_blank_lines() {
        let (_raw, phc) = mint_token().unwrap();
        let file_content =
            format!("# Scoped tokens for production\n\nreader:read:{phc}\n# trailing comment\n");
        let parsed = HashedToken::parse_list(&file_content).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "reader");
    }

    #[test]
    fn formats_single_quoted_dotenv_token_entry() {
        let (_raw, phc) = mint_token().unwrap();
        let entry = format!("reader:read:{phc}");
        let dotenv = format_dotenv_token_entry(&entry).unwrap();
        assert!(dotenv.starts_with("ATLENS_API_TOKENS='reader:read:$argon2id$"));
        assert!(dotenv.ends_with('\''));
        assert_eq!(dotenv, format!("ATLENS_API_TOKENS='{entry}'"));

        assert_eq!(validate_token_name(" reader-1 ").unwrap(), "reader-1");
        assert!(validate_token_name("").is_err());
        assert!(validate_token_name("   ").is_err());
        assert!(validate_token_name("alice's").is_err());
        assert!(validate_token_name("#comment\nreader").is_err());
        assert!(validate_token_name("bad:name").is_err());
        assert!(validate_token_name("bad;name").is_err());
        assert!(format_dotenv_token_entry("alice's:read:$argon2id$x").is_err());
        assert!(format_dotenv_token_entry("a\nb:read:$argon2id$x").is_err());
    }

    #[tokio::test]
    async fn router_enforces_auth_scopes_cors_disable_sql_and_mcp_protocol_without_db() {
        let store = Store::connect_lazy_unreachable_for_test();
        let read_token =
            HashedToken::from_plaintext("reader", TokenScope::Read, "read-secret-16").unwrap();
        let sql_token =
            HashedToken::from_plaintext("analyst", TokenScope::Sql, "sql-secret-16").unwrap();

        let app = router(
            AppState {
                store: store.clone(),
                enable_sql: false,
                verifier: TokenVerifier::new(vec![read_token.clone(), sql_token.clone()]),
                embedder: None,
                sync_health: None,
            },
            &["https://app.example.com".to_string()],
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Public /health and /healthz require no auth
        let h = client.get(format!("{base}/healthz")).send().await.unwrap();
        assert_eq!(h.status(), StatusCode::OK);
        let h_body: Value = h.json().await.unwrap();
        assert_eq!(h_body["ok"], true);

        // 2. Protected routes reject missing and invalid bearer tokens with 401
        let unauth = client.get(format!("{base}/status")).send().await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let bad_auth = client
            .get(format!("{base}/status"))
            .header("authorization", "Bearer wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

        // 3. CORS preflight & Access-Control-Allow-Origin for configured origin only
        let cors_ok = client
            .request(reqwest::Method::OPTIONS, format!("{base}/mcp"))
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "authorization, content-type, mcp-protocol-version",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(
            cors_ok
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );

        let cors_denied = client
            .get(format!("{base}/healthz"))
            .header("origin", "https://evil.example.net")
            .send()
            .await
            .unwrap();
        assert!(
            cors_denied
                .headers()
                .get("access-control-allow-origin")
                .is_none()
        );

        // 4. `read` token is forbidden from POST /sql (403)
        let read_on_sql = client
            .post(format!("{base}/sql"))
            .header("authorization", "Bearer read-secret-16")
            .json(&json!({"sql": "SELECT 1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(read_on_sql.status(), StatusCode::FORBIDDEN);

        // 5. `sql` token is blocked when enable_sql = false (403)
        let sql_disabled = client
            .post(format!("{base}/sql"))
            .header("authorization", "Bearer sql-secret-16")
            .json(&json!({"sql": "SELECT 1"}))
            .send()
            .await
            .unwrap();
        assert_eq!(sql_disabled.status(), StatusCode::FORBIDDEN);
        let sql_disabled_body: Value = sql_disabled.json().await.unwrap();
        assert!(
            sql_disabled_body["error"]
                .as_str()
                .unwrap()
                .contains("disabled")
        );

        // 6. `/mcp` with `read` token: initialize, tools/list (omits sql_query), notification 202,
        //    invalid protocol version 400, and 2025-06-18 batch rejection 400
        let mcp_init = client
            .post(format!("{base}/mcp"))
            .header("authorization", "Bearer read-secret-16")
            .header("origin", "https://app.example.com")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_init.status(), StatusCode::OK);
        assert_eq!(
            mcp_init
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://app.example.com")
        );
        let init_body: Value = mcp_init.json().await.unwrap();
        assert_eq!(init_body["result"]["protocolVersion"], "2025-06-18");

        let mcp_notif = client
            .post(format!("{base}/mcp"))
            .header("authorization", "Bearer read-secret-16")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_notif.status(), StatusCode::ACCEPTED);

        let mcp_bad_ver = client
            .post(format!("{base}/mcp"))
            .header("authorization", "Bearer read-secret-16")
            .header("MCP-Protocol-Version", "1999-01-01")
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_bad_ver.status(), StatusCode::BAD_REQUEST);

        let mcp_batch_2025 = client
            .post(format!("{base}/mcp"))
            .header("authorization", "Bearer read-secret-16")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!([{"jsonrpc": "2.0", "id": 3, "method": "ping"}]))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_batch_2025.status(), StatusCode::BAD_REQUEST);

        let mcp_tools = client
            .post(format!("{base}/mcp"))
            .header("authorization", "Bearer read-secret-16")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_tools.status(), StatusCode::OK);
        let tools_body: Value = mcp_tools.json().await.unwrap();
        let tools = tools_body["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().all(|t| t["name"] != "sql_query"));

        server.abort();
    }

    #[tokio::test]
    async fn mcp_http_enforces_2025_06_18_header_and_batch_rules_and_optional_record_lookup() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let sync_health = SyncHealth::new(30);
        sync_health.record_success();
        let app = router(
            AppState {
                store: store.clone(),
                enable_sql: false,
                verifier: TokenVerifier::new(Vec::new()),
                embedder: None,
                sync_health: Some(sync_health.clone()),
            },
            &[],
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Unsupported MCP-Protocol-Version -> 400 Bad Request
        let bad_ver = client
            .post(format!("{base}/mcp"))
            .header("MCP-Protocol-Version", "1999-01-01")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

        // 1b. Duplicate MCP-Protocol-Version headers -> 400 Bad Request
        let dup_ver = client
            .post(format!("{base}/mcp"))
            .header("MCP-Protocol-Version", "2025-03-26")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_ver.status(), StatusCode::BAD_REQUEST);

        // 2. Batch array under 2025-06-18 -> 400 Bad Request (-32600)
        let batch_new = client
            .post(format!("{base}/mcp"))
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
            .send()
            .await
            .unwrap();
        assert_eq!(batch_new.status(), StatusCode::BAD_REQUEST);
        let batch_new_body: Value = batch_new.json().await.unwrap();
        assert_eq!(batch_new_body["error"]["code"], -32600);

        // 3. Batch array under 2025-03-26 -> 200 OK
        let batch_old = client
            .post(format!("{base}/mcp"))
            .header("MCP-Protocol-Version", "2025-03-26")
            .json(&json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
            .send()
            .await
            .unwrap();
        assert_eq!(batch_old.status(), StatusCode::OK);
        let batch_old_body: Value = batch_old.json().await.unwrap();
        assert!(batch_old_body.is_array());

        // 4. Single request under 2025-06-18 -> 200 OK
        let single_new = client
            .post(format!("{base}/mcp"))
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(single_new.status(), StatusCode::OK);

        // 5. GET /record without space/did works when unambiguous and returns 404 on miss
        let miss = client
            .get(format!(
                "{base}/record?collection=org.example.missing&rkey=nope"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(miss.status(), StatusCode::NOT_FOUND);

        let did = "did:plc:testissue13http";
        let space = "at:space/test/issue-13-http";
        let col = "org.example.http.note";
        let rkey = "rkey-http-unique-13";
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
                space,
                did,
                col,
                rkey,
                "cid-h1",
                None,
                &json!({"title": "HTTP record"}),
            )
            .await
            .unwrap();

        let hit = client
            .get(format!("{base}/record?collection={col}&rkey={rkey}"))
            .send()
            .await
            .unwrap();
        assert_eq!(hit.status(), StatusCode::OK);
        let hit_body: Value = hit.json().await.unwrap();
        assert_eq!(hit_body["space_uri"], space);
        assert_eq!(hit_body["repo_did"], did);

        // Ambiguous GET /record across two spaces without `?space=` returns 400 Bad Request
        let space2 = "at:space/test/issue-13-http-2";
        store
            .upsert_record(
                space2,
                did,
                col,
                rkey,
                "cid-h2",
                None,
                &json!({"title": "HTTP record 2"}),
            )
            .await
            .unwrap();
        let ambig_http = client
            .get(format!("{base}/record?collection={col}&rkey={rkey}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ambig_http.status(), StatusCode::BAD_REQUEST);

        // 6. GET /readyz verifies DB ping and surfaces backgroundSync health
        let ready_ok = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(ready_ok.status(), StatusCode::OK);
        let ready_body: Value = ready_ok.json().await.unwrap();
        assert_eq!(ready_body["ok"], true);
        assert_eq!(ready_body["database"], "ok");
        assert_eq!(ready_body["backgroundSync"]["enabled"], true);
        assert_eq!(ready_body["backgroundSync"]["healthy"], true);
        assert_eq!(ready_body["backgroundSync"]["consecutiveFailures"], 0);

        sync_health.record_failure();
        let ready_degraded = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(ready_degraded.status(), StatusCode::OK);
        let deg_body: Value = ready_degraded.json().await.unwrap();
        assert_eq!(deg_body["backgroundSync"]["healthy"], false);
        assert_eq!(deg_body["backgroundSync"]["consecutiveFailures"], 1);

        server.abort();
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE repo_did = $1");
            sqlx::query(&sql).bind(did).execute(&pool).await.unwrap();
        }
    }

    #[test]
    fn sync_health_tracks_success_failure_and_staleness() {
        let health = SyncHealth::new(10);
        let initial = health.snapshot();
        assert_eq!(initial["enabled"], true);
        assert_eq!(initial["healthy"], true);
        assert_eq!(initial["stale"], false);
        assert_eq!(initial["consecutiveFailures"], 0);

        health.record_failure();
        let failed = health.snapshot();
        assert_eq!(failed["healthy"], false);
        assert_eq!(failed["consecutiveFailures"], 1);
        assert!(failed["lastErrorAt"].is_string());

        health.record_success();
        let recovered = health.snapshot();
        assert_eq!(recovered["healthy"], true);
        assert_eq!(recovered["stale"], false);
        assert_eq!(recovered["consecutiveFailures"], 0);
        assert!(recovered["lastSuccessAt"].is_string());

        // Simulate a stale last_success_at older than max(interval*3, 60)
        {
            let mut guard = health.inner.write().unwrap();
            guard.last_success_at = Some(Utc::now() - chrono::Duration::seconds(120));
        }
        let stale = health.snapshot();
        assert_eq!(stale["stale"], true);
        assert_eq!(stale["healthy"], false);

        // Huge interval_secs must clamp to i64::MAX instead of wrapping negative
        let huge = SyncHealth::new(u64::MAX);
        huge.record_success();
        let huge_snap = huge.snapshot();
        assert_eq!(huge_snap["stale"], false);
        assert_eq!(huge_snap["healthy"], true);
    }

    #[tokio::test]
    async fn readyz_returns_503_when_db_unreachable_without_leaking_credentials() {
        let store = Store::connect_lazy_unreachable_for_test();
        let app = router(
            AppState {
                store,
                enable_sql: false,
                verifier: TokenVerifier::new(Vec::new()),
                embedder: None,
                sync_health: None,
            },
            &[],
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let raw = resp.text().await.unwrap();
        assert!(
            !raw.contains("supersecret"),
            "readyz must never leak DB credentials or raw connection errors: {raw}"
        );
        let body: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["database"], "error");
        assert_eq!(body["backgroundSync"], json!({ "enabled": false }));

        server.abort();
    }

    #[tokio::test]
    async fn serve_with_shutdown_exits_cleanly_on_signal() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        // Pick an ephemeral port by binding and dropping a temporary socket, or use port 0 via serve_with_shutdown
        let handle = tokio::spawn(async move {
            serve_with_shutdown(
                "127.0.0.1:0",
                store,
                false,
                vec![],
                None,
                false,
                vec![],
                None,
                async move {
                    let _ = rx.await;
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(());
        let res = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("serve_with_shutdown should exit promptly")
            .expect("server task should not panic");
        assert!(res.is_ok(), "serve_with_shutdown returned error: {res:?}");
    }
}
