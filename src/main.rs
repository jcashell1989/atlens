use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use std::time::Duration;
use tracing::{error, info, warn};

use atlens::{
    config::{PdsCredentials, database_url, env_non_empty, non_empty},
    embed::Embedder,
    http,
    ingest::{PushSessionArgs, push_session},
    mcp,
    pds::PdsClient,
    store::{AggregateParams, QueryParams, SearchMode, Store},
    sync::{SyncOptions, sync_once},
};

const DEFAULT_EMBED_MODEL: &str = "BAAI/bge-small-en-v1.5";
const DEFAULT_MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Args, Debug, Clone)]
struct SyncCliArgs {
    /// Specific space URI(s) to sync (comma-separated or repeated; default: all spaces from listSpaces)
    #[arg(long, env = "ATLENS_SYNC_SPACES", value_delimiter = ',')]
    space: Vec<String>,
    /// Skip syncing public repo collections
    #[arg(
        long,
        env = "ATLENS_SYNC_NO_PUBLIC",
        default_value_t = false,
        default_missing_value = "true",
        num_args = 0..=1,
        action = clap::ArgAction::Set,
        value_parser = parse_bool_or_false
    )]
    no_public: bool,
    /// Skip downloading and extracting text from referenced blobs
    #[arg(
        long,
        env = "ATLENS_SYNC_NO_BLOBS",
        default_value_t = false,
        default_missing_value = "true",
        num_args = 0..=1,
        action = clap::ArgAction::Set,
        value_parser = parse_bool_or_false
    )]
    no_blobs: bool,
    /// Maximum blob size in bytes to fetch & extract (default 16 MiB)
    #[arg(
        long,
        env = "ATLENS_SYNC_MAX_BLOB_BYTES",
        default_value_t = DEFAULT_MAX_BLOB_BYTES,
        value_parser = parse_usize_or_default::<DEFAULT_MAX_BLOB_BYTES>
    )]
    max_blob_bytes: usize,
}

impl SyncCliArgs {
    fn to_sync_options(&self) -> SyncOptions {
        SyncOptions {
            spaces: self
                .space
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            include_public: !self.no_public,
            index_blobs: !self.no_blobs,
            max_blob_bytes: self.max_blob_bytes,
        }
    }
}

fn parse_u64_or_default<const DEFAULT: u64>(raw: &str) -> std::result::Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(DEFAULT)
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid integer '{raw}': {e}"))
    }
}

fn parse_usize_or_default<const DEFAULT: usize>(raw: &str) -> std::result::Result<usize, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(DEFAULT)
    } else {
        trimmed
            .parse::<usize>()
            .map_err(|e| format!("invalid integer '{raw}': {e}"))
    }
}

fn parse_bool_or_false(raw: &str) -> std::result::Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "false" | "0" | "no" | "off" => Ok(false),
        "true" | "1" | "yes" | "on" => Ok(true),
        _ => Err(format!("invalid boolean '{raw}' (expected true or false)")),
    }
}

#[derive(Parser)]
#[command(
    name = "atlens",
    version,
    about = "Schema-agnostic Postgres query engine, blob indexer, and MCP server for ATProto PDSs & personalspaces"
)]
struct Cli {
    /// Postgres connection URL (or set DATABASE_URL)
    #[arg(long, env = "DATABASE_URL", global = true)]
    database_url: Option<String>,

    /// PDS base URL (or set PDS_URL)
    #[arg(long, env = "PDS_URL", global = true)]
    pds_url: Option<String>,

    /// PDS handle or DID (or set PDS_ACCOUNT_HANDLE)
    #[arg(long, env = "PDS_ACCOUNT_HANDLE", global = true)]
    identifier: Option<String>,

    /// PDS password (or set PDS_ACCOUNT_PASSWORD)
    #[arg(long, env = "PDS_ACCOUNT_PASSWORD", global = true)]
    password: Option<String>,

    /// OpenAI-compatible embeddings base URL (e.g. http://127.0.0.1:8088/v1 or TEI endpoint)
    #[arg(long, env = "EMBED_URL", global = true)]
    embed_url: Option<String>,

    /// Embedding model name (e.g. BAAI/bge-small-en-v1.5 or Qwen/Qwen3-Embedding-0.6B)
    #[arg(long, env = "EMBED_MODEL", global = true)]
    embed_model: Option<String>,

    /// Optional API key for the embeddings endpoint
    #[arg(long, env = "EMBED_API_KEY", global = true)]
    embed_api_key: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sync Spaces (personalspace, etc.) and optional public repo into Postgres
    Sync {
        #[command(flatten)]
        sync_args: SyncCliArgs,
        /// Keep polling continuously on an interval
        #[arg(long)]
        watch: bool,
        /// Polling interval in seconds when --watch is enabled
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
    },
    /// Run the stateless HTTP/JSON query API (optionally with background PDS sync)
    Serve {
        #[arg(long, default_value = "127.0.0.1:3100")]
        bind: String,
        /// Disable the POST /sql read-only SQL endpoint
        #[arg(long)]
        disable_sql: bool,
        /// Semicolon-separated Argon2id PHC tokens: `name:scope:$argon2id$...` (scope: read | sql)
        #[arg(long, env = "ATLENS_API_TOKENS")]
        api_tokens: Option<String>,
        /// Path to a file containing Argon2id PHC token entries (`name:scope:$argon2id$...`), avoiding `.env` `$`-interpolation
        #[arg(long, env = "ATLENS_API_TOKENS_FILE")]
        api_tokens_file: Option<String>,
        /// Single plaintext dev token (hashed with Argon2id in memory; prefer ATLENS_API_TOKENS in production)
        #[arg(long, env = "ATLENS_API_TOKEN")]
        api_token: Option<String>,
        /// Explicitly allow binding a non-loopback address without authentication tokens
        #[arg(
            long,
            env = "ATLENS_ALLOW_UNAUTHENTICATED",
            default_value_t = false,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set,
            value_parser = parse_bool_or_false
        )]
        allow_unauthenticated: bool,
        /// Allowed CORS origins (comma-separated, e.g. https://app.example.com). Disabled by default.
        #[arg(long, env = "ATLENS_CORS_ORIGINS", value_delimiter = ',')]
        cors_origin: Vec<String>,
        /// Optional background sync interval in seconds (0 = disabled)
        #[arg(long, env = "ATLENS_SYNC_INTERVAL_SECS", default_value_t = 0, value_parser = parse_u64_or_default::<0>)]
        sync_interval_secs: u64,
        #[command(flatten)]
        sync_args: SyncCliArgs,
        /// Optional background embedding interval in seconds (0 = disabled; requires EMBED_URL)
        #[arg(long, env = "ATLENS_EMBED_INTERVAL_SECS", default_value_t = 0, value_parser = parse_u64_or_default::<0>)]
        embed_interval_secs: u64,
        /// Batch size for background embedding ticks
        #[arg(long, env = "ATLENS_EMBED_BATCH_SIZE", default_value_t = 4, value_parser = parse_usize_or_default::<4>)]
        embed_batch_size: usize,
        /// Concurrency for background embedding ticks (use 1 on shared GPU TEI)
        #[arg(long, env = "ATLENS_EMBED_CONCURRENCY", default_value_t = 1, value_parser = parse_usize_or_default::<1>)]
        embed_concurrency: usize,
        /// Max chunks embedded per background tick
        #[arg(long, env = "ATLENS_EMBED_MAX_CHUNKS_PER_TICK", default_value_t = 32, value_parser = parse_usize_or_default::<32>)]
        embed_max_chunks_per_tick: usize,
        /// Only embed record lead chunks (chunk 0) in background ticks
        #[arg(
            long,
            env = "ATLENS_EMBED_LEAD_ONLY",
            default_value_t = false,
            default_missing_value = "true",
            num_args = 0..=1,
            action = clap::ArgAction::Set,
            value_parser = parse_bool_or_false
        )]
        embed_lead_only: bool,
    },
    /// Run the MCP server over stdio for headless AI agents (Claude Code, Codex, etc.)
    Mcp {
        /// Disable the sql_query MCP tool
        #[arg(long)]
        disable_sql: bool,
    },
    /// Query indexed records via JSONB containment, chunked FTS, pgvector, hybrid RRF, or substring
    Query {
        #[arg(long)]
        space: Option<String>,
        /// Optional repository DID filter (e.g. did:plc:...)
        #[arg(long)]
        did: Option<String>,
        #[arg(long)]
        collection: Option<String>,
        /// JSONB containment filter, e.g. '{"harness":"codex"}'
        #[arg(long)]
        contains: Option<String>,
        /// Search query (uses --mode: fts | vector | hybrid)
        #[arg(short = 'q', long)]
        q: Option<String>,
        /// Search mode: fts | vector | hybrid (defaults to hybrid when EMBED_URL is set, otherwise fts)
        #[arg(long)]
        mode: Option<String>,
        /// Case-insensitive exact substring/symbol match
        #[arg(long)]
        substring: Option<String>,
        #[arg(long)]
        no_blobs: bool,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: i64,
        /// Pagination offset
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// Fetch a single record and any extracted text from its referenced blobs
    #[command(visible_alias = "get-record")]
    Record {
        /// Collection NSID (e.g. org.example.agent.session)
        #[arg(long)]
        collection: String,
        /// Record key (`rkey`)
        #[arg(long)]
        rkey: String,
        /// Optional space URI ('public' or 'at:space/...') when unambiguous
        #[arg(long)]
        space: Option<String>,
        /// Optional repository DID (e.g. did:plc:...) when unambiguous
        #[arg(long)]
        did: Option<String>,
    },
    /// Generate pgvector embeddings for unembedded chunks via an OpenAI-compatible /v1/embeddings endpoint
    Embed {
        /// Number of chunks per embedding API request
        #[arg(long, default_value_t = 32)]
        batch_size: usize,
        /// Optional maximum number of chunks to embed in this run
        #[arg(long)]
        max_chunks: Option<usize>,
        /// Maximum concurrent embedding HTTP requests (use 1 on shared GPU TEI)
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// Only embed record lead chunks (blob_cid = '' AND chunk_index = 0)
        #[arg(long, default_value_t = false)]
        lead_only: bool,
    },
    /// Group and aggregate records by any dot-separated JSON field path
    Aggregate {
        #[arg(long)]
        group_by: String,
        #[arg(long)]
        space: Option<String>,
        /// Optional repository DID filter (e.g. did:plc:...)
        #[arg(long)]
        did: Option<String>,
        #[arg(long)]
        collection: Option<String>,
        #[arg(long)]
        contains: Option<String>,
        #[arg(short = 'q', long)]
        q: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        sum_field: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// List indexed collections or infer the schema of one protean collection
    Collections {
        #[arg(long)]
        describe: Option<String>,
        #[arg(long)]
        space: Option<String>,
    },
    /// Run a safe read-only SQL query against the Postgres vault
    Sql {
        query: String,
        #[arg(long, default_value_t = 100)]
        max_rows: usize,
    },
    /// Show indexed record/blob counts and sync cursors
    Status,
    /// Generate a CSPRNG 256-bit bearer token and its Argon2id PHC hash for ATLENS_API_TOKENS
    MintToken {
        /// Client name label (e.g. reader, codex, admin)
        #[arg(long, default_value = "client")]
        name: String,
        /// Scope: read | sql
        #[arg(long, default_value = "read")]
        scope: String,
    },
    /// Compress, redact, and push a coding-agent session file into a personalspace
    PushSession {
        /// Target space URI (or set PDS_PERSONAL_SPACE)
        #[arg(long, env = "PDS_PERSONAL_SPACE")]
        space: String,
        /// Target collection NSID (or set ATLENS_SESSION_COLLECTION)
        #[arg(
            long,
            env = "ATLENS_SESSION_COLLECTION",
            default_value = atlens::ingest::DEFAULT_SESSION_COLLECTION
        )]
        collection: String,
        /// Path to session file (ATIF JSON, JSONL, or Markdown)
        #[arg(long)]
        file: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, default_value = "codex")]
        harness: String,
        #[arg(long, default_value = "dev")]
        machine: String,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        repository: Option<String>,
        #[arg(long)]
        branch: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        td_ticket: Option<String>,
        /// Comma-separated tags
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        #[arg(long)]
        summary: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Send logs to stderr so MCP stdio and JSON CLI output on stdout stay spotless
    let log_filter = env_non_empty("RUST_LOG")
        .and_then(|spec| tracing_subscriber::EnvFilter::try_new(spec.trim()).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(log_filter)
        .init();

    let embed_model = non_empty(cli.embed_model)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| DEFAULT_EMBED_MODEL.to_string());
    let embedder = match non_empty(cli.embed_url) {
        Some(url) => Some(Embedder::new(
            url.trim(),
            &embed_model,
            non_empty(cli.embed_api_key),
        )?),
        None => None,
    };

    match cli.command {
        Commands::Sync {
            sync_args,
            watch,
            interval_secs,
        } => {
            let db_url = database_url(cli.database_url)?;
            let creds =
                PdsCredentials::from_env_or_args(cli.pds_url, cli.identifier, cli.password)?;
            let store = Store::connect(&db_url).await?;
            let mut pds = PdsClient::new(&creds.pds_url)?;
            pds.login(&creds.identifier, &creds.password).await?;

            let opts = sync_args.to_sync_options();
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
            if watch {
                tokio::spawn(async move {
                    shutdown_signal().await;
                    info!("Received shutdown signal; stopping sync --watch after current cycle");
                    let _ = shutdown_tx.send(true);
                });
            }

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                pds.ensure_fresh_session().await?;
                let report = sync_once(&pds, &store, &opts).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !watch {
                    break;
                }
                if sleep_or_shutdown(Duration::from_secs(interval_secs), &mut shutdown_rx).await {
                    break;
                }
            }
        }
        Commands::Serve {
            bind,
            disable_sql,
            api_tokens,
            api_tokens_file,
            api_token,
            allow_unauthenticated,
            cors_origin,
            sync_interval_secs,
            sync_args,
            embed_interval_secs,
            embed_batch_size,
            embed_concurrency,
            embed_max_chunks_per_tick,
            embed_lead_only,
        } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;

            let mut tokens = match api_tokens {
                Some(spec) if !spec.trim().is_empty() => http::HashedToken::parse_list(&spec)?,
                _ => Vec::new(),
            };
            if let Some(path) = api_tokens_file.filter(|s| !s.trim().is_empty()) {
                let file_spec = std::fs::read_to_string(&path)
                    .with_context(|| format!("Failed to read API tokens file '{path}'"))?;
                tokens.extend(http::HashedToken::parse_list(&file_spec)?);
            }
            if let Some(plain) = api_token.filter(|s| !s.trim().is_empty()) {
                tokens.push(http::HashedToken::from_plaintext(
                    "default",
                    http::TokenScope::Sql,
                    &plain,
                )?);
            }

            let sync_setup = if sync_interval_secs > 0 {
                let creds =
                    PdsCredentials::from_env_or_args(cli.pds_url, cli.identifier, cli.password)?;
                let pds = PdsClient::new(&creds.pds_url)?;
                let opts = sync_args.to_sync_options();
                let health = http::SyncHealth::new(sync_interval_secs);
                Some((creds, pds, opts, health))
            } else {
                None
            };
            let sync_health = sync_setup.as_ref().map(|(_, _, _, h)| h.clone());

            let cors_origins: Vec<String> = cors_origin
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            // Validate bind address, auth policy, CORS origins, and bind the listening
            // socket BEFORE spawning any background sync/embedding tasks.
            let bound_server = http::BoundServer::bind(
                &bind,
                store.clone(),
                !disable_sql,
                tokens,
                embedder.clone(),
                allow_unauthenticated,
                cors_origins,
                sync_health,
            )
            .await?;

            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let mut bg_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
            if let Some((creds, mut pds, opts, bg_health)) = sync_setup {
                let bg_store = store.clone();
                let mut bg_shutdown = shutdown_rx.clone();
                bg_handles.push(tokio::spawn(async move {
                    loop {
                        if *bg_shutdown.borrow() {
                            break;
                        }
                        let auth_ok = if pds.did.is_none() {
                            match pds.login(&creds.identifier, &creds.password).await {
                                Ok(_) => true,
                                Err(e) => {
                                    error!(error = %e, "Background sync PDS login failed; will retry");
                                    bg_health.record_failure();
                                    false
                                }
                            }
                        } else {
                            match pds.ensure_fresh_session().await {
                                Ok(()) => true,
                                Err(e) => {
                                    error!(error = %e, "Background sync PDS token refresh failed; will retry");
                                    bg_health.record_failure();
                                    false
                                }
                            }
                        };
                        if auth_ok {
                            match sync_once(&pds, &bg_store, &opts).await {
                                Ok(r) => {
                                    bg_health.record_success();
                                    info!(?r, "Background sync complete");
                                }
                                Err(e) => {
                                    bg_health.record_failure();
                                    error!(error = %e, "Background sync error");
                                }
                            }
                        }
                        if sleep_or_shutdown(Duration::from_secs(sync_interval_secs), &mut bg_shutdown).await {
                            break;
                        }
                    }
                    info!("Background sync task stopped cleanly");
                }));
            }

            if embed_interval_secs > 0 {
                if let Some(bg_emb) = embedder.clone() {
                    let bg_store = store.clone();
                    let mut bg_shutdown = shutdown_rx.clone();
                    bg_handles.push(tokio::spawn(async move {
                        // Give initial sync a brief head start before the first embed tick
                        if sleep_or_shutdown(Duration::from_secs(10), &mut bg_shutdown).await {
                            info!("Background embedding task stopped cleanly");
                            return;
                        }
                        loop {
                            if *bg_shutdown.borrow() {
                                break;
                            }
                            match bg_store
                                .embed_pending_chunks(
                                    &bg_emb,
                                    embed_batch_size,
                                    Some(embed_max_chunks_per_tick),
                                    embed_concurrency,
                                    embed_lead_only,
                                )
                                .await
                            {
                                Ok(r) if r.chunks_embedded > 0 => {
                                    info!(?r, "Background embedding tick complete");
                                }
                                Ok(_) => {}
                                Err(e) => error!(error = %e, "Background embedding tick error"),
                            }
                            if sleep_or_shutdown(
                                Duration::from_secs(embed_interval_secs),
                                &mut bg_shutdown,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        info!("Background embedding task stopped cleanly");
                    }));
                } else {
                    error!(
                        "--embed-interval-secs enabled, but --embed-url / EMBED_URL is not configured"
                    );
                }
            }

            let signal_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                info!("Shutdown signal received; draining HTTP server and background tasks");
                let _ = signal_tx.send(true);
            });

            let mut http_shutdown = shutdown_rx.clone();
            let serve_res = bound_server
                .serve_with_shutdown(async move {
                    if !*http_shutdown.borrow() {
                        let _ = http_shutdown.changed().await;
                    }
                })
                .await;

            // Ensure background loops stop cleanly and abort any task that exceeds the deadline
            let _ = shutdown_tx.send(true);
            let shutdown_deadline = tokio::time::Instant::now() + GRACEFUL_SHUTDOWN_TIMEOUT;
            for mut handle in bg_handles {
                if tokio::time::timeout_at(shutdown_deadline, &mut handle)
                    .await
                    .is_err()
                {
                    warn!("Timed out waiting for background task during shutdown; aborting task");
                    handle.abort();
                }
            }

            serve_res?;
        }
        Commands::Mcp { disable_sql } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            mcp::run_stdio(store, !disable_sql, embedder).await?;
        }
        Commands::Query {
            space,
            did,
            collection,
            contains,
            q,
            mode,
            substring,
            no_blobs,
            since,
            until,
            limit,
            offset,
        } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            let contains_val: Option<Value> = match contains {
                Some(raw) => Some(serde_json::from_str(&raw).context("Invalid --contains JSON")?),
                None => None,
            };
            let search_mode = match non_empty(mode).as_deref().map(str::trim) {
                None => None,
                Some(m) => Some(match m.to_ascii_lowercase().as_str() {
                    "fts" => SearchMode::Fts,
                    "vector" => SearchMode::Vector,
                    "hybrid" => SearchMode::Hybrid,
                    other => {
                        anyhow::bail!("Invalid --mode '{other}' (expected fts, vector, or hybrid)")
                    }
                }),
            };
            let since_dt = parse_opt_dt(non_empty(since))?;
            let until_dt = parse_opt_dt(non_empty(until))?;
            let hits = store
                .query_records(
                    &QueryParams {
                        space_uri: non_empty(space),
                        repo_did: non_empty(did),
                        collection: non_empty(collection),
                        contains: contains_val,
                        q,
                        mode: search_mode,
                        substring,
                        search_blobs: Some(!no_blobs),
                        since: since_dt,
                        until: until_dt,
                        limit: Some(limit),
                        offset: Some(offset),
                    },
                    embedder.as_ref(),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&hits)?);
        }
        Commands::Record {
            collection,
            rkey,
            space,
            did,
        } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            let detail = store
                .get_record_optional(
                    non_empty(space).as_deref(),
                    non_empty(did).as_deref(),
                    &collection,
                    &rkey,
                )
                .await?
                .ok_or_else(|| anyhow::anyhow!("Record not found"))?;
            println!("{}", serde_json::to_string_pretty(&detail)?);
        }
        Commands::Embed {
            batch_size,
            max_chunks,
            concurrency,
            lead_only,
        } => {
            let db_url = database_url(cli.database_url)?;
            let emb = embedder.ok_or_else(|| {
                anyhow::anyhow!("Missing --embed-url (or EMBED_URL) for `atlens embed`")
            })?;
            let store = Store::connect(&db_url).await?;
            let report = store
                .embed_pending_chunks(&emb, batch_size, max_chunks, concurrency, lead_only)
                .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Aggregate {
            group_by,
            space,
            did,
            collection,
            contains,
            q,
            since,
            until,
            sum_field,
            limit,
        } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            let contains_val: Option<Value> = match contains {
                Some(raw) => Some(serde_json::from_str(&raw).context("Invalid --contains JSON")?),
                None => None,
            };
            let since_dt = parse_opt_dt(non_empty(since))?;
            let until_dt = parse_opt_dt(non_empty(until))?;
            let buckets = store
                .aggregate_records(&AggregateParams {
                    group_by,
                    space_uri: non_empty(space),
                    repo_did: non_empty(did),
                    collection: non_empty(collection),
                    contains: contains_val,
                    q,
                    since: since_dt,
                    until: until_dt,
                    sum_field,
                    limit: Some(limit),
                })
                .await?;
            println!("{}", serde_json::to_string_pretty(&buckets)?);
        }
        Commands::Collections { describe, space } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            if let Some(col) = describe {
                let desc = store.describe_collection(&col, space.as_deref()).await?;
                println!("{}", serde_json::to_string_pretty(&desc)?);
            } else {
                let cols = store.list_collections().await?;
                println!("{}", serde_json::to_string_pretty(&cols)?);
            }
        }
        Commands::Sql { query, max_rows } => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            let out = store.read_only_sql(&query, max_rows).await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Status => {
            let db_url = database_url(cli.database_url)?;
            let store = Store::connect(&db_url).await?;
            let st = store.status().await?;
            println!("{}", serde_json::to_string_pretty(&st)?);
        }
        Commands::MintToken { name, scope } => {
            let name = http::validate_token_name(&name)?;
            let scope = scope.trim();
            let (raw, phc) = http::mint_token()?;
            let entry = format!("{name}:{scope}:{phc}");
            // Validate scope format immediately
            let _ = http::HashedToken::parse_list(&entry)?;
            let dotenv_entry = http::format_dotenv_token_entry(&entry)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "token": raw,
                    "argon2idEntry": entry,
                    "dotenvEntry": dotenv_entry,
                }))?
            );
        }
        Commands::PushSession {
            space,
            collection,
            file,
            title,
            harness,
            machine,
            project,
            repository,
            branch,
            model,
            td_ticket,
            tags,
            summary,
        } => {
            let space = space.trim().to_string();
            if space.is_empty() {
                anyhow::bail!("Missing target space URI (--space or PDS_PERSONAL_SPACE)");
            }
            let creds =
                PdsCredentials::from_env_or_args(cli.pds_url, cli.identifier, cli.password)?;
            let mut pds = PdsClient::new(&creds.pds_url)?;
            pds.login(&creds.identifier, &creds.password).await?;
            let res = push_session(
                &pds,
                &PushSessionArgs {
                    space_uri: space,
                    collection,
                    file,
                    title,
                    harness,
                    machine,
                    project,
                    repository,
                    branch,
                    model,
                    td_ticket,
                    tags,
                    summary,
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&res)?);
        }
    }

    Ok(())
}

fn parse_opt_dt(raw: Option<String>) -> Result<Option<DateTime<Utc>>> {
    match raw {
        Some(s) => Ok(Some(
            DateTime::parse_from_rfc3339(&s)
                .with_context(|| format!("Invalid RFC3339 timestamp: {s}"))?
                .with_timezone(&Utc),
        )),
        None => Ok(None),
    }
}

async fn sleep_or_shutdown(
    dur: Duration,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(dur) => *shutdown_rx.borrow(),
        res = shutdown_rx.changed() => res.is_err() || *shutdown_rx.borrow(),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_numeric_and_bool_defaults() {
        assert_eq!(parse_u64_or_default::<0>(""), Ok(0));
        assert_eq!(parse_u64_or_default::<30>("   "), Ok(30));
        assert_eq!(parse_u64_or_default::<0>(" 45 "), Ok(45));
        assert!(parse_u64_or_default::<0>("abc").is_err());

        assert_eq!(parse_usize_or_default::<4>(""), Ok(4));
        assert_eq!(parse_usize_or_default::<32>(" 16 "), Ok(16));

        assert_eq!(parse_bool_or_false(""), Ok(false));
        assert_eq!(parse_bool_or_false("   "), Ok(false));
        assert_eq!(parse_bool_or_false("false"), Ok(false));
        assert_eq!(parse_bool_or_false("true"), Ok(true));
        assert_eq!(parse_bool_or_false("1"), Ok(true));
        assert!(parse_bool_or_false("maybe").is_err());
    }

    #[test]
    fn serve_accepts_bare_bool_flags_and_empty_values() {
        let cli = Cli::try_parse_from([
            "atlens",
            "serve",
            "--allow-unauthenticated",
            "--embed-lead-only",
            "--embed-interval-secs",
            "",
        ])
        .unwrap();
        match cli.command {
            Commands::Serve {
                allow_unauthenticated,
                embed_lead_only,
                embed_interval_secs,
                ..
            } => {
                assert!(allow_unauthenticated);
                assert!(embed_lead_only);
                assert_eq!(embed_interval_secs, 0);
            }
            _ => panic!("expected Serve command"),
        }

        // Empty and whitespace-only values must resolve to `false`, never triggering `default_missing_value`
        for empty in ["", "   "] {
            let cli_empty = Cli::try_parse_from([
                "atlens",
                "serve",
                &format!("--allow-unauthenticated={empty}"),
                &format!("--embed-lead-only={empty}"),
            ])
            .unwrap();
            match cli_empty.command {
                Commands::Serve {
                    allow_unauthenticated,
                    embed_lead_only,
                    ..
                } => {
                    assert!(!allow_unauthenticated);
                    assert!(!embed_lead_only);
                }
                _ => panic!("expected Serve command"),
            }
        }
    }

    #[test]
    fn query_mode_defaults_to_none_for_auto_hybrid() {
        let cli = Cli::try_parse_from(["atlens", "query", "-q", "proxy"]).unwrap();
        match cli.command {
            Commands::Query { mode, .. } => assert_eq!(mode, None),
            _ => panic!("expected Query command"),
        }
        let cli_explicit =
            Cli::try_parse_from(["atlens", "query", "-q", "proxy", "--mode", "fts"]).unwrap();
        match cli_explicit.command {
            Commands::Query { mode, .. } => assert_eq!(mode.as_deref(), Some("fts")),
            _ => panic!("expected Query command"),
        }
    }
    #[test]
    fn serve_and_sync_share_sync_cli_flags() {
        let serve_cli = Cli::try_parse_from([
            "atlens",
            "serve",
            "--sync-interval-secs",
            "30",
            "--space",
            "at:space/did:plc:abc/org.example/one",
            "--space",
            "at:space/did:plc:abc/org.example/two",
            "--no-public",
            "--no-blobs",
            "--max-blob-bytes",
            "4096",
        ])
        .unwrap();
        match serve_cli.command {
            Commands::Serve {
                sync_interval_secs,
                sync_args,
                ..
            } => {
                assert_eq!(sync_interval_secs, 30);
                let opts = sync_args.to_sync_options();
                assert_eq!(
                    opts.spaces,
                    vec![
                        "at:space/did:plc:abc/org.example/one",
                        "at:space/did:plc:abc/org.example/two"
                    ]
                );
                assert!(!opts.include_public);
                assert!(!opts.index_blobs);
                assert_eq!(opts.max_blob_bytes, 4096);
            }
            _ => panic!("expected Serve command"),
        }

        let sync_cli =
            Cli::try_parse_from(["atlens", "sync", "--no-public", "--max-blob-bytes", "8192"])
                .unwrap();
        match sync_cli.command {
            Commands::Sync { sync_args, .. } => {
                let opts = sync_args.to_sync_options();
                assert!(!opts.include_public);
                assert!(opts.index_blobs);
                assert_eq!(opts.max_blob_bytes, 8192);
            }
            _ => panic!("expected Sync command"),
        }
    }

    #[test]
    fn parses_record_query_offset_did_and_aggregate_date_did_flags() {
        for sub in ["record", "get-record"] {
            let cli = Cli::try_parse_from([
                "atlens",
                sub,
                "--collection",
                "org.example.agent.session",
                "--rkey",
                "sess-123",
                "--space",
                "public",
                "--did",
                "did:plc:abc",
            ])
            .unwrap();
            match cli.command {
                Commands::Record {
                    collection,
                    rkey,
                    space,
                    did,
                } => {
                    assert_eq!(collection, "org.example.agent.session");
                    assert_eq!(rkey, "sess-123");
                    assert_eq!(space.as_deref(), Some("public"));
                    assert_eq!(did.as_deref(), Some("did:plc:abc"));
                }
                _ => panic!("expected Record command for {sub}"),
            }
        }

        let q_cli = Cli::try_parse_from([
            "atlens",
            "query",
            "--did",
            "did:plc:abc",
            "--offset",
            "25",
            "--limit",
            "10",
        ])
        .unwrap();
        match q_cli.command {
            Commands::Query {
                did, offset, limit, ..
            } => {
                assert_eq!(did.as_deref(), Some("did:plc:abc"));
                assert_eq!(offset, 25);
                assert_eq!(limit, 10);
            }
            _ => panic!("expected Query command"),
        }

        let agg_cli = Cli::try_parse_from([
            "atlens",
            "aggregate",
            "--group-by",
            "project",
            "--did",
            "did:plc:abc",
            "--since",
            "2026-01-01T00:00:00Z",
            "--until",
            "2026-12-31T23:59:59Z",
        ])
        .unwrap();
        match agg_cli.command {
            Commands::Aggregate {
                group_by,
                did,
                since,
                until,
                ..
            } => {
                assert_eq!(group_by, "project");
                assert_eq!(did.as_deref(), Some("did:plc:abc"));
                assert_eq!(since.as_deref(), Some("2026-01-01T00:00:00Z"));
                assert_eq!(until.as_deref(), Some("2026-12-31T23:59:59Z"));
            }
            _ => panic!("expected Aggregate command"),
        }
    }
}
