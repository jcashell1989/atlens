use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::{Column, PgPool, QueryBuilder, Row, TypeInfo, postgres::PgPoolOptions};
use std::collections::{BTreeMap, HashMap};

use crate::embed::{Embedder, to_pgvector_literal};
use crate::extract::{
    chunk_text, extract_blob_refs, extract_created_at, extract_search_text, json_has_nul,
    sanitize_json_nuls, strip_nul,
};

const CHUNK_TARGET_CHARS: usize = 1500;
const CHUNK_OVERLAP_CHARS: usize = 200;

/// Marker error for client-side validation / query errors that are safe to surface as HTTP 400.
#[derive(Debug)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InputError {}

fn input_bail<T>(msg: impl Into<String>) -> Result<T> {
    Err(anyhow::Error::new(InputError(msg.into())))
}

#[derive(Clone)]
pub struct Store {
    pool: PgPool,
    readonly_pool: Option<PgPool>,
    has_sandbox_role: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionStat {
    pub space_uri: String,
    pub repo_did: String,
    pub collection: String,
    pub active_records: i64,
    pub deleted_records: i64,
    pub records_with_blobs: i64,
    pub earliest_record: Option<DateTime<Utc>>,
    pub latest_record: Option<DateTime<Utc>>,
    pub last_indexed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldSchema {
    pub field: String,
    pub types: Vec<String>,
    pub non_null_count: usize,
    pub sample_values: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionDescription {
    pub collection: String,
    pub space_uri: Option<String>,
    pub sampled_records: usize,
    pub fields: Vec<FieldSchema>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SearchMode {
    #[default]
    Fts,
    Vector,
    Hybrid,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueryParams {
    pub space_uri: Option<String>,
    pub repo_did: Option<String>,
    pub collection: Option<String>,
    /// JSONB containment filter (`record @> contains`) backed by GIN `jsonb_path_ops`.
    pub contains: Option<Value>,
    /// Search query (uses `mode`: fts | vector | hybrid).
    pub q: Option<String>,
    /// Search mode: `fts` (default), `vector` (pgvector cosine), or `hybrid` (RRF fusion).
    pub mode: Option<SearchMode>,
    /// Case-insensitive exact substring / code symbol search (pg_trgm).
    pub substring: Option<String>,
    /// Whether to include blob chunks in search (default true).
    pub search_blobs: Option<bool>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordHit {
    pub space_uri: String,
    pub repo_did: String,
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub record: Value,
    pub blob_cids: Vec<String>,
    pub record_created_at: Option<DateTime<Utc>>,
    pub indexed_at: DateTime<Utc>,
    pub rank: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fts_rank: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vector_similarity: Option<f32>,
    pub snippet: Option<String>,
    pub matched_blob_cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_chunk_index: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AggregateParams {
    /// Dot-separated JSON field path to group by (e.g. "harness", "project", "meta.env").
    pub group_by: String,
    pub space_uri: Option<String>,
    #[serde(default)]
    pub repo_did: Option<String>,
    pub collection: Option<String>,
    pub contains: Option<Value>,
    pub q: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    /// Optional numeric JSON field path to sum/avg (e.g. "durationSeconds", "messageCount").
    pub sum_field: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateBucket {
    pub key: String,
    pub count: i64,
    pub sum_value: Option<f64>,
    pub avg_value: Option<f64>,
    pub earliest: Option<DateTime<Utc>>,
    pub latest: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordDetail {
    pub space_uri: String,
    pub repo_did: String,
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub record: Value,
    pub record_created_at: Option<DateTime<Utc>>,
    pub blobs: Vec<BlobDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobDetail {
    pub cid: String,
    pub mime_type: Option<String>,
    pub size_bytes: Option<i64>,
    pub char_count: i32,
    pub text_content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncCursor {
    pub space_uri: String,
    pub repo_did: String,
    pub last_rev: Option<String>,
    pub last_cursor: Option<String>,
    pub records_synced: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmbedReport {
    pub model: String,
    pub dims: Option<usize>,
    pub chunks_embedded: usize,
    pub hnsw_index: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpsertRecordOutcome {
    pub blob_refs: Vec<crate::extract::BlobRef>,
    /// `true` if the row was inserted, updated, or un-tombstoned; `false` if short-circuited
    /// because an active row with the exact same `cid` already existed.
    pub mutated: bool,
}

#[derive(Debug, Clone)]
pub struct MissingBlobRef {
    pub space_uri: String,
    pub repo_did: String,
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub mime_type: Option<String>,
    pub size: Option<i64>,
}

impl Store {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(database_url)
            .await
            .context("Failed to connect to PostgreSQL")?;
        let readonly_pool = match crate::config::env_non_empty("ATLENS_READONLY_DATABASE_URL")
            .map(|s| s.trim().to_string())
        {
            Some(ro_url) => Some(
                PgPoolOptions::new()
                    .max_connections(5)
                    .connect(&ro_url)
                    .await
                    .context("Failed to connect ATLENS_READONLY_DATABASE_URL pool")?,
            ),
            None => None,
        };
        let mut store = Self {
            pool,
            readonly_pool,
            has_sandbox_role: false,
        };
        store.migrate().await?;
        store.has_sandbox_role = store.probe_sandbox_role().await;
        if !store.has_sandbox_role {
            tracing::warn!(
                "PostgreSQL role `atlens_sql_sandbox` is unavailable; read-only SQL will rely on transaction + AST sandboxing without role drop"
            );
        }
        Ok(store)
    }

    pub async fn migrate(&self) -> Result<()> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .context("Failed to run Postgres migrations")?;
        Ok(())
    }

    /// Lightweight database connectivity check (`SELECT 1`) for `/readyz` probes.
    pub async fn ping(&self) -> Result<()> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await
            .context("Database readiness check failed")?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn connect_lazy_unreachable_for_test() -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(150))
            .connect_lazy("postgres://atlens:supersecret@127.0.0.1:1/atlens")
            .expect("valid lazy test DSN");
        Self {
            pool,
            readonly_pool: None,
            has_sandbox_role: false,
        }
    }

    async fn probe_sandbox_role(&self) -> bool {
        let Ok(mut tx) = self.pool.begin().await else {
            return false;
        };
        let ok = sqlx::query("SET LOCAL ROLE atlens_sql_sandbox")
            .execute(&mut *tx)
            .await
            .is_ok();
        let _ = tx.rollback().await;
        ok
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_record(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        cid: &str,
        rev: Option<&str>,
        record: &Value,
    ) -> Result<UpsertRecordOutcome> {
        let clean_record = sanitize_json_nuls(record);
        let blob_refs = extract_blob_refs(clean_record.as_ref());

        // Short-circuit unchanged active records to avoid redundant JSONB rewrites,
        // `indexed_at` churn, and chunk replacement transactions on resyncs.
        let existing = sqlx::query(
            r#"
            SELECT cid, deleted_at IS NULL AS is_active
            FROM atproto_records
            WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .fetch_optional(&self.pool)
        .await
        .context("Failed to check existing record CID")?;

        if let Some(row) = existing {
            let existing_cid: String = row.get("cid");
            let is_active: bool = row.get("is_active");
            if is_active && existing_cid == cid {
                return Ok(UpsertRecordOutcome {
                    blob_refs,
                    mutated: false,
                });
            }
        }

        let search_text = extract_search_text(clean_record.as_ref());
        let blob_cids: Vec<String> = blob_refs.iter().map(|b| b.cid.clone()).collect();
        let created_at = extract_created_at(clean_record.as_ref());

        let mut tx = self.pool.begin().await?;

        sqlx::query(
            r#"
            INSERT INTO atproto_records (
                space_uri, repo_did, collection, rkey, cid, rev,
                record, search_text, blob_cids, record_created_at, indexed_at, deleted_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), NULL)
            ON CONFLICT (space_uri, repo_did, collection, rkey)
            DO UPDATE SET
                cid = EXCLUDED.cid,
                rev = EXCLUDED.rev,
                record = EXCLUDED.record,
                search_text = EXCLUDED.search_text,
                blob_cids = EXCLUDED.blob_cids,
                record_created_at = EXCLUDED.record_created_at,
                indexed_at = now(),
                deleted_at = NULL
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .bind(cid)
        .bind(rev)
        .bind(clean_record.as_ref())
        .bind(&search_text)
        .bind(&blob_cids)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .context("Failed to upsert record")?;

        // Purge blob chunks that are no longer referenced by this record.
        sqlx::query(
            r#"
            DELETE FROM atproto_chunks
            WHERE space_uri = $1
              AND repo_did = $2
              AND collection = $3
              AND rkey = $4
              AND blob_cid <> ''
              AND NOT (blob_cid = ANY($5))
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .bind(&blob_cids)
        .execute(&mut *tx)
        .await
        .context("Failed to purge orphaned blob chunks")?;

        // Index metadata text chunks (`blob_cid = ""`)
        Self::replace_chunks_tx(
            &mut tx,
            space_uri,
            repo_did,
            collection,
            rkey,
            "",
            &search_text,
        )
        .await?;

        tx.commit().await?;
        Ok(UpsertRecordOutcome {
            blob_refs,
            mutated: true,
        })
    }

    pub async fn list_active_record_keys(
        &self,
        space_uri: &str,
        repo_did: &str,
    ) -> Result<Vec<(String, String)>> {
        let rows = sqlx::query(
            r#"
            SELECT collection, rkey
            FROM atproto_records
            WHERE space_uri = $1 AND repo_did = $2 AND deleted_at IS NULL
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.get("collection"), r.get("rkey")))
            .collect())
    }

    pub async fn tombstone_record(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        rev: Option<&str>,
    ) -> Result<bool> {
        let res = sqlx::query(
            r#"
            UPDATE atproto_records
            SET deleted_at = now(), rev = COALESCE($5, rev), indexed_at = now()
            WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4
              AND deleted_at IS NULL
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .bind(rev)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "DELETE FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4",
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn blob_exists(&self, space_uri: &str, repo_did: &str, cid: &str) -> Result<bool> {
        let row = sqlx::query(
            "SELECT 1 FROM atproto_blobs WHERE space_uri = $1 AND repo_did = $2 AND cid = $3",
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(cid)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_blob(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        cid: &str,
        mime_type: Option<&str>,
        size_bytes: Option<i64>,
        text_content: Option<&str>,
    ) -> Result<()> {
        let clean_mime = mime_type.map(strip_nul);
        let clean_text = text_content.map(strip_nul);
        let clean_text_ref = clean_text.as_deref();
        let char_count = clean_text_ref
            .map(|s| s.chars().count() as i32)
            .unwrap_or(0);
        sqlx::query(
            r#"
            INSERT INTO atproto_blobs (
                space_uri, repo_did, cid, mime_type, size_bytes, text_content, char_count, extracted_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, now())
            ON CONFLICT (space_uri, repo_did, cid)
            DO UPDATE SET
                mime_type = EXCLUDED.mime_type,
                size_bytes = EXCLUDED.size_bytes,
                text_content = EXCLUDED.text_content,
                char_count = EXCLUDED.char_count,
                extracted_at = now()
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(cid)
        .bind(clean_mime.as_deref())
        .bind(size_bytes)
        .bind(clean_text_ref)
        .bind(char_count)
        .execute(&self.pool)
        .await?;

        if let Some(text) = clean_text_ref {
            self.replace_chunks(space_uri, repo_did, collection, rkey, cid, text)
                .await?;
        }
        Ok(())
    }

    pub async fn ensure_blob_chunks_for_record(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        cid: &str,
    ) -> Result<()> {
        let exists = sqlx::query(
            "SELECT 1 FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4 AND blob_cid = $5 LIMIT 1",
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .bind(cid)
        .fetch_optional(&self.pool)
        .await?;
        if exists.is_some() {
            return Ok(());
        }
        let text: Option<Option<String>> = sqlx::query_scalar(
            "SELECT text_content FROM atproto_blobs WHERE space_uri = $1 AND repo_did = $2 AND cid = $3",
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(cid)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(Some(content)) = text {
            self.replace_chunks(space_uri, repo_did, collection, rkey, cid, &content)
                .await?;
        }
        Ok(())
    }

    /// Queries active records referencing blob CIDs that have no row yet in `atproto_blobs`
    /// (e.g., blobs whose initial fetch failed transiently), bounded by `limit` per tick.
    pub async fn list_missing_blobs(
        &self,
        repo_did: &str,
        allowed_spaces: &[String],
        limit: i64,
    ) -> Result<Vec<MissingBlobRef>> {
        if allowed_spaces.is_empty() || limit <= 0 {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT DISTINCT ON (r.space_uri, r.repo_did, u.blob_cid)
                r.space_uri, r.repo_did, r.collection, r.rkey, u.blob_cid AS cid, r.record
            FROM atproto_records r
            CROSS JOIN LATERAL unnest(r.blob_cids) AS u(blob_cid)
            LEFT JOIN atproto_blobs b
              ON b.space_uri = r.space_uri AND b.repo_did = r.repo_did AND b.cid = u.blob_cid
            WHERE r.repo_did = $1
              AND r.deleted_at IS NULL
              AND r.space_uri = ANY($2)
              AND b.cid IS NULL
            ORDER BY r.space_uri, r.repo_did, u.blob_cid, r.indexed_at DESC
            LIMIT $3
            "#,
        )
        .bind(repo_did)
        .bind(allowed_spaces)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let cid: String = row.get("cid");
            let record: Value = row.get("record");
            let meta = extract_blob_refs(&record)
                .into_iter()
                .find(|b| b.cid == cid);
            out.push(MissingBlobRef {
                space_uri: row.get("space_uri"),
                repo_did: row.get("repo_did"),
                collection: row.get("collection"),
                rkey: row.get("rkey"),
                cid,
                mime_type: meta.as_ref().and_then(|m| m.mime_type.clone()),
                size: meta.and_then(|m| m.size),
            });
        }
        Ok(out)
    }

    /// Ensures every active record referencing `cid` in `(space_uri, repo_did)` has
    /// blob chunks populated from `atproto_blobs`.
    pub async fn ensure_blob_chunks_for_cid(
        &self,
        space_uri: &str,
        repo_did: &str,
        cid: &str,
    ) -> Result<()> {
        let rows = sqlx::query(
            r#"
            SELECT collection, rkey
            FROM atproto_records
            WHERE space_uri = $1
              AND repo_did = $2
              AND deleted_at IS NULL
              AND blob_cids @> ARRAY[$3]::text[]
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(cid)
        .fetch_all(&self.pool)
        .await?;

        for row in rows {
            let collection: String = row.get("collection");
            let rkey: String = row.get("rkey");
            self.ensure_blob_chunks_for_record(space_uri, repo_did, &collection, &rkey, cid)
                .await?;
        }
        Ok(())
    }

    async fn replace_chunks(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        blob_cid: &str,
        text: &str,
    ) -> Result<usize> {
        let mut tx = self.pool.begin().await?;
        let count = Self::replace_chunks_tx(
            &mut tx, space_uri, repo_did, collection, rkey, blob_cid, text,
        )
        .await?;
        tx.commit().await?;
        Ok(count)
    }

    async fn replace_chunks_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
        blob_cid: &str,
        text: &str,
    ) -> Result<usize> {
        let chunks = chunk_text(text, CHUNK_TARGET_CHARS, CHUNK_OVERLAP_CHARS);

        // Trim any tail chunks if the updated text became shorter.
        sqlx::query(
            "DELETE FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4 AND blob_cid = $5 AND chunk_index >= $6",
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(collection)
        .bind(rkey)
        .bind(blob_cid)
        .bind(chunks.len() as i32)
        .execute(&mut **tx)
        .await?;

        // Upsert chunks while preserving existing pgvector embeddings when content is unchanged.
        for (idx, chunk) in chunks.iter().enumerate() {
            let char_count = chunk.chars().count() as i32;
            sqlx::query(
                r#"
                INSERT INTO atproto_chunks (
                    space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content, char_count
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                ON CONFLICT (space_uri, repo_did, collection, rkey, blob_cid, chunk_index)
                DO UPDATE SET
                    content = EXCLUDED.content,
                    char_count = EXCLUDED.char_count,
                    embedding = CASE
                        WHEN atproto_chunks.content = EXCLUDED.content THEN atproto_chunks.embedding
                        ELSE NULL
                    END,
                    embedding_model = CASE
                        WHEN atproto_chunks.content = EXCLUDED.content THEN atproto_chunks.embedding_model
                        ELSE NULL
                    END,
                    embedding_dims = CASE
                        WHEN atproto_chunks.content = EXCLUDED.content THEN atproto_chunks.embedding_dims
                        ELSE NULL
                    END
                "#,
            )
            .bind(space_uri)
            .bind(repo_did)
            .bind(collection)
            .bind(rkey)
            .bind(blob_cid)
            .bind(idx as i32)
            .bind(chunk)
            .bind(char_count)
            .execute(&mut **tx)
            .await?;
        }
        Ok(chunks.len())
    }

    /// Embeds chunks that lack an embedding for `embedder.model` in batches and
    /// creates a partial HNSW index (`vector` for <=2000 dims, `halfvec` for 2001..=4000 dims).
    pub async fn embed_pending_chunks(
        &self,
        embedder: &Embedder,
        batch_size: usize,
        max_chunks: Option<usize>,
        concurrency: usize,
        lead_only: bool,
    ) -> Result<EmbedReport> {
        let batch_size = batch_size.clamp(1, 128);
        let mut total_embedded = 0usize;
        let mut detected_dims: Option<usize> = None;
        let concurrency = concurrency.clamp(1, 16);

        loop {
            let remaining = max_chunks.map(|m| m.saturating_sub(total_embedded));
            if remaining == Some(0) {
                break;
            }
            let super_batch = batch_size * concurrency;
            let fetch_limit = remaining.map(|r| r.min(super_batch)).unwrap_or(super_batch) as i64;

            // Phase 1: fetch unembedded chunks via partial index `idx_atproto_chunks_unembedded`
            let unembedded_sql = if lead_only {
                r#"
                SELECT space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content
                FROM atproto_chunks
                WHERE embedding IS NULL
                  AND blob_cid = '' AND chunk_index = 0
                ORDER BY created_at DESC
                LIMIT $1
                "#
            } else {
                r#"
                SELECT space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content
                FROM atproto_chunks
                WHERE embedding IS NULL
                ORDER BY (blob_cid <> '') ASC, chunk_index ASC, created_at DESC
                LIMIT $1
                "#
            };
            let mut rows = sqlx::query(unembedded_sql)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await?;

            // Phase 2: if capacity remains, fetch chunks embedded with a different model via
            // `idx_atproto_chunks_embedding_model` using range predicates (`<`, `>`, `IS NULL`)
            let needed_more = fetch_limit.saturating_sub(rows.len() as i64);
            if needed_more > 0 {
                let stale_model_sql = if lead_only {
                    r#"
                    SELECT space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content
                    FROM atproto_chunks
                    WHERE embedding IS NOT NULL
                      AND (embedding_model < $1 OR embedding_model > $1 OR embedding_model IS NULL)
                      AND blob_cid = '' AND chunk_index = 0
                    ORDER BY created_at DESC
                    LIMIT $2
                    "#
                } else {
                    r#"
                    SELECT space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content
                    FROM atproto_chunks
                    WHERE embedding IS NOT NULL
                      AND (embedding_model < $1 OR embedding_model > $1 OR embedding_model IS NULL)
                    ORDER BY (blob_cid <> '') ASC, chunk_index ASC, created_at DESC
                    LIMIT $2
                    "#
                };
                let stale_rows = sqlx::query(stale_model_sql)
                    .bind(&embedder.model)
                    .bind(needed_more)
                    .fetch_all(&self.pool)
                    .await?;
                rows.extend(stale_rows);
            }

            if rows.is_empty() {
                break;
            }

            // Partition rows into up to `concurrency` parallel embedding HTTP requests
            type PendingChunkRow = (String, String, String, String, String, i32, String);
            let mut groups: Vec<Vec<PendingChunkRow>> = Vec::new();
            for chunk_rows in rows.chunks(batch_size) {
                groups.push(
                    chunk_rows
                        .iter()
                        .map(|r| {
                            (
                                r.get::<String, _>("space_uri"),
                                r.get::<String, _>("repo_did"),
                                r.get::<String, _>("collection"),
                                r.get::<String, _>("rkey"),
                                r.get::<String, _>("blob_cid"),
                                r.get::<i32, _>("chunk_index"),
                                r.get::<String, _>("content"),
                            )
                        })
                        .collect(),
                );
            }

            let mut set = tokio::task::JoinSet::new();
            for group in groups {
                let emb = embedder.clone();
                set.spawn(async move {
                    let inputs: Vec<String> = group.iter().map(|g| g.6.clone()).collect();
                    let vecs = emb.embed_batch(&inputs).await?;
                    Ok::<_, anyhow::Error>((group, vecs))
                });
            }

            // Commit each successful batch independently so one failed HTTP batch never
            // discards already-computed sibling batches.
            let mut first_err: Option<anyhow::Error> = None;
            while let Some(joined) = set.join_next().await {
                let batch_res = match joined {
                    Ok(Ok(res)) => res,
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "Embedding batch failed; preserving sibling batches");
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        continue;
                    }
                    Err(join_err) => {
                        tracing::warn!(error = %join_err, "Embedding worker task panicked");
                        if first_err.is_none() {
                            first_err = Some(anyhow::Error::new(join_err));
                        }
                        continue;
                    }
                };
                let (group, vectors) = batch_res;
                let mut tx = self.pool.begin().await?;
                for (item, vec) in group.into_iter().zip(vectors) {
                    let dims = vec.len();
                    detected_dims = Some(dims);
                    let vec_lit = to_pgvector_literal(&vec);
                    sqlx::query(
                        r#"
                        UPDATE atproto_chunks
                        SET embedding = $1::vector, embedding_model = $2, embedding_dims = $3
                        WHERE space_uri = $4 AND repo_did = $5 AND collection = $6
                          AND rkey = $7 AND blob_cid = $8 AND chunk_index = $9
                        "#,
                    )
                    .bind(&vec_lit)
                    .bind(&embedder.model)
                    .bind(dims as i32)
                    .bind(&item.0)
                    .bind(&item.1)
                    .bind(&item.2)
                    .bind(&item.3)
                    .bind(&item.4)
                    .bind(item.5)
                    .execute(&mut *tx)
                    .await?;
                    total_embedded += 1;
                }
                tx.commit().await?;
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }

        let hnsw_index = if let Some(dims) = detected_dims {
            if let Some((idx_name, ddl)) = hnsw_index_ddl(dims) {
                sqlx::query(&ddl).execute(&self.pool).await?;
                Some(idx_name)
            } else {
                None
            }
        } else {
            None
        };

        Ok(EmbedReport {
            model: embedder.model.clone(),
            dims: detected_dims,
            chunks_embedded: total_embedded,
            hnsw_index,
        })
    }

    pub async fn get_cursor(&self, space_uri: &str, repo_did: &str) -> Result<Option<SyncCursor>> {
        let row = sqlx::query(
            "SELECT space_uri, repo_did, last_rev, last_cursor, records_synced FROM sync_cursors WHERE space_uri = $1 AND repo_did = $2",
        )
        .bind(space_uri)
        .bind(repo_did)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| SyncCursor {
            space_uri: r.get("space_uri"),
            repo_did: r.get("repo_did"),
            last_rev: r.get("last_rev"),
            last_cursor: r.get("last_cursor"),
            records_synced: r.get("records_synced"),
        }))
    }

    pub async fn save_cursor(
        &self,
        space_uri: &str,
        repo_did: &str,
        last_rev: Option<&str>,
        last_cursor: Option<&str>,
        delta_records: i64,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO sync_cursors (space_uri, repo_did, last_rev, last_cursor, records_synced, updated_at)
            VALUES ($1, $2, $3, $4, $5, now())
            ON CONFLICT (space_uri, repo_did)
            DO UPDATE SET
                last_rev = COALESCE(EXCLUDED.last_rev, sync_cursors.last_rev),
                last_cursor = EXCLUDED.last_cursor,
                records_synced = sync_cursors.records_synced + EXCLUDED.records_synced,
                updated_at = now()
            "#,
        )
        .bind(space_uri)
        .bind(repo_did)
        .bind(last_rev)
        .bind(last_cursor)
        .bind(delta_records)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_collections(&self) -> Result<Vec<CollectionStat>> {
        let rows = sqlx::query(
            r#"
            SELECT space_uri, repo_did, collection, active_records, deleted_records,
                   records_with_blobs, earliest_record, latest_record, last_indexed_at
            FROM v_collection_stats
            ORDER BY active_records DESC, collection ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| CollectionStat {
                space_uri: r.get("space_uri"),
                repo_did: r.get("repo_did"),
                collection: r.get("collection"),
                active_records: r.get("active_records"),
                deleted_records: r.get("deleted_records"),
                records_with_blobs: r.get("records_with_blobs"),
                earliest_record: r.get("earliest_record"),
                latest_record: r.get("latest_record"),
                last_indexed_at: r.get("last_indexed_at"),
            })
            .collect())
    }

    pub async fn describe_collection(
        &self,
        collection: &str,
        space_uri: Option<&str>,
    ) -> Result<CollectionDescription> {
        let mut qb = QueryBuilder::new(
            "SELECT record FROM atproto_records WHERE deleted_at IS NULL AND collection = ",
        );
        qb.push_bind(collection);
        if let Some(space) = space_uri {
            qb.push(" AND space_uri = ");
            qb.push_bind(space);
        }
        qb.push(" ORDER BY record_created_at DESC NULLS LAST, indexed_at DESC LIMIT 500");

        let rows = qb.build().fetch_all(&self.pool).await?;
        let sampled_records = rows.len();

        #[derive(Default)]
        struct Acc {
            types: BTreeMap<String, usize>,
            non_null: usize,
            samples: Vec<Value>,
        }

        let mut fields: BTreeMap<String, Acc> = BTreeMap::new();
        for row in rows {
            let rec: Value = row.get("record");
            if let Some(obj) = rec.as_object() {
                for (k, v) in obj {
                    if k == "$type" {
                        continue;
                    }
                    let acc = fields.entry(k.clone()).or_default();
                    let ty = json_type_name(v);
                    *acc.types.entry(ty.to_string()).or_insert(0) += 1;
                    if !v.is_null() {
                        acc.non_null += 1;
                        if acc.samples.len() < 4 && !acc.samples.contains(v) {
                            let sample = match v {
                                Value::String(s) if s.len() > 100 => Value::String(format!(
                                    "{}...",
                                    s.chars().take(100).collect::<String>()
                                )),
                                _ => v.clone(),
                            };
                            acc.samples.push(sample);
                        }
                    }
                }
            }
        }

        let field_schemas = fields
            .into_iter()
            .map(|(field, acc)| FieldSchema {
                field,
                types: acc.types.into_keys().collect(),
                non_null_count: acc.non_null,
                sample_values: acc.samples,
            })
            .collect();

        Ok(CollectionDescription {
            collection: collection.to_string(),
            space_uri: space_uri.map(ToString::to_string),
            sampled_records,
            fields: field_schemas,
        })
    }

    pub async fn query_records(
        &self,
        params: &QueryParams,
        embedder: Option<&Embedder>,
    ) -> Result<Vec<RecordHit>> {
        validate_no_nul_query_params(params)?;
        let mode = params.mode.unwrap_or(if embedder.is_some() {
            SearchMode::Hybrid
        } else {
            SearchMode::Fts
        });
        let q = params.q.as_deref().map(str::trim).filter(|s| !s.is_empty());

        match (mode, q) {
            (SearchMode::Vector, Some(q_str)) => {
                let Some(emb) = embedder else {
                    return input_bail(
                        "Vector search requires --embed-url / EMBED_URL to be configured",
                    );
                };
                self.query_vector(params, q_str, emb).await
            }
            (SearchMode::Hybrid, Some(q_str)) => match embedder {
                Some(emb) => match self.query_hybrid(params, q_str, emb).await {
                    Ok(hits) => Ok(hits),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "Hybrid embedding request failed; falling back to chunked FTS"
                        );
                        self.query_fts_or_filter(params).await
                    }
                },
                None => self.query_fts_or_filter(params).await,
            },
            _ => self.query_fts_or_filter(params).await,
        }
    }

    async fn query_fts_or_filter(&self, params: &QueryParams) -> Result<Vec<RecordHit>> {
        let limit = params.limit.unwrap_or(25).clamp(1, 200);
        let offset = params.offset.unwrap_or(0).max(0);
        let search_blobs = params.search_blobs.unwrap_or(true);
        let q = params.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let sub = params
            .substring
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Fast chunk-based path when searching with `q` or `substring`
        if q.is_some() || sub.is_some() {
            let resolved_q = match q {
                Some(q_raw) => Some(self.resolve_fts_query(q_raw).await?),
                None => None,
            };
            let mut qb = QueryBuilder::new(
                "WITH best_chunks AS (SELECT DISTINCT ON (c.space_uri, c.repo_did, c.collection, c.rkey) \
                 c.space_uri, c.repo_did, c.collection, c.rkey, c.blob_cid, c.chunk_index, c.content, ",
            );
            match &resolved_q {
                Some(ResolvedFtsQuery::Websearch(q_san)) => {
                    qb.push("ts_rank_cd(c.search_vec, websearch_to_tsquery('english', ");
                    qb.push_bind(q_san.clone());
                    qb.push("))::real AS rank ");
                }
                Some(ResolvedFtsQuery::Plain(q_plain)) => {
                    qb.push("ts_rank_cd(c.search_vec, plainto_tsquery('english', ");
                    qb.push_bind(q_plain.clone());
                    qb.push("))::real AS rank ");
                }
                Some(ResolvedFtsQuery::SubstringFallback) | None => {
                    qb.push("NULL::real AS rank ");
                }
            }
            qb.push("FROM atproto_chunks c JOIN atproto_records r USING (space_uri, repo_did, collection, rkey) WHERE r.deleted_at IS NULL");

            if !search_blobs {
                qb.push(" AND c.blob_cid = ''");
            }
            push_record_filters(&mut qb, params);

            if let (Some(q_raw), Some(res_q)) = (q, &resolved_q) {
                match res_q {
                    ResolvedFtsQuery::Websearch(q_san) => {
                        qb.push(" AND (c.search_vec @@ websearch_to_tsquery('english', ");
                        qb.push_bind(q_san.clone());
                        qb.push(") OR (c.blob_cid = '' AND c.chunk_index = 0 AND LOWER(r.rkey) = LOWER(");
                        qb.push_bind(q_raw);
                        qb.push(")))");
                    }
                    ResolvedFtsQuery::Plain(q_plain) => {
                        qb.push(" AND (c.search_vec @@ plainto_tsquery('english', ");
                        qb.push_bind(q_plain.clone());
                        qb.push(") OR (c.blob_cid = '' AND c.chunk_index = 0 AND LOWER(r.rkey) = LOWER(");
                        qb.push_bind(q_raw);
                        qb.push(")))");
                    }
                    ResolvedFtsQuery::SubstringFallback => {
                        let pattern = format!("%{}%", escape_like(q_raw));
                        qb.push(" AND (c.content ILIKE ");
                        qb.push_bind(pattern);
                        qb.push(" ESCAPE '\\' OR (c.blob_cid = '' AND c.chunk_index = 0 AND LOWER(r.rkey) = LOWER(");
                        qb.push_bind(q_raw);
                        qb.push(")))");
                    }
                }
            }
            if let Some(sub_str) = sub {
                let pattern = format!("%{}%", escape_like(sub_str));
                qb.push(" AND c.content ILIKE ");
                qb.push_bind(pattern);
                qb.push(" ESCAPE '\\'");
            }

            if matches!(
                resolved_q,
                Some(ResolvedFtsQuery::Websearch(_) | ResolvedFtsQuery::Plain(_))
            ) {
                qb.push(" ORDER BY c.space_uri, c.repo_did, c.collection, c.rkey, rank DESC, c.chunk_index ASC");
            } else {
                qb.push(
                    " ORDER BY c.space_uri, c.repo_did, c.collection, c.rkey, c.chunk_index ASC",
                );
            }
            qb.push("), ranked AS (SELECT r.space_uri, r.repo_did, r.collection, r.rkey, r.cid, r.record, r.blob_cids, r.record_created_at, r.indexed_at, ");
            if let Some(q_str) = q {
                let title_like = format!("%{}%", escape_like(q_str));
                qb.push("(COALESCE(bc.rank, 0.0) + CASE WHEN LOWER(r.rkey) = LOWER(");
                qb.push_bind(q_str);
                qb.push(") THEN 10.0 ELSE 0.0 END + CASE WHEN LOWER(COALESCE(r.record->>'title', r.record->>'name', '')) = LOWER(");
                qb.push_bind(q_str);
                qb.push(
                    ") THEN 5.0 WHEN COALESCE(r.record->>'title', r.record->>'name', '') ILIKE ",
                );
                qb.push_bind(title_like);
                qb.push(" ESCAPE '\\' THEN 1.0 ELSE 0.0 END + CASE WHEN bc.blob_cid = '' THEN 0.05 ELSE 0.0 END)::real AS rank, ");
            } else {
                qb.push("bc.rank, ");
            }
            qb.push("bc.blob_cid, bc.chunk_index, bc.content FROM best_chunks bc JOIN atproto_records r USING (space_uri, repo_did, collection, rkey) ");
            if q.is_some() {
                qb.push("ORDER BY rank DESC NULLS LAST, r.record_created_at DESC NULLS LAST ");
            } else {
                qb.push("ORDER BY r.record_created_at DESC NULLS LAST, r.indexed_at DESC ");
            }
            qb.push("LIMIT ");
            qb.push_bind(limit);
            qb.push(" OFFSET ");
            qb.push_bind(offset);

            qb.push(") SELECT space_uri, repo_did, collection, rkey, cid, record, blob_cids, record_created_at, indexed_at, rank, NULLIF(blob_cid, '') AS matched_blob_cid, chunk_index AS matched_chunk_index, ");
            match &resolved_q {
                Some(ResolvedFtsQuery::Websearch(q_san)) => {
                    qb.push("ts_headline('english', content, websearch_to_tsquery('english', ");
                    qb.push_bind(q_san.clone());
                    qb.push("), 'MaxFragments=2, MaxWords=26, MinWords=8') AS snippet ");
                }
                Some(ResolvedFtsQuery::Plain(q_plain)) => {
                    qb.push("ts_headline('english', content, plainto_tsquery('english', ");
                    qb.push_bind(q_plain.clone());
                    qb.push("), 'MaxFragments=2, MaxWords=26, MinWords=8') AS snippet ");
                }
                Some(ResolvedFtsQuery::SubstringFallback) | None => {
                    qb.push("LEFT(content, 240) AS snippet ");
                }
            }
            qb.push("FROM ranked");

            let rows = qb.build().fetch_all(&self.pool).await?;
            return Ok(rows
                .into_iter()
                .map(|r| {
                    let rank: Option<f32> = r.get("rank");
                    RecordHit {
                        space_uri: r.get("space_uri"),
                        repo_did: r.get("repo_did"),
                        collection: r.get("collection"),
                        rkey: r.get("rkey"),
                        cid: r.get("cid"),
                        record: r.get("record"),
                        blob_cids: r.get("blob_cids"),
                        record_created_at: r.get("record_created_at"),
                        indexed_at: r.get("indexed_at"),
                        rank,
                        fts_rank: rank,
                        vector_similarity: None,
                        snippet: r.get("snippet"),
                        matched_blob_cid: r.get("matched_blob_cid"),
                        matched_chunk_index: r.get("matched_chunk_index"),
                    }
                })
                .collect());
        }

        // Structured filter-only path (no text search)
        let mut qb = QueryBuilder::new(
            "SELECT r.space_uri, r.repo_did, r.collection, r.rkey, r.cid, r.record, r.blob_cids, r.record_created_at, r.indexed_at \
             FROM atproto_records r WHERE r.deleted_at IS NULL",
        );
        push_record_filters(&mut qb, params);
        qb.push(" ORDER BY r.record_created_at DESC NULLS LAST, r.indexed_at DESC LIMIT ");
        qb.push_bind(limit);
        qb.push(" OFFSET ");
        qb.push_bind(offset);

        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows
            .into_iter()
            .map(|r| RecordHit {
                space_uri: r.get("space_uri"),
                repo_did: r.get("repo_did"),
                collection: r.get("collection"),
                rkey: r.get("rkey"),
                cid: r.get("cid"),
                record: r.get("record"),
                blob_cids: r.get("blob_cids"),
                record_created_at: r.get("record_created_at"),
                indexed_at: r.get("indexed_at"),
                rank: None,
                fts_rank: None,
                vector_similarity: None,
                snippet: None,
                matched_blob_cid: None,
                matched_chunk_index: None,
            })
            .collect())
    }

    async fn query_vector(
        &self,
        params: &QueryParams,
        q_str: &str,
        embedder: &Embedder,
    ) -> Result<Vec<RecordHit>> {
        let limit = params.limit.unwrap_or(25).clamp(1, 200) as usize;
        let offset = params.offset.unwrap_or(0).max(0) as usize;
        let search_blobs = params.search_blobs.unwrap_or(true);
        let q_vec = embedder.embed_one(q_str).await?;
        let dims = q_vec.len();
        if dims == 0 || q_vec.iter().all(|&v| v == 0.0) {
            return Ok(Vec::new());
        }
        // Extra cushion absorbs minor distance inversions under `relaxed_order` iterative scan.
        const RELAXED_ORDER_CUSHION: usize = 16;
        let window = limit.saturating_add(offset);
        let target_unique = window.saturating_add(RELAXED_ORDER_CUSHION);
        let max_chunks_scanned = window.saturating_mul(64).clamp(2_000, 10_000);
        if offset >= max_chunks_scanned {
            return Ok(Vec::new());
        }
        let cast_type = pgvector_cast_type(dims);
        let vec_lit = to_pgvector_literal(&q_vec);

        let sub = params
            .substring
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut tx = self.pool.begin().await?;
        // Enable pgvector 0.8+ iterative HNSW scans when available so filtered queries and
        // per-record deduplicated pagination stream directly from the HNSW index without
        // fixed-cap chunk oversample starvation.
        let _ = sqlx::query("SAVEPOINT atlens_hnsw_iter")
            .execute(&mut *tx)
            .await;
        if sqlx::query("SET LOCAL hnsw.iterative_scan = 'relaxed_order'")
            .execute(&mut *tx)
            .await
            .is_ok()
        {
            let _ = sqlx::query("RELEASE SAVEPOINT atlens_hnsw_iter")
                .execute(&mut *tx)
                .await;
        } else {
            let _ = sqlx::query("ROLLBACK TO SAVEPOINT atlens_hnsw_iter")
                .execute(&mut *tx)
                .await;
        }

        // Stream chunks in HNSW cosine-distance order through a server-side cursor and
        // deduplicate per record in Rust. Embedding literal `{dims}` lets Postgres prove
        // the partial HNSW index predicate `WHERE embedding_dims = {dims}` at plan time.
        let mut qb = QueryBuilder::new(format!(
            "DECLARE atlens_vec_cur NO SCROLL CURSOR FOR \
             SELECT r.space_uri, r.repo_did, r.collection, r.rkey, r.cid, r.record, r.blob_cids, \
                    r.record_created_at, r.indexed_at, \
                    (1.0 - (c.embedding::{cast_type} <=> "
        ));
        qb.push_bind(vec_lit.clone());
        qb.push(format!(
            "::{cast_type}))::real AS sim, \
             NULLIF(c.blob_cid, '') AS matched_blob_cid, \
             c.chunk_index AS matched_chunk_index, \
             LEFT(c.content, 280) AS snippet \
             FROM atproto_chunks c \
             JOIN atproto_records r USING (space_uri, repo_did, collection, rkey) \
             WHERE r.deleted_at IS NULL AND c.embedding IS NOT NULL AND c.embedding_dims = {dims} AND c.embedding_model = "
        ));
        qb.push_bind(&embedder.model);

        if !search_blobs {
            qb.push(" AND c.blob_cid = ''");
        }
        push_record_filters(&mut qb, params);
        if let Some(sub_str) = sub {
            let pattern = format!("%{}%", escape_like(sub_str));
            qb.push(" AND c.content ILIKE ");
            qb.push_bind(pattern);
            qb.push(" ESCAPE '\\'");
        }

        qb.push(format!(" ORDER BY c.embedding::{cast_type} <=> "));
        qb.push_bind(vec_lit);
        qb.push(format!("::{cast_type} ASC"));

        qb.build().execute(&mut *tx).await?;

        let mut chunks_scanned = 0usize;

        type Key = (String, String, String, String);
        let mut by_record: HashMap<Key, (f32, RecordHit)> = HashMap::new();

        while by_record.len() < target_unique && chunks_scanned < max_chunks_scanned {
            let batch = sqlx::query("FETCH 64 FROM atlens_vec_cur")
                .fetch_all(&mut *tx)
                .await?;
            if batch.is_empty() {
                break;
            }
            chunks_scanned += batch.len();

            for r in batch {
                let Some(sim) = r.get::<Option<f32>, _>("sim").filter(|s| s.is_finite()) else {
                    continue;
                };
                let space_uri: String = r.get("space_uri");
                let repo_did: String = r.get("repo_did");
                let collection: String = r.get("collection");
                let rkey: String = r.get("rkey");
                let key = (
                    space_uri.clone(),
                    repo_did.clone(),
                    collection.clone(),
                    rkey.clone(),
                );
                let replace = by_record
                    .get(&key)
                    .is_none_or(|(existing_sim, _)| sim > *existing_sim);
                if replace {
                    by_record.insert(
                        key,
                        (
                            sim,
                            RecordHit {
                                space_uri,
                                repo_did,
                                collection,
                                rkey,
                                cid: r.get("cid"),
                                record: r.get("record"),
                                blob_cids: r.get("blob_cids"),
                                record_created_at: r.get("record_created_at"),
                                indexed_at: r.get("indexed_at"),
                                rank: Some(sim),
                                fts_rank: None,
                                vector_similarity: Some(sim),
                                snippet: r.get("snippet"),
                                matched_blob_cid: r.get("matched_blob_cid"),
                                matched_chunk_index: r.get("matched_chunk_index"),
                            },
                        ),
                    );
                }
            }
        }

        let _ = sqlx::query("CLOSE atlens_vec_cur").execute(&mut *tx).await;
        let _ = tx.rollback().await;

        let mut items: Vec<(f32, RecordHit)> = by_record.into_values().collect();
        items.sort_by(|a, b| b.0.total_cmp(&a.0));
        Ok(items
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(_, hit)| hit)
            .collect())
    }

    async fn query_hybrid(
        &self,
        params: &QueryParams,
        q_str: &str,
        embedder: &Embedder,
    ) -> Result<Vec<RecordHit>> {
        let limit = params.limit.unwrap_or(25).clamp(1, 200) as usize;
        let offset = params.offset.unwrap_or(0).max(0) as usize;
        let candidate_k = limit
            .saturating_add(offset)
            .saturating_mul(4)
            .clamp(40, 200) as i64;

        let mut fts_params = params.clone();
        fts_params.mode = Some(SearchMode::Fts);
        fts_params.limit = Some(candidate_k);
        fts_params.offset = Some(0);

        let mut vec_params = params.clone();
        vec_params.mode = Some(SearchMode::Vector);
        vec_params.limit = Some(candidate_k);
        vec_params.offset = Some(0);

        let (fts_hits, vec_hits) = tokio::try_join!(
            self.query_fts_or_filter(&fts_params),
            self.query_vector(&vec_params, q_str, embedder)
        )?;

        Ok(fuse_hybrid_hits(q_str, fts_hits, vec_hits, limit, offset))
    }

    pub async fn aggregate_records(
        &self,
        params: &AggregateParams,
    ) -> Result<Vec<AggregateBucket>> {
        validate_no_nul_aggregate_params(params)?;
        let group_path = parse_json_path(&params.group_by)?;
        let sum_path = match &params.sum_field {
            Some(f) if !f.trim().is_empty() => Some(parse_json_path(f)?),
            _ => None,
        };
        let limit = params.limit.unwrap_or(50).clamp(1, 500);

        let mut qb = QueryBuilder::new("SELECT COALESCE(r.record #>> ");
        qb.push_bind(group_path);
        qb.push(", '<null>') AS bucket_key, COUNT(*)::bigint AS cnt, ");
        if let Some(sp) = sum_path {
            qb.push("SUM(CASE WHEN (r.record #>> ");
            qb.push_bind(sp.clone());
            qb.push(") ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (r.record #>> ");
            qb.push_bind(sp.clone());
            qb.push(")::double precision ELSE NULL END) AS sum_val, ");
            qb.push("AVG(CASE WHEN (r.record #>> ");
            qb.push_bind(sp.clone());
            qb.push(") ~ '^-?[0-9]+(\\.[0-9]+)?$' THEN (r.record #>> ");
            qb.push_bind(sp);
            qb.push(")::double precision ELSE NULL END) AS avg_val, ");
        } else {
            qb.push("NULL::double precision AS sum_val, NULL::double precision AS avg_val, ");
        }
        qb.push("MIN(r.record_created_at) AS earliest, MAX(r.record_created_at) AS latest FROM atproto_records r WHERE r.deleted_at IS NULL");

        if let Some(space) = params.space_uri.as_deref() {
            qb.push(" AND r.space_uri = ");
            qb.push_bind(space);
        }
        if let Some(did) = params.repo_did.as_deref() {
            qb.push(" AND r.repo_did = ");
            qb.push_bind(did);
        }
        if let Some(col) = params.collection.as_deref() {
            qb.push(" AND r.collection = ");
            qb.push_bind(col);
        }
        if let Some(contains) = &params.contains {
            qb.push(" AND r.record @> ");
            qb.push_bind(contains);
        }
        if let Some(since) = params.since {
            qb.push(" AND r.record_created_at >= ");
            qb.push_bind(since);
        }
        if let Some(until) = params.until {
            qb.push(" AND r.record_created_at <= ");
            qb.push_bind(until);
        }
        if let Some(q_str) = params.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match self.resolve_fts_query(q_str).await? {
                ResolvedFtsQuery::Websearch(q_san) => {
                    qb.push(" AND EXISTS (SELECT 1 FROM atproto_chunks c WHERE c.space_uri = r.space_uri AND c.repo_did = r.repo_did AND c.collection = r.collection AND c.rkey = r.rkey AND c.search_vec @@ websearch_to_tsquery('english', ");
                    qb.push_bind(q_san);
                    qb.push("))");
                }
                ResolvedFtsQuery::Plain(q_plain) => {
                    qb.push(" AND EXISTS (SELECT 1 FROM atproto_chunks c WHERE c.space_uri = r.space_uri AND c.repo_did = r.repo_did AND c.collection = r.collection AND c.rkey = r.rkey AND c.search_vec @@ plainto_tsquery('english', ");
                    qb.push_bind(q_plain);
                    qb.push("))");
                }
                ResolvedFtsQuery::SubstringFallback => {
                    let pattern = format!("%{}%", escape_like(q_str));
                    qb.push(" AND EXISTS (SELECT 1 FROM atproto_chunks c WHERE c.space_uri = r.space_uri AND c.repo_did = r.repo_did AND c.collection = r.collection AND c.rkey = r.rkey AND c.content ILIKE ");
                    qb.push_bind(pattern);
                    qb.push(" ESCAPE '\\')");
                }
            }
        }

        qb.push(" GROUP BY bucket_key ORDER BY cnt DESC, bucket_key ASC LIMIT ");
        qb.push_bind(limit);

        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows
            .into_iter()
            .map(|r| AggregateBucket {
                key: r.get("bucket_key"),
                count: r.get("cnt"),
                sum_value: r.get("sum_val"),
                avg_value: r.get("avg_val"),
                earliest: r.get("earliest"),
                latest: r.get("latest"),
            })
            .collect())
    }

    pub async fn get_record(
        &self,
        space_uri: &str,
        repo_did: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<RecordDetail>> {
        self.get_record_optional(Some(space_uri), Some(repo_did), collection, rkey)
            .await
    }

    /// Fetches a single active record plus its extracted blob text.
    /// `space_uri` and `repo_did` may be omitted when `(collection, rkey)` uniquely
    /// identifies a single record; returns `InputError` if multiple records match.
    pub async fn get_record_optional(
        &self,
        space_uri: Option<&str>,
        repo_did: Option<&str>,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<RecordDetail>> {
        let space_uri = space_uri.map(str::trim).filter(|s| !s.is_empty());
        let repo_did = repo_did.map(str::trim).filter(|s| !s.is_empty());
        let collection = collection.trim();
        let rkey = rkey.trim();

        if collection.is_empty() || rkey.is_empty() {
            return input_bail("collection and rkey must not be empty");
        }
        if [space_uri, repo_did, Some(collection), Some(rkey)]
            .into_iter()
            .flatten()
            .any(|s| s.contains('\0'))
        {
            return input_bail("NUL bytes are not allowed in query parameters");
        }

        let mut qb = QueryBuilder::new(
            "SELECT space_uri, repo_did, collection, rkey, cid, record, blob_cids, record_created_at \
             FROM atproto_records \
             WHERE deleted_at IS NULL AND collection = ",
        );
        qb.push_bind(collection);
        qb.push(" AND rkey = ");
        qb.push_bind(rkey);
        if let Some(space) = space_uri {
            qb.push(" AND space_uri = ");
            qb.push_bind(space);
        }
        if let Some(did) = repo_did {
            qb.push(" AND repo_did = ");
            qb.push_bind(did);
        }
        qb.push(" LIMIT 2");

        let mut rows = qb.build().fetch_all(&self.pool).await?;
        if rows.is_empty() {
            return Ok(None);
        }
        if rows.len() > 1 {
            return input_bail(
                "Ambiguous record lookup: multiple records match this collection and rkey; specify space_uri and/or repo_did",
            );
        }
        let r = rows.remove(0);
        let matched_space: String = r.get("space_uri");
        let matched_did: String = r.get("repo_did");
        let blob_cids: Vec<String> = r.get("blob_cids");
        let blobs = if blob_cids.is_empty() {
            Vec::new()
        } else {
            let b_rows = sqlx::query(
                r#"
                SELECT cid, mime_type, size_bytes, char_count, text_content
                FROM atproto_blobs
                WHERE space_uri = $1 AND repo_did = $2 AND cid = ANY($3)
                "#,
            )
            .bind(&matched_space)
            .bind(&matched_did)
            .bind(&blob_cids)
            .fetch_all(&self.pool)
            .await?;

            b_rows
                .into_iter()
                .map(|b| BlobDetail {
                    cid: b.get("cid"),
                    mime_type: b.get("mime_type"),
                    size_bytes: b.get("size_bytes"),
                    char_count: b.get("char_count"),
                    text_content: b.get("text_content"),
                })
                .collect()
        };

        Ok(Some(RecordDetail {
            space_uri: matched_space,
            repo_did: matched_did,
            collection: r.get("collection"),
            rkey: r.get("rkey"),
            cid: r.get("cid"),
            record: r.get("record"),
            record_created_at: r.get("record_created_at"),
            blobs,
        }))
    }

    /// Executes an arbitrary read-only SQL query inside a `READ ONLY` transaction
    /// under the least-privilege `atlens_sql_sandbox` role (when available) with a
    /// 5-second timeout and row cap. Ideal for cross-collection joins & agent analytics.
    pub async fn read_only_sql(&self, sql: &str, max_rows: usize) -> Result<Value> {
        let trimmed = validate_read_only_sql(sql)?;
        let max_rows = max_rows.clamp(1, 500);
        let sql_pool = self.readonly_pool.as_ref().unwrap_or(&self.pool);
        let mut tx = sql_pool.begin().await?;
        sqlx::query("SET TRANSACTION READ ONLY")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL standard_conforming_strings = on")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL statement_timeout = '5000ms'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL lock_timeout = '2000ms'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '5000ms'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("SET LOCAL search_path = pg_catalog, public")
            .execute(&mut *tx)
            .await?;
        if self.readonly_pool.is_none() && self.has_sandbox_role {
            sqlx::query("SET LOCAL ROLE atlens_sql_sandbox")
                .execute(&mut *tx)
                .await?;
        }

        let wrapped = format!("SELECT to_jsonb(t) AS row_json FROM ({trimmed}) t LIMIT {max_rows}");
        let query_res = sqlx::query(&wrapped).fetch_all(&mut *tx).await;
        let _ = tx.rollback().await;

        let rows = match query_res {
            Ok(rows) => rows,
            Err(sqlx::Error::Database(db_err)) => {
                return input_bail(format!("Read-only SQL query error: {}", db_err.message()));
            }
            Err(other) => {
                return Err(anyhow::Error::new(other).context("Read-only SQL query failed"));
            }
        };

        let items: Vec<Value> = rows
            .into_iter()
            .map(|r| {
                let col = r.column(0);
                if col.type_info().name() == "JSONB" {
                    r.get::<Value, _>(0)
                } else {
                    Value::Null
                }
            })
            .collect();

        Ok(json!({
            "rowCount": items.len(),
            "rows": items,
        }))
    }

    pub async fn status(&self) -> Result<Value> {
        let total_records: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM atproto_records WHERE deleted_at IS NULL")
                .fetch_one(&self.pool)
                .await?;
        let total_blobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM atproto_blobs")
            .fetch_one(&self.pool)
            .await?;
        let total_blob_chars: i64 =
            sqlx::query_scalar("SELECT COALESCE(SUM(char_count), 0)::bigint FROM atproto_blobs")
                .fetch_one(&self.pool)
                .await?;
        let total_chunks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM atproto_chunks")
            .fetch_one(&self.pool)
            .await?;
        let embedded_chunks: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM atproto_chunks WHERE embedding IS NOT NULL")
                .fetch_one(&self.pool)
                .await?;
        let embed_models: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT embedding_model FROM atproto_chunks WHERE embedding_model IS NOT NULL ORDER BY 1",
        )
        .fetch_all(&self.pool)
        .await?;
        let collections = self.list_collections().await?;
        let cursors_rows = sqlx::query(
            "SELECT space_uri, repo_did, last_rev, records_synced, updated_at FROM sync_cursors ORDER BY updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        let cursors: Vec<Value> = cursors_rows
            .into_iter()
            .map(|r| {
                let mut m = Map::new();
                m.insert("space_uri".into(), json!(r.get::<String, _>("space_uri")));
                m.insert("repo_did".into(), json!(r.get::<String, _>("repo_did")));
                m.insert(
                    "last_rev".into(),
                    json!(r.get::<Option<String>, _>("last_rev")),
                );
                m.insert(
                    "records_synced".into(),
                    json!(r.get::<i64, _>("records_synced")),
                );
                m.insert(
                    "updated_at".into(),
                    json!(r.get::<DateTime<Utc>, _>("updated_at")),
                );
                Value::Object(m)
            })
            .collect();

        Ok(json!({
            "activeRecords": total_records,
            "indexedBlobs": total_blobs,
            "indexedBlobChars": total_blob_chars,
            "totalChunks": total_chunks,
            "embeddedChunks": embedded_chunks,
            "embeddingModels": embed_models,
            "collections": collections,
            "syncCursors": cursors,
        }))
    }

    /// Resolves how a user query `q_raw` should execute against `atproto_chunks`:
    /// - Uses `websearch_to_tsquery('english', sanitized)` when it yields a non-empty,
    ///   non-purely-negated query (`querytree(...) <> 'T'`).
    /// - Falls back to `plainto_tsquery('english', q_raw)` when `websearch_to_tsquery`
    ///   becomes purely negated (e.g. `"the -Werror"`, `"-Wall or -Werror"`).
    /// - Falls back to `pg_trgm` `ILIKE` when both `'english'` tsqueries are empty
    ///   (e.g. stopword-only or symbol-only queries like `"::"` or `"-the"`).
    async fn resolve_fts_query(&self, q_raw: &str) -> Result<ResolvedFtsQuery> {
        let sanitized = sanitize_websearch_query(q_raw);
        let row = sqlx::query(
            r#"
            SELECT
                numnode(websearch_to_tsquery('english', $1)) AS ws_nodes,
                querytree(websearch_to_tsquery('english', $1)) AS ws_tree,
                numnode(plainto_tsquery('english', $2)) AS pl_nodes
            "#,
        )
        .bind(&sanitized)
        .bind(q_raw)
        .fetch_one(&self.pool)
        .await?;

        let ws_nodes: i32 = row.get("ws_nodes");
        let ws_tree: String = row.get("ws_tree");
        let pl_nodes: i32 = row.get("pl_nodes");

        if ws_nodes > 0 && ws_tree != "T" {
            Ok(ResolvedFtsQuery::Websearch(sanitized))
        } else if pl_nodes > 0 {
            Ok(ResolvedFtsQuery::Plain(q_raw.to_string()))
        } else {
            Ok(ResolvedFtsQuery::SubstringFallback)
        }
    }
}

enum ResolvedFtsQuery {
    Websearch(String),
    Plain(String),
    SubstringFallback,
}

fn push_record_filters<'a>(qb: &mut QueryBuilder<'a, sqlx::Postgres>, params: &'a QueryParams) {
    if let Some(space) = params.space_uri.as_deref() {
        qb.push(" AND r.space_uri = ");
        qb.push_bind(space);
    }
    if let Some(did) = params.repo_did.as_deref() {
        qb.push(" AND r.repo_did = ");
        qb.push_bind(did);
    }
    if let Some(col) = params.collection.as_deref() {
        qb.push(" AND r.collection = ");
        qb.push_bind(col);
    }
    if let Some(contains) = &params.contains {
        qb.push(" AND r.record @> ");
        qb.push_bind(contains);
    }
    if let Some(since) = params.since {
        qb.push(" AND r.record_created_at >= ");
        qb.push_bind(since);
    }
    if let Some(until) = params.until {
        qb.push(" AND r.record_created_at <= ");
        qb.push_bind(until);
    }
}

fn parse_json_path(path: &str) -> Result<Vec<String>> {
    let parts: Vec<String> = path
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if parts.is_empty() {
        return input_bail("JSON field path cannot be empty");
    }
    for p in &parts {
        if !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$'))
        {
            return input_bail(format!("Invalid JSON field segment: {p}"));
        }
    }
    Ok(parts)
}

fn pgvector_cast_type(dims: usize) -> String {
    if dims > 2000 && dims <= 4000 {
        format!("halfvec({dims})")
    } else if dims > 0 && dims <= 2000 {
        format!("vector({dims})")
    } else {
        "vector".to_string()
    }
}

fn hnsw_index_ddl(dims: usize) -> Option<(String, String)> {
    if (1..=2000).contains(&dims) {
        let idx_name = format!("idx_atproto_chunks_hnsw_{dims}");
        let ddl = format!(
            "CREATE INDEX IF NOT EXISTS {idx_name} ON atproto_chunks USING hnsw ((embedding::vector({dims})) vector_cosine_ops) WHERE embedding_dims = {dims}"
        );
        Some((idx_name, ddl))
    } else if (2001..=4000).contains(&dims) {
        let idx_name = format!("idx_atproto_chunks_hnsw_halfvec_{dims}");
        let ddl = format!(
            "CREATE INDEX IF NOT EXISTS {idx_name} ON atproto_chunks USING hnsw ((embedding::halfvec({dims})) halfvec_cosine_ops) WHERE embedding_dims = {dims}"
        );
        Some((idx_name, ddl))
    } else {
        None
    }
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Sanitizes queries before passing them to PostgreSQL `websearch_to_tsquery`:
/// - Preserves properly closed `"..."` phrases verbatim.
/// - Replaces unmatched or embedded `"` outside closed phrases with whitespace so
///   quote parity stays synchronized with PostgreSQL's parser.
/// - Quotes double-hyphen CLI flags (e.g. `--sync-interval-secs`) so they are
///   parsed as positive phrases rather than double-negated expressions.
/// - Quotes all leading-hyphen tokens when the entire query consists only of
///   leading-hyphen tokens (e.g. `-Werror`, `-Wall -Werror`), preventing a
///   purely negated `tsquery` (`!'werror'`).
/// - Preserves intentional exclusions alongside positive terms (e.g. `proxy -timeout`).
pub fn sanitize_websearch_query(q: &str) -> String {
    let mut tokens: Vec<(String, bool)> = Vec::new();
    let chars: Vec<char> = q.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        if chars[i] == '-' && chars.get(i + 1) == Some(&'"') {
            // Preserve valid websearch negated phrases (`-"exact phrase"`) when closed.
            if let Some(rel_close) = chars[i + 2..].iter().position(|&c| c == '"') {
                let end = i + 2 + rel_close;
                let phrase: String = chars[i..=end].iter().collect();
                tokens.push((phrase, true));
                i = end + 1;
            } else {
                // Unmatched quote after `-`: drop the stray `"` and keep `-` attached to the word.
                let mut tok = String::from("-");
                i += 2;
                while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '"' {
                    tok.push(chars[i]);
                    i += 1;
                }
                tokens.push((tok, false));
            }
        } else if chars[i] == '"' {
            // Only treat as a quoted phrase if a matching closing `"` exists.
            if let Some(rel_close) = chars[i + 1..].iter().position(|&c| c == '"') {
                let end = i + 1 + rel_close;
                let phrase: String = chars[i..=end].iter().collect();
                tokens.push((phrase, true));
                i = end + 1;
            } else {
                // Unmatched opening quote: drop it as whitespace so following tokens
                // are still tokenized and flag-sanitized normally.
                i += 1;
            }
        } else {
            let start = i;
            while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '"' {
                i += 1;
            }
            if i > start {
                let tok: String = chars[start..i].iter().collect();
                tokens.push((tok, false));
            }
            // If we stopped on an embedded quote inside a word (e.g. `foo"bar --baz`),
            // consume the stray quote as a token separator unless it starts a closed phrase
            // with whitespace before it.
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
        }
    }

    if tokens.is_empty() {
        return String::new();
    }

    let all_leading_hyphen = tokens
        .iter()
        .all(|(tok, quoted)| !quoted && tok.starts_with('-'));

    let quote_token = |tok: &str| {
        let cleaned = tok.replace('"', "");
        format!("\"{cleaned}\"")
    };

    tokens
        .into_iter()
        .map(|(tok, quoted)| {
            if quoted {
                tok
            } else if all_leading_hyphen || tok.starts_with("--") {
                quote_token(&tok)
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Combines FTS and vector candidate lists using Reciprocal Rank Fusion (RRF),
/// applying the exact-`rkey` boost at most once per unique record key.
fn fuse_hybrid_hits(
    q_str: &str,
    fts_hits: Vec<RecordHit>,
    vec_hits: Vec<RecordHit>,
    limit: usize,
    offset: usize,
) -> Vec<RecordHit> {
    const RRF_K: f32 = 60.0;
    // Single-token identifiers (ticket IDs like `PROJ-123`, filenames, error symbols)
    // benefit from stronger lexical weight + direct rkey match boost over dense vector noise.
    let looks_like_identifier = !q_str.contains(char::is_whitespace)
        && q_str
            .chars()
            .any(|c| c.is_ascii_digit() || matches!(c, '-' | '_' | '/' | '.' | ':'));
    let fts_weight: f32 = if looks_like_identifier { 2.5 } else { 1.0 };
    let vec_weight: f32 = if looks_like_identifier { 0.6 } else { 1.0 };

    type Key = (String, String, String, String);
    let mut fused: HashMap<Key, (f32, RecordHit)> = HashMap::new();

    for (idx, hit) in fts_hits.into_iter().enumerate() {
        let score = fts_weight / (RRF_K + (idx as f32) + 1.0);
        let key = (
            hit.space_uri.clone(),
            hit.repo_did.clone(),
            hit.collection.clone(),
            hit.rkey.clone(),
        );
        fused.insert(key, (score, hit));
    }

    for (idx, hit) in vec_hits.into_iter().enumerate() {
        let score = vec_weight / (RRF_K + (idx as f32) + 1.0);
        let key = (
            hit.space_uri.clone(),
            hit.repo_did.clone(),
            hit.collection.clone(),
            hit.rkey.clone(),
        );
        match fused.get_mut(&key) {
            Some((existing_score, existing_hit)) => {
                *existing_score += score;
                existing_hit.vector_similarity = hit.vector_similarity;
                if existing_hit.snippet.is_none() {
                    existing_hit.snippet = hit.snippet;
                }
            }
            None => {
                fused.insert(key, (score, hit));
            }
        }
    }

    for (score, hit) in fused.values_mut() {
        if hit.rkey.eq_ignore_ascii_case(q_str) {
            *score += 0.15;
        }
    }

    let mut items: Vec<(f32, RecordHit)> = fused.into_values().collect();
    items.sort_by(|a, b| b.0.total_cmp(&a.0));

    items
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|(rrf, mut hit)| {
            hit.rank = Some(rrf);
            hit
        })
        .collect()
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(m) if m.get("$type").and_then(Value::as_str) == Some("blob") => "blob",
        Value::Object(_) => "object",
    }
}

fn validate_no_nul_query_params(params: &QueryParams) -> Result<()> {
    let str_has_nul = [
        params.space_uri.as_deref(),
        params.repo_did.as_deref(),
        params.collection.as_deref(),
        params.q.as_deref(),
        params.substring.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|s| s.contains('\0'));
    if str_has_nul || params.contains.as_ref().is_some_and(json_has_nul) {
        return input_bail("NUL bytes are not allowed in query parameters");
    }
    Ok(())
}

fn validate_no_nul_aggregate_params(params: &AggregateParams) -> Result<()> {
    let str_has_nul = [
        Some(params.group_by.as_str()),
        params.space_uri.as_deref(),
        params.repo_did.as_deref(),
        params.collection.as_deref(),
        params.q.as_deref(),
        params.sum_field.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|s| s.contains('\0'));
    if str_has_nul || params.contains.as_ref().is_some_and(json_has_nul) {
        return input_bail("NUL bytes are not allowed in query parameters");
    }
    Ok(())
}

fn is_sql_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || !c.is_ascii()
}

fn is_sql_ident_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii()
}

fn check_sql_identifier(
    ident_lower: &str,
    is_quoted: bool,
    allow_alias_ident: bool,
    followed_by_open_paren: bool,
) -> Result<()> {
    // Dangerous session-config, dynamic-SQL SPI (query_to_xml / ts_stat / crosstab),
    // filesystem, sleep/lock DoS, process-signal, backing catalog SRFs, large-object, and SSRF functions
    let blocked_fn = matches!(
        ident_lower,
        "set_config"
            | "current_setting"
            | "pg_show_all_settings"
            | "pg_show_all_file_settings"
            | "pg_get_shmem_allocations"
            | "pg_get_backend_memory_contexts"
            | "pg_config"
            | "pg_tablespace_location"
            | "inet_server_addr"
            | "inet_server_port"
            | "inet_client_addr"
            | "inet_client_port"
            | "ts_stat"
            | "xmltable"
            | "xpath"
            | "xpath_exists"
            | "pg_sleep"
            | "pg_sleep_for"
            | "pg_sleep_until"
            | "pg_stat_file"
            | "pg_current_logfile"
            | "pg_terminate_backend"
            | "pg_cancel_backend"
            | "pg_reload_conf"
            | "pg_rotate_logfile"
            | "pg_promote"
            | "pg_log_backend_memory_contexts"
            | "pg_import_system_collations"
            | "pg_export_snapshot"
            | "lo_import"
            | "lo_export"
            | "lo_get"
            | "lo_put"
            | "lo_from_bytea"
            | "lo_unlink"
            | "lo_create"
            | "lo_creat"
            | "lo_open"
    ) || ident_lower.contains("_to_xml")
        || ident_lower.starts_with("crosstab")
        || ident_lower.starts_with("pg_stat_get_")
        || ident_lower.starts_with("pg_read_")
        || ident_lower.starts_with("pg_ls_")
        || ident_lower.starts_with("pg_advisory_")
        || ident_lower.starts_with("pg_try_advisory_")
        || ident_lower.starts_with("dblink");

    if blocked_fn {
        return input_bail(format!(
            "Function '{ident_lower}' is not permitted in read-only SQL sandbox"
        ));
    }

    // Sensitive PostgreSQL credential, session, host-config, and internal migration relations
    let blocked_relation = matches!(
        ident_lower,
        "pg_authid"
            | "pg_shadow"
            | "pg_roles"
            | "pg_user"
            | "pg_group"
            | "pg_auth_members"
            | "pg_user_mappings"
            | "pg_user_mapping"
            | "pg_subscription"
            | "pg_backend_memory_contexts"
            | "pg_stat_activity"
            | "pg_stat_ssl"
            | "pg_stat_gssapi"
            | "pg_stat_wal_receiver"
            | "pg_stat_replication"
            | "pg_settings"
            | "pg_file_settings"
            | "pg_hba_file_rules"
            | "pg_ident_file_mappings"
            | "pg_shmem_allocations"
            | "pg_largeobject"
            | "pg_largeobject_metadata"
            | "_sqlx_migrations"
    );

    if blocked_relation {
        return input_bail(format!(
            "System relation '{ident_lower}' is not permitted in read-only SQL sandbox"
        ));
    }

    // Reject data-modifying / administrative keywords (e.g. inside `WITH d AS (DELETE ...)` CTEs)
    // while permitting harmless column aliases (`AS cluster`, `AS update`, `t.update`).
    let is_safe_alias = allow_alias_ident && !followed_by_open_paren;
    if !is_quoted
        && !is_safe_alias
        && matches!(
            ident_lower,
            "insert"
                | "update"
                | "delete"
                | "merge"
                | "truncate"
                | "drop"
                | "alter"
                | "create"
                | "grant"
                | "revoke"
                | "copy"
                | "vacuum"
                | "call"
                | "do"
                | "execute"
                | "prepare"
                | "deallocate"
                | "discard"
                | "reassign"
                | "listen"
                | "notify"
                | "unlisten"
                | "reindex"
                | "cluster"
        )
    {
        return input_bail(format!(
            "SQL keyword '{ident_lower}' is not allowed in read-only queries"
        ));
    }

    Ok(())
}

/// Validates that an ad-hoc read-only SQL query is a single `SELECT` / `WITH`
/// expression that cannot escape the `FROM (<sql>) t LIMIT <n>` wrapper via
/// unbalanced parentheses, comments, dollar-quoting, C-escape / Unicode-escape
/// literals, multiple statements, or dangerous PostgreSQL admin/SPI/filesystem functions.
pub fn validate_read_only_sql(sql: &str) -> Result<String> {
    if sql.contains('\0') {
        return input_bail("NUL bytes are not allowed in SQL queries");
    }
    let trimmed = sql.trim();
    let trimmed = trimmed.strip_suffix(';').unwrap_or(trimmed).trim();
    if trimmed.is_empty() {
        return input_bail("Empty SQL query");
    }

    let first_word: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    let after_first = trimmed[first_word.len()..].chars().next();
    let valid_start = matches!(first_word.to_ascii_uppercase().as_str(), "SELECT" | "WITH")
        && matches!(after_first, Some(c) if c.is_whitespace() || c == '(');
    if !valid_start {
        return input_bail("Only SELECT or WITH ... SELECT queries are allowed");
    }

    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut quoted_ident = String::new();
    let mut allow_alias_ident = false;

    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();

        if in_single {
            // Paired with `SET LOCAL standard_conforming_strings = on` and disallowing `E'...'`,
            // `''` is the sole single-quote escape in PostgreSQL (even across multi-line literals).
            if c == '\'' {
                if next == Some('\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }

        if in_double {
            if c == '"' {
                if next == Some('"') {
                    quoted_ident.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
                let mut look = i + 1;
                while look < chars.len() && chars[look].is_whitespace() {
                    look += 1;
                }
                let followed_by_paren = chars.get(look) == Some(&'(');
                check_sql_identifier(
                    &quoted_ident.to_ascii_lowercase(),
                    true,
                    allow_alias_ident,
                    followed_by_paren,
                )?;
                quoted_ident.clear();
                allow_alias_ident = false;
            } else {
                quoted_ident.push(c);
            }
            i += 1;
            continue;
        }

        if c.is_whitespace() {
            i += 1;
            continue;
        }

        // Block PostgreSQL Unicode-escaped literals & identifiers (`U&'...'`, `U&"..."`)
        if matches!(c, 'u' | 'U')
            && next == Some('&')
            && matches!(chars.get(i + 2).copied(), Some('\'' | '"'))
        {
            return input_bail(
                "Unicode-escaped SQL literals and identifiers (U&'...' / U&\"...\") are not allowed",
            );
        }

        if is_sql_ident_start(c) {
            let start = i;
            while i < chars.len() && is_sql_ident_cont(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i]
                .iter()
                .map(|ch| ch.to_ascii_lowercase())
                .collect();
            // Reject C-style backslash-escaped strings (`E'...'` / `e'...'`) and bit/hex strings (`B'...'` / `X'...'`)
            // so quote parsing stays 100% synchronized with `standard_conforming_strings = on`.
            if i < chars.len() && chars[i] == '\'' && matches!(ident.as_str(), "e" | "b" | "x") {
                return input_bail(format!(
                    "Prefixed SQL string literals ({}'...') are not allowed; use standard '...' literals",
                    ident.to_ascii_uppercase()
                ));
            }
            let mut look = i;
            while look < chars.len() && chars[look].is_whitespace() {
                look += 1;
            }
            let followed_by_paren = chars.get(look) == Some(&'(');
            check_sql_identifier(&ident, false, allow_alias_ident, followed_by_paren)?;
            allow_alias_ident = ident == "as";
            continue;
        }

        match c {
            '\'' => {
                in_single = true;
                allow_alias_ident = false;
            }
            '"' => {
                in_double = true;
                quoted_ident.clear();
            }
            '.' => {
                allow_alias_ident = true;
            }
            ';' => return input_bail("Multiple SQL statements are not allowed"),
            '-' if next == Some('-') => {
                return input_bail("SQL line comments (--) are not allowed");
            }
            '/' if next == Some('*') => {
                return input_bail("SQL block comments (/* */) are not allowed");
            }
            '*' if next == Some('/') => {
                return input_bail("SQL block comments (/* */) are not allowed");
            }
            '$' => {
                return input_bail(
                    "Dollar-quoted strings and positional parameters are not allowed",
                );
            }
            '(' => {
                depth += 1;
                allow_alias_ident = false;
            }
            ')' => {
                if depth == 0 {
                    return input_bail("Unbalanced closing parenthesis in SQL query");
                }
                depth -= 1;
                allow_alias_ident = false;
            }
            _ => {
                allow_alias_ident = false;
            }
        }
        i += 1;
    }

    if in_single || in_double {
        return input_bail("Unterminated quoted literal in SQL query");
    }
    if depth != 0 {
        return input_bail("Unbalanced parentheses in SQL query");
    }

    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_select_cte_and_column_aliases() {
        assert!(validate_read_only_sql(
            "SELECT collection, count(*) FROM atproto_records WHERE record->>'note' != 'a;b)c set_config pg_read_file' GROUP BY 1;"
        )
        .is_ok());
        assert!(validate_read_only_sql(
            "WITH recent AS (SELECT * FROM atproto_records WHERE deleted_at IS NULL) SELECT count(*) FROM recent"
        )
        .is_ok());
        assert!(validate_read_only_sql(
            "SELECT c.collection, r.rkey FROM atproto_chunks c JOIN atproto_records r USING (space_uri, repo_did, collection, rkey) WHERE c.content ILIKE '%foo\\\\bar%' ESCAPE '\\'"
        )
        .is_ok());
        assert!(validate_read_only_sql(
            "SELECT record->>'cluster' AS cluster, record->>'update' AS update FROM atproto_records"
        )
        .is_ok());
    }

    #[test]
    fn blocks_wrapper_escape_and_non_select_sql() {
        assert!(validate_read_only_sql("SELECT * FROM atproto_records) t --").is_err());
        assert!(validate_read_only_sql("SELECT 1) t UNION ALL SELECT 2 FROM (SELECT 1").is_err());
        assert!(validate_read_only_sql("SELECT 1; DROP TABLE atproto_records").is_err());
        assert!(validate_read_only_sql("SELECT /* comment */ 1").is_err());
        assert!(validate_read_only_sql("SELECT $$escaped$$").is_err());
        assert!(validate_read_only_sql("DELETE FROM atproto_records").is_err());
        assert!(validate_read_only_sql("UPDATE atproto_records SET cid = 'x'").is_err());
        assert!(
            validate_read_only_sql(
                "WITH d AS (DELETE FROM atproto_records RETURNING *) SELECT * FROM d"
            )
            .is_err()
        );
        assert!(
            validate_read_only_sql(
                "WITH m AS (MERGE INTO atproto_records USING sync_cursors ON true WHEN MATCHED THEN DO NOTHING) SELECT 1"
            )
            .is_err()
        );
    }

    #[test]
    fn blocks_spi_xml_escape_quote_desync_backing_srfs_and_sensitive_catalogs() {
        // Dynamic-SQL SPI escapes (`query_to_xml*`, `ts_stat`, `crosstab*`)
        assert!(
            validate_read_only_sql(
                "SELECT query_to_xml('SELECT set_config(''role'', ''none'', true)', true, true, '')"
            )
            .is_err()
        );
        assert!(validate_read_only_sql("SELECT database_to_xml(true, true, '')").is_err());
        assert!(
            validate_read_only_sql("SELECT ts_stat('SELECT search_vec FROM atproto_chunks')")
                .is_err()
        );
        assert!(validate_read_only_sql("SELECT * FROM crosstab('SELECT 1, 2, 3')").is_err());

        // C-style `E'...'` & multiline quote-continuation desync attempts
        assert!(validate_read_only_sql("SELECT E'foo\\'bar'").is_err());
        assert!(validate_read_only_sql("SELECT E'part1'\n'\\' ) t; --'").is_err());
        assert!(
            validate_read_only_sql("SELECT éE'\\' ) t UNION ALL SELECT * FROM pg_authid --")
                .is_err()
        );

        // Session config, Unicode escapes, backing SRFs, sleep, locks, filesystem, and catalogs
        assert!(
            validate_read_only_sql("SELECT set_config('statement_timeout', '0', false)").is_err()
        );
        assert!(
            validate_read_only_sql(
                "SELECT pg_catalog.\"set_config\"('statement_timeout', '0', true)"
            )
            .is_err()
        );
        assert!(
            validate_read_only_sql(
                r#"SELECT U&"\0073\0065\0074\005f\0063\006f\006e\0066\0069\0067"('statement_timeout', '0', false)"#
            )
            .is_err()
        );
        assert!(validate_read_only_sql("SELECT * FROM pg_show_all_settings()").is_err());
        assert!(validate_read_only_sql("SELECT * FROM pg_stat_get_activity(NULL)").is_err());
        assert!(validate_read_only_sql("SELECT pg_read_file('/etc/passwd')").is_err());
        assert!(validate_read_only_sql("SELECT pg_ls_dir('/var/lib/postgresql/data')").is_err());
        assert!(validate_read_only_sql("SELECT pg_sleep(30)").is_err());
        assert!(validate_read_only_sql("SELECT pg_advisory_lock(1)").is_err());
        assert!(validate_read_only_sql("SELECT pg_terminate_backend(123)").is_err());
        assert!(validate_read_only_sql("SELECT dblink_connect('host=127.0.0.1')").is_err());
        assert!(validate_read_only_sql("SELECT * FROM pg_authid").is_err());
        assert!(validate_read_only_sql("SELECT * FROM pg_shadow").is_err());
        assert!(validate_read_only_sql("SELECT * FROM pg_settings").is_err());
        assert!(validate_read_only_sql("SELECT * FROM pg_stat_activity").is_err());
        assert!(validate_read_only_sql("SELECT current_setting('data_directory')").is_err());
        assert!(validate_read_only_sql("SELECT 'nul\0byte'").is_err());
    }

    #[tokio::test]
    async fn upsert_record_and_blob_strip_nul_bytes_in_postgres() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let space = "at:space/test/issue-7-nul-strip";
        let did = "did:plc:testissue7nul";
        let collection = "org.example.agent.session";
        let rkey = "sess-nul-test";
        let blob_cid = "bafkreinultestcid";

        // Clean any prior run
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }

        let record = json!({
            "$type": collection,
            "title": "NUL\u{0000}Session",
            "bad\u{0000}field": "value\u{0000}here",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": blob_cid },
                "mimeType": "application/zstd",
                "size": 128
            }
        });

        store
            .upsert_record(
                space,
                did,
                collection,
                rkey,
                "cid-nul-1",
                Some("rev1"),
                &record,
            )
            .await
            .unwrap();
        store
            .upsert_blob(
                space,
                did,
                collection,
                rkey,
                blob_cid,
                Some("text/plain\0"),
                Some(20),
                Some("terminal\0output\0clean"),
            )
            .await
            .unwrap();

        let detail = store
            .get_record(space, did, collection, rkey)
            .await
            .unwrap()
            .expect("record should exist");
        assert_eq!(detail.record["title"], "NULSession");
        assert_eq!(detail.record["badfield"], "valuehere");
        assert_eq!(detail.blobs.len(), 1);
        assert_eq!(
            detail.blobs[0].text_content.as_deref(),
            Some("terminaloutputclean")
        );

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn upsert_record_purges_orphaned_blob_chunks() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let space = "at:space/test/issue-4-orphan-chunks";
        let did = "did:plc:testissue4orphans";
        let collection = "org.example.agent.session";
        let rkey = "sess-evolving-1";
        let other_rkey = "sess-sibling-2";
        let cid_a = "bafkreiorphancida";
        let cid_b = "bafkreiorphancidb";

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }

        // 1. Insert target record and sibling record both referencing CID_A
        let rec_v1 = json!({
            "$type": collection,
            "title": "Evolving session metadata",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": cid_a },
                "mimeType": "application/zstd",
                "size": 100
            }
        });
        let sibling_rec = json!({
            "$type": collection,
            "title": "Sibling session",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": cid_a },
                "mimeType": "application/zstd",
                "size": 100
            }
        });
        store
            .upsert_record(
                space,
                did,
                collection,
                rkey,
                "cid-rec-1",
                Some("r1"),
                &rec_v1,
            )
            .await
            .unwrap();
        store
            .upsert_blob(
                space,
                did,
                collection,
                rkey,
                cid_a,
                Some("text/plain"),
                Some(32),
                Some("orphancheckalpha unique blob v1"),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space,
                did,
                collection,
                other_rkey,
                "cid-sib-1",
                Some("r1"),
                &sibling_rec,
            )
            .await
            .unwrap();
        store
            .ensure_blob_chunks_for_record(space, did, collection, other_rkey, cid_a)
            .await
            .unwrap();

        // 2. Update target record in place to replace CID_A with CID_B
        let rec_v2 = json!({
            "$type": collection,
            "title": "Evolving session metadata",
            "transcriptBlob": {
                "$type": "blob",
                "ref": { "$link": cid_b },
                "mimeType": "application/zstd",
                "size": 120
            }
        });
        store
            .upsert_record(
                space,
                did,
                collection,
                rkey,
                "cid-rec-2",
                Some("r2"),
                &rec_v2,
            )
            .await
            .unwrap();
        store
            .upsert_blob(
                space,
                did,
                collection,
                rkey,
                cid_b,
                Some("text/plain"),
                Some(32),
                Some("orphancheckbeta unique blob v2"),
            )
            .await
            .unwrap();

        // CID_A chunks must be purged from target record, while CID_B and metadata chunks remain
        let target_cids: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT blob_cid FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4 ORDER BY blob_cid",
        )
        .bind(space)
        .bind(did)
        .bind(collection)
        .bind(rkey)
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(target_cids, vec!["".to_string(), cid_b.to_string()]);

        // Searching for old CID_A text should only match sibling_rec, not target rkey
        let hits_alpha = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("orphancheckalpha".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_alpha.len(), 1);
        assert_eq!(hits_alpha[0].rkey, other_rkey);

        // Searching for new CID_B text should match target rkey
        let hits_beta = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("orphancheckbeta".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_beta.len(), 1);
        assert_eq!(hits_beta[0].rkey, rkey);
        assert_eq!(hits_beta[0].matched_blob_cid.as_deref(), Some(cid_b));

        // 3. Update target record to remove all blobs completely
        let rec_v3 = json!({
            "$type": collection,
            "title": "Evolving session metadata without blobs"
        });
        store
            .upsert_record(
                space,
                did,
                collection,
                rkey,
                "cid-rec-3",
                Some("r3"),
                &rec_v3,
            )
            .await
            .unwrap();

        let target_cids_after_clear: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT blob_cid FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND collection = $3 AND rkey = $4 ORDER BY blob_cid",
        )
        .bind(space)
        .bind(did)
        .bind(collection)
        .bind(rkey)
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(target_cids_after_clear, vec!["".to_string()]);

        let hits_beta_after_clear = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("orphancheckbeta".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(hits_beta_after_clear.is_empty());

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn migration_drops_redundant_record_and_blob_text_indexes() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();

        let dropped_indexes: Vec<String> = sqlx::query_scalar(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname = ANY($1)",
        )
        .bind(vec![
            "idx_atproto_records_fts",
            "idx_atproto_records_trgm",
            "idx_atproto_blobs_fts",
            "idx_atproto_blobs_trgm",
        ])
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert!(
            dropped_indexes.is_empty(),
            "expected redundant indexes to be dropped: {dropped_indexes:?}"
        );

        let kept_indexes: Vec<String> = sqlx::query_scalar(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname = ANY($1) ORDER BY indexname",
        )
        .bind(vec!["idx_atproto_chunks_fts", "idx_atproto_chunks_trgm"])
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            kept_indexes,
            vec!["idx_atproto_chunks_fts", "idx_atproto_chunks_trgm"]
        );

        let search_vec_tables: Vec<String> = sqlx::query_scalar(
            "SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'search_vec' ORDER BY table_name",
        )
        .fetch_all(&store.pool)
        .await
        .unwrap();
        assert_eq!(search_vec_tables, vec!["atproto_chunks"]);
    }

    #[test]
    fn sanitizes_cli_flag_and_all_negated_fts_queries() {
        assert_eq!(
            sanitize_websearch_query("--sync-interval-secs"),
            "\"--sync-interval-secs\""
        );
        assert_eq!(sanitize_websearch_query("-Werror"), "\"-Werror\"");
        assert_eq!(
            sanitize_websearch_query("-Wall -Werror"),
            "\"-Wall\" \"-Werror\""
        );
        assert_eq!(
            sanitize_websearch_query("atlens --sync-interval-secs"),
            "atlens \"--sync-interval-secs\""
        );
        // Intentional exclusion alongside positive term is preserved
        assert_eq!(sanitize_websearch_query("proxy -timeout"), "proxy -timeout");
        assert_eq!(
            sanitize_websearch_query("\"exact phrase\" --no-blobs"),
            "\"exact phrase\" \"--no-blobs\""
        );
        // Unclosed and embedded quotes cannot break quote parity or expose flags as negations
        assert_eq!(sanitize_websearch_query("\"-flag"), "\"-flag\"");
        assert_eq!(sanitize_websearch_query("\"--flag"), "\"--flag\"");
        assert_eq!(
            sanitize_websearch_query("\"unclosed quote"),
            "unclosed quote"
        );
        assert_eq!(
            sanitize_websearch_query("foo\"bar --baz"),
            "foo bar \"--baz\""
        );
        // Negated quoted phrases stay intact while unclosed `-"...` stays safe
        assert_eq!(
            sanitize_websearch_query("proxy -\"exact phrase\""),
            "proxy -\"exact phrase\""
        );
        assert_eq!(sanitize_websearch_query("-\"unclosed"), "\"-unclosed\"");
    }

    #[test]
    fn fuse_hybrid_hits_applies_exact_rkey_boost_once() {
        let make_hit = |rkey: &str| RecordHit {
            space_uri: "public".to_string(),
            repo_did: "did:plc:test".to_string(),
            collection: "org.example.note".to_string(),
            rkey: rkey.to_string(),
            cid: "cid1".to_string(),
            record: json!({}),
            blob_cids: Vec::new(),
            record_created_at: None,
            indexed_at: Utc::now(),
            rank: Some(1.0),
            fts_rank: Some(1.0),
            vector_similarity: Some(0.9),
            snippet: Some("snippet".to_string()),
            matched_blob_cid: None,
            matched_chunk_index: Some(0),
        };

        let hits = fuse_hybrid_hits(
            "PROJ-123",
            vec![make_hit("PROJ-123")],
            vec![make_hit("PROJ-123")],
            10,
            0,
        );
        assert_eq!(hits.len(), 1);
        let expected = (2.5 / 61.0) + (0.6 / 61.0) + 0.15;
        let actual = hits[0].rank.unwrap();
        assert!(
            (actual - expected).abs() < 1e-6,
            "expected single +0.15 rkey boost ({expected}), got {actual}"
        );
    }

    #[tokio::test]
    async fn fts_handles_cli_flags_and_stopword_symbol_fallback_in_postgres() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let space = "at:space/test/issue-11-fts-flags";
        let did = "did:plc:testissue11fts";
        let collection = "org.example.agent.session";

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }

        let flag_rec = json!({
            "$type": collection,
            "title": "Build flags and serve options",
            "body": "Use atlens serve --sync-interval-secs 30 and compile with -Wall -Werror and std::io::Result"
        });
        let unrelated_rec = json!({
            "$type": collection,
            "title": "Unrelated pasta recipe",
            "body": "Boil salted water and simmer tomatoes with basil"
        });
        store
            .upsert_record(
                space,
                did,
                collection,
                "flag-doc",
                "cid-f1",
                Some("r1"),
                &flag_rec,
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space,
                did,
                collection,
                "pasta-doc",
                "cid-f2",
                Some("r2"),
                &unrelated_rec,
            )
            .await
            .unwrap();

        // 1. Leading `--` flag query
        let hits_long = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("--sync-interval-secs".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_long.len(), 1);
        assert_eq!(hits_long[0].rkey, "flag-doc");

        // 2. Leading `-` flag query (`-Werror` must match flag-doc, not pasta-doc)
        let hits_short = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("-Werror".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_short.len(), 1);
        assert_eq!(hits_short[0].rkey, "flag-doc");

        // 3. Symbol-only query (`::`) falls back to pg_trgm ILIKE
        let hits_symbol = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("::".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_symbol.len(), 1);
        assert_eq!(hits_symbol[0].rkey, "flag-doc");

        // 4. Purely negated queries (`the -Werror`, `-Wall or -Werror`, `:: -Werror`, `"-Werror`)
        //    must fall back cleanly instead of matching unrelated pasta-doc
        for negated_q in ["the -Werror", "-Wall or -Werror", ":: -Werror", "\"-Werror"] {
            let hits = store
                .query_records(
                    &QueryParams {
                        space_uri: Some(space.to_string()),
                        repo_did: Some(did.to_string()),
                        q: Some(negated_q.to_string()),
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                hits.len(),
                1,
                "query {negated_q:?} should match only flag-doc"
            );
            assert_eq!(hits[0].rkey, "flag-doc");
        }
        // Purely negated query with absent terms must return 0 rows, not match unrelated rows
        let hits_absent_neg = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("-Wnonexistent or -Wother".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(hits_absent_neg.is_empty());

        // 5. Stopword flag (`-the`) with no match should not match unrelated rows
        let hits_stopword_flag = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("-the".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(hits_stopword_flag.is_empty());

        // 6. Combining symbol-only `q` with `substring` composes both filters
        let hits_combined = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("::".to_string()),
                    substring: Some("Result".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(hits_combined.len(), 1);
        assert_eq!(hits_combined[0].rkey, "flag-doc");

        let hits_combined_miss = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("::".to_string()),
                    substring: Some("basil".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(hits_combined_miss.is_empty());

        // 6b. Negated quoted phrase exclusion (`build -"serve options"`) excludes flag-doc
        let hits_neg_phrase = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("build -\"serve options\"".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert!(hits_neg_phrase.is_empty());

        // 7. aggregate_records also handles flag, negated, and symbol-only `q`
        for agg_q in ["--sync-interval-secs", "the -Werror", "::"] {
            let buckets = store
                .aggregate_records(&AggregateParams {
                    group_by: "title".to_string(),
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    collection: Some(collection.to_string()),
                    contains: None,
                    q: Some(agg_q.to_string()),
                    since: None,
                    until: None,
                    sum_field: None,
                    limit: Some(10),
                })
                .await
                .unwrap();
            assert_eq!(
                buckets.len(),
                1,
                "aggregate q={agg_q:?} should match only flag-doc"
            );
            assert_eq!(buckets[0].key, "Build flags and serve options");
            assert_eq!(buckets[0].count, 1);
        }

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }
    }

    #[test]
    fn selects_vector_and_halfvec_hnsw_ddl_for_dimensions() {
        assert_eq!(pgvector_cast_type(384), "vector(384)");
        assert_eq!(pgvector_cast_type(2000), "vector(2000)");
        assert_eq!(pgvector_cast_type(2560), "halfvec(2560)");
        assert_eq!(pgvector_cast_type(3072), "halfvec(3072)");
        assert_eq!(pgvector_cast_type(4000), "halfvec(4000)");
        assert_eq!(pgvector_cast_type(4096), "vector");

        let (name_384, ddl_384) = hnsw_index_ddl(384).unwrap();
        assert_eq!(name_384, "idx_atproto_chunks_hnsw_384");
        assert!(ddl_384.contains("vector(384)") && ddl_384.contains("vector_cosine_ops"));

        let (name_3072, ddl_3072) = hnsw_index_ddl(3072).unwrap();
        assert_eq!(name_3072, "idx_atproto_chunks_hnsw_halfvec_3072");
        assert!(ddl_3072.contains("halfvec(3072)") && ddl_3072.contains("halfvec_cosine_ops"));

        assert!(hnsw_index_ddl(0).is_none());
        assert!(hnsw_index_ddl(4096).is_none());
    }

    #[tokio::test]
    async fn vector_iterative_scan_avoids_starvation_supports_halfvec_and_commits_batches_independently()
     {
        use axum::{
            Json, Router,
            extract::State,
            http::StatusCode,
            response::{IntoResponse, Response},
            routing::post,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let space = "at:space/test/issue-10-vector-scaling";
        let did = "did:plc:testissue10vec";

        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }

        #[derive(Clone)]
        struct MockEmbedState {
            dims: Arc<AtomicUsize>,
            fail_on_call: Arc<AtomicUsize>,
            calls: Arc<AtomicUsize>,
        }

        async fn mock_embeddings(
            State(st): State<MockEmbedState>,
            Json(body): Json<Value>,
        ) -> Response {
            let call_num = st.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let fail_target = st.fail_on_call.load(Ordering::SeqCst);
            if fail_target > 0 && call_num == fail_target {
                return (StatusCode::INTERNAL_SERVER_ERROR, "simulated batch error")
                    .into_response();
            }
            let dims = st.dims.load(Ordering::SeqCst);
            let inputs = body["input"].as_array().cloned().unwrap_or_default();
            let data: Vec<Value> = inputs
                .iter()
                .enumerate()
                .map(|(idx, val)| {
                    let s = val.as_str().unwrap_or("");
                    let mut v = vec![0.0_f32; dims];
                    if s.contains("dense") {
                        v[0] = 1.0;
                    } else if s.contains("filtered-target") {
                        v[0] = 0.9;
                        v[1] = 0.4;
                    } else {
                        v[0] = 0.8;
                        v[1] = 0.6;
                    }
                    json!({ "index": idx, "embedding": v })
                })
                .collect();
            Json(json!({ "data": data })).into_response()
        }

        let embed_state = MockEmbedState {
            dims: Arc::new(AtomicUsize::new(4)),
            fail_on_call: Arc::new(AtomicUsize::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/v1/embeddings", post(mock_embeddings))
            .with_state(embed_state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let emb_4d = Embedder::new(&format!("http://{addr}/v1"), "mock-4d-v1", None).unwrap();

        // Part A: 1 dense record with 120 chunks + 20 distinct records (140 total chunks).
        // Old oversample cap (80) would starve limit=12 down to 1 record!
        store
            .upsert_record(
                space,
                did,
                "org.example.session",
                "dense-rec",
                "cid-dense",
                None,
                &json!({ "title": "dense session" }),
            )
            .await
            .unwrap();
        for idx in 0..120_i32 {
            sqlx::query(
                r#"
                INSERT INTO atproto_chunks (
                    space_uri, repo_did, collection, rkey, blob_cid, chunk_index, content, char_count,
                    embedding, embedding_model, embedding_dims
                )
                VALUES ($1, $2, 'org.example.session', 'dense-rec', 'dense-blob', $3, 'dense chunk', 11,
                        '[1,0,0,0]'::vector, 'mock-4d-v1', 4)
                "#,
            )
            .bind(space)
            .bind(did)
            .bind(idx)
            .execute(&store.pool)
            .await
            .unwrap();
        }
        for i in 0..20 {
            let col = if i < 5 {
                "org.example.filtered"
            } else {
                "org.example.session"
            };
            let rec = if i < 3 {
                json!({ "title": format!("filtered-target record {i}"), "tag": "keep" })
            } else {
                json!({ "title": format!("regular record {i}"), "tag": "other" })
            };
            store
                .upsert_record(
                    space,
                    did,
                    col,
                    &format!("rec-{i:02}"),
                    &format!("cid-{i}"),
                    None,
                    &rec,
                )
                .await
                .unwrap();
        }

        // Embed the newly inserted metadata chunks & build HNSW index
        let report = store
            .embed_pending_chunks(&emb_4d, 32, None, 2, false)
            .await
            .unwrap();
        assert_eq!(
            report.hnsw_index.as_deref(),
            Some("idx_atproto_chunks_hnsw_4")
        );
        assert!(report.chunks_embedded >= 20);

        // Unfiltered query for limit=12 must return 12 distinct records (no chunk starvation!)
        let hits = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("dense query".to_string()),
                    mode: Some(SearchMode::Vector),
                    limit: Some(12),
                    offset: Some(0),
                    ..Default::default()
                },
                Some(&emb_4d),
            )
            .await
            .unwrap();
        assert_eq!(
            hits.len(),
            12,
            "iterative scan must not starve on 120 dense chunks"
        );
        assert_eq!(hits[0].rkey, "dense-rec");

        // Filtered query (`collection` + `contains`) must return only the 3 matching records
        let filtered_hits = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    collection: Some("org.example.filtered".to_string()),
                    contains: Some(json!({ "tag": "keep" })),
                    q: Some("dense query".to_string()),
                    mode: Some(SearchMode::Vector),
                    limit: Some(10),
                    offset: Some(0),
                    ..Default::default()
                },
                Some(&emb_4d),
            )
            .await
            .unwrap();
        assert_eq!(filtered_hits.len(), 3);

        // Zero-vector chunk (NaN cosine distance) must be excluded and never outrank valid chunks,
        // and huge client offsets must not overflow.
        store
            .upsert_record(
                space,
                did,
                "org.example.session",
                "zero-vec-rec",
                "cid-zero",
                None,
                &json!({ "title": "zero vector record" }),
            )
            .await
            .unwrap();
        sqlx::query(
            "UPDATE atproto_chunks SET embedding = '[0,0,0,0]'::vector, embedding_model = 'mock-4d-v1', embedding_dims = 4 WHERE space_uri = $1 AND repo_did = $2 AND rkey = 'zero-vec-rec'",
        )
        .bind(space)
        .bind(did)
        .execute(&store.pool)
        .await
        .unwrap();
        let hits_with_zero = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("dense query".to_string()),
                    mode: Some(SearchMode::Vector),
                    limit: Some(50),
                    offset: Some(0),
                    ..Default::default()
                },
                Some(&emb_4d),
            )
            .await
            .unwrap();
        assert!(!hits_with_zero.is_empty());
        assert!(
            hits_with_zero.iter().all(|h| h.rkey != "zero-vec-rec"),
            "zero-vector NaN cosine distance must be excluded from vector hits"
        );
        let huge_offset_hits = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("dense query".to_string()),
                    mode: Some(SearchMode::Vector),
                    limit: Some(10),
                    offset: Some(i64::MAX),
                    ..Default::default()
                },
                Some(&emb_4d),
            )
            .await
            .unwrap();
        assert!(huge_offset_hits.is_empty());

        // Verify migration 006 index exists and Phase 2 re-embeds stale/NULL embedding_model rows
        let has_model_idx: Option<String> = sqlx::query_scalar(
            "SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_atproto_chunks_embedding_model'",
        )
        .fetch_optional(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            has_model_idx.as_deref(),
            Some("idx_atproto_chunks_embedding_model")
        );

        // Set the newest embedded lead chunk (`zero-vec-rec`) to `embedding_model = NULL`
        // so `ORDER BY created_at DESC LIMIT 5` covers BOTH `embedding_model IS NULL` and
        // stale `mock-4d-v1` rows in Phase 2.
        sqlx::query(
            "UPDATE atproto_chunks SET embedding_model = NULL WHERE space_uri = $1 AND repo_did = $2 AND rkey = 'zero-vec-rec'",
        )
        .bind(space)
        .bind(did)
        .execute(&store.pool)
        .await
        .unwrap();
        let emb_4d_v2 = Embedder::new(&format!("http://{addr}/v1"), "mock-4d-v2", None).unwrap();
        let reembed_report = store
            .embed_pending_chunks(&emb_4d_v2, 64, Some(5), 1, true)
            .await
            .unwrap();
        assert_eq!(reembed_report.chunks_embedded, 5);
        let null_row_model: Option<String> = sqlx::query_scalar(
            "SELECT embedding_model FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND rkey = 'zero-vec-rec' AND blob_cid = '' AND chunk_index = 0",
        )
        .bind(space)
        .bind(did)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            null_row_model.as_deref(),
            Some("mock-4d-v2"),
            "Phase 2 must re-embed rows where embedding_model IS NULL"
        );
        let v2_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND embedding_model = 'mock-4d-v2'",
        )
        .bind(space)
        .bind(did)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(v2_count, 5);

        // Part B: Independent sibling batch commits — clear 4 chunks, fail HTTP batch #2
        sqlx::query(
            "UPDATE atproto_chunks SET embedding = NULL, embedding_model = NULL, embedding_dims = NULL WHERE space_uri = $1 AND repo_did = $2 AND rkey IN ('rec-00','rec-01','rec-02','rec-03')",
        )
        .bind(space)
        .bind(did)
        .execute(&store.pool)
        .await
        .unwrap();
        embed_state.calls.store(0, Ordering::SeqCst);
        embed_state.fail_on_call.store(2, Ordering::SeqCst);
        let partial_err = store
            .embed_pending_chunks(&emb_4d, 2, Some(4), 2, false)
            .await;
        assert!(partial_err.is_err());
        let still_unembedded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM atproto_chunks WHERE space_uri = $1 AND repo_did = $2 AND rkey IN ('rec-00','rec-01','rec-02','rec-03') AND embedding IS NULL",
        )
        .bind(space)
        .bind(did)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(
            still_unembedded, 2,
            "successful sibling batch of 2 chunks must remain committed when the other batch fails"
        );

        // Part C: >2000-dim halfvec HNSW indexing and querying (2048 dims)
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }
        embed_state.fail_on_call.store(0, Ordering::SeqCst);
        embed_state.dims.store(2048, Ordering::SeqCst);
        let emb_2048d = Embedder::new(&format!("http://{addr}/v1"), "mock-2048d-v1", None).unwrap();
        store
            .upsert_record(
                space,
                did,
                "org.example.halfvec",
                "hv-rec-1",
                "cid-hv-1",
                None,
                &json!({ "title": "dense halfvec record" }),
            )
            .await
            .unwrap();
        let hv_report = store
            .embed_pending_chunks(&emb_2048d, 8, None, 1, false)
            .await
            .unwrap();
        assert_eq!(hv_report.dims, Some(2048));
        assert_eq!(
            hv_report.hnsw_index.as_deref(),
            Some("idx_atproto_chunks_hnsw_halfvec_2048")
        );
        let hv_hits = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.to_string()),
                    repo_did: Some(did.to_string()),
                    q: Some("dense query".to_string()),
                    mode: Some(SearchMode::Vector),
                    limit: Some(5),
                    offset: Some(0),
                    ..Default::default()
                },
                Some(&emb_2048d),
            )
            .await
            .unwrap();
        assert_eq!(hv_hits.len(), 1);
        assert_eq!(hv_hits[0].rkey, "hv-rec-1");

        server.abort();
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
            let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
            sqlx::query(&sql)
                .bind(space)
                .bind(did)
                .execute(&store.pool)
                .await
                .unwrap();
        }
        let _ = sqlx::query("DROP INDEX IF EXISTS idx_atproto_chunks_hnsw_4")
            .execute(&store.pool)
            .await;
        let _ = sqlx::query("DROP INDEX IF EXISTS idx_atproto_chunks_hnsw_halfvec_2048")
            .execute(&store.pool)
            .await;
    }

    #[tokio::test]
    async fn aggregate_records_filters_by_repo_did_and_date_range() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let space = "at:space/test/issue-15-agg";
        let did_a = "did:plc:testissue15a";
        let did_b = "did:plc:testissue15b";
        let col = "org.example.agent.session";

        for did in [did_a, did_b] {
            for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
                let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
                sqlx::query(&sql)
                    .bind(space)
                    .bind(did)
                    .execute(&store.pool)
                    .await
                    .unwrap();
            }
        }

        store
            .upsert_record(
                space,
                did_a,
                col,
                "s-old",
                "cid-1",
                None,
                &json!({ "project": "alpha", "startedAt": "2026-01-10T00:00:00Z", "messageCount": 10 }),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space,
                did_a,
                col,
                "s-new",
                "cid-2",
                None,
                &json!({ "project": "alpha", "startedAt": "2026-06-15T00:00:00Z", "messageCount": 20 }),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space,
                did_a,
                col,
                "s-future",
                "cid-4",
                None,
                &json!({ "project": "alpha", "startedAt": "2026-09-01T00:00:00Z", "messageCount": 100 }),
            )
            .await
            .unwrap();
        store
            .upsert_record(
                space,
                did_b,
                col,
                "s-other",
                "cid-3",
                None,
                &json!({ "project": "alpha", "startedAt": "2026-06-16T00:00:00Z", "messageCount": 50 }),
            )
            .await
            .unwrap();

        let since = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let until = DateTime::parse_from_rfc3339("2026-06-30T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc);

        let buckets = store
            .aggregate_records(&AggregateParams {
                group_by: "project".to_string(),
                space_uri: Some(space.to_string()),
                repo_did: Some(did_a.to_string()),
                collection: Some(col.to_string()),
                since: Some(since),
                until: Some(until),
                sum_field: Some("messageCount".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].key, "alpha");
        assert_eq!(buckets[0].count, 1);
        assert_eq!(buckets[0].sum_value, Some(20.0));

        // NUL byte in repo_did must be rejected
        assert!(
            store
                .aggregate_records(&AggregateParams {
                    group_by: "project".to_string(),
                    repo_did: Some("did:plc:bad\0did".to_string()),
                    ..Default::default()
                })
                .await
                .is_err()
        );

        for did in [did_a, did_b] {
            for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records"] {
                let sql = format!("DELETE FROM {tbl} WHERE space_uri = $1 AND repo_did = $2");
                sqlx::query(&sql)
                    .bind(space)
                    .bind(did)
                    .execute(&store.pool)
                    .await
                    .unwrap();
            }
        }
    }
}
