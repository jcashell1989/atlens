use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::extract::extract_blob_text;
use crate::pds::PdsClient;
use crate::store::Store;

const BLOB_FETCH_CONCURRENCY: usize = 4;
const MAX_BACKFILL_BLOBS_PER_TICK: i64 = 64;

#[derive(Debug, Clone)]
pub struct SyncOptions {
    pub spaces: Vec<String>,
    pub include_public: bool,
    pub index_blobs: bool,
    pub max_blob_bytes: usize,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            spaces: Vec::new(),
            include_public: true,
            index_blobs: true,
            max_blob_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncReport {
    pub spaces_synced: usize,
    pub records_upserted: usize,
    pub records_deleted: usize,
    pub blobs_indexed: usize,
    pub blobs_skipped: usize,
}

#[derive(Debug, Clone)]
struct PendingBlob {
    space_uri: String,
    repo_did: String,
    collection: String,
    rkey: String,
    cid: String,
    mime_type: Option<String>,
    size: Option<i64>,
    is_public: bool,
}

enum BlobFetchOutcome {
    Indexed,
    Skipped,
    AlreadyExists,
}

pub async fn sync_once(pds: &PdsClient, store: &Store, opts: &SyncOptions) -> Result<SyncReport> {
    let repo_did = pds
        .did
        .as_deref()
        .ok_or_else(|| anyhow!("PDS client must be logged in before syncing"))?;

    let mut report = SyncReport::default();
    let mut attempted_cids: HashSet<(String, String)> = HashSet::new();
    let mut synced_spaces: Vec<String> = Vec::new();

    // 1. Discover Spaces to sync (explicit list, or all spaces returned by listSpaces)
    let space_uris = if opts.spaces.is_empty() {
        pds.list_spaces()
            .await?
            .into_iter()
            .map(|s| s.space)
            .collect::<Vec<_>>()
    } else {
        opts.spaces.clone()
    };

    for space_uri in space_uris {
        synced_spaces.push(space_uri.clone());
        let cursor_state = store.get_cursor(&space_uri, repo_did).await?;
        let since_rev = cursor_state.as_ref().and_then(|c| c.last_rev.clone());
        // Resume interrupted initial backfills from persisted `last_cursor` when `since_rev` is None.
        let mut page_cursor: Option<String> = if since_rev.is_none() {
            cursor_state.as_ref().and_then(|c| c.last_cursor.clone())
        } else {
            None
        };
        let mut latest_rev: Option<String> = since_rev.clone();
        let mut commit_rev_seen = false;
        let mut max_op_rev: Option<String> = None;
        let mut space_ops_total = 0i64;

        loop {
            let page = pds
                .list_repo_ops(
                    &space_uri,
                    repo_did,
                    since_rev.as_deref(),
                    page_cursor.as_deref(),
                    100,
                )
                .await?;

            if let Some(commit) = &page.commit
                && !commit.rev.trim().is_empty()
            {
                latest_rev = Some(commit.rev.trim().to_string());
                commit_rev_seen = true;
            }

            let mut page_ops_count = 0i64;
            let mut page_pending_blobs: Vec<PendingBlob> = Vec::new();

            for op in &page.ops {
                let op_rev = op.rev.trim();
                if !op_rev.is_empty() && max_op_rev.as_deref().is_none_or(|cur| op_rev > cur) {
                    max_op_rev = Some(op_rev.to_string());
                }
                if let (Some(cid), Some(value)) = (&op.cid, &op.value) {
                    let outcome = store
                        .upsert_record(
                            &space_uri,
                            repo_did,
                            &op.collection,
                            &op.rkey,
                            cid,
                            Some(&op.rev),
                            value,
                        )
                        .await?;
                    if outcome.mutated {
                        page_ops_count += 1;
                        report.records_upserted += 1;
                    }

                    if outcome.mutated && opts.index_blobs && !outcome.blob_refs.is_empty() {
                        for blob in outcome.blob_refs {
                            page_pending_blobs.push(PendingBlob {
                                space_uri: space_uri.clone(),
                                repo_did: repo_did.to_string(),
                                collection: op.collection.clone(),
                                rkey: op.rkey.clone(),
                                cid: blob.cid,
                                mime_type: blob.mime_type,
                                size: blob.size,
                                is_public: false,
                            });
                        }
                    }
                } else if store
                    .tombstone_record(
                        &space_uri,
                        repo_did,
                        &op.collection,
                        &op.rkey,
                        Some(&op.rev),
                    )
                    .await?
                {
                    page_ops_count += 1;
                    report.records_deleted += 1;
                }
            }

            if !page_pending_blobs.is_empty() {
                fetch_and_store_blobs(
                    pds,
                    store,
                    page_pending_blobs,
                    opts.max_blob_bytes,
                    &mut attempted_cids,
                    &mut report,
                )
                .await;
            }

            space_ops_total += page_ops_count;

            match page.cursor {
                Some(next) if !next.is_empty() => {
                    // Checkpoint paging cursor + ops count between pages without prematurely
                    // advancing `last_rev` until the full op stream completes.
                    store
                        .save_cursor(&space_uri, repo_did, None, Some(&next), page_ops_count)
                        .await?;
                    page_cursor = Some(next);
                }
                _ => {
                    let final_rev = if commit_rev_seen {
                        latest_rev.clone()
                    } else {
                        match (&max_op_rev, &latest_rev) {
                            (Some(op_rev), Some(prev)) if op_rev > prev => Some(op_rev.clone()),
                            (Some(op_rev), None) => Some(op_rev.clone()),
                            _ => latest_rev.clone(),
                        }
                    };
                    store
                        .save_cursor(
                            &space_uri,
                            repo_did,
                            final_rev.as_deref(),
                            None,
                            page_ops_count,
                        )
                        .await?;
                    latest_rev = final_rev;
                    break;
                }
            }
        }

        report.spaces_synced += 1;
        info!(
            space = %space_uri,
            ops = space_ops_total,
            rev = ?latest_rev,
            "Synced space"
        );
    }

    // 2. Optionally sync public repo collections as well (`space_uri = "public"`)
    if opts.include_public {
        synced_spaces.push("public".to_string());
        let prev_cursor = store.get_cursor("public", repo_did).await?;
        let prev_rev = prev_cursor.as_ref().and_then(|c| c.last_rev.as_deref());

        // Check `getLatestCommit` BEFORE listing collections so concurrent writes during
        // the scan are picked up on the next tick, and unchanged repos skip scanning completely.
        let (should_scan, latest_rev) = match pds.get_latest_commit(repo_did).await {
            Ok(Some(commit)) => {
                if prev_rev == Some(commit.rev.as_str()) {
                    debug!(did = %repo_did, rev = %commit.rev, "Public repo rev unchanged; skipping scan");
                    (false, Some(commit.rev))
                } else {
                    (true, Some(commit.rev))
                }
            }
            Ok(None) => (true, None),
            Err(err) => {
                warn!(error = %err, "getLatestCommit failed; falling back to public collection scan");
                (true, None)
            }
        };

        if should_scan {
            match pds.describe_public_repo(repo_did).await {
                Ok(desc) => {
                    let mut mutated_count = 0i64;
                    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
                    let mut scan_complete = true;

                    'collections: for collection in desc.collections {
                        let mut cursor: Option<String> = None;
                        loop {
                            let page = match pds
                                .list_public_records(repo_did, &collection, cursor.as_deref(), 100)
                                .await
                            {
                                Ok(p) => p,
                                Err(err) => {
                                    warn!(collection = %collection, error = %err, "Public listRecords failed; aborting deletion reconciliation for this tick");
                                    scan_complete = false;
                                    break 'collections;
                                }
                            };
                            let mut page_pending_blobs: Vec<PendingBlob> = Vec::new();
                            for entry in page.records {
                                let rkey = entry
                                    .uri
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or(&entry.uri)
                                    .to_string();
                                seen_keys.insert((collection.clone(), rkey.clone()));

                                let outcome = store
                                    .upsert_record(
                                        "public",
                                        repo_did,
                                        &collection,
                                        &rkey,
                                        &entry.cid,
                                        latest_rev.as_deref(),
                                        &entry.value,
                                    )
                                    .await?;
                                if outcome.mutated {
                                    report.records_upserted += 1;
                                    mutated_count += 1;
                                }

                                if outcome.mutated
                                    && opts.index_blobs
                                    && !outcome.blob_refs.is_empty()
                                {
                                    for blob in outcome.blob_refs {
                                        page_pending_blobs.push(PendingBlob {
                                            space_uri: "public".to_string(),
                                            repo_did: repo_did.to_string(),
                                            collection: collection.clone(),
                                            rkey: rkey.clone(),
                                            cid: blob.cid,
                                            mime_type: blob.mime_type,
                                            size: blob.size,
                                            is_public: true,
                                        });
                                    }
                                }
                            }
                            if !page_pending_blobs.is_empty() {
                                fetch_and_store_blobs(
                                    pds,
                                    store,
                                    page_pending_blobs,
                                    opts.max_blob_bytes,
                                    &mut attempted_cids,
                                    &mut report,
                                )
                                .await;
                            }
                            match page.cursor {
                                Some(next) if !next.is_empty() => cursor = Some(next),
                                _ => break,
                            }
                        }
                    }

                    if scan_complete {
                        // Reconcile deletions across all active public records (including
                        // collections that became completely empty and disappeared from describeRepo).
                        let active_keys = store.list_active_record_keys("public", repo_did).await?;
                        for (collection, rkey) in active_keys {
                            if !seen_keys.contains(&(collection.clone(), rkey.clone()))
                                && store
                                    .tombstone_record(
                                        "public",
                                        repo_did,
                                        &collection,
                                        &rkey,
                                        latest_rev.as_deref(),
                                    )
                                    .await?
                            {
                                report.records_deleted += 1;
                                mutated_count += 1;
                            }
                        }
                        store
                            .save_cursor(
                                "public",
                                repo_did,
                                latest_rev.as_deref(),
                                None,
                                mutated_count,
                            )
                            .await?;
                    } else if mutated_count > 0 {
                        // Preserve already-upserted mutation counts without advancing `last_rev`
                        // so the next tick retries the full scan and deletion reconciliation.
                        store
                            .save_cursor("public", repo_did, None, None, mutated_count)
                            .await?;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "Skipping public repo sync");
                }
            }
        }
    }

    // 3. Bounded backfill pass: retry blobs referenced by active records that are still
    //    missing from `atproto_blobs` (e.g. transient fetch errors from earlier ticks).
    if opts.index_blobs && !synced_spaces.is_empty() {
        let missing = store
            .list_missing_blobs(repo_did, &synced_spaces, MAX_BACKFILL_BLOBS_PER_TICK)
            .await?;
        let retry_batch: Vec<PendingBlob> = missing
            .into_iter()
            .filter(|m| !attempted_cids.contains(&(m.space_uri.clone(), m.cid.clone())))
            .map(|m| {
                let is_public = m.space_uri == "public";
                PendingBlob {
                    space_uri: m.space_uri,
                    repo_did: m.repo_did,
                    collection: m.collection,
                    rkey: m.rkey,
                    cid: m.cid,
                    mime_type: m.mime_type,
                    size: m.size,
                    is_public,
                }
            })
            .collect();

        if !retry_batch.is_empty() {
            fetch_and_store_blobs(
                pds,
                store,
                retry_batch,
                opts.max_blob_bytes,
                &mut attempted_cids,
                &mut report,
            )
            .await;
        }
    }

    Ok(report)
}

async fn fetch_and_store_blobs(
    pds: &PdsClient,
    store: &Store,
    blobs: Vec<PendingBlob>,
    max_blob_bytes: usize,
    attempted_cids: &mut HashSet<(String, String)>,
    report: &mut SyncReport,
) {
    let mut to_fetch = Vec::new();

    for blob in blobs {
        if let Ok(true) = store
            .blob_exists(&blob.space_uri, &blob.repo_did, &blob.cid)
            .await
        {
            let _ = store
                .ensure_blob_chunks_for_record(
                    &blob.space_uri,
                    &blob.repo_did,
                    &blob.collection,
                    &blob.rkey,
                    &blob.cid,
                )
                .await;
            continue;
        }

        let key = (blob.space_uri.clone(), blob.cid.clone());
        if !attempted_cids.insert(key) {
            continue;
        }

        // Non-retryable oversized blob (known from metadata): persist a marker row with
        // `text_content = NULL` so future backfill ticks never re-attempt it.
        if let Some(size) = blob.size
            && size > 0
            && (size as u64) > (max_blob_bytes as u64)
        {
            let _ = store
                .upsert_blob(
                    &blob.space_uri,
                    &blob.repo_did,
                    &blob.collection,
                    &blob.rkey,
                    &blob.cid,
                    blob.mime_type.as_deref(),
                    Some(size),
                    None,
                )
                .await;
            report.blobs_skipped += 1;
            continue;
        }

        to_fetch.push(blob);
    }

    if to_fetch.is_empty() {
        return;
    }

    let sem = Arc::new(Semaphore::new(BLOB_FETCH_CONCURRENCY));
    let mut set = JoinSet::new();

    for blob in to_fetch {
        let pds = pds.clone();
        let store = store.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return BlobFetchOutcome::Skipped;
            };
            fetch_one_blob(&pds, &store, &blob, max_blob_bytes).await
        });
    }

    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(BlobFetchOutcome::Indexed) => report.blobs_indexed += 1,
            Ok(BlobFetchOutcome::Skipped) => report.blobs_skipped += 1,
            Ok(BlobFetchOutcome::AlreadyExists) => {}
            Err(err) => {
                warn!(error = %err, "Blob fetch worker task failed");
                report.blobs_skipped += 1;
            }
        }
    }
}

async fn fetch_one_blob(
    pds: &PdsClient,
    store: &Store,
    blob: &PendingBlob,
    max_blob_bytes: usize,
) -> BlobFetchOutcome {
    if let Ok(true) = store
        .blob_exists(&blob.space_uri, &blob.repo_did, &blob.cid)
        .await
    {
        let _ = store
            .ensure_blob_chunks_for_cid(&blob.space_uri, &blob.repo_did, &blob.cid)
            .await;
        return BlobFetchOutcome::AlreadyExists;
    }

    let fetched = if blob.is_public {
        pds.get_public_blob(&blob.repo_did, &blob.cid, max_blob_bytes)
            .await
    } else {
        pds.get_space_blob(&blob.space_uri, &blob.repo_did, &blob.cid, max_blob_bytes)
            .await
    };

    match fetched {
        Ok(None) => {
            // Streamed blob exceeded `max_blob_bytes` (even without metadata `size`):
            // persist a non-retryable marker row with `text_content = NULL`.
            let reported_size = blob
                .size
                .filter(|&s| s > 0 && (s as u64) > (max_blob_bytes as u64))
                .or_else(|| {
                    i64::try_from(max_blob_bytes)
                        .ok()
                        .and_then(|v| v.checked_add(1))
                });
            let _ = store
                .upsert_blob(
                    &blob.space_uri,
                    &blob.repo_did,
                    &blob.collection,
                    &blob.rkey,
                    &blob.cid,
                    blob.mime_type.as_deref(),
                    reported_size,
                    None,
                )
                .await;
            BlobFetchOutcome::Skipped
        }
        Ok(Some((http_mime, bytes))) => {
            if bytes.len() > max_blob_bytes {
                let _ = store
                    .upsert_blob(
                        &blob.space_uri,
                        &blob.repo_did,
                        &blob.collection,
                        &blob.rkey,
                        &blob.cid,
                        blob.mime_type.as_deref().or(http_mime.as_deref()),
                        i64::try_from(bytes.len()).ok(),
                        None,
                    )
                    .await;
                return BlobFetchOutcome::Skipped;
            }
            let mime = blob.mime_type.as_deref().or(http_mime.as_deref());
            let text = extract_blob_text(&bytes, mime);
            if let Err(err) = store
                .upsert_blob(
                    &blob.space_uri,
                    &blob.repo_did,
                    &blob.collection,
                    &blob.rkey,
                    &blob.cid,
                    mime,
                    i64::try_from(bytes.len()).ok(),
                    text.as_deref(),
                )
                .await
            {
                warn!(cid = %blob.cid, error = %err, "Failed to store indexed blob");
                BlobFetchOutcome::Skipped
            } else {
                if text.is_some() {
                    let _ = store
                        .ensure_blob_chunks_for_cid(&blob.space_uri, &blob.repo_did, &blob.cid)
                        .await;
                }
                BlobFetchOutcome::Indexed
            }
        }
        Err(err) => {
            warn!(cid = %blob.cid, error = %err, "Failed to fetch blob from PDS; will retry in backfill");
            BlobFetchOutcome::Skipped
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::QueryParams;
    use axum::{
        Json, Router,
        extract::{Query, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    #[derive(Clone)]
    struct MockPublicPdsState {
        did: String,
        latest_rev: Arc<Mutex<Option<String>>>,
        collections: Arc<Mutex<HashMap<String, Vec<Value>>>>,
        fail_collection: Arc<Mutex<Option<String>>>,
        list_records_calls: Arc<AtomicUsize>,
        get_blob_calls: Arc<AtomicUsize>,
    }

    async fn mock_create_session(State(st): State<MockPublicPdsState>) -> Json<Value> {
        Json(json!({
            "did": st.did,
            "handle": "alice.test",
            "accessJwt": "mock-access-jwt",
            "refreshJwt": "mock-refresh-jwt"
        }))
    }

    async fn mock_list_spaces() -> Response {
        (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "XRPCNotSupported"})),
        )
            .into_response()
    }

    async fn mock_get_latest_commit(State(st): State<MockPublicPdsState>) -> Response {
        let rev = st.latest_rev.lock().unwrap().clone();
        match rev {
            Some(r) => Json(json!({ "cid": format!("commit-{r}"), "rev": r })).into_response(),
            None => (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({"error": "XRPCNotSupported"})),
            )
                .into_response(),
        }
    }

    async fn mock_describe_repo(State(st): State<MockPublicPdsState>) -> Json<Value> {
        let mut cols: Vec<String> = st
            .collections
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, recs)| !recs.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        cols.sort();
        Json(json!({
            "did": st.did,
            "handle": "alice.test",
            "collections": cols
        }))
    }

    async fn mock_list_records(
        State(st): State<MockPublicPdsState>,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        st.list_records_calls.fetch_add(1, Ordering::SeqCst);
        let col = params.get("collection").cloned().unwrap_or_default();
        if st.fail_collection.lock().unwrap().as_deref() == Some(col.as_str()) {
            return (StatusCode::INTERNAL_SERVER_ERROR, "transient PDS failure").into_response();
        }
        let recs = st
            .collections
            .lock()
            .unwrap()
            .get(&col)
            .cloned()
            .unwrap_or_default();
        Json(json!({ "records": recs })).into_response()
    }

    async fn mock_get_public_blob(State(st): State<MockPublicPdsState>) -> Response {
        st.get_blob_calls.fetch_add(1, Ordering::SeqCst);
        (
            StatusCode::OK,
            [("content-type", "text/plain")],
            "indexed public blob",
        )
            .into_response()
    }

    #[tokio::test]
    async fn public_repo_sync_is_incremental_tombstones_deletes_and_does_not_inflate_counters() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let did = "did:plc:testissue5publicsync";

        // Clean any prior test rows for this DID
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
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

        let mut initial_cols = HashMap::new();
        initial_cols.insert(
            "app.bsky.feed.post".to_string(),
            vec![json!({
                "uri": format!("at://{did}/app.bsky.feed.post/post-1"),
                "cid": "cid-post-1",
                "value": {
                    "$type": "app.bsky.feed.post",
                    "text": "Hello public repo",
                    "attachment": {
                        "$type": "blob",
                        "ref": { "$link": "bafkreipublicblob1" },
                        "mimeType": "text/plain",
                        "size": 19
                    }
                }
            })],
        );
        initial_cols.insert(
            "org.example.note".to_string(),
            vec![json!({
                "uri": format!("at://{did}/org.example.note/note-1"),
                "cid": "cid-note-1",
                "value": { "$type": "org.example.note", "title": "Will be deleted" }
            })],
        );

        let state = MockPublicPdsState {
            did: did.to_string(),
            latest_rev: Arc::new(Mutex::new(Some("rev-1".to_string()))),
            collections: Arc::new(Mutex::new(initial_cols)),
            fail_collection: Arc::new(Mutex::new(None)),
            list_records_calls: Arc::new(AtomicUsize::new(0)),
            get_blob_calls: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route(
                "/xrpc/com.atproto.server.createSession",
                post(mock_create_session),
            )
            .route("/xrpc/com.atproto.space.listSpaces", get(mock_list_spaces))
            .route(
                "/xrpc/com.atproto.sync.getLatestCommit",
                get(mock_get_latest_commit),
            )
            .route(
                "/xrpc/com.atproto.repo.describeRepo",
                get(mock_describe_repo),
            )
            .route("/xrpc/com.atproto.repo.listRecords", get(mock_list_records))
            .route("/xrpc/com.atproto.sync.getBlob", get(mock_get_public_blob))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut pds = PdsClient::new(&format!("http://{addr}")).unwrap();
        pds.login("alice.test", "secret").await.unwrap();
        let opts = SyncOptions {
            spaces: Vec::new(),
            include_public: true,
            index_blobs: true,
            max_blob_bytes: 1024 * 1024,
        };

        // Tick 1: initial sync of 2 records across 2 collections (post-1 indexes its blob once)
        let r1 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r1.records_upserted, 2);
        assert_eq!(r1.records_deleted, 0);
        assert_eq!(r1.blobs_indexed, 1);
        assert_eq!(r1.blobs_skipped, 0);
        assert_eq!(state.get_blob_calls.load(Ordering::SeqCst), 1);
        let c1 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(c1.last_rev.as_deref(), Some("rev-1"));
        assert_eq!(c1.records_synced, 2);
        let calls_after_t1 = state.list_records_calls.load(Ordering::SeqCst);
        assert_eq!(calls_after_t1, 2);

        // Tick 2: rev unchanged -> must skip listRecords completely and not inflate records_synced
        let r2 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r2.records_upserted, 0);
        assert_eq!(r2.records_deleted, 0);
        assert_eq!(r2.blobs_skipped, 0);
        assert_eq!(
            state.list_records_calls.load(Ordering::SeqCst),
            calls_after_t1
        );
        let c2 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(c2.records_synced, 2);

        // Tick 3: rev-2 deletes org.example.note/note-1 (emptying that collection),
        // keeps post-1 unchanged, and adds post-2
        {
            let mut cols = state.collections.lock().unwrap();
            cols.remove("org.example.note");
            cols.get_mut("app.bsky.feed.post").unwrap().push(json!({
                "uri": format!("at://{did}/app.bsky.feed.post/post-2"),
                "cid": "cid-post-2",
                "value": { "$type": "app.bsky.feed.post", "text": "Second post" }
            }));
            *state.latest_rev.lock().unwrap() = Some("rev-2".to_string());
        }
        let r3 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(
            r3.records_upserted, 1,
            "unchanged post-1 must short-circuit"
        );
        assert_eq!(r3.records_deleted, 1, "deleted note-1 must be tombstoned");
        assert_eq!(
            r3.blobs_skipped, 0,
            "unchanged post-1 must not re-fetch blobs"
        );
        assert_eq!(state.get_blob_calls.load(Ordering::SeqCst), 1);
        let c3 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(c3.last_rev.as_deref(), Some("rev-2"));
        assert_eq!(c3.records_synced, 4);
        assert!(
            store
                .get_record("public", did, "org.example.note", "note-1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_record("public", did, "app.bsky.feed.post", "post-2")
                .await
                .unwrap()
                .is_some()
        );

        // Tick 4: getLatestCommit unsupported (501) -> full scan still short-circuits unchanged CIDs
        // and does not re-fetch unchanged blobs
        *state.latest_rev.lock().unwrap() = None;
        let r4 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r4.records_upserted, 0);
        assert_eq!(r4.records_deleted, 0);
        assert_eq!(r4.blobs_skipped, 0);
        assert_eq!(state.get_blob_calls.load(Ordering::SeqCst), 1);
        let c4 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(c4.records_synced, 4);

        // Tick 5: un-tombstone note-1 with the EXACT SAME CID (`cid-note-1`) -> must NOT short-circuit
        {
            let mut cols = state.collections.lock().unwrap();
            cols.insert(
                "org.example.note".to_string(),
                vec![json!({
                    "uri": format!("at://{did}/org.example.note/note-1"),
                    "cid": "cid-note-1",
                    "value": { "$type": "org.example.note", "title": "Restored with same CID" }
                })],
            );
            *state.latest_rev.lock().unwrap() = Some("rev-3".to_string());
        }
        let r5 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(
            r5.records_upserted, 1,
            "un-tombstoned record with same CID must upsert"
        );
        assert_eq!(r5.records_deleted, 0);
        let c5 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(c5.last_rev.as_deref(), Some("rev-3"));
        assert_eq!(c5.records_synced, 5);
        assert!(
            store
                .get_record("public", did, "org.example.note", "note-1")
                .await
                .unwrap()
                .is_some()
        );

        // Tick 6: partial/failed scan — collection 1 (`app.bsky.feed.post`) adds post-3,
        // collection 2 (`org.example.note`) returns HTTP 500.
        // Active note-1 must NOT be tombstoned, last_rev must stay at rev-3, and post-3
        // must still be counted in records_synced.
        {
            let mut cols = state.collections.lock().unwrap();
            cols.get_mut("app.bsky.feed.post").unwrap().push(json!({
                "uri": format!("at://{did}/app.bsky.feed.post/post-3"),
                "cid": "cid-post-3",
                "value": { "$type": "app.bsky.feed.post", "text": "Third post before partial fail" }
            }));
            *state.latest_rev.lock().unwrap() = Some("rev-4".to_string());
            *state.fail_collection.lock().unwrap() = Some("org.example.note".to_string());
        }
        let r6 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r6.records_upserted, 1);
        assert_eq!(r6.records_deleted, 0);
        let c6 = store.get_cursor("public", did).await.unwrap().unwrap();
        assert_eq!(
            c6.last_rev.as_deref(),
            Some("rev-3"),
            "last_rev must not advance on partial scan"
        );
        assert_eq!(
            c6.records_synced, 6,
            "partial scan mutations must still be recorded"
        );
        assert!(
            store
                .get_record("public", did, "org.example.note", "note-1")
                .await
                .unwrap()
                .is_some(),
            "partial scan must not tombstone active records"
        );

        server.abort();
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

    #[derive(Clone)]
    struct MockSpacePdsState {
        did: String,
        space: String,
        transient_fail_remaining: Arc<std::sync::Mutex<usize>>,
        page2_fail_remaining: Arc<std::sync::Mutex<usize>>,
        page1_calls: Arc<AtomicUsize>,
        oversized_calls: Arc<AtomicUsize>,
        meta_oversized_calls: Arc<AtomicUsize>,
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
    }

    fn take_failure_budget(counter: &std::sync::Mutex<usize>) -> bool {
        let mut guard = counter.lock().unwrap();
        if *guard > 0 {
            *guard -= 1;
            true
        } else {
            false
        }
    }

    async fn mock_space_create_session(State(st): State<MockSpacePdsState>) -> Json<Value> {
        Json(json!({
            "did": st.did,
            "handle": "space.test",
            "accessJwt": "mock-space-jwt",
            "refreshJwt": "mock-space-refresh"
        }))
    }

    async fn mock_space_list_spaces(State(st): State<MockSpacePdsState>) -> Json<Value> {
        Json(json!({
            "spaces": [{ "space": st.space }]
        }))
    }

    async fn mock_space_list_ops(
        State(st): State<MockSpacePdsState>,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        if params.get("since").map(String::as_str) == Some("rev-op-9") {
            return Json(json!({ "ops": [] })).into_response();
        }
        if params.get("cursor").map(String::as_str) == Some("page-2") {
            if take_failure_budget(&st.page2_fail_remaining) {
                return (StatusCode::BAD_GATEWAY, "transient page 2 failure").into_response();
            }
            // Page 2: omits `commit`, emits descending op revs (`rev-op-9` before `rev-op-2`)
            // so fallback must select the maximum rev (`rev-op-9`).
            // Also includes a second record sharing `bafkreitransient`, a metadata-oversized blob,
            // a streamed oversized blob (without `size`), and 5 concurrent blobs.
            let mut ops = vec![
                json!({
                    "rev": "rev-op-9",
                    "collection": "org.example.agent.session",
                    "rkey": "sess-oversized",
                    "cid": "cid-oversized-rec",
                    "value": {
                        "$type": "org.example.agent.session",
                        "title": "Oversized blob without metadata size",
                        "transcriptBlob": {
                            "$type": "blob",
                            "ref": { "$link": "bafkreioversized" },
                            "mimeType": "text/plain"
                        }
                    }
                }),
                json!({
                    "rev": "rev-op-5",
                    "collection": "org.example.agent.session",
                    "rkey": "sess-meta-oversized",
                    "cid": "cid-meta-oversized-rec",
                    "value": {
                        "$type": "org.example.agent.session",
                        "title": "Oversized blob with metadata size",
                        "transcriptBlob": {
                            "$type": "blob",
                            "ref": { "$link": "bafkreimetaoversized" },
                            "mimeType": "text/plain",
                            "size": 999999
                        }
                    }
                }),
                json!({
                    "rev": "rev-op-4",
                    "collection": "org.example.agent.session",
                    "rkey": "sess-transient-sibling",
                    "cid": "cid-transient-sibling",
                    "value": {
                        "$type": "org.example.agent.session",
                        "title": "Second record sharing transient blob",
                        "transcriptBlob": {
                            "$type": "blob",
                            "ref": { "$link": "bafkreitransient" },
                            "mimeType": "text/plain",
                            "size": 40
                        }
                    }
                }),
            ];
            for i in 1..=5 {
                ops.push(json!({
                    "rev": "rev-op-2",
                    "collection": "org.example.agent.session",
                    "rkey": format!("sess-conc-{i}"),
                    "cid": format!("cid-conc-{i}"),
                    "value": {
                        "$type": "org.example.agent.session",
                        "title": format!("Concurrent blob {i}"),
                        "transcriptBlob": {
                            "$type": "blob",
                            "ref": { "$link": format!("bafkreiconc{i}") },
                            "mimeType": "text/plain",
                            "size": -1
                        }
                    }
                }));
            }
            return Json(json!({ "ops": ops })).into_response();
        }
        st.page1_calls.fetch_add(1, Ordering::SeqCst);
        // Page 1: omits `commit`, returns a record whose blob initially fails with 503
        Json(json!({
            "cursor": "page-2",
            "ops": [{
                "rev": "rev-op-1",
                "collection": "org.example.agent.session",
                "rkey": "sess-transient",
                "cid": "cid-transient-rec",
                "value": {
                    "$type": "org.example.agent.session",
                    "title": "Transient blob session",
                    "transcriptBlob": {
                        "$type": "blob",
                        "ref": { "$link": "bafkreitransient" },
                        "mimeType": "text/plain",
                        "size": 40
                    }
                }
            }]
        }))
        .into_response()
    }

    async fn mock_space_get_blob(
        State(st): State<MockSpacePdsState>,
        Query(params): Query<HashMap<String, String>>,
    ) -> Response {
        let cid = params.get("cid").cloned().unwrap_or_default();
        if cid == "bafkreitransient" {
            if take_failure_budget(&st.transient_fail_remaining) {
                return (StatusCode::SERVICE_UNAVAILABLE, "temporary 503").into_response();
            }
            return (
                StatusCode::OK,
                [("content-type", "text/plain")],
                "backfilledtransientblobtoken recovered text",
            )
                .into_response();
        }
        if cid == "bafkreioversized" {
            st.oversized_calls.fetch_add(1, Ordering::SeqCst);
            let body = "X".repeat(512);
            return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
        }
        if cid == "bafkreimetaoversized" {
            st.meta_oversized_calls.fetch_add(1, Ordering::SeqCst);
            return (StatusCode::OK, "should not be fetched").into_response();
        }
        let current = st.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        st.max_in_flight.fetch_max(current, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        st.in_flight.fetch_sub(1, Ordering::SeqCst);
        (
            StatusCode::OK,
            [("content-type", "text/plain")],
            format!("concurrent payload for {cid}"),
        )
            .into_response()
    }

    #[tokio::test]
    async fn retries_transiently_failed_blobs_marks_oversized_and_falls_back_to_op_rev() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let _pg_guard = crate::PG_TEST_LOCK.lock().await;
        let store = Store::connect(&url).await.unwrap();
        let did = "did:plc:testissue6spacereliability";
        let space = format!("at:space/{did}/org.example.vault/personal");

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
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

        let state = MockSpacePdsState {
            did: did.to_string(),
            space: space.clone(),
            // Fails twice: once on Tick 1 (page 1), once on Tick 2 (page 2 sibling) so backfill
            // on Tick 3 must recover the shared blob for BOTH records!
            transient_fail_remaining: Arc::new(std::sync::Mutex::new(2)),
            page2_fail_remaining: Arc::new(std::sync::Mutex::new(1)),
            page1_calls: Arc::new(AtomicUsize::new(0)),
            oversized_calls: Arc::new(AtomicUsize::new(0)),
            meta_oversized_calls: Arc::new(AtomicUsize::new(0)),
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route(
                "/xrpc/com.atproto.server.createSession",
                post(mock_space_create_session),
            )
            .route(
                "/xrpc/com.atproto.space.listSpaces",
                get(mock_space_list_spaces),
            )
            .route(
                "/xrpc/com.atproto.space.listRepoOps",
                get(mock_space_list_ops),
            )
            .route("/xrpc/com.atproto.space.getBlob", get(mock_space_get_blob))
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let mut pds = PdsClient::new(&format!("http://{addr}")).unwrap();
        pds.login("space.test", "secret").await.unwrap();
        let opts = SyncOptions {
            spaces: Vec::new(),
            include_public: false,
            index_blobs: true,
            max_blob_bytes: 128,
        };

        // Tick 1: page 1 succeeds and checkpoints `last_cursor = "page-2"`, then page 2 fails (502).
        let err = sync_once(&pds, &store, &opts).await.unwrap_err();
        assert!(err.to_string().contains("502"));
        assert_eq!(state.page1_calls.load(Ordering::SeqCst), 1);
        let cur_mid = store.get_cursor(&space, did).await.unwrap().unwrap();
        assert_eq!(
            cur_mid.last_rev, None,
            "must not advance last_rev on interrupted backfill"
        );
        assert_eq!(cur_mid.last_cursor.as_deref(), Some("page-2"));
        assert_eq!(cur_mid.records_synced, 1);

        // Tick 2: resumes directly from `cursor="page-2"` without re-fetching page 1.
        // - Descending op revs (`rev-op-9` -> `rev-op-2`) -> picks max rev `rev-op-9`.
        // - Negative `size: -1` blobs on `sess-conc-*` are NOT skipped and fetch concurrently (<= 4).
        // - Both metadata-oversized and streamed-oversized write `text_content IS NULL` marker rows.
        let r2 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(
            state.page1_calls.load(Ordering::SeqCst),
            1,
            "must resume from page-2 without re-fetching page 1"
        );
        assert_eq!(r2.records_upserted, 8);
        assert_eq!(r2.blobs_indexed, 5);
        assert_eq!(r2.blobs_skipped, 3); // meta oversized + streamed oversized + transient sibling
        assert_eq!(state.oversized_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.meta_oversized_calls.load(Ordering::SeqCst), 0);
        let peak = state.max_in_flight.load(Ordering::SeqCst);
        assert!(
            (2..=BLOB_FETCH_CONCURRENCY).contains(&peak),
            "expected bounded concurrent blob fetches (2..={BLOB_FETCH_CONCURRENCY}), got {peak}"
        );

        let cur2 = store.get_cursor(&space, did).await.unwrap().unwrap();
        assert_eq!(
            cur2.last_rev.as_deref(),
            Some("rev-op-9"),
            "must select highest op.rev when page.commit is None even on descending streams"
        );
        assert_eq!(cur2.last_cursor, None);
        assert_eq!(cur2.records_synced, 9);

        // Both oversized marker rows must exist with `text_content IS NULL`
        for cid in ["bafkreioversized", "bafkreimetaoversized"] {
            let text_opt: Option<Option<String>> = sqlx::query_scalar(
                "SELECT text_content FROM atproto_blobs WHERE space_uri = $1 AND repo_did = $2 AND cid = $3",
            )
            .bind(&space)
            .bind(did)
            .bind(cid)
            .fetch_optional(&pool)
            .await
            .unwrap();
            assert_eq!(
                text_opt,
                Some(None),
                "oversized blob {cid} must have NULL text_content marker"
            );
        }
        assert!(
            !store
                .blob_exists(&space, did, "bafkreitransient")
                .await
                .unwrap()
        );

        // Tick 3: listRepoOps(since="rev-op-9") returns 0 ops, so backfill pass retries
        // `bafkreitransient` (now 200 OK) without re-streaming oversized blobs, and populates
        // searchable chunks for BOTH records referencing `bafkreitransient`.
        let r3 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r3.records_upserted, 0);
        assert_eq!(r3.blobs_indexed, 1);
        assert_eq!(r3.blobs_skipped, 0);
        assert_eq!(state.oversized_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.meta_oversized_calls.load(Ordering::SeqCst), 0);
        assert!(
            store
                .blob_exists(&space, did, "bafkreitransient")
                .await
                .unwrap()
        );

        let hits = store
            .query_records(
                &QueryParams {
                    space_uri: Some(space.clone()),
                    repo_did: Some(did.to_string()),
                    q: Some("backfilledtransientblobtoken".to_string()),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        let mut hit_rkeys: Vec<String> = hits.iter().map(|h| h.rkey.clone()).collect();
        hit_rkeys.sort();
        assert_eq!(
            hit_rkeys,
            vec![
                "sess-transient".to_string(),
                "sess-transient-sibling".to_string()
            ],
            "backfilled shared blob must populate chunks for all referencing records"
        );

        server.abort();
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
}
