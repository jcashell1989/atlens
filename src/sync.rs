use std::collections::HashSet;

use anyhow::{Result, anyhow};
use serde::Serialize;
use tracing::{debug, info, warn};

use crate::extract::{BlobRef, extract_blob_text};
use crate::pds::PdsClient;
use crate::store::Store;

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

pub async fn sync_once(
    pds: &PdsClient,
    store: &Store,
    opts: &SyncOptions,
) -> Result<SyncReport> {
    let repo_did = pds
        .did
        .as_deref()
        .ok_or_else(|| anyhow!("PDS client must be logged in before syncing"))?;

    let mut report = SyncReport::default();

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
        let cursor_state = store.get_cursor(&space_uri, repo_did).await?;
        let since_rev = cursor_state.as_ref().and_then(|c| c.last_rev.clone());
        let mut page_cursor: Option<String> = None;
        let mut latest_rev: Option<String> = since_rev.clone();
        let mut space_ops_count = 0i64;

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

            if let Some(commit) = &page.commit {
                latest_rev = Some(commit.rev.clone());
            }

            for op in &page.ops {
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
                        space_ops_count += 1;
                        report.records_upserted += 1;
                    }

                    if outcome.mutated && opts.index_blobs && !outcome.blob_refs.is_empty() {
                        index_blobs_for_record(
                            pds,
                            store,
                            &space_uri,
                            repo_did,
                            &op.collection,
                            &op.rkey,
                            &outcome.blob_refs,
                            opts.max_blob_bytes,
                            false,
                            &mut report,
                        )
                        .await;
                    }
                } else {
                    if store
                        .tombstone_record(
                            &space_uri,
                            repo_did,
                            &op.collection,
                            &op.rkey,
                            Some(&op.rev),
                        )
                        .await?
                    {
                        space_ops_count += 1;
                        report.records_deleted += 1;
                    }
                }
            }

            match page.cursor {
                Some(next) if !next.is_empty() => page_cursor = Some(next),
                _ => break,
            }
        }

        store
            .save_cursor(
                &space_uri,
                repo_did,
                latest_rev.as_deref(),
                None,
                space_ops_count,
            )
            .await?;
        report.spaces_synced += 1;
        info!(
            space = %space_uri,
            ops = space_ops_count,
            rev = ?latest_rev,
            "Synced space"
        );
    }

    // 2. Optionally sync public repo collections as well (`space_uri = "public"`)
    if opts.include_public {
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

                                if outcome.mutated && opts.index_blobs && !outcome.blob_refs.is_empty() {
                                    index_blobs_for_record(
                                        pds,
                                        store,
                                        "public",
                                        repo_did,
                                        &collection,
                                        &rkey,
                                        &outcome.blob_refs,
                                        opts.max_blob_bytes,
                                        true,
                                        &mut report,
                                    )
                                    .await;
                                }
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

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn index_blobs_for_record(
    pds: &PdsClient,
    store: &Store,
    space_uri: &str,
    repo_did: &str,
    collection: &str,
    rkey: &str,
    blob_refs: &[BlobRef],
    max_blob_bytes: usize,
    is_public: bool,
    report: &mut SyncReport,
) {
    for blob in blob_refs {
        if let Ok(true) = store.blob_exists(space_uri, repo_did, &blob.cid).await {
            let _ = store
                .ensure_blob_chunks_for_record(space_uri, repo_did, collection, rkey, &blob.cid)
                .await;
            continue;
        }
        if let Some(size) = blob.size
            && size as usize > max_blob_bytes
        {
            report.blobs_skipped += 1;
            continue;
        }
        let fetched = if is_public {
            pds.get_public_blob(repo_did, &blob.cid, max_blob_bytes).await
        } else {
            pds.get_space_blob(space_uri, repo_did, &blob.cid, max_blob_bytes)
                .await
        };
        match fetched {
            Ok(None) => {
                report.blobs_skipped += 1;
                continue;
            }
            Ok(Some((http_mime, bytes))) => {
                if bytes.len() > max_blob_bytes {
                    report.blobs_skipped += 1;
                    continue;
                }
                let mime = blob.mime_type.as_deref().or(http_mime.as_deref());
                let text = extract_blob_text(&bytes, mime);
                if let Err(err) = store
                    .upsert_blob(
                        space_uri,
                        repo_did,
                        collection,
                        rkey,
                        &blob.cid,
                        mime,
                        Some(bytes.len() as i64),
                        text.as_deref(),
                    )
                    .await
                {
                    warn!(cid = %blob.cid, error = %err, "Failed to store indexed blob");
                } else {
                    report.blobs_indexed += 1;
                }
            }
            Err(err) => {
                warn!(cid = %blob.cid, error = %err, "Failed to fetch blob from PDS");
                report.blobs_skipped += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        (StatusCode::NOT_FOUND, "missing blob").into_response()
    }

    #[tokio::test]
    async fn public_repo_sync_is_incremental_tombstones_deletes_and_does_not_inflate_counters() {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            return;
        };
        if url.trim().is_empty() {
            return;
        }
        let store = Store::connect(&url).await.unwrap();
        let did = "did:plc:testissue5publicsync";

        // Clean any prior test rows for this DID
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap();
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records", "sync_cursors"] {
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
                        "ref": { "$link": "bafkreimissingblob1" },
                        "mimeType": "text/plain",
                        "size": 12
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
            .route(
                "/xrpc/com.atproto.repo.listRecords",
                get(mock_list_records),
            )
            .route(
                "/xrpc/com.atproto.sync.getBlob",
                get(mock_get_public_blob),
            )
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

        // Tick 1: initial sync of 2 records across 2 collections (post-1 attempts blob fetch once)
        let r1 = sync_once(&pds, &store, &opts).await.unwrap();
        assert_eq!(r1.records_upserted, 2);
        assert_eq!(r1.records_deleted, 0);
        assert_eq!(r1.blobs_skipped, 1);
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
        assert_eq!(r3.records_upserted, 1, "unchanged post-1 must short-circuit");
        assert_eq!(r3.records_deleted, 1, "deleted note-1 must be tombstoned");
        assert_eq!(r3.blobs_skipped, 0, "unchanged post-1 must not re-fetch blobs");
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
        assert_eq!(r5.records_upserted, 1, "un-tombstoned record with same CID must upsert");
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
        assert_eq!(c6.last_rev.as_deref(), Some("rev-3"), "last_rev must not advance on partial scan");
        assert_eq!(c6.records_synced, 6, "partial scan mutations must still be recorded");
        assert!(
            store
                .get_record("public", did, "org.example.note", "note-1")
                .await
                .unwrap()
                .is_some(),
            "partial scan must not tombstone active records"
        );

        server.abort();
        for tbl in ["atproto_chunks", "atproto_blobs", "atproto_records", "sync_cursors"] {
            let sql = format!("DELETE FROM {tbl} WHERE repo_did = $1");
            sqlx::query(&sql).bind(did).execute(&pool).await.unwrap();
        }
    }
}
