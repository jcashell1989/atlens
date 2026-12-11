use anyhow::{Result, anyhow};
use serde::Serialize;
use tracing::{info, warn};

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
                space_ops_count += 1;
                if let (Some(cid), Some(value)) = (&op.cid, &op.value) {
                    let blob_refs = store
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
                    report.records_upserted += 1;

                    if opts.index_blobs {
                        index_blobs_for_record(
                            pds,
                            store,
                            &space_uri,
                            repo_did,
                            &op.collection,
                            &op.rkey,
                            &blob_refs,
                            opts.max_blob_bytes,
                            false,
                            &mut report,
                        )
                        .await;
                    }
                } else {
                    store
                        .tombstone_record(
                            &space_uri,
                            repo_did,
                            &op.collection,
                            &op.rkey,
                            Some(&op.rev),
                        )
                        .await?;
                    report.records_deleted += 1;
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
        match pds.describe_public_repo(repo_did).await {
            Ok(desc) => {
                let mut pub_count = 0i64;
                for collection in desc.collections {
                    let mut cursor: Option<String> = None;
                    loop {
                        let page = pds
                            .list_public_records(repo_did, &collection, cursor.as_deref(), 100)
                            .await?;
                        for entry in page.records {
                            let rkey = entry
                                .uri
                                .rsplit('/')
                                .next()
                                .unwrap_or(&entry.uri)
                                .to_string();
                            let blob_refs = store
                                .upsert_record(
                                    "public",
                                    repo_did,
                                    &collection,
                                    &rkey,
                                    &entry.cid,
                                    None,
                                    &entry.value,
                                )
                                .await?;
                            report.records_upserted += 1;
                            pub_count += 1;

                            if opts.index_blobs {
                                index_blobs_for_record(
                                    pds,
                                    store,
                                    "public",
                                    repo_did,
                                    &collection,
                                    &rkey,
                                    &blob_refs,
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
                store
                    .save_cursor("public", repo_did, None, None, pub_count)
                    .await?;
            }
            Err(err) => {
                warn!(error = %err, "Skipping public repo sync");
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
