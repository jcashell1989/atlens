-- atlens: schema-agnostic Postgres store for ATProto PDS public repos & Spaces

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE TABLE IF NOT EXISTS atproto_records (
    space_uri         TEXT NOT NULL,          -- 'public' or 'at:space/...'
    repo_did          TEXT NOT NULL,
    collection        TEXT NOT NULL,
    rkey              TEXT NOT NULL,
    cid               TEXT NOT NULL,
    rev               TEXT,
    record            JSONB NOT NULL,
    search_text       TEXT NOT NULL DEFAULT '',
    search_vec        TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', search_text)) STORED,
    blob_cids         TEXT[] NOT NULL DEFAULT '{}',
    record_created_at TIMESTAMPTZ,
    indexed_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at        TIMESTAMPTZ,
    PRIMARY KEY (space_uri, repo_did, collection, rkey)
);

CREATE INDEX IF NOT EXISTS idx_atproto_records_jsonb
    ON atproto_records USING GIN (record jsonb_path_ops);

CREATE INDEX IF NOT EXISTS idx_atproto_records_fts
    ON atproto_records USING GIN (search_vec);

CREATE INDEX IF NOT EXISTS idx_atproto_records_trgm
    ON atproto_records USING GIN (search_text gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_atproto_records_collection_time
    ON atproto_records (collection, record_created_at DESC NULLS LAST)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_atproto_records_space_collection
    ON atproto_records (space_uri, collection)
    WHERE deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_atproto_records_blob_cids
    ON atproto_records USING GIN (blob_cids);

CREATE TABLE IF NOT EXISTS atproto_blobs (
    space_uri    TEXT NOT NULL,
    repo_did     TEXT NOT NULL,
    cid          TEXT NOT NULL,
    mime_type    TEXT,
    size_bytes   BIGINT,
    text_content TEXT,
    search_vec   TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', coalesce(text_content, ''))) STORED,
    char_count   INTEGER NOT NULL DEFAULT 0,
    extracted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_uri, repo_did, cid)
);

CREATE INDEX IF NOT EXISTS idx_atproto_blobs_fts
    ON atproto_blobs USING GIN (search_vec);

CREATE TABLE IF NOT EXISTS sync_cursors (
    space_uri      TEXT NOT NULL,
    repo_did       TEXT NOT NULL,
    last_rev       TEXT,
    last_cursor    TEXT,
    records_synced BIGINT NOT NULL DEFAULT 0,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_uri, repo_did)
);

CREATE OR REPLACE VIEW v_collection_stats AS
SELECT
    space_uri,
    repo_did,
    collection,
    COUNT(*) FILTER (WHERE deleted_at IS NULL) AS active_records,
    COUNT(*) FILTER (WHERE deleted_at IS NOT NULL) AS deleted_records,
    COUNT(*) FILTER (WHERE deleted_at IS NULL AND cardinality(blob_cids) > 0) AS records_with_blobs,
    MIN(record_created_at) FILTER (WHERE deleted_at IS NULL) AS earliest_record,
    MAX(record_created_at) FILTER (WHERE deleted_at IS NULL) AS latest_record,
    MAX(indexed_at) AS last_indexed_at
FROM atproto_records
GROUP BY space_uri, repo_did, collection;
