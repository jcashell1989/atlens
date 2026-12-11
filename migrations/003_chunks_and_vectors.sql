-- Chunked passage indexing (fast <15ms ts_headline snippets) + optional pgvector embeddings
-- Requires the pgvector extension (e.g. pgvector/pgvector:pg17).

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS atproto_chunks (
    space_uri       TEXT NOT NULL,
    repo_did        TEXT NOT NULL,
    collection      TEXT NOT NULL,
    rkey            TEXT NOT NULL,
    blob_cid        TEXT NOT NULL DEFAULT '',  -- '' = record metadata chunk; CID = blob passage chunk
    chunk_index     INTEGER NOT NULL,
    content         TEXT NOT NULL,
    search_vec      TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
    char_count      INTEGER NOT NULL DEFAULT 0,
    embedding       vector,                    -- unconstrained dims so any model (384, 1024, 1536) fits
    embedding_model TEXT,
    embedding_dims  INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_uri, repo_did, collection, rkey, blob_cid, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_atproto_chunks_fts
    ON atproto_chunks USING GIN (search_vec);

CREATE INDEX IF NOT EXISTS idx_atproto_chunks_trgm
    ON atproto_chunks USING GIN (content gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_atproto_chunks_record
    ON atproto_chunks (space_uri, repo_did, collection, rkey);

CREATE INDEX IF NOT EXISTS idx_atproto_chunks_unembedded
    ON atproto_chunks (space_uri, collection)
    WHERE embedding IS NULL;
