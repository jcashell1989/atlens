-- Add trigram index on blob text for fast exact substring / code symbol search on large corpora
CREATE INDEX IF NOT EXISTS idx_atproto_blobs_trgm
    ON atproto_blobs USING GIN (text_content gin_trgm_ops);
