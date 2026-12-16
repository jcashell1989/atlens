-- Drop redundant GIN FTS / pg_trgm indexes and stored TSVECTOR columns on atproto_records
-- and atproto_blobs now that all lexical and substring search runs against atproto_chunks.

DROP INDEX IF EXISTS idx_atproto_records_fts;
DROP INDEX IF EXISTS idx_atproto_records_trgm;
DROP INDEX IF EXISTS idx_atproto_blobs_fts;
DROP INDEX IF EXISTS idx_atproto_blobs_trgm;

ALTER TABLE atproto_records DROP COLUMN IF EXISTS search_vec;
ALTER TABLE atproto_blobs DROP COLUMN IF EXISTS search_vec;
