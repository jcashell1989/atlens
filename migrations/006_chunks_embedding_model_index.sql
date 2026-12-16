-- Support indexed lookups of chunks embedded with a different model during background
-- embedding ticks (paired with `idx_atproto_chunks_unembedded` for `WHERE embedding IS NULL`).

CREATE INDEX IF NOT EXISTS idx_atproto_chunks_embedding_model
    ON atproto_chunks (embedding_model, created_at DESC)
    WHERE embedding IS NOT NULL;
