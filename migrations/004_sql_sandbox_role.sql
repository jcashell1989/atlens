-- Least-privilege read-only role for ad-hoc SQL queries (`atlens sql`, `POST /sql`, MCP `sql_query`).
-- Drops superuser/owner capabilities via `SET LOCAL ROLE atlens_sql_sandbox` inside read-only transactions.
-- Wrapped in an exception-handling block so managed Postgres instances without CREATEROLE still migrate cleanly.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atlens_sql_sandbox') THEN
        CREATE ROLE atlens_sql_sandbox NOLOGIN NOINHERIT NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;

    GRANT USAGE ON SCHEMA public TO atlens_sql_sandbox;
    GRANT SELECT ON TABLE
        public.atproto_records,
        public.atproto_blobs,
        public.atproto_chunks,
        public.sync_cursors,
        public.v_collection_stats
    TO atlens_sql_sandbox;

    EXECUTE format('GRANT atlens_sql_sandbox TO %I', current_user);
EXCEPTION
    WHEN insufficient_privilege THEN
        RAISE NOTICE 'Skipping atlens_sql_sandbox role creation (insufficient_privilege on managed Postgres)';
END
$$;
