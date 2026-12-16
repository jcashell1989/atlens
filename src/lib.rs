pub mod config;
pub mod embed;
pub mod extract;
pub mod http;
pub mod ingest;
pub mod mcp;
pub mod pds;
pub mod store;
pub mod sync;

#[cfg(test)]
pub(crate) static PG_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
