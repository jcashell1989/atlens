use anyhow::{Context, Result};
use std::env;

#[derive(Debug, Clone)]
pub struct PdsCredentials {
    pub pds_url: String,
    pub identifier: String,
    pub password: String,
}

impl PdsCredentials {
    pub fn from_env_or_args(
        pds_url: Option<String>,
        identifier: Option<String>,
        password: Option<String>,
    ) -> Result<Self> {
        let pds_url = pds_url
            .or_else(|| env::var("PDS_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:3000".to_string());
        let identifier = identifier
            .or_else(|| env::var("PDS_ACCOUNT_HANDLE").ok())
            .or_else(|| env::var("PDS_ACCOUNT_DID").ok())
            .context("Missing PDS identifier (--identifier or PDS_ACCOUNT_HANDLE)")?;
        let password = password
            .or_else(|| env::var("PDS_ACCOUNT_PASSWORD").ok())
            .context("Missing PDS password (--password or PDS_ACCOUNT_PASSWORD)")?;
        Ok(Self {
            pds_url,
            identifier,
            password,
        })
    }
}

pub fn database_url(arg: Option<String>) -> Result<String> {
    arg.or_else(|| env::var("DATABASE_URL").ok())
        .context("Missing Postgres URL (--database-url or DATABASE_URL)")
}
