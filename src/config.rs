use anyhow::{Context, Result};
use std::{env, fmt};

#[derive(Clone)]
pub struct PdsCredentials {
    pub pds_url: String,
    pub identifier: String,
    pub password: String,
}

impl fmt::Debug for PdsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdsCredentials")
            .field("pds_url", &self.pds_url)
            .field("identifier", &self.identifier)
            .field("password", &"[REDACTED]")
            .finish()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_pds_password() {
        let creds = PdsCredentials {
            pds_url: "https://bsky.social".to_string(),
            identifier: "alice.bsky.social".to_string(),
            password: "super-secret-app-password".to_string(),
        };
        let formatted = format!("{creds:?}");
        assert!(formatted.contains("alice.bsky.social"));
        assert!(formatted.contains("[REDACTED]"));
        assert!(!formatted.contains("super-secret-app-password"));
    }
}
