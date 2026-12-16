use anyhow::{Context, Result};
use std::{env, fmt};

const DEFAULT_PDS_URL: &str = "http://127.0.0.1:3000";

/// Treats `None`, empty strings, and whitespace-only strings as unset.
pub fn non_empty(val: Option<String>) -> Option<String> {
    val.filter(|s| !s.trim().is_empty())
}

/// Reads an environment variable, treating missing, empty, or whitespace-only values as `None`.
pub fn env_non_empty(key: &str) -> Option<String> {
    non_empty(env::var(key).ok())
}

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
        Self::from_sources(pds_url, identifier, password, env_non_empty)
    }

    fn from_sources<F>(
        pds_url: Option<String>,
        identifier: Option<String>,
        password: Option<String>,
        env_get: F,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let pds_url = non_empty(pds_url)
            .or_else(|| non_empty(env_get("PDS_URL")))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| DEFAULT_PDS_URL.to_string());
        let identifier = non_empty(identifier)
            .or_else(|| non_empty(env_get("PDS_ACCOUNT_HANDLE")))
            .or_else(|| non_empty(env_get("PDS_ACCOUNT_DID")))
            .map(|s| s.trim().to_string())
            .context("Missing PDS identifier (--identifier or PDS_ACCOUNT_HANDLE)")?;
        let password = non_empty(password)
            .or_else(|| non_empty(env_get("PDS_ACCOUNT_PASSWORD")))
            .context("Missing PDS password (--password or PDS_ACCOUNT_PASSWORD)")?;
        Ok(Self {
            pds_url,
            identifier,
            password,
        })
    }
}

pub fn database_url(arg: Option<String>) -> Result<String> {
    database_url_from_sources(arg, env_non_empty)
}

fn database_url_from_sources<F>(arg: Option<String>, env_get: F) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    non_empty(arg)
        .or_else(|| non_empty(env_get("DATABASE_URL")))
        .map(|s| s.trim().to_string())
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

    #[test]
    fn treats_empty_and_whitespace_env_and_args_as_unset() {
        let env_map = |k: &str| match k {
            "PDS_URL" => Some("   ".to_string()),
            "PDS_ACCOUNT_HANDLE" => Some("".to_string()),
            "PDS_ACCOUNT_DID" => Some(" did:plc:fallback123 ".to_string()),
            "PDS_ACCOUNT_PASSWORD" => Some("app-pw-123".to_string()),
            "DATABASE_URL" => Some("  ".to_string()),
            _ => None,
        };

        let creds = PdsCredentials::from_sources(
            Some("".to_string()),
            Some("   ".to_string()),
            Some("".to_string()),
            env_map,
        )
        .unwrap();
        assert_eq!(creds.pds_url, DEFAULT_PDS_URL);
        assert_eq!(creds.identifier, "did:plc:fallback123");
        assert_eq!(creds.password, "app-pw-123");

        assert!(database_url_from_sources(Some("  ".to_string()), env_map).is_err());
        assert_eq!(
            database_url_from_sources(
                Some("".to_string()),
                |k| (k == "DATABASE_URL").then(|| " postgres://localhost/atlens ".to_string())
            )
            .unwrap(),
            "postgres://localhost/atlens"
        );
    }
}
