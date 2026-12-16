use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use tracing::{info, warn};
use url::Url;

const PROACTIVE_REFRESH_AGE: Duration = Duration::from_secs(45 * 60);

#[derive(Default)]
struct PdsAuthState {
    access_jwt: Option<String>,
    refresh_jwt: Option<String>,
    obtained_at: Option<Instant>,
    identifier: Option<String>,
    password: Option<String>,
}

impl fmt::Debug for PdsAuthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PdsAuthState")
            .field(
                "access_jwt",
                &self.access_jwt.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_jwt",
                &self.refresh_jwt.as_ref().map(|_| "[REDACTED]"),
            )
            .field("obtained_at", &self.obtained_at)
            .field("identifier", &self.identifier)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct PdsClient {
    http: Client,
    base_url: Url,
    auth: Arc<RwLock<PdsAuthState>>,
    pub did: Option<String>,
    pub handle: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionResponse {
    pub did: String,
    pub handle: String,
    pub access_jwt: String,
    pub refresh_jwt: String,
}

impl fmt::Debug for SessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionResponse")
            .field("did", &self.did)
            .field("handle", &self.handle)
            .field("access_jwt", &"[REDACTED]")
            .field("refresh_jwt", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceSummary {
    pub space: String,
    pub repo_rev: Option<String>,
    pub space_rev: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListSpacesResponse {
    pub spaces: Vec<SpaceSummary>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RepoOp {
    pub rev: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
    pub prev: Option<String>,
    pub value: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CommitInfo {
    pub rev: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListRepoOpsResponse {
    pub ops: Vec<RepoOp>,
    pub cursor: Option<String>,
    pub commit: Option<CommitInfo>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordWritten {
    pub uri: String,
    pub cid: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublicRecordEntry {
    pub uri: String,
    pub cid: String,
    pub value: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListPublicRecordsResponse {
    pub records: Vec<PublicRecordEntry>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DescribeRepoResponse {
    pub did: String,
    pub handle: String,
    pub collections: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LatestCommitResponse {
    pub cid: String,
    pub rev: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorBody {
    error: Option<String>,
    message: Option<String>,
}

fn is_expired_token(status: StatusCode, body: &str) -> bool {
    if status == StatusCode::UNAUTHORIZED {
        return true;
    }
    if status == StatusCode::BAD_REQUEST
        && let Ok(err) = serde_json::from_str::<ErrorBody>(body)
    {
        return matches!(err.error.as_deref(), Some("ExpiredToken" | "InvalidToken"));
    }
    false
}

fn is_xrpc_not_supported(status: StatusCode, body: &str) -> bool {
    if matches!(status, StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED) {
        return true;
    }
    if status == StatusCode::BAD_REQUEST
        && let Ok(err) = serde_json::from_str::<ErrorBody>(body)
    {
        return matches!(
            err.error.as_deref(),
            Some("XRPCNotSupported" | "MethodNotImplemented")
        );
    }
    false
}

impl PdsClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let mut normalized = base_url.trim_end_matches('/').to_string();
        normalized.push('/');
        let base_url = Url::parse(&normalized).context("Invalid PDS URL")?;
        let http = Client::builder()
            .user_agent(concat!("atlens/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            .build()
            .context("Failed to build HTTP client")?;
        Ok(Self {
            http,
            base_url,
            auth: Arc::new(RwLock::new(PdsAuthState::default())),
            did: None,
            handle: None,
        })
    }

    fn endpoint(&self, nsid: &str, query: &[(&str, &str)]) -> Result<Url> {
        let mut url = self
            .base_url
            .join(&format!("xrpc/{nsid}"))
            .with_context(|| format!("Failed to construct XRPC URL for {nsid}"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn create_session(&self, identifier: &str, password: &str) -> Result<SessionResponse> {
        let url = self.endpoint("com.atproto.server.createSession", &[])?;
        let resp = self
            .http
            .post(url)
            .json(&json!({ "identifier": identifier, "password": password }))
            .send()
            .await
            .context("createSession HTTP request failed")?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("createSession failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("Failed to parse createSession response")
    }

    pub async fn login(&mut self, identifier: &str, password: &str) -> Result<SessionResponse> {
        let session = self.create_session(identifier, password).await?;
        {
            let mut state = self.auth.write().await;
            state.access_jwt = Some(session.access_jwt.clone());
            state.refresh_jwt = Some(session.refresh_jwt.clone());
            state.obtained_at = Some(Instant::now());
            state.identifier = Some(identifier.to_string());
            state.password = Some(password.to_string());
        }
        self.did = Some(session.did.clone());
        self.handle = Some(session.handle.clone());
        Ok(session)
    }

    /// Refresh the PDS access JWT using refreshSession, falling back to createSession
    /// with stored credentials if the refresh JWT itself is missing or expired.
    pub async fn refresh_session(&self) -> Result<()> {
        let (refresh_jwt, creds) = {
            let state = self.auth.read().await;
            (
                state.refresh_jwt.clone(),
                state.identifier.clone().zip(state.password.clone()),
            )
        };

        if let Some(rjwt) = refresh_jwt {
            let url = self.endpoint("com.atproto.server.refreshSession", &[])?;
            match self
                .http
                .post(url)
                .header("authorization", format!("Bearer {rjwt}"))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let text = resp.text().await?;
                    let session: SessionResponse = serde_json::from_str(&text)
                        .context("Failed to parse refreshSession response")?;
                    let mut state = self.auth.write().await;
                    state.access_jwt = Some(session.access_jwt);
                    state.refresh_jwt = Some(session.refresh_jwt);
                    state.obtained_at = Some(Instant::now());
                    info!("Refreshed PDS session via refreshSession");
                    return Ok(());
                }
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    warn!(%status, body = %text, "refreshSession rejected; falling back to createSession");
                }
                Err(err) => {
                    warn!(error = %err, "refreshSession HTTP error; falling back to createSession");
                }
            }
        }

        let Some((identifier, password)) = creds else {
            bail!("Cannot refresh PDS session: no stored credentials");
        };
        let session = self.create_session(&identifier, &password).await?;
        {
            let mut state = self.auth.write().await;
            state.access_jwt = Some(session.access_jwt);
            state.refresh_jwt = Some(session.refresh_jwt);
            state.obtained_at = Some(Instant::now());
        }
        info!("Re-authenticated PDS session via createSession");
        Ok(())
    }

    /// Proactively refreshes the session if it is older than PROACTIVE_REFRESH_AGE (45 min).
    pub async fn ensure_fresh_session(&self) -> Result<()> {
        let needs_refresh = {
            let state = self.auth.read().await;
            match (state.access_jwt.as_ref(), state.obtained_at) {
                (None, _) => true,
                (Some(_), Some(ts)) => ts.elapsed() >= PROACTIVE_REFRESH_AGE,
                (Some(_), None) => true,
            }
        };
        if needs_refresh {
            self.refresh_session().await?;
        }
        Ok(())
    }

    async fn auth_header(&self) -> Result<String> {
        let state = self.auth.read().await;
        let jwt = state
            .access_jwt
            .as_deref()
            .ok_or_else(|| anyhow!("Not logged in to PDS"))?;
        Ok(format!("Bearer {jwt}"))
    }

    async fn send_authed_text<F>(&self, mut make_req: F) -> Result<(StatusCode, String)>
    where
        F: FnMut(&Client, &str) -> Result<reqwest::RequestBuilder>,
    {
        for attempt in 0..2 {
            let auth = self.auth_header().await?;
            let resp = make_req(&self.http, &auth)?.send().await?;
            let status = resp.status();
            let text = resp.text().await?;
            if attempt == 0 && is_expired_token(status, &text) {
                warn!("PDS access token expired during XRPC call; refreshing session and retrying");
                self.refresh_session().await?;
                continue;
            }
            return Ok((status, text));
        }
        unreachable!()
    }

    async fn read_bounded_bytes(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(len) = resp.content_length()
            && len as usize > max_bytes
        {
            return Ok(None);
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(None);
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some(buf))
    }

    async fn send_authed_bytes<F>(
        &self,
        max_bytes: usize,
        mut make_req: F,
    ) -> Result<(StatusCode, Option<String>, Option<Vec<u8>>)>
    where
        F: FnMut(&Client, &str) -> Result<reqwest::RequestBuilder>,
    {
        for attempt in 0..2 {
            let auth = self.auth_header().await?;
            let resp = make_req(&self.http, &auth)?.send().await?;
            let status = resp.status();
            let mime = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string);
            if !status.is_success() {
                let bytes = Self::read_bounded_bytes(resp, 64 * 1024)
                    .await?
                    .unwrap_or_default();
                if attempt == 0 {
                    let msg = String::from_utf8_lossy(&bytes);
                    if is_expired_token(status, &msg) {
                        warn!("PDS access token expired during blob fetch; refreshing session and retrying");
                        self.refresh_session().await?;
                        continue;
                    }
                }
                return Ok((status, mime, Some(bytes)));
            }
            let bytes = Self::read_bounded_bytes(resp, max_bytes).await?;
            return Ok((status, mime, bytes));
        }
        unreachable!()
    }

    pub async fn list_spaces(&self) -> Result<Vec<SpaceSummary>> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut query: Vec<(&str, &str)> = vec![("limit", "100")];
            if let Some(c) = cursor.as_deref() {
                query.push(("cursor", c));
            }
            let url = self.endpoint("com.atproto.space.listSpaces", &query)?;
            let (status, text) = self
                .send_authed_text(|http, auth| Ok(http.get(url.clone()).header("authorization", auth)))
                .await
                .context("listSpaces HTTP request failed")?;
            if is_xrpc_not_supported(status, &text) {
                warn!(
                    %status,
                    "PDS does not expose com.atproto.space.listSpaces; skipping Spaces discovery"
                );
                return Ok(Vec::new());
            }
            if !status.is_success() {
                bail!("listSpaces failed ({status}): {text}");
            }
            let page: ListSpacesResponse = serde_json::from_str(&text)?;
            all.extend(page.spaces);
            match page.cursor {
                Some(next) if !next.is_empty() => cursor = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }

    pub async fn create_personal_space(
        &self,
        space_type: &str,
        skey: Option<&str>,
    ) -> Result<String> {
        let url = self.endpoint("com.atproto.space.createSpace", &[])?;
        let mut body = json!({
            "spaceType": space_type,
            "policy": {
                "$type": "com.atproto.personalspace.policy"
            }
        });
        if let Some(k) = skey {
            body["skey"] = Value::String(k.to_string());
        }
        let (status, text) = self
            .send_authed_text(|http, auth| {
                Ok(http.post(url.clone()).header("authorization", auth).json(&body))
            })
            .await?;
        if !status.is_success() {
            bail!("createSpace failed ({status}): {text}");
        }
        let parsed: Value = serde_json::from_str(&text)?;
        parsed["space"]
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| anyhow!("Missing space URI in createSpace response: {text}"))
    }

    pub async fn list_repo_ops(
        &self,
        space: &str,
        repo: &str,
        since: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListRepoOpsResponse> {
        let limit_str = limit.to_string();
        let mut query: Vec<(&str, &str)> = vec![
            ("space", space),
            ("repo", repo),
            ("limit", &limit_str),
        ];
        if let Some(s) = since {
            query.push(("since", s));
        }
        if let Some(c) = cursor {
            query.push(("cursor", c));
        }
        let url = self.endpoint("com.atproto.space.listRepoOps", &query)?;
        let (status, text) = self
            .send_authed_text(|http, auth| Ok(http.get(url.clone()).header("authorization", auth)))
            .await
            .context("listRepoOps HTTP request failed")?;
        if status == StatusCode::BAD_REQUEST
            && let Ok(err) = serde_json::from_str::<ErrorBody>(&text)
            && err.error.as_deref() == Some("RepoNotFound")
        {
            return Ok(ListRepoOpsResponse {
                ops: Vec::new(),
                cursor: None,
                commit: None,
            });
        }
        if !status.is_success() {
            bail!("listRepoOps failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("Failed to parse listRepoOps response")
    }

    pub async fn put_space_record(
        &self,
        space: &str,
        repo: &str,
        collection: &str,
        rkey: &str,
        record: &Value,
    ) -> Result<RecordWritten> {
        let url = self.endpoint("com.atproto.space.putRecord", &[])?;
        let body = json!({
            "space": space,
            "repo": repo,
            "collection": collection,
            "rkey": rkey,
            "validate": false,
            "record": record,
        });
        let (status, text) = self
            .send_authed_text(|http, auth| {
                Ok(http
                    .request(Method::POST, url.clone())
                    .header("authorization", auth)
                    .json(&body))
            })
            .await?;
        if !status.is_success() {
            bail!("space.putRecord failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("Failed to parse space.putRecord response")
    }

    pub async fn delete_space_record(
        &self,
        space: &str,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<()> {
        let url = self.endpoint("com.atproto.space.deleteRecord", &[])?;
        let body = json!({
            "space": space,
            "repo": repo,
            "collection": collection,
            "rkey": rkey,
        });
        let (status, text) = self
            .send_authed_text(|http, auth| {
                Ok(http.post(url.clone()).header("authorization", auth).json(&body))
            })
            .await?;
        if !status.is_success() {
            bail!("space.deleteRecord failed ({status}): {text}");
        }
        Ok(())
    }

    pub async fn upload_blob(&self, bytes: Vec<u8>, mime_type: &str) -> Result<Value> {
        let url = self.endpoint("com.atproto.repo.uploadBlob", &[])?;
        let (status, text) = self
            .send_authed_text(|http, auth| {
                Ok(http
                    .post(url.clone())
                    .header("authorization", auth)
                    .header("content-type", mime_type)
                    .body(bytes.clone()))
            })
            .await?;
        if !status.is_success() {
            bail!("uploadBlob failed ({status}): {text}");
        }
        let parsed: Value = serde_json::from_str(&text)?;
        parsed
            .get("blob")
            .cloned()
            .ok_or_else(|| anyhow!("Missing blob object in uploadBlob response: {text}"))
    }

    /// Uploads a blob scoped to a `personalspace` via `com.atproto.space.uploadBlob`,
    /// falling back to `com.atproto.repo.uploadBlob` if the PDS does not expose the
    /// space-scoped upload endpoint.
    pub async fn upload_space_blob(
        &self,
        space: &str,
        bytes: Vec<u8>,
        mime_type: &str,
    ) -> Result<Value> {
        let url = self.endpoint("com.atproto.space.uploadBlob", &[("space", space)])?;
        let (status, text) = self
            .send_authed_text(|http, auth| {
                Ok(http
                    .post(url.clone())
                    .header("authorization", auth)
                    .header("content-type", mime_type)
                    .body(bytes.clone()))
            })
            .await?;
        if is_xrpc_not_supported(status, &text) {
            warn!(
                %status,
                "PDS does not expose com.atproto.space.uploadBlob; falling back to com.atproto.repo.uploadBlob"
            );
            return self.upload_blob(bytes, mime_type).await;
        }
        if !status.is_success() {
            bail!("space.uploadBlob failed ({status}): {text}");
        }
        let parsed: Value = serde_json::from_str(&text)?;
        parsed
            .get("blob")
            .cloned()
            .ok_or_else(|| anyhow!("Missing blob object in space.uploadBlob response: {text}"))
    }

    pub async fn get_space_blob(
        &self,
        space: &str,
        repo: &str,
        cid: &str,
        max_bytes: usize,
    ) -> Result<Option<(Option<String>, Vec<u8>)>> {
        let url = self.endpoint(
            "com.atproto.space.getBlob",
            &[("space", space), ("repo", repo), ("cid", cid)],
        )?;
        let (status, mime, bytes) = self
            .send_authed_bytes(max_bytes, |http, auth| {
                Ok(http.get(url.clone()).header("authorization", auth))
            })
            .await?;
        if !status.is_success() {
            let msg = String::from_utf8_lossy(bytes.as_deref().unwrap_or_default());
            bail!("space.getBlob failed ({status}): {msg}");
        }
        Ok(bytes.map(|b| (mime, b)))
    }

    pub async fn get_latest_commit(&self, did: &str) -> Result<Option<LatestCommitResponse>> {
        let url = self.endpoint("com.atproto.sync.getLatestCommit", &[("did", did)])?;
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if is_xrpc_not_supported(status, &text) {
            warn!(
                %status,
                "PDS does not expose com.atproto.sync.getLatestCommit; falling back to collection listing"
            );
            return Ok(None);
        }
        if !status.is_success() {
            bail!("sync.getLatestCommit failed ({status}): {text}");
        }
        let parsed: LatestCommitResponse = serde_json::from_str(&text)
            .context("Failed to parse sync.getLatestCommit response")?;
        if parsed.rev.trim().is_empty() {
            warn!("sync.getLatestCommit returned empty rev; falling back to collection listing");
            return Ok(None);
        }
        Ok(Some(parsed))
    }

    pub async fn describe_public_repo(&self, repo: &str) -> Result<DescribeRepoResponse> {
        let url = self.endpoint("com.atproto.repo.describeRepo", &[("repo", repo)])?;
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("describeRepo failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("Failed to parse describeRepo response")
    }

    pub async fn list_public_records(
        &self,
        repo: &str,
        collection: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<ListPublicRecordsResponse> {
        let limit_str = limit.to_string();
        let mut query: Vec<(&str, &str)> = vec![
            ("repo", repo),
            ("collection", collection),
            ("limit", &limit_str),
        ];
        if let Some(c) = cursor {
            query.push(("cursor", c));
        }
        let url = self.endpoint("com.atproto.repo.listRecords", &query)?;
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("repo.listRecords failed ({status}): {text}");
        }
        serde_json::from_str(&text).context("Failed to parse repo.listRecords response")
    }

    pub async fn get_public_blob(
        &self,
        repo: &str,
        cid: &str,
        max_bytes: usize,
    ) -> Result<Option<(Option<String>, Vec<u8>)>> {
        let url = self.endpoint(
            "com.atproto.sync.getBlob",
            &[("did", repo), ("cid", cid)],
        )?;
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        let mime = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        if !status.is_success() {
            let err_bytes = Self::read_bounded_bytes(resp, 64 * 1024)
                .await?
                .unwrap_or_default();
            let msg = String::from_utf8_lossy(&err_bytes);
            bail!("sync.getBlob failed ({status}): {msg}");
        }
        let bytes = Self::read_bounded_bytes(resp, max_bytes).await?;
        Ok(bytes.map(|b| (mime, b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_expired_token_responses() {
        assert!(is_expired_token(
            StatusCode::BAD_REQUEST,
            r#"{"error":"ExpiredToken","message":"Token has expired"}"#
        ));
        assert!(is_expired_token(
            StatusCode::BAD_REQUEST,
            r#"{"error":"InvalidToken","message":"Bad signature"}"#
        ));
        assert!(is_expired_token(StatusCode::UNAUTHORIZED, "unauthorized"));
        assert!(!is_expired_token(
            StatusCode::BAD_REQUEST,
            r#"{"error":"RepoNotFound","message":"Missing repo"}"#
        ));
    }

    #[test]
    fn detects_unsupported_spaces_xrpc() {
        assert!(is_xrpc_not_supported(StatusCode::NOT_IMPLEMENTED, ""));
        assert!(is_xrpc_not_supported(StatusCode::NOT_FOUND, "Not Found"));
        assert!(is_xrpc_not_supported(
            StatusCode::BAD_REQUEST,
            r#"{"error":"XRPCNotSupported","message":"XRPC Not Supported"}"#
        ));
        assert!(!is_xrpc_not_supported(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"AuthMissing"}"#
        ));
    }
}
