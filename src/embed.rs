use std::fmt::{self, Write as _};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};

const DEFAULT_QUERY_TIMEOUT_SECS: u64 = 6;
const DEFAULT_BATCH_TIMEOUT_SECS: u64 = 120;

#[derive(Clone)]
pub struct Embedder {
    http: Client,
    endpoint: String,
    pub model: String,
    api_key: Option<String>,
    query_timeout: Duration,
    dimensions: Option<usize>,
}

impl fmt::Debug for Embedder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Embedder")
            .field("endpoint", &self.endpoint)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("query_timeout", &self.query_timeout)
            .field("dimensions", &self.dimensions)
            .finish()
    }
}

#[derive(Serialize)]
struct EmbedRequest<'a> {
    model: &'a str,
    input: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<usize>,
}

#[derive(Deserialize)]
struct EmbedResponse {
    data: Vec<EmbedItem>,
}

#[derive(Deserialize)]
struct EmbedItem {
    index: usize,
    embedding: Vec<f32>,
}

impl Embedder {
    pub fn new(base_url: &str, model: &str, api_key: Option<String>) -> Result<Self> {
        let base = base_url.trim_end_matches('/');
        let endpoint = if base.ends_with("/embeddings") {
            base.to_string()
        } else {
            format!("{base}/embeddings")
        };
        let http = Client::builder()
            .user_agent(concat!("atlens/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("Failed to build embedder HTTP client")?;
        let query_timeout_secs = std::env::var("EMBED_QUERY_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_QUERY_TIMEOUT_SECS);
        let dimensions = std::env::var("EMBED_DIMENSIONS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0);
        let api_key = api_key.filter(|k| !k.trim().is_empty());
        Ok(Self {
            http,
            endpoint,
            model: model.to_string(),
            api_key,
            query_timeout: Duration::from_secs(query_timeout_secs),
            dimensions,
        })
    }

    pub fn with_dimensions(mut self, dimensions: Option<usize>) -> Self {
        self.dimensions = dimensions.filter(|&d| d > 0);
        self
    }

    pub async fn embed_batch_with_timeout(
        &self,
        inputs: &[String],
        timeout: Duration,
    ) -> Result<Vec<Vec<f32>>> {
        if inputs.is_empty() {
            return Ok(Vec::new());
        }
        let mut req = self
            .http
            .post(&self.endpoint)
            .timeout(timeout)
            .json(&EmbedRequest {
                model: &self.model,
                input: inputs,
                dimensions: self.dimensions,
            });
        if let Some(key) = self.api_key.as_deref().filter(|k| !k.is_empty()) {
            req = req.header("authorization", format!("Bearer {key}"));
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("Embedding request failed to {}", self.endpoint))?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("Embedding API error ({status}): {text}");
        }
        let mut parsed: EmbedResponse =
            serde_json::from_str(&text).context("Failed to parse OpenAI embeddings response")?;
        parsed.data.sort_by_key(|d| d.index);
        if parsed.data.len() != inputs.len() {
            bail!(
                "Embedding API returned {} vectors for {} inputs",
                parsed.data.len(),
                inputs.len()
            );
        }
        let mut vectors = Vec::with_capacity(parsed.data.len());
        for item in parsed.data {
            if item.embedding.is_empty() || item.embedding.len() > 16_000 {
                bail!(
                    "Embedding API returned invalid vector dimensionality: {}",
                    item.embedding.len()
                );
            }
            if !item.embedding.iter().all(|v| v.is_finite()) {
                bail!("Embedding API returned non-finite float value");
            }
            vectors.push(item.embedding);
        }
        Ok(vectors)
    }

    pub async fn embed_batch(&self, inputs: &[String]) -> Result<Vec<Vec<f32>>> {
        self.embed_batch_with_timeout(inputs, Duration::from_secs(DEFAULT_BATCH_TIMEOUT_SECS))
            .await
    }

    pub async fn embed_one(&self, text: &str) -> Result<Vec<f32>> {
        let mut vecs = self
            .embed_batch_with_timeout(&[text.to_string()], self.query_timeout)
            .await?;
        vecs.pop()
            .ok_or_else(|| anyhow::anyhow!("Empty embedding response"))
    }
}

/// Format a float slice as a pgvector text literal (`[0.123,-0.456,...]`)
/// preserving full `f32` precision (no truncation of small magnitudes).
pub fn to_pgvector_literal(vec: &[f32]) -> String {
    let mut s = String::with_capacity(vec.len() * 12 + 2);
    s.push('[');
    for (i, v) in vec.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let _ = write!(s, "{v}");
    }
    s.push(']');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_pgvector_literal_at_full_f32_precision() {
        let vec = [1.2345679e-7_f32, -0.5_f32, 0.0_f32, 1.0_f32];
        let lit = to_pgvector_literal(&vec);
        assert!(lit.starts_with('[') && lit.ends_with(']'));
        let parsed: Vec<f32> = lit[1..lit.len() - 1]
            .split(',')
            .map(|p| p.parse::<f32>().unwrap())
            .collect();
        assert_eq!(parsed, vec);
    }

    #[test]
    fn embed_request_omits_or_includes_matryoshka_dimensions() {
        let inputs = vec!["hello".to_string()];
        let without = serde_json::to_value(EmbedRequest {
            model: "m",
            input: &inputs,
            dimensions: None,
        })
        .unwrap();
        assert!(without.get("dimensions").is_none());

        let with = serde_json::to_value(EmbedRequest {
            model: "m",
            input: &inputs,
            dimensions: Some(1024),
        })
        .unwrap();
        assert_eq!(with["dimensions"], 1024);
    }

    #[tokio::test]
    async fn mock_embedder_sends_auth_sorts_indices_and_validates_responses() {
        use axum::{
            Json, Router,
            http::{HeaderMap, StatusCode},
            response::{IntoResponse, Response},
            routing::post,
        };
        use serde_json::{Value, json};

        async fn mock_embeddings(headers: HeaderMap, Json(body): Json<Value>) -> Response {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != "Bearer test-embed-key" {
                return (StatusCode::UNAUTHORIZED, "missing bearer").into_response();
            }
            let inputs: Vec<String> = body["input"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect();

            if inputs.first().map(String::as_str) == Some("trigger-500") {
                return (StatusCode::INTERNAL_SERVER_ERROR, "upstream failure").into_response();
            }
            if inputs.first().map(String::as_str) == Some("trigger-mismatch") {
                return Json(json!({
                    "data": [{ "index": 0, "embedding": [1.0, 0.0, 0.0] }]
                }))
                .into_response();
            }
            if inputs.first().map(String::as_str) == Some("trigger-empty") {
                return Json(json!({
                    "data": [{ "index": 0, "embedding": [] }]
                }))
                .into_response();
            }

            assert_eq!(body["model"], "mock-embed-v1");
            assert_eq!(body["dimensions"], 3);
            // Return out-of-order indices to verify Embedder sorts by `index`
            Json(json!({
                "data": [
                    { "index": 1, "embedding": [0.0, 1.0, 0.0] },
                    { "index": 0, "embedding": [1.0, 0.0, 0.0] }
                ]
            }))
            .into_response()
        }

        let app = Router::new().route("/v1/embeddings", post(mock_embeddings));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let emb = Embedder::new(
            &format!("http://{addr}/v1"),
            "mock-embed-v1",
            Some("test-embed-key".to_string()),
        )
        .unwrap()
        .with_dimensions(Some(3));

        let vecs = emb
            .embed_batch(&["first".to_string(), "second".to_string()])
            .await
            .unwrap();
        assert_eq!(vecs, vec![vec![1.0, 0.0, 0.0], vec![0.0, 1.0, 0.0]]);

        let err_500 = emb.embed_one("trigger-500").await.unwrap_err();
        assert!(err_500.to_string().contains("500"));

        let err_mismatch = emb
            .embed_batch(&["trigger-mismatch".to_string(), "second".to_string()])
            .await
            .unwrap_err();
        assert!(err_mismatch.to_string().contains("returned 1 vectors"));

        let err_empty = emb.embed_one("trigger-empty").await.unwrap_err();
        assert!(
            err_empty
                .to_string()
                .contains("invalid vector dimensionality")
        );

        server.abort();
    }
}
