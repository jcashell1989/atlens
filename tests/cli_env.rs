use std::process::Command;

#[test]
fn mint_token_outputs_single_quoted_dotenv_entry_and_rejects_bad_names() {
    let bin = env!("CARGO_BIN_EXE_atlens");

    let out = Command::new(bin)
        .args(["mint-token", "--name", "reader", "--scope", "read"])
        .env("PDS_URL", "")
        .env("DATABASE_URL", "   ")
        .env("EMBED_URL", "")
        .env("EMBED_MODEL", "")
        .env("RUST_LOG", "")
        .output()
        .expect("failed to run atlens mint-token");
    assert!(
        out.status.success(),
        "mint-token failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("mint-token output must be valid JSON");
    let entry = parsed["argon2idEntry"]
        .as_str()
        .expect("argon2idEntry string");
    let dotenv = parsed["dotenvEntry"].as_str().expect("dotenvEntry string");
    assert_eq!(dotenv, format!("ATLENS_API_TOKENS='{entry}'"));

    for bad_name in ["", "   ", "alice's", "bad:name", "bad;name", "#c\nreader"] {
        let bad = Command::new(bin)
            .args(["mint-token", "--name", bad_name, "--scope", "read"])
            .output()
            .expect("failed to run atlens mint-token");
        assert!(
            !bad.status.success(),
            "expected mint-token to reject name {bad_name:?}"
        );
    }
}

#[test]
fn serve_ignores_empty_and_whitespace_env_vars() {
    let bin = env!("CARGO_BIN_EXE_atlens");

    for empty in ["", "   "] {
        let out = Command::new(bin)
            .args(["serve"])
            .env("DATABASE_URL", empty)
            .env("PDS_URL", empty)
            .env("EMBED_URL", empty)
            .env("EMBED_MODEL", empty)
            .env("EMBED_API_KEY", empty)
            .env("ATLENS_ALLOW_UNAUTHENTICATED", empty)
            .env("ATLENS_EMBED_LEAD_ONLY", empty)
            .env("ATLENS_EMBED_INTERVAL_SECS", empty)
            .env("ATLENS_EMBED_BATCH_SIZE", empty)
            .env("ATLENS_EMBED_CONCURRENCY", empty)
            .env("ATLENS_EMBED_MAX_CHUNKS_PER_TICK", empty)
            .env("ATLENS_SYNC_INTERVAL_SECS", empty)
            .env("ATLENS_SYNC_SPACES", empty)
            .env("ATLENS_SYNC_NO_PUBLIC", empty)
            .env("ATLENS_SYNC_NO_BLOBS", empty)
            .env("ATLENS_SYNC_MAX_BLOB_BYTES", empty)
            .env("RUST_LOG", empty)
            .output()
            .expect("failed to run atlens serve");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Missing Postgres URL"),
            "expected empty env vars to be ignored and fail only on missing DATABASE_URL, got: {stderr}"
        );
    }

    if let Ok(db_url) = std::env::var("DATABASE_URL")
        && !db_url.trim().is_empty()
    {
        for empty in ["", "   "] {
            let out = Command::new(bin)
                .args(["serve", "--bind", "0.0.0.0:31999"])
                .env("DATABASE_URL", &db_url)
                .env("ATLENS_ALLOW_UNAUTHENTICATED", empty)
                .env("ATLENS_API_TOKENS", "")
                .env("ATLENS_API_TOKENS_FILE", "")
                .env("ATLENS_API_TOKEN", "")
                .output()
                .expect("failed to run atlens serve");
            assert!(!out.status.success());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("Refusing to bind non-loopback address"),
                "expected empty ATLENS_ALLOW_UNAUTHENTICATED={empty:?} to resolve to false, got: {stderr}"
            );
        }
    }
}
