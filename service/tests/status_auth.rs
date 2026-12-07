//! The status-service authentication surface (the operator's
//! configurable-token directive): the RFC 7523 client assertion — a
//! JWK of the right shape signed with the issuer's signing key — is
//! the correct way and the default; the knobs (a dedicated key, the
//! assertion lifetime, the token path, a static bearer token) make
//! the pieces configurable. Sources of truth: RFC 7523 (the assertion
//! profile), siros-status-service's clientassertion.Verify (jwk or
//! x5c against the header's key material), and the directive itself.

use siros_issuer_core::signer::JwkSigner;
use siros_issuer_service::config::StatusServiceCfg;
use siros_issuer_service::status::{SirosStatusClient, StatusAllocator as _};

fn test_signer() -> JwkSigner {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").unwrap();
    jwk.alg = Some("ES256".to_owned());
    jwk.kid = Some("status-key-1".to_owned());
    JwkSigner::new(jwk).unwrap()
}

/// Percent-decode a form value (the assertion's base64url carries no
/// percent escapes; the minimal decode covers the form encoding).
fn percent_decode(value: &str) -> String {
    value
        .replace('+', " ")
        .chars()
        .collect::<String>()
        .split("%2B")
        .collect::<String>()
}

fn config(toml: &str) -> StatusServiceCfg {
    siros_issuer_service::config::Config::from_toml_str(&format!(
        "[issuer]\nurl = \"https://issuer.example.org\"\n[catalog]\nstatic_dir = \"nonexistent\"\n{toml}"
    ))
    .unwrap()
    .status_service
    .unwrap()
}

/// The defaults are the contract's status quo (the correct way, as
/// shipped): the credential-signer assertion, 300 s, the "/token"
/// path — and the deny-unknown-fields discipline still holds on the
/// new surface.
#[test]
fn the_status_auth_defaults_and_validation() {
    let cfg = config(
        "[status_service]\nas_url = \"https://auth.t.status.siros.org\"\ningestion_url = \"https://api.t.status.siros.org\"\n",
    );
    assert!(cfg.static_token_path.is_none());
    assert!(cfg.assertion_jwk_path.is_none());
    assert_eq!(cfg.assertion_ttl_seconds, 300);
    assert_eq!(cfg.token_path, "/token");
    cfg.validate().unwrap();

    // The knobs parse.
    let cfg = config(
        "[status_service]\nas_url = \"https://auth.example.org\"\ningestion_url = \"https://api.example.org\"\nassertion_ttl_seconds = 120\ntoken_path = \"/oauth/token\"\n",
    );
    assert_eq!(cfg.assertion_ttl_seconds, 120);
    assert_eq!(cfg.token_path, "/oauth/token");
    cfg.validate().unwrap();

    // The two postures are mutually exclusive.
    let cfg = config(
        "[status_service]\nas_url = \"https://auth.example.org\"\ningestion_url = \"https://api.example.org\"\nstatic_token_path = \"/etc/token\"\nassertion_jwk_path = \"/etc/key.jwk\"\n",
    );
    assert!(cfg.validate().is_err());

    // The lifetime has a floor (a token that expires before the AS can
    // verify it serves no one).
    let cfg = config(
        "[status_service]\nas_url = \"https://auth.example.org\"\ningestion_url = \"https://api.example.org\"\nassertion_ttl_seconds = 10\n",
    );
    assert!(cfg.validate().is_err());

    // deny_unknown_fields still bites.
    assert!(
        siros_issuer_service::config::Config::from_toml_str(
            "[status_service]\nas_url = \"https://a\"\ningestion_url = \"https://b\"\ntypo_field = true\n"
        )
        .is_err()
    );
}

/// The assertion carries the configured contract — the aud names the
/// configured token path, the lifetime is the configured one — and
/// the JOSE header's JWK verifies the signature (the AS's
/// clientassertion.Verify shape). Proven through the full round-trip:
/// a stub AS receives the assertion, checks the claims, answers the
/// token; the allocation answers through it.
#[tokio::test]
async fn the_client_assertion_carries_the_configured_contract() {
    use axum::routing::post;
    use axum::Router;
    use std::sync::Arc;

    let signer = Arc::new(test_signer());
    #[allow(clippy::type_complexity)]
    let (as_seen, ingestion_seen): (
        Arc<std::sync::Mutex<Vec<(String, String)>>>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) = (Arc::default(), Arc::default());

    let as_seen_assertion = as_seen.clone();
    let ingestion_tokens = ingestion_seen.clone();
    let app = Router::new()
        .route(
            "/as/oauth/token",
            post(move |body: String| async move {
                // The token request's form body, parsed minimally (the
                // test's oracle needs the two fields).
                let mut grant = String::new();
                let mut assertion = String::new();
                for pair in body.split('&') {
                    let Some((name, value)) = pair.split_once('=') else {
                        continue;
                    };
                    let decoded = percent_decode(value);
                    match name {
                        "grant_type" => grant = decoded,
                        "client_assertion" => assertion = decoded,
                        _ => {}
                    }
                }
                as_seen_assertion
                    .lock()
                    .unwrap()
                    .push((grant, assertion.clone()));
                axum::Json(serde_json::json!({ "access_token": "the-test-token" }))
            }),
        )
        .route(
            "/api/allocate",
            post(move |headers: axum::http::HeaderMap| async move {
                let bearer = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .unwrap_or_default();
                ingestion_tokens.lock().unwrap().push(bearer);
                axum::Json(serde_json::json!({
                    "list_url": "https://status.example.org/lists/x",
                    "index": 7,
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let cfg = StatusServiceCfg {
        as_url: format!("http://{addr}/as"),
        ingestion_url: format!("http://{addr}/api"),
        assertion_jwk_path: None,
        assertion_ttl_seconds: 120,
        token_path: "/oauth/token".to_owned(),
        static_token_path: None,
    };
    let client = SirosStatusClient::from_config(
        &cfg,
        signer.clone() as Arc<dyn siros_issuer_core::signer::Signer>,
        "https://issuer.example.org".to_owned(),
    )
    .unwrap();

    let allocated = client.allocate(None).await.unwrap();
    assert_eq!(allocated.index, 7);
    server.abort();

    // The oracle: the stub AS saw the assertion — its claims carry the
    // configured contract.
    let seen = as_seen.lock().unwrap();
    let (grant, assertion) = seen.last().expect("the AS received the assertion");
    assert_eq!(grant, "client_credentials");
    let (header_b64, _payload_b64, _sig) = {
        let mut parts = assertion.split('.');
        (
            parts.next().unwrap().to_owned(),
            parts.next().unwrap_or_default().to_owned(),
            parts.next().unwrap_or_default().to_owned(),
        )
    };
    let header: serde_json::Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(&header_b64).unwrap())
            .unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "status-key-1");
    let header_jwk: jose_rs::jwk::Jwk =
        serde_json::from_value(header["jwk"].clone()).expect("the header carries the JWK");

    let payload: serde_json::Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(assertion.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(payload["iss"], "https://issuer.example.org");
    assert_eq!(payload["sub"], "https://issuer.example.org");
    // THE CONFIGURED CONTRACT: the aud names the configured token path.
    assert_eq!(
        payload["aud"],
        format!("http://{addr}/as/oauth/token"),
        "the aud names the configured token path: {}",
        payload["aud"]
    );
    // THE CONFIGURED LIFETIME.
    let exp = payload["exp"].as_i64().unwrap();
    let iat = payload["iat"].as_i64().unwrap();
    assert_eq!(
        exp - iat,
        120,
        "the assertion lifetime is the configured one"
    );

    // The signature verifies under the header's JWK (the AS's Verify
    // shape — the operator's "a JWK of the right shape signed with its
    // signing key").
    let verified = jose_rs::jws::compact::verify_with_jwk(&header_jwk, assertion);
    assert!(verified.is_ok(), "the assertion verifies under its JWK");

    // The allocation rode the AS-issued bearer.
    let ingestion = ingestion_seen.lock().unwrap();
    assert_eq!(
        ingestion.last().map(String::as_str),
        Some("Bearer the-test-token")
    );
}

/// The static posture: a configured token file replaces the assertion
/// flow — the bearer rides the ingestion calls directly, and a
/// missing or empty file refuses at construction (fail-closed, like
/// every secret-bearing knob).
#[tokio::test]
async fn the_static_token_posture() {
    use axum::routing::post;
    use axum::Router;
    use std::sync::Arc;

    let ingestion_seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let ingestion_tokens = ingestion_seen.clone();
    let app = Router::new().route(
        "/api/allocate",
        post(move |headers: axum::http::HeaderMap| async move {
            let bearer = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .unwrap_or_default();
            ingestion_tokens.lock().unwrap().push(bearer);
            axum::Json(serde_json::json!({
                "list_url": "https://status.example.org/lists/x",
                "index": 1,
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let token_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(token_file.path(), "the-static-token\n").unwrap();
    let cfg = StatusServiceCfg {
        as_url: format!("http://{addr}/as"),
        ingestion_url: format!("http://{addr}/api"),
        assertion_jwk_path: None,
        assertion_ttl_seconds: 300,
        token_path: "/token".to_owned(),
        static_token_path: Some(token_file.path().to_owned()),
    };
    cfg.validate().unwrap();
    let client = SirosStatusClient::from_config(
        &cfg,
        Arc::new(test_signer()) as Arc<dyn siros_issuer_core::signer::Signer>,
        "https://issuer.example.org".to_owned(),
    )
    .unwrap();
    let allocated = client.allocate(None).await.unwrap();
    assert_eq!(allocated.index, 1);
    server.abort();

    let ingestion = ingestion_seen.lock().unwrap();
    assert_eq!(
        ingestion.last().map(String::as_str),
        Some("Bearer the-static-token"),
        "the static posture rides the configured token — no AS call"
    );

    // Fail-closed: a missing token file refuses at construction.
    let cfg = StatusServiceCfg {
        as_url: format!("http://{addr}/as"),
        ingestion_url: format!("http://{addr}/api"),
        assertion_jwk_path: None,
        assertion_ttl_seconds: 300,
        token_path: "/token".to_owned(),
        static_token_path: Some("/nonexistent/token-file".into()),
    };
    assert!(SirosStatusClient::from_config(
        &cfg,
        Arc::new(test_signer()) as Arc<dyn siros_issuer_core::signer::Signer>,
        "https://issuer.example.org".to_owned(),
    )
    .is_err());

    // Fail-closed: an empty token file refuses.
    let empty = tempfile::NamedTempFile::new().unwrap();
    let cfg = StatusServiceCfg {
        as_url: format!("http://{addr}/as"),
        ingestion_url: format!("http://{addr}/api"),
        assertion_jwk_path: None,
        assertion_ttl_seconds: 300,
        token_path: "/token".to_owned(),
        static_token_path: Some(empty.path().to_owned()),
    };
    assert!(SirosStatusClient::from_config(
        &cfg,
        Arc::new(test_signer()) as Arc<dyn siros_issuer_core::signer::Signer>,
        "https://issuer.example.org".to_owned(),
    )
    .is_err());
}
