//! D4 (deployability): the rate limiter keys per-client on the
//! connecting peer — `ConnectInfo` supplies the address when the
//! server is built with `into_make_service_with_connect_info` (main
//! is, since the D4 fix). Before it, every request keyed "unknown" and
//! each budget was one global pool: one abusive wallet starved every
//! other. These tests drive the middleware directly with synthetic
//! socket addresses through the router it layers.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::get;
use tower::util::ServiceExt;

fn limits(offer_per_minute: u64) -> siros_issuer_service::rate_limit::RateLimits {
    siros_issuer_service::rate_limit::RateLimits {
        inner: Arc::new(
            siros_issuer_service::rate_limit::WalletRateCounters::from_config(
                &siros_issuer_service::rate_limit::RateLimitCfg {
                    offer_per_minute,
                    ..Default::default()
                },
            ),
        ),
    }
}

/// A router with the rate middleware layered, one route per budget the
/// middleware matches (an offer-shaped GET).
fn router(limits: siros_issuer_service::rate_limit::RateLimits) -> axum::Router {
    axum::Router::new()
        .route("/credential-offer/{uuid}", get(|| async { "offer" }))
        .layer(axum::middleware::from_fn_with_state(
            limits,
            siros_issuer_service::rate_limit::rate_limit_middleware,
        ))
}

async fn get_offer(service: &mut axum::Router, ip: &str) -> (StatusCode, axum::body::Bytes) {
    let mut request = axum::http::Request::builder()
        .uri("/credential-offer/00000000-0000-0000-0000-000000000000")
        .body(axum::body::Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(ip.parse::<std::net::SocketAddr>().unwrap());
    let response = service.oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, body)
}

/// The budget is per-client: one client spends its whole offer budget
/// in 429s while another client's requests pass — the exact failure
/// mode of the pre-D4 global pool, now impossible.
#[tokio::test]
async fn one_clients_exhaustion_does_not_starve_another() {
    let service = router(limits(2));
    let mut service = service;

    // Client A spends its budget of two.
    for _ in 0..2 {
        let (status, _) = get_offer(&mut service, "10.0.0.1:4444").await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, body) = get_offer(&mut service, "10.0.0.1:4444").await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "{}",
        body.escape_ascii()
    );
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "rate_limit_exceeded");

    // Client B is unaffected: the same endpoint, a different peer.
    for _ in 0..2 {
        let (status, _) = get_offer(&mut service, "10.0.0.2:5555").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the other client's budget is its own"
        );
    }
}

/// Without the ConnectInfo extension (a caller that serves the router
/// plainly, as the test harnesses do), the key falls back to "unknown"
/// — one budget, still enforced.
#[tokio::test]
async fn without_the_extension_one_budget_is_still_enforced() {
    let service = router(limits(1));

    let request = axum::http::Request::builder()
        .uri("/credential-offer/00000000-0000-0000-0000-000000000000")
        .body(axum::body::Body::empty())
        .unwrap();
    let response = service.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let request = axum::http::Request::builder()
        .uri("/credential-offer/00000000-0000-0000-0000-000000000001")
        .body(axum::body::Body::empty())
        .unwrap();
    let response = service.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}
