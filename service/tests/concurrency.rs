//! D7 (deployability): the in-flight gauge — the saturation answer.
//! At the configured ceiling the service answers 503
//! `temporarily_unavailable` (the honest overload class) instead of
//! queueing work it cannot finish; unlimited (0) changes nothing.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::get;
use tower::util::ServiceExt;

fn router(max: usize) -> axum::Router {
    axum::Router::new()
        // A handler that holds the request open long enough for the
        // second concurrent one to hit the ceiling.
        .route(
            "/credential",
            get(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                "issued"
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(
                max,
            )),
            siros_issuer_service::concurrency::concurrency_middleware,
        ))
}

fn request() -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .uri("/credential")
        .body(axum::body::Body::empty())
        .unwrap()
}

/// Over the ceiling, the honest 503 — never an unbounded queue.
#[tokio::test]
async fn saturation_answers_503_not_a_queue() {
    let service = router(1);
    // One shared service (the gauge rides the Arc in the layer state);
    // the concurrent request hits the ceiling while the first sleeps.
    let first = {
        let service = service.clone();
        tokio::spawn(async move { service.oneshot(request()).await.unwrap() })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let second = service.oneshot(request()).await.unwrap();
    assert_eq!(
        second.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the saturated service names its class"
    );
    let body = axum::body::to_bytes(second.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "temporarily_unavailable");

    // The first request completes normally — the gauge released it.
    assert_eq!(first.await.unwrap().status(), StatusCode::OK);
}

/// Unlimited (0, the default): both requests pass — no operator
/// choice, no behavior change.
#[tokio::test]
async fn unlimited_changes_nothing() {
    let service = router(0);
    let a = service.clone().oneshot(request()).await.unwrap();
    let b = service.oneshot(request()).await.unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    assert_eq!(b.status(), StatusCode::OK);
}
