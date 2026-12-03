//! D7 (deployability): the in-flight gauge — the service's
//! back-pressure answer. There was no concurrency limit anywhere:
//! under overload the service just queued (and the queue is
//! unbounded). At a configured saturation point the gauge answers
//! 503 `temporarily_unavailable` — the #9 class, the honest overload
//! answer — instead of accepting work it cannot finish.
//!
//! `[service] max_concurrency` (default 0 = unlimited) configures it;
//! the fail-closed posture stays with the caller: a limit is a
//! deliberate operator choice, never a silent default change.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::middleware::Next;

/// The in-flight counter and the configured ceiling.
pub struct ConcurrencyGauge {
    in_flight: AtomicI64,
    /// 0 = unlimited (the default posture: no operator choice made,
    /// no behavior changed).
    max: usize,
}

impl ConcurrencyGauge {
    pub fn new(max: usize) -> Self {
        Self {
            in_flight: AtomicI64::new(0),
            max,
        }
    }
}

/// The gauge middleware: over the ceiling, the honest 503.
pub async fn concurrency_middleware(
    State(gauge): State<Arc<ConcurrencyGauge>>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    let entered = gauge.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    if gauge.max > 0 && entered > gauge.max as i64 {
        gauge.in_flight.fetch_sub(1, Ordering::SeqCst);
        return axum::response::IntoResponse::into_response((
            StatusCode::SERVICE_UNAVAILABLE,
            [("cache-control", "no-store")],
            axum::Json(serde_json::json!({
                "error": "temporarily_unavailable",
                "error_description": "The issuer is saturated. Please try again later.",
            })),
        ));
    }
    let response = next.run(request).await;
    gauge.in_flight.fetch_sub(1, Ordering::SeqCst);
    response
}
