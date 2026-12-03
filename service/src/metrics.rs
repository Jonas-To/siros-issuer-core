//! D13 (deployability): the request metrics — the observability spine's
//! missing half. Traces shipped; metrics did not exist at all (no
//! MeterProvider, no instrument), so a saturation shift or an
//! error-class drift was invisible in-app and only measurable from
//! outside (the load-test kit's outside view).
//!
//! The middleware records, per request: the duration histogram
//! (`issuer.http.request.duration`, attrs method/route/class), the
//! in-flight gauge (`issuer.http.in_flight`), and the 5xx counter
//! (`issuer.http.server_errors`). Route names are the wallet/backend
//! endpoint classes, never raw paths — no identifiers ride metrics
//! (the PII discipline, §13.3).
//!
//! With the `otlp` feature the instruments are real (telemetry.rs sets
//! the provider); without it they are the global no-op meter's —
//! always safe to record, zero cost.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::middleware::Next;
use opentelemetry::metrics::Counter;
use opentelemetry::metrics::Histogram;
use opentelemetry::metrics::ObservableGauge;

/// The endpoint class for a request path — the wallet-surface names
/// the rate limiter matches, the backend API's stable prefix, never a
/// raw path with an identifier in it.
fn route_class(method: &str, path: &str) -> &'static str {
    match (method, path) {
        ("GET", p) if p.starts_with("/credential-offer/") => "offer",
        ("POST", "/token") => "token",
        ("POST", "/credential") | ("POST", "/batch-credential") => "credential",
        ("POST", "/deferred-credential") => "deferred",
        ("POST", "/nonce") => "nonce",
        ("POST", "/notification") => "notification",
        ("POST", "/authorization-challenge") => "challenge",
        ("POST", p) if p.starts_with("/authorization-challenge/response/") => "challenge_response",
        ("POST", "/op/par") => "par",
        ("GET", "/authorize") => "authorize",
        ("GET", "/.well-known/openid-credential-issuer") => "metadata",
        ("GET", "/jwks") => "jwks",
        ("GET", "/healthz") | ("GET", "/readyz") => "health",
        (m, p) if p.starts_with("/api/v1/issuance/sessions") => {
            if m == "POST" {
                "session_create"
            } else {
                "session_api"
            }
        }
        _ => "other",
    }
}

fn status_class(status: StatusCode) -> &'static str {
    if status.is_success() {
        "2xx"
    } else if status.is_client_error() {
        "4xx"
    } else if status.is_server_error() {
        "5xx"
    } else {
        "other"
    }
}

/// The metrics middleware state: the instruments, built once.
pub struct RequestMetrics {
    duration: Histogram<f64>,
    server_errors: Counter<u64>,
    in_flight: Arc<std::sync::atomic::AtomicI64>,
    #[allow(dead_code)] // observed by the gauge registration below
    gauge: ObservableGauge<i64>,
}

impl Default for RequestMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestMetrics {
    pub fn new() -> Self {
        let meter = opentelemetry::global::meter("siros-issuer");
        let duration = meter
            .f64_histogram("issuer.http.request.duration")
            .with_unit("s")
            .with_description("The request duration by method, route class and status class")
            .build();
        let server_errors = meter
            .u64_counter("issuer.http.server_errors")
            .with_description("5xx responses by route class")
            .build();
        let in_flight = Arc::new(std::sync::atomic::AtomicI64::new(0));
        let in_flight_for_gauge = in_flight.clone();
        let gauge = meter
            .i64_observable_gauge("issuer.http.in_flight")
            .with_description("Requests currently in flight")
            .with_callback(move |observer| {
                observer.observe(
                    in_flight_for_gauge.load(std::sync::atomic::Ordering::SeqCst),
                    &[],
                );
            })
            .build();
        Self {
            duration,
            server_errors,
            in_flight,
            gauge,
        }
    }
}

/// The middleware: duration, the error counter, the in-flight gauge.
pub async fn metrics_middleware(
    State(metrics): State<Arc<RequestMetrics>>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    let method = request.method().as_str().to_owned();
    let route = route_class(&method, request.uri().path()).to_owned();
    let entered = std::time::Instant::now();
    let inflight = metrics
        .in_flight
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let _ = inflight;
    let response = next.run(request).await;
    metrics
        .in_flight
        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    let class = status_class(response.status());
    metrics.duration.record(
        entered.elapsed().as_secs_f64(),
        &[
            opentelemetry::KeyValue::new("method", method),
            opentelemetry::KeyValue::new("route", route.clone()),
            opentelemetry::KeyValue::new("class", class),
        ],
    );
    if response.status().is_server_error() {
        metrics.server_errors.add(
            1,
            &[
                opentelemetry::KeyValue::new("route", route.clone()),
                opentelemetry::KeyValue::new("status", response.status().as_u16().to_string()),
            ],
        );
    }
    response
}
