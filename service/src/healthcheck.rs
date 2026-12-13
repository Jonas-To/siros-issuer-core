//! The container health probe (issue #83): a minimal HTTP/1.1 GET over
//! a std TcpStream to the service's own /healthz. Std-only by design —
//! the probe rides the static musl binary on a scratch image with zero
//! dependency surface, no TLS (the probe is plain localhost HTTP by
//! contract), and no runtime (the tokio stack stays with the service
//! side).

use std::io::{Read, Write};
use std::net::TcpStream;

/// The probe's default target: the service's own loopback bind.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8080";

/// Probe `addr` for a 200 on /healthz. The exit code is the container
/// verdict: 0 healthy, 1 not — with the reason on stderr (never the
/// subject data; the healthz body carries no subject data by design).
pub fn probe(addr: &str) -> i32 {
    let timeout = std::time::Duration::from_secs(3);
    let mut stream = match TcpStream::connect(addr) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("siros-issuer-service healthcheck: connect {addr}: {e}");
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let request = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if let Err(e) = stream.write_all(request.as_bytes()) {
        eprintln!("siros-issuer-service healthcheck: write: {e}");
        return 1;
    }
    let mut response = Vec::new();
    if let Err(e) = stream.read_to_end(&mut response) {
        eprintln!("siros-issuer-service healthcheck: read: {e}");
        return 1;
    }
    // The status line is the contract: `HTTP/1.x 200 OK`.
    let status = response
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    if status.starts_with(b"HTTP/1.") && status.ends_with(b"200 OK\r") {
        0
    } else {
        eprintln!(
            "siros-issuer-service healthcheck: unexpected status: {}",
            String::from_utf8_lossy(status)
        );
        1
    }
}
