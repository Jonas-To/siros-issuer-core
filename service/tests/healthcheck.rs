//! The health-probe subcommand (issue #83): the container's own verdict.
//! Sources of truth: the HTTP/1.1 status line (RFC 9110 §15) — 200 is
//! the healthy contract — and the container's HEALTHCHECK semantics
//! (exit 0/1, the reason on stderr).

use siros_issuer_service::healthcheck::probe;
use std::io::{Read, Write};
use std::net::TcpListener;

/// A serving /healthz answers 200 and the probe exits 0 — the container
/// turns healthy.
#[test]
fn a_serving_healthz_makes_the_probe_exit_zero() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let code = probe(&addr.to_string());
    server.join().unwrap();
    assert_eq!(code, 0, "a 200 on /healthz is the healthy verdict");
}

/// A refusal (or a non-200) is the unhealthy verdict — exit 1, with
/// the reason on stderr; a dead port refuses the connect.
#[test]
fn a_refusal_makes_the_probe_exit_one() {
    // A port with no listener: the connect refuses.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert_eq!(
        probe(&addr.to_string()),
        1,
        "a dead port is the unhealthy verdict"
    );
}
