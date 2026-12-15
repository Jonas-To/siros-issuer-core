//! The response-encryption curve knob (verifier-core #165's pattern):
//! `None` keeps P-256 (the German V-14 mandate), "P-384" arms with a
//! P-384 ephemeral, any other curve refuses at arm. Sources of truth:
//! RFC 7516's ECDH-ES shape (the ephemeral's curve rides the header's
//! `epk`), and the German PID guidelines' V-14 (P-256 as the default).

use siros_issuer_core::response::{decrypt_request, encrypt_response_with_curve};

/// The P-256 default round-trips (the mandate's shape, unchanged by the
/// knob), and the header's ephemeral names P-256.
#[test]
fn the_default_is_p256_and_it_round_trips() {
    let recipient = jose_rs::jwk::generate_ec("P-256").unwrap();
    let jwe = encrypt_response_with_curve(
        &recipient.to_public_jwk(),
        br#"{"credential":"p256"}"#,
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        None,
    )
    .unwrap();
    let parts: Vec<&str> = jwe.split('.').collect();
    let header: serde_json::Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(parts[0]).unwrap())
            .unwrap();
    assert_eq!(
        header["epk"]["crv"], "P-256",
        "the default ephemeral is P-256"
    );
    let plaintext = decrypt_request(&jwe, &recipient).unwrap();
    assert_eq!(plaintext, br#"{"credential":"p256"}"#.to_vec());
}

/// The P-384 readiness arm: the ephemeral is P-384, and the response
/// round-trips (the curve-parameterized agreement).
#[test]
fn the_p384_arm_round_trips() {
    let recipient = jose_rs::jwk::generate_ec("P-384").unwrap();
    let jwe = encrypt_response_with_curve(
        &recipient.to_public_jwk(),
        br#"{"credential":"p384"}"#,
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        Some("P-384"),
    )
    .unwrap();
    let parts: Vec<&str> = jwe.split('.').collect();
    let header: serde_json::Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(parts[0]).unwrap())
            .unwrap();
    assert_eq!(
        header["epk"]["crv"], "P-384",
        "the armed ephemeral is P-384"
    );
    let plaintext = decrypt_request(&jwe, &recipient).unwrap();
    assert_eq!(plaintext, br#"{"credential":"p384"}"#.to_vec());
}

/// An unknown curve refuses at arm — never at encrypt time.
#[test]
fn an_unknown_curve_refuses_at_arm() {
    let recipient = jose_rs::jwk::generate_ec("P-256").unwrap();
    let err = match encrypt_response_with_curve(
        &recipient.to_public_jwk(),
        b"{}",
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        Some("P-521"),
    ) {
        Ok(_) => panic!("an unknown curve must refuse at arm"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("P-521"), "names the curve: {err}");
}

/// Issue #87: the ephemeral follows the WALLET's own JWK curve — a
/// P-384 recipient gets a P-384 ephemeral even with the knob absent
/// (the previous form generated P-256 whatever the wallet's key).
#[test]
fn the_ephemeral_follows_the_wallets_curve_by_default() {
    let recipient = jose_rs::jwk::generate_ec("P-384").unwrap();
    let jwe = encrypt_response_with_curve(
        &recipient.to_public_jwk(),
        br#"{"credential":"p384"}"#,
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        // The knob ABSENT — the wallet's own P-384 curve decides.
        None,
    )
    .unwrap();
    let parts: Vec<&str> = jwe.split('.').collect();
    let header: serde_json::Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(parts[0]).unwrap())
            .unwrap();
    assert_eq!(
        header["epk"]["crv"], "P-384",
        "the ephemeral follows the wallet's own curve (issue #87)"
    );
    let plaintext = decrypt_request(&jwe, &recipient).unwrap();
    assert_eq!(plaintext, br#"{"credential":"p384"}"#.to_vec());
}

/// A knob that disagrees with the recipient's own curve refuses — a
/// silent cross-curve agreement is never minted (issue #87's guard:
/// an override is only an override when it agrees with the wallet).
#[test]
fn a_knob_disagreeing_with_the_wallets_curve_refuses() {
    let recipient = jose_rs::jwk::generate_ec("P-256").unwrap();
    let err = match encrypt_response_with_curve(
        &recipient.to_public_jwk(),
        b"{}",
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        Some("P-384"),
    ) {
        Ok(_) => panic!("a cross-curve override must refuse"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("disagrees"),
        "the mismatch is named, not silently minted: {err}"
    );
}
