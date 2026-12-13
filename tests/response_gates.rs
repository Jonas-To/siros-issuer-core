//! The JWE input gates (the security review): the `alg` header is
//! gated, and the ephemeral key carries no private material — the
//! same discipline every other JWK surface in this service holds.
//! Sources of truth: RFC 7516 §4.1 (the alg/enc header members), and
//! the service's own JWK hygiene rule (no private material on a
//! public-shape key).

use siros_issuer_core::response::{decrypt_request, encrypt_response};
use siros_issuer_core::sdjwt_issue::b64u_decode;

/// A valid JWE for the tests, minted through the issuer's own
/// encrypt_response (RFC 7516's five-part compact form, ECDH-ES).
fn valid_jwe() -> (String, jose_rs::jwk::Jwk) {
    let key = jose_rs::jwk::generate_ec("P-256").expect("the recipient key");
    let plaintext = br#"{"credential":"test"}"#;
    let jwe = encrypt_response(
        &key.to_public_jwk(),
        plaintext,
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .expect("the response encrypts");
    (jwe, key)
}

/// The positive control: a well-formed JWE decrypts (the new gates do
/// not over-refuse).
#[test]
fn a_wellformed_jwe_decrypts_under_the_gates() {
    let (jwe, key) = valid_jwe();
    let plaintext = decrypt_request(&jwe, &key).expect("the JWE decrypts");
    assert_eq!(plaintext, br#"{"credential":"test"}"#.to_vec());
}

/// The alg gate: any `alg` other than ECDH-ES is refused, before any
/// key-agreement work (the policy surface, gated).
#[test]
fn a_non_ecdh_es_alg_refuses() {
    let (jwe, key) = valid_jwe();
    let parts: Vec<&str> = jwe.split('.').collect();
    let mut header: serde_json::Value =
        serde_json::from_slice(&b64u_decode(parts[0]).unwrap()).unwrap();
    header["alg"] = serde_json::json!("RSA-OAEP");
    let forged = format!(
        "{}.{}.{}.{}.{}",
        siros_issuer_core::sdjwt_issue::b64u(serde_json::to_string(&header).unwrap().as_bytes()),
        parts[1],
        parts[2],
        parts[3],
        parts[4]
    );
    let err = match decrypt_request(&forged, &key) {
        Ok(_) => panic!("a non-ECDH-ES alg must refuse"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("ECDH-ES"), "names the gate: {err}");
}

/// The epk private-material gate: a header whose ephemeral key carries
/// `d` refuses — the same discipline the proof/DPoP/WIA JWK gates hold.
#[test]
fn an_epk_with_private_material_refuses() {
    let (jwe, key) = valid_jwe();
    let parts: Vec<&str> = jwe.split('.').collect();
    let mut header: serde_json::Value =
        serde_json::from_slice(&b64u_decode(parts[0]).unwrap()).unwrap();
    header["epk"]["d"] = serde_json::json!("private-scalar-not-real-but-shape-correct");
    let forged = format!(
        "{}.{}.{}.{}.{}",
        siros_issuer_core::sdjwt_issue::b64u(serde_json::to_string(&header).unwrap().as_bytes()),
        parts[1],
        parts[2],
        parts[3],
        parts[4]
    );
    let err = match decrypt_request(&forged, &key) {
        Ok(_) => panic!("an epk with private material must refuse"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("private material"),
        "names the gate: {err}"
    );
}
