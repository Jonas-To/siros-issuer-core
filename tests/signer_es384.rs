//! The ES384 signer arms (issue #78): the algorithm comes from each key.
//! Sources of truth: RFC 7518 §3.4a (ES384 — P-384 + SHA-384), RFC 9053
//! §2 (the COSE alg ids -7/-35 and their curve pairings), and the
//! issue's own rule — a P-256 key signs ES256, a P-384 key signs ES384,
//! and a key that claims otherwise refuses.

use siros_issuer_core::error::code;
use siros_issuer_core::signer::{alg_for_curve, cose_alg, JwkSigner, Signer};

/// The curve→algorithm mapping is the one truth (RFC 7518/RFC 9053's
/// pairings): P-256 names ES256, P-384 names ES384, and any other curve
/// refuses — never a guess.
#[test]
fn a_keys_curve_names_its_algorithm() {
    assert_eq!(alg_for_curve("P-256").unwrap(), "ES256");
    assert_eq!(alg_for_curve("P-384").unwrap(), "ES384");
    let err = alg_for_curve("P-521").unwrap_err();
    assert_eq!(err.code, code::CONFIGURATION);
    assert!(err.to_string().contains("P-521"), "names the curve: {err}");
}

/// The JOSE→COSE mapping (RFC 9053 §2): ES256 → -7, ES384 → -35 — the
/// deprecated wire identifiers (go-zk-circuits' algorithms.md: a
/// circuit's challenge digests those exact header bytes); anything
/// else refuses.
#[test]
fn jose_names_map_to_the_cose_wire_identifiers() {
    assert_eq!(cose_alg("ES256").unwrap(), -7);
    assert_eq!(cose_alg("ES384").unwrap(), -35);
    let err = cose_alg("Ed25519").unwrap_err();
    assert_eq!(err.code, code::CONFIGURATION);
    assert!(err.to_string().contains("Ed25519"), "names the alg: {err}");
}

/// A fresh P-384 key (the same generator the dev key uses).
fn p384_signer() -> JwkSigner {
    let jwk = jose_rs::jwk::generate_ec("P-384").expect("a P-384 key generates");
    JwkSigner::new(jwk).expect("a P-384 private JWK constructs")
}

/// A P-384 key SIGNS ES384: `alg()` names it, the compact JWS verifies
/// under the key's own public JWK (jose-rs applies the alg/curve
/// binding), and the raw Sig_structure arm yields the 96-byte `r || s`
/// ECDSA-SHA384 shape that verifies under the curve.
#[test]
fn a_p384_key_signs_es384_in_both_signature_shapes() {
    let signer = p384_signer();
    assert_eq!(signer.alg(), "ES384");

    // Compact JWS (RFC 7515): the header carries the key's own alg and
    // the signature verifies under the public JWK.
    let header = jose_rs::JoseHeader::new(signer.alg());
    let payload = br#"{"iss":"https://issuer.example.org"}"#;
    let jws = signer.sign(&header, payload).expect("the JWS signs");
    let verified = jose_rs::jws::compact::verify_with_jwk(&signer.public_jwk().unwrap(), &jws)
        .expect("the ES384 JWS verifies under the P-384 public JWK");
    assert_eq!(verified, payload.to_vec());

    // Raw Sig_structure (RFC 9052, the mdoc issuerAuth / status CWT
    // shape): 96 bytes (2x48), verifying under the curve.
    let tbs = b"Sig_structure bytes the HSM also signs";
    let raw = signer.sign_raw(tbs).expect("the raw arm signs");
    assert_eq!(raw.len(), 96, "raw r||s, 2x48 bytes for P-384");
    let uncompressed = {
        let jwk = signer.public_jwk().unwrap();
        use base64::Engine as _;
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwk.x.as_deref().unwrap())
            .unwrap();
        let y = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwk.y.as_deref().unwrap())
            .unwrap();
        [vec![0x04], x, y].concat()
    };
    let public = p384::ecdsa::VerifyingKey::from_sec1_bytes(&uncompressed).unwrap();
    let signature = p384::ecdsa::Signature::from_slice(&raw).expect("the raw form parses");
    use p384::ecdsa::signature::Verifier as _;
    public
        .verify(tbs, &signature)
        .expect("the raw signature verifies under the P-384 key");
}

/// A JWK that CLAIMS an algorithm its curve does not sign refuses at
/// construction — the curve is the truth a signature cannot disagree
/// with (issue #78's own rule).
#[test]
fn a_claimed_alg_that_disagrees_with_the_curve_refuses() {
    let mut jwk = jose_rs::jwk::generate_ec("P-384").unwrap();
    jwk.alg = Some("ES256".to_owned());
    let err = match JwkSigner::new(jwk) {
        Ok(_) => panic!("a P-384 key claiming ES256 must refuse"),
        Err(e) => e,
    };
    assert_eq!(err.code, code::CONFIGURATION);
    assert!(
        err.to_string().contains("ES256") && err.to_string().contains("P-384"),
        "names the claim and the curve: {err}"
    );
}

/// The SD-JWT issuance arm under ES384: a P-384 issuer signs the JWT,
/// and the verifier-side JWS check (jose-rs, the same binding a wallet
/// runs) verifies it under the public JWK.
#[test]
fn sdjwt_issues_es384_under_a_p384_issuer() {
    let signer = p384_signer();
    let spec = siros_issuer_core::sdjwt_issue::IssueSpec::new(serde_json::json!({
        "given_name": "Anna",
        "family_name": "Andersson",
    }));
    let issued = siros_issuer_core::sdjwt_issue::issue(&signer, &spec).expect("the SD-JWT issues");
    // The header names ES384 (the key's own alg), and the signature
    // verifies under the public JWK.
    let header = serde_json::from_slice::<serde_json::Value>(
        &siros_issuer_core::sdjwt_issue::b64u_decode(issued.jwt.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["alg"], "ES384");
    jose_rs::jws::compact::verify_with_jwk(&signer.public_jwk().unwrap(), &issued.jwt)
        .expect("the ES384 SD-JWT verifies under the issuer's public JWK");
}
