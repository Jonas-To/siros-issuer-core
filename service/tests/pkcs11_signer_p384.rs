//! The P-384 PKCS#11 arm (issue #78): a real SoftHSM token holding a
//! P-384 key — the provider must read the 97-byte CKA_EC_POINT (SoftHSM
//! publishes it DER-wrapped), derive P-384/ES384 from it, and sign
//! with the ECDSA-SHA384 mechanism (kryptering validates CKA_EC_PARAMS
//! against it at handle time).
//!
//! Its own test binary: SoftHSM's conf dir is process-global (the
//! module's C_Initialize reads it once), so one token per process —
//! the same invariant the P-256 contract test runs under.

#[path = "pkcs11_provision.rs"]
mod provision;

use provision::{provider_p384, provision_p384};
use serde_json::json;
use siros_issuer_core::signer::Signer;

/// Both issuer signature shapes verify under the token's P-384 key:
/// the compact ES384 JWS (RFC 7515) and the raw RFC 9052 Sig_structure
/// (96 bytes — 2x48 for P-384). The private key never left the token:
/// `public_jwk()` reads CKA_EC_POINT, so every oracle passing proves
/// the HSM signed.
#[test]
fn pkcs11_signer_p384_signs_es384_in_both_issuer_signatures() {
    let Some(token) = provision_p384() else {
        eprintln!("skipping: softhsm2-util is not installed (or provisioning failed)");
        return;
    };
    let signer = provider_p384(&token);
    assert_eq!(signer.alg(), "ES384");
    let public = signer.public_jwk().expect("public jwk");
    assert_eq!(
        public.crv.as_deref(),
        Some("P-384"),
        "the curve from the point"
    );
    assert_eq!(
        public.alg.as_deref(),
        Some("ES384"),
        "the alg from the curve"
    );

    // Compact ES384 JWS: jose-rs verifies under the public JWK.
    let header = jose_rs::JoseHeader::new("ES384");
    let payload = serde_json::to_vec(&json!({"proof": "the hsm signs es384"})).unwrap();
    let jws = signer.sign(&header, &payload).expect("jws signs");
    let verified = jose_rs::jws::compact::verify_with_jwk(&public, &jws)
        .expect("the HSM-signed ES384 JWS verifies under the token's public key");
    assert_eq!(verified, payload);

    // Raw Sig_structure: 96 bytes (2x48), verified under the curve.
    let tbs = b"SIG_STRUCTURE_BYTES_P384";
    let raw = signer.sign_raw(tbs).expect("raw Sig_structure signs");
    assert_eq!(raw.len(), 96, "raw r||s, 2x48 bytes for P-384");
    let signature = p384::ecdsa::Signature::from_slice(&raw).expect("raw signature parses");
    use p384::ecdsa::signature::Verifier as _;
    token
        .public
        .verify(tbs, &signature)
        .expect("the raw signature verifies under the token's P-384 key");
}
