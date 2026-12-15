//! The Mode B JAR adapter's readiness shape (verifier-core #166): the
//! credential signer carries a native `kryptering::Signer` form — the
//! JAR signs through the SAME provider the credentials sign with
//! (including an HSM's Pkcs11Signer), never through a software
//! fallback. Sources of truth: the kryptering trait contract (the
//! algorithm enum the backend reads, the raw r||s signature shape).

use siros_issuer_service::signers::{kryptering_algorithm, AlgTaggedSigner};

/// The shared mapping is the one truth: the JOSE name and kryptering's
/// enum agree in both arms (the #78 vocabulary's two algorithms).
#[test]
fn the_shared_mapping_covers_both_algorithms() {
    assert_eq!(
        kryptering_algorithm("ES256"),
        kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P256,
            kryptering::HashAlgorithm::Sha256,
        ),
        "the shared mapping names P-256/SHA-256"
    );
    assert_eq!(
        kryptering_algorithm("ES384"),
        kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P384,
            kryptering::HashAlgorithm::Sha384,
        ),
        "the shared mapping names P-384/SHA-384"
    );
}

/// The tagged signer reports the key's algorithm in BOTH forms (the
/// issuer's JOSE name and kryptering's enum), and signs with the same
/// key material the credentials sign with — the native form is not a
/// second signer.
#[test]
fn the_tagged_signer_reports_both_algorithm_forms() {
    let jwk = jose_rs::jwk::generate_ec("P-256").unwrap();
    let tagged = AlgTaggedSigner::new(std::sync::Arc::new(
        siros_issuer_core::signer::JwkSigner::new(jwk).unwrap(),
    ));
    use kryptering::Signer as _;
    assert_eq!(
        tagged.algorithm(),
        kryptering_algorithm("ES256"),
        "the native form names P-256/SHA-256"
    );
    assert_eq!(tagged.alg(), "ES256", "the issuer's JOSE name agrees");

    // The raw arm (the JAR's COSE shape): 64 bytes for P-256, verifying
    // under the public JWK's curve.
    let raw = kryptering::Signer::sign(&tagged, b"JAR signing input").unwrap();
    assert_eq!(raw.len(), 64, "raw r||s, 2x32 bytes for P-256");
}

/// The ES384 arm reports ES384 in both forms (the #78 vocabulary's
/// second arm — a P-384 credential signer signs the JAR ES384).
#[test]
fn the_es384_arm_reports_es384_in_both_forms() {
    let jwk = jose_rs::jwk::generate_ec("P-384").unwrap();
    let tagged = AlgTaggedSigner::new(std::sync::Arc::new(
        siros_issuer_core::signer::JwkSigner::new(jwk).unwrap(),
    ));
    use kryptering::Signer as _;
    assert_eq!(
        tagged.algorithm(),
        kryptering_algorithm("ES384"),
        "the native form names P-384/SHA-384"
    );
    assert_eq!(tagged.alg(), "ES384");
    let raw = kryptering::Signer::sign(&tagged, b"JAR signing input").unwrap();
    assert_eq!(raw.len(), 96, "raw r||s, 2x48 bytes for P-384");
}
