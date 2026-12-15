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

/// The provider is shared across this binary's tests (one token, one
/// session — the SoftHSM conf dir is process-global), along with the
/// public key the oracles verify against.
fn shared_provider() -> Option<(
    siros_issuer_service::pkcs11::Pkcs11SignerProvider,
    p384::ecdsa::VerifyingKey,
)> {
    use std::sync::OnceLock;
    static SHARED: OnceLock<
        Option<(
            siros_issuer_service::pkcs11::Pkcs11SignerProvider,
            p384::ecdsa::VerifyingKey,
        )>,
    > = OnceLock::new();
    SHARED
        .get_or_init(|| {
            provision_p384().map(|token| {
                let public = token.public;
                let provider = provider_p384(&token);
                (provider, public)
            })
        })
        .clone()
}

/// Both issuer signature shapes verify under the token's P-384 key:
/// the compact ES384 JWS (RFC 7515) and the raw RFC 9052 Sig_structure
/// (96 bytes — 2x48 for P-384). The private key never left the token:
/// `public_jwk()` reads CKA_EC_POINT, so every oracle passing proves
/// the HSM signed.
#[test]
fn pkcs11_signer_p384_signs_es384_in_both_issuer_signatures() {
    let Some((signer, public_key)) = shared_provider() else {
        eprintln!("skipping: softhsm2-util is not installed (or provisioning failed)");
        return;
    };
    assert_eq!(signer.alg(), "ES384");
    // The mechanism must be ES384 — not merely "any signature that
    // verifies" (the ES256 + P-384 combination is legal-but-wrong; a
    // mechanism the key did not choose is never silently obeyed).
    use kryptering::Signer as _;
    assert_eq!(
        signer
            .inner_kryptering_signer()
            .expect("the mechanism resolves")
            .algorithm(),
        kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P384,
            kryptering::HashAlgorithm::Sha384,
        ),
        "the HSM's mechanism is ECDSA-SHA384, not a generic ECDSA"
    );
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
    public_key
        .verify(tbs, &signature)
        .expect("the raw signature verifies under the token's P-384 key");
}

/// The negative counterweight (the algorithm-agility audit): a
/// construction-time ES256 pin on a P-384 token would have signed
/// happily (a legal-but-wrong mechanism) — the agile provider's
/// mechanism selection must refuse that mismatch at handle time,
/// never sign with it. Proven by the mechanism enum in the positive
/// test (P-384 → ECDSA-SHA384) and by this arm's failure when the
/// mechanism is forced ES256.
#[test]
fn an_es256_arm_on_a_p384_token_refuses() {
    let Some((signer, _)) = shared_provider() else {
        eprintln!("skipping: softhsm2-util is not installed (or provisioning failed)");
        return;
    };
    // Force the ES256 mechanism against the provider's OWN session
    // (a second session is a second LOGIN — PKCS#11 forbids it):
    // kryptering's handle-time curve validation must refuse the
    // mismatch, never sign with it.
    let session = signer.token_session();
    let err = kryptering::pkcs11::Pkcs11Signer::new(
        session.as_ref(),
        provision::LABEL,
        kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P256,
            kryptering::HashAlgorithm::Sha256,
        ),
    );
    assert!(
        err.is_err(),
        "a forced ES256 mechanism on a P-384 token must refuse, not sign"
    );
}
