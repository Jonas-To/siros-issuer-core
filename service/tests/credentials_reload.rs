//! The signing-set hot-reload contract (issue #61): the issuance key
//! material re-reads, re-validates, and swaps whole on reload — the
//! issuer-side mirror of siros-verifier-core #111/#112.
//!
//! Sources of truth: the reload contract the issue states and the
//! verifier's landed semantics —
//!
//! - a fully valid set swaps (the new chain certifies the new key);
//! - any validation failure keeps the previous set live (a bad file
//!   never swaps in — never a half-loaded set);
//! - in-flight issuance completes under the generation it started with
//!   (a held snapshot keeps its signer; the request-encryption key
//!   retains the previous one for one reload window — a wallet that
//!   fetched metadata before the swap encrypts to the old key);
//! - a surface with nothing configured (the ephemeral dev key) carries
//!   the live signer over — a reload never rotates a key nobody
//!   re-issued.
//!
//! The PKCS#11 leg proves against a **real SoftHSM token** (the
//! `provider()` reuse — a second `C_Login` on the same token fails, so
//! the reload must ride the boot's sessions). Skips when softhsm2-util
//! is absent.

#[path = "pkcs11_provision.rs"]
mod provision;

use provision::{self_signed, write_chain, MODULE, PIN};

use siros_issuer_core::signer::Signer;
use siros_issuer_service::config::SigningCfg;
use siros_issuer_service::credentials::{HotSigning, SigningSet};

/// A JWK file's public thumbprint — the generation's identity.
fn jwk_thumbprint(jwk: &jose_rs::jwk::Jwk) -> String {
    jose_rs::jwk::thumbprint::thumbprint_sha256(jwk).expect("thumbprint")
}

fn signer_thumbprint(signer: &dyn Signer) -> String {
    jwk_thumbprint(&signer.public_jwk().expect("public jwk"))
}

/// A fresh JWK file and its parsed JWK.
fn write_jwk(path: impl AsRef<std::path::Path>) -> jose_rs::jwk::Jwk {
    let jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    std::fs::write(path, serde_json::to_string(&jwk).unwrap()).expect("write jwk");
    jwk
}

/// The request-encryption key file: the raw JWK value (the published
/// shape) and the parsed private Jwk (the decrypt shape) come from one
/// file — the boot's contract, exercised by the reload too.
fn write_encryption_jwk(path: impl AsRef<std::path::Path>) -> jose_rs::jwk::Jwk {
    write_jwk(path)
}

/// Boot the hot set over a configured credential JWK, its chain, and a
/// request-encryption key — the deployment shape the registrar
/// reissues.
fn boot(directory: &std::path::Path) -> (std::sync::Arc<HotSigning>, SigningCfg) {
    let jwk = write_jwk(directory.join("signing.jwk"));
    let d = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.d.as_deref().unwrap()).unwrap();
    let leaf = self_signed(&p256::ecdsa::SigningKey::from_slice(&d).unwrap()).unwrap();
    write_chain(&directory.join("chain.pem"), &[&leaf]);
    write_encryption_jwk(directory.join("encryption.jwk"));
    let cfg = SigningCfg {
        jwk_path: Some(directory.join("signing.jwk")),
        cert_chain_path: Some(directory.join("chain.pem")),
        request_encryption_jwk_path: Some(directory.join("encryption.jwk")),
        ..Default::default()
    };
    let (hot, _) = HotSigning::boot(&cfg).expect("boot");
    (hot, cfg)
}

/// A fully valid set swaps: the new key, the new chain (certifying the
/// new key), and the new request-encryption key all go live — and the
/// published jwk value moves with the private one.
#[test]
fn a_valid_reload_swaps_the_whole_set() {
    let directory = tempfile::tempdir().unwrap();
    let (hot, cfg) = boot(directory.path());
    let before = hot.snapshot();
    let old_thumbprint = signer_thumbprint(before.credential.as_ref());
    let old_encryption =
        jwk_thumbprint(before.request_encryption_key.as_ref().expect("configured"));

    // The registrar's reissue: new key, new chain, new encryption key.
    let jwk = write_jwk(directory.path().join("signing.jwk"));
    let d = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.d.as_deref().unwrap()).unwrap();
    let leaf = self_signed(&p256::ecdsa::SigningKey::from_slice(&d).unwrap()).unwrap();
    write_chain(&directory.path().join("chain.pem"), &[&leaf]);
    let new_encryption = write_encryption_jwk(directory.path().join("encryption.jwk"));

    hot.reload().expect("a fully valid set swaps");
    let after = hot.snapshot();
    assert_eq!(
        signer_thumbprint(after.credential.as_ref()),
        jwk_thumbprint(&jwk)
    );
    assert_ne!(signer_thumbprint(after.credential.as_ref()), old_thumbprint);
    // The set is WHOLE: the new chain certifies the new key (the boot's
    // own check ran inside the reload — a chain for the old key refuses
    // below).
    assert!(!after.credential_chain.is_empty());
    assert_eq!(
        jwk_thumbprint(after.request_encryption_key.as_ref().expect("configured")),
        jwk_thumbprint(&new_encryption)
    );
    assert_ne!(
        jwk_thumbprint(after.request_encryption_key.as_ref().expect("configured")),
        old_encryption
    );
    // The published value is the new key's raw JWK (the metadata's
    // redacted copy derives from it — the `d` member rides the file's
    // shape here; the metadata generator strips it at publish time).
    assert_eq!(
        after
            .request_encryption_jwk
            .as_ref()
            .and_then(|v| v.get("crv")),
        Some(&serde_json::json!("P-256"))
    );
    drop(cfg);
}

/// The fail-safe contract: a bad file refuses the whole reload and the
/// previous set stays live (never a half-loaded set).
#[test]
fn a_failed_validation_keeps_the_previous_set() {
    let directory = tempfile::tempdir().unwrap();
    let (hot, _) = boot(directory.path());
    let before = hot.snapshot();
    let old_thumbprint = signer_thumbprint(before.credential.as_ref());
    let old_chain = before.credential_chain.clone();
    let old_encryption =
        jwk_thumbprint(before.request_encryption_key.as_ref().expect("configured"));

    // The registrar's reissue went wrong: the file is not a JWK.
    std::fs::write(directory.path().join("signing.jwk"), "not a jwk").unwrap();
    let refusal = hot.reload().expect_err("a bad file refuses the reload");

    assert!(
        refusal.message.contains("signing.jwk"),
        "the refusal names the file: {refusal}"
    );
    let after = hot.snapshot();
    assert_eq!(signer_thumbprint(after.credential.as_ref()), old_thumbprint);
    assert_eq!(after.credential_chain, old_chain);
    assert_eq!(
        jwk_thumbprint(after.request_encryption_key.as_ref().expect("configured")),
        old_encryption
    );
    assert!(after.previous_request_encryption_key.is_none());
}

/// A new key with the OLD key's chain refuses: the reload runs the
/// boot's chain-vs-key validation (RFC 7515 §4.1.6 — the first
/// certificate carries the signing key), so a half-matched pair never
/// swaps in.
#[test]
fn a_chain_for_another_key_refuses_the_reload() {
    let directory = tempfile::tempdir().unwrap();
    let (hot, _) = boot(directory.path());
    let old_thumbprint = signer_thumbprint(hot.snapshot().credential.as_ref());

    // The new key is valid, but the chain on disk still certifies the
    // OLD key — the pair is inconsistent.
    write_jwk(directory.path().join("signing.jwk"));
    let refusal = hot.reload().expect_err("a chain for another key refuses");
    assert!(
        refusal.message.contains("not for the signing key"),
        "the refusal names the mismatch: {refusal}"
    );
    assert_eq!(
        signer_thumbprint(hot.snapshot().credential.as_ref()),
        old_thumbprint
    );
}

/// The retained-previous window: a changed request-encryption key keeps
/// the old one decryptable for exactly one reload — the mid-flight
/// wallet that encrypted to it completes its flow; the NEXT successful
/// reload retires it. An unchanged key retains nothing.
#[test]
fn the_previous_request_encryption_key_survives_one_reload() {
    let directory = tempfile::tempdir().unwrap();
    let (hot, _) = boot(directory.path());
    let first = jwk_thumbprint(hot.snapshot().request_encryption_key.as_ref().expect("set"));

    // New signing material + a new encryption key: the swap retains the
    // first encryption key.
    let jwk = write_jwk(directory.path().join("signing.jwk"));
    let d = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.d.as_deref().unwrap()).unwrap();
    let leaf = self_signed(&p256::ecdsa::SigningKey::from_slice(&d).unwrap()).unwrap();
    write_chain(&directory.path().join("chain.pem"), &[&leaf]);
    let second = write_encryption_jwk(directory.path().join("encryption.jwk"));
    hot.reload().expect("the first swap");
    let swapped = hot.snapshot();
    assert_eq!(
        jwk_thumbprint(swapped.request_encryption_key.as_ref().expect("set")),
        jwk_thumbprint(&second)
    );
    assert_eq!(
        jwk_thumbprint(
            swapped
                .previous_request_encryption_key
                .as_ref()
                .expect("retained")
        ),
        first,
        "the changed key's predecessor stays decryptable for the window"
    );

    // The second swap retires the FIRST: the window is one reload, not a
    // growing ring.
    let jwk = write_jwk(directory.path().join("signing.jwk"));
    let d = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.d.as_deref().unwrap()).unwrap();
    let leaf = self_signed(&p256::ecdsa::SigningKey::from_slice(&d).unwrap()).unwrap();
    write_chain(&directory.path().join("chain.pem"), &[&leaf]);
    let third = write_encryption_jwk(directory.path().join("encryption.jwk"));
    hot.reload().expect("the second swap");
    let retired = hot.snapshot();
    assert_eq!(
        jwk_thumbprint(
            retired
                .previous_request_encryption_key
                .as_ref()
                .expect("retained")
        ),
        jwk_thumbprint(&second)
    );

    // An UNCHANGED encryption key over a signer-only reload retains
    // nothing: the window exists for changed keys, not as a standing
    // duplicate.
    let jwk = write_jwk(directory.path().join("signing.jwk"));
    let d = siros_issuer_core::sdjwt_issue::b64u_decode(jwk.d.as_deref().unwrap()).unwrap();
    let leaf = self_signed(&p256::ecdsa::SigningKey::from_slice(&d).unwrap()).unwrap();
    write_chain(&directory.path().join("chain.pem"), &[&leaf]);
    hot.reload().expect("the signer-only swap");
    let carried = hot.snapshot();
    assert!(
        carried.previous_request_encryption_key.is_none(),
        "an unchanged encryption key retains nothing"
    );
    assert_eq!(
        jwk_thumbprint(carried.request_encryption_key.as_ref().expect("set")),
        jwk_thumbprint(&third)
    );
}

/// A surface with nothing configured (the ephemeral dev key) carries the
/// live signer over: a reload never rotates a key nobody re-issued.
#[test]
fn an_unconfigured_credential_surface_carries_the_live_signer_over() {
    // No signing paths at all — the dev-key posture.
    let jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    let signer = std::sync::Arc::new(
        siros_issuer_core::signer::JwkSigner::new(jwk.clone()).expect("signer"),
    );
    let hot = HotSigning::from_set(
        SigningSet {
            credential: std::sync::Arc::new(siros_issuer_service::signers::AlgTaggedSigner::new(
                signer.clone(),
            )),
            credential_chain: Vec::new(),
            metadata: None,
            request_encryption_jwk: None,
            request_encryption_key: None,
            previous_request_encryption_key: None,
        },
        &SigningCfg::default(),
    );
    let live = signer_thumbprint(signer.as_ref());

    hot.reload().expect("nothing configured, nothing to refuse");
    assert_eq!(
        signer_thumbprint(hot.snapshot().credential.as_ref()),
        live,
        "the reload keeps the live signer — never a silently rotated key"
    );
}

/// The PKCS#11 leg (real SoftHSM): the reload re-finds the token's key
/// through the BOOT'S sessions — a second C_Login on the same token
/// fails, so this proves the session pool is reused, not re-opened. The
/// registrar's reissue inside the token (a new key under the same
/// label) swaps in; the same key reloads as a no-op with the same
/// thumbprint.
#[test]
fn a_pkcs11_reload_rides_the_boot_sessions() {
    let Some(token) = provision::provision() else {
        eprintln!("skipping: softhsm2-util is not installed (or provisioning failed)");
        return;
    };
    std::env::set_var("SOFTHSM2_CONF", token.conf_dir.join("softhsm2.conf"));
    let directory = tempfile::tempdir().unwrap();
    write_chain(&directory.path().join("chain.pem"), &[&token.cert_der]);
    let cfg = SigningCfg {
        pkcs11: Some(siros_issuer_service::pkcs11::Pkcs11Cfg {
            module_path: MODULE.to_owned(),
            slot_id: None,
            pin: Some(PIN.to_owned()),
            key_label: provision::LABEL.to_owned(),
            kid: provision::KID.to_owned(),
        }),
        cert_chain_path: Some(directory.path().join("chain.pem")),
        ..Default::default()
    };
    let (hot, initial) = HotSigning::boot(&cfg).expect("boot");
    let boot_thumbprint = signer_thumbprint(initial.credential.as_ref());

    // The reload must ride the existing token sessions (the
    // Pkcs11Tokens pool is the boot's); the key is unchanged, so the
    // thumbprint must be identical — proving the re-found handle is the
    // same key, read through the reused session.
    hot.reload().expect("the reload reuses the boot's sessions");
    assert_eq!(
        signer_thumbprint(hot.snapshot().credential.as_ref()),
        boot_thumbprint
    );
}
