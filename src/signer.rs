//! The signing effect interface (design §11.1).
//!
//! All issuer signatures — SD-JWT and mdoc credentials, the status-service
//! client assertion, the signed metadata — cross this trait. No code path
//! may require private key material in memory: an HSM-resident key must be
//! usable for every issuer signature without export. Public keys are public
//! material and are served from `public_jwk()` (JWKS, evidence,
//! thumbprints).
//!
//! Providers, not flags: `JwkSigner` is the in-memory provider (dev, tests,
//! key-file deployments); the production provider is PKCS#11 via
//! kryptering's `cryptoki` feature (the verifier-core ReaderAuth stack),
//! which implements this same trait in the service crate.
//!
//! Issue #78: the algorithm comes from each key. A P-256 key signs ES256,
//! a P-384 key signs ES384 — [`Signer::alg`] is the one truth every
//! signature this issuer produces uses, and every caller builds its JOSE
//! header from it, so what is signed with and what is advertised cannot
//! drift apart. [`JWS_ALGS`] is the accept side: the algorithms this build
//! verifies wallet and client artifacts with (proofs, assertions, DPoP,
//! attestations).

use crate::error::{code, Error, Result};
use jose_rs::jwk::Jwk;
use jose_rs::JoseHeader;

/// The JWS algorithms (RFC 7518 §3.4 ES256, §3.4a ES384) this issuer build
/// accepts from wallets and clients: the verification allowlist behind the
/// issuer and AS metadata's proof/DPoP/attestation advertisement. The
/// credential signer's own algorithm is NOT this list — it is the
/// signer's key ([`Signer::alg`]) — while what the endpoints accept is
/// deployment configuration validated against this list.
pub const JWS_ALGS: &[&str] = &["ES256", "ES384"];

/// The JOSE name of the algorithm a key on `crv` signs with: P-256 →
/// ES256, P-384 → ES384 (RFC 7518; RFC 9053 §2's curve pairings). The one
/// mapping from a key's curve to its algorithm — refusal, never a guess,
/// for anything else.
pub fn alg_for_curve(crv: &str) -> Result<&'static str> {
    match crv {
        "P-256" => Ok("ES256"),
        "P-384" => Ok("ES384"),
        other => Err(Error::configuration(format!(
            "signing key curve {other:?} is none of P-256, P-384 (this build signs ES256/ES384)"
        ))),
    }
}

/// The COSE algorithm identifier (RFC 9053 §2) a JOSE name signs with:
/// ES256 → -7, ES384 → -35. The wire keeps the deprecated identifiers
/// (go-zk-circuits' algorithms.md consumer rules: a circuit's challenge
/// holds the exact `-7`/`-35` header bytes, never the fully-specified
/// `ESP*` values). The only two this build speaks.
pub fn cose_alg(jose_alg: &str) -> Result<i64> {
    match jose_alg {
        "ES256" => Ok(-7),
        "ES384" => Ok(-35),
        other => Err(Error::configuration(format!(
            "algorithm {other:?} is none of ES256, ES384 (this build signs ES256/ES384)"
        ))),
    }
}

/// One signing surface: compact JWTs under the key's own algorithm with a
/// caller-supplied header, plus raw COSE Sig_structure signing (mdoc
/// issuerAuth, status CWTs) — the hash and curve follow the same key.
pub trait Signer: Send + Sync {
    /// The key's own JOSE algorithm ("ES256" for a P-256 key, "ES384" for
    /// a P-384 key): what every signature from this signer uses, and what
    /// `credential_signing_alg_values_supported` advertises for it.
    fn alg(&self) -> &'static str;

    /// Sign `payload` under `header` and return the compact JWT. The
    /// header's `alg` is the caller's choice, but every caller in this
    /// crate builds it from [`Self::alg`] — the provider owns
    /// serialization and refuses a key/algorithm mismatch.
    fn sign(&self, header: &JoseHeader, payload: &[u8]) -> Result<String>;

    /// ECDSA over raw bytes (RFC 9052 Sig_structure): the key's own hash
    /// then curve (SHA-256/P-256 or SHA-384/P-384), returning the raw
    /// `r || s` signature. COSE_Sign1 (mdoc issuerAuth, status CWTs)
    /// needs this; the JWS compact form cannot express it. HSM providers
    /// implement it with the same key the JWS path uses.
    fn sign_raw(&self, tbs: &[u8]) -> Result<Vec<u8>>;

    /// The signing key's public JWK, `kid` set. Safe to publish (JWKS).
    fn public_jwk(&self) -> Result<Jwk>;
}

/// The in-memory provider: wraps a private JWK. Dev, tests, and key-file
/// deployments. Production HSM deployments use the PKCS#11 provider in the
/// service crate instead.
#[derive(Clone)]
pub struct JwkSigner {
    private: Jwk,
    public: Jwk,
    alg: &'static str,
}

impl JwkSigner {
    pub fn new(mut private: Jwk) -> Result<Self> {
        if private.d.is_none() {
            return Err(Error::configuration("JwkSigner needs a private JWK"));
        }
        // The key's curve names its algorithm (issue #78) — and a JWK that
        // claims another `alg` is refused, never silently obeyed: the
        // curve is the truth a signature cannot disagree with.
        let crv = private.crv.clone().unwrap_or_default();
        let alg = alg_for_curve(&crv)?;
        if let Some(claimed) = private.alg.as_deref() {
            if claimed != alg {
                return Err(Error::configuration(format!(
                    "signing JWK claims alg {claimed:?} but its curve {crv:?} signs {alg}"
                )));
            }
        } else {
            // A bare key (no `alg` member): the curve's own algorithm is
            // stamped on both views — jose-rs signs and publishes under
            // it, and the JWKS carries the truth.
            private.alg = Some(alg.to_owned());
        }
        let mut public = private.to_public_jwk();
        public.kid = private.kid.clone();
        Ok(Self {
            private,
            public,
            alg,
        })
    }
}

impl Signer for JwkSigner {
    fn alg(&self) -> &'static str {
        self.alg
    }

    fn sign(&self, header: &JoseHeader, payload: &[u8]) -> Result<String> {
        // Key-reference members (x5c) are allowed whenever present; jose-rs
        // gates them behind this option and the HSM provider has the same
        // freedom — the header is the issuer's own choice.
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&self.private, payload, header, &opts)
            .map_err(|e| Error::new(code::TRANSPORT, format!("signing: {e}")))
    }

    /// RFC 9052 Sig_structure signing: the key's own hash then curve over
    /// the raw bytes (mdoc issuerAuth, status CWTs). Same private key, no
    /// JWS envelope. The private scalar comes from the JWK `d`
    /// (base64url; 32 bytes for P-256, 48 for P-384).
    fn sign_raw(&self, tbs: &[u8]) -> Result<Vec<u8>> {
        let d = self.private.d.clone().ok_or_else(|| {
            Error::new(code::CONFIGURATION, "signing JWK has no private scalar d")
        })?;
        let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &d)
            .map_err(|_| Error::new(code::CONFIGURATION, "signing JWK d not base64url"))?;
        if self.alg == "ES384" {
            use p384::ecdsa::signature::Signer;
            let key = p384::ecdsa::SigningKey::from_bytes(bytes.as_slice().into())
                .map_err(|e| Error::new(code::CONFIGURATION, format!("signing key: {e}")))?;
            let signature: p384::ecdsa::Signature = key.sign(tbs);
            Ok(signature.to_bytes().to_vec())
        } else {
            use p256::ecdsa::signature::Signer;
            let key = p256::ecdsa::SigningKey::from_bytes(bytes.as_slice().into())
                .map_err(|e| Error::new(code::CONFIGURATION, format!("signing key: {e}")))?;
            let signature: p256::ecdsa::Signature = key.sign(tbs);
            Ok(signature.to_bytes().to_vec())
        }
    }

    fn public_jwk(&self) -> Result<Jwk> {
        Ok(self.public.clone())
    }
}
