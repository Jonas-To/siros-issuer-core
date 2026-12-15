//! Signer provider selection (design §11.1): one rule for every signing
//! surface. A `pkcs11` section selects the HSM provider, a JWK path the
//! in-memory one; `Config::validate` refuses both at once. A certificate
//! chain is accepted only for the key it certifies.

use std::path::Path;
use std::sync::Arc;

use siros_issuer_core::signer::{JwkSigner, Signer};
use siros_issuer_core::{Error, Result};

use crate::api::MetadataSigner;

/// A `Signer` that carries the key's own algorithm as a
/// `kryptering::SignatureAlgorithm` — the Mode B adapter's native form
/// (the #166 readiness match: the JAR backend takes a kryptering
/// signer natively, so an HSM-backed credential signer signs the JAR
/// through the SAME token it signs credentials with, never through a
/// software fallback).
#[derive(Clone)]
pub struct AlgTaggedSigner {
    inner: Arc<dyn Signer>,
}

impl std::ops::Deref for AlgTaggedSigner {
    type Target = dyn Signer;

    fn deref(&self) -> &Self::Target {
        self.inner.as_ref()
    }
}

impl AlgTaggedSigner {
    pub fn new(inner: Arc<dyn Signer>) -> Self {
        Self { inner }
    }

    /// The key's own JOSE algorithm — the inherent form (the trait is
    /// also implemented below; callers through the Arc prefer this).
    pub fn alg(&self) -> &'static str {
        self.inner.alg()
    }
}

/// The JOSE name → kryptering's algorithm enum (the one mapping, shared
/// by the tagged signer and the JAR adapter): ES256 → P-256/SHA-256,
/// ES384 → P-384/SHA-384 (the #78 vocabulary; no other arm exists in
/// this build).
pub fn kryptering_algorithm(jose_alg: &str) -> kryptering::SignatureAlgorithm {
    match jose_alg {
        "ES384" => kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P384,
            kryptering::HashAlgorithm::Sha384,
        ),
        _ => kryptering::SignatureAlgorithm::Ecdsa(
            kryptering::EcCurve::P256,
            kryptering::HashAlgorithm::Sha256,
        ),
    }
}

impl kryptering::Signer for AlgTaggedSigner {
    fn algorithm(&self) -> kryptering::SignatureAlgorithm {
        kryptering_algorithm(self.inner.alg())
    }

    fn sign(&self, data: &[u8]) -> kryptering::error::Result<Vec<u8>> {
        self.inner
            .sign_raw(data)
            .map_err(|e| kryptering::error::Error::Crypto(format!("signing: {e}")))
    }
}

impl Signer for AlgTaggedSigner {
    fn alg(&self) -> &'static str {
        self.inner.alg()
    }

    fn sign(&self, header: &jose_rs::JoseHeader, payload: &[u8]) -> Result<String> {
        self.inner.sign(header, payload)
    }

    fn sign_raw(&self, tbs: &[u8]) -> Result<Vec<u8>> {
        self.inner.sign_raw(tbs)
    }

    fn public_jwk(&self) -> Result<jose_rs::jwk::Jwk> {
        self.inner.public_jwk()
    }
}
use crate::auth;
use crate::config::SigningCfg;
use crate::pkcs11::{Pkcs11Cfg, Pkcs11Tokens};

/// The issuer's signers, as configured.
pub struct Signers {
    /// Signs credentials and status-service client assertions, and the
    /// issuer metadata when `metadata` is None — alg-tagged at
    /// construction (the #166 readiness match: the Mode B JAR adapter
    /// takes the native kryptering form off this same object).
    pub credential: Arc<AlgTaggedSigner>,
    /// The credential key's chain (DER, leaf first); empty when
    /// `cert_chain_path` is not set.
    pub credential_chain: Vec<Vec<u8>>,
    /// Signs the issuer metadata (Final §12.2.2), and only it.
    pub metadata: Option<MetadataSigner>,
}

/// Build the signers `[signing]` configures. Startup work: a missing key
/// file, module or token key, or a chain for another key, refuses here,
/// never at first issuance.
pub fn from_config(signing: &SigningCfg) -> Result<Signers> {
    let mut tokens = Pkcs11Tokens::default();
    from_config_with_tokens(&mut tokens, signing)
}

/// The same selection over a REUSED token-session pool — the hot-reload
/// path's provider (issue #61): a second `C_Login` on the same token
/// fails, so a reload re-finds the key handles through the sessions the
/// boot opened instead of re-opening the token.
pub fn from_config_with_tokens(tokens: &mut Pkcs11Tokens, signing: &SigningCfg) -> Result<Signers> {
    let credential = match credential_provider(tokens, signing)? {
        Some(signer) => signer,
        None => {
            tracing::warn!(
                "no signing.jwk_path configured: an ephemeral dev key ({}) signs this process's \
                 credentials; restarts rotate the key — development only",
                signing.dev_key_curve
            );
            // Issue #78: the dev key's curve is configurable (a
            // deployment exercising the ES384 path generates a P-384
            // key); the algorithm follows the curve, as with every key.
            let jwk = jose_rs::jwk::generate_ec(&signing.dev_key_curve)
                .map_err(|e| Error::configuration(format!("keygen: {e}")))?;
            Arc::new(jwk_signer(jwk)?)
        }
    };
    // The #166 readiness match: the credential signer is alg-tagged
    // once at construction — the JAR adapter takes the native
    // kryptering form (an HSM's credential signer signs the JAR through
    // the same token), every other consumer keeps the issuer's trait.
    let credential = Arc::new(AlgTaggedSigner::new(credential));
    let credential_chain = match &signing.cert_chain_path {
        Some(path) => chain("signing.cert_chain_path", path, credential.as_ref())?,
        None => Vec::new(),
    };
    let metadata = metadata_provider(tokens, signing)?;
    Ok(Signers {
        credential,
        credential_chain,
        metadata,
    })
}

/// The credential surface's provider, as configured (None when the
/// config names neither a PKCS#11 provider nor a JWK file) — the boot
/// applies the ephemeral fallback itself; the hot-reload (issue #61)
/// carries the live signer over instead: a reload never rotates a key
/// nobody re-issued.
pub fn credential_provider(
    tokens: &mut Pkcs11Tokens,
    signing: &SigningCfg,
) -> Result<Option<Arc<dyn Signer>>> {
    configured(
        tokens,
        ("signing.pkcs11", signing.pkcs11.as_ref()),
        signing.jwk_path.as_deref(),
    )
}

/// The metadata surface (signer + its chain), as configured (None when
/// unconfigured).
pub fn metadata_provider(
    tokens: &mut Pkcs11Tokens,
    signing: &SigningCfg,
) -> Result<Option<MetadataSigner>> {
    match configured(
        tokens,
        ("signing.metadata_pkcs11", signing.metadata_pkcs11.as_ref()),
        signing.metadata_jwk_path.as_deref(),
    )? {
        Some(signer) => {
            let path = signing.metadata_cert_chain_path.as_deref().ok_or_else(|| {
                Error::configuration("the metadata key needs signing.metadata_cert_chain_path")
            })?;
            let chain = chain("signing.metadata_cert_chain_path", path, signer.as_ref())?;
            Ok(Some((signer, chain)))
        }
        None => Ok(None),
    }
}

/// The provider one signing surface configures; None when it configures
/// none.
fn configured(
    tokens: &mut Pkcs11Tokens,
    (section, pkcs11): (&str, Option<&Pkcs11Cfg>),
    jwk_path: Option<&Path>,
) -> Result<Option<Arc<dyn Signer>>> {
    if let Some(pkcs11) = pkcs11 {
        return Ok(Some(Arc::new(tokens.signer(section, pkcs11)?)));
    }
    let Some(path) = jwk_path else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::configuration(format!("reading {}: {e}", path.display())))?;
    let jwk = serde_json::from_str(&text)
        .map_err(|e| Error::configuration(format!("parsing {}: {e}", path.display())))?;
    Ok(Some(Arc::new(jwk_signer(jwk)?)))
}

fn jwk_signer(mut jwk: jose_rs::jwk::Jwk) -> Result<JwkSigner> {
    // Issue #78: the algorithm comes from the key's curve — a JWK with
    // no `alg` gets its curve's own (P-256 → ES256, P-384 → ES384);
    // JwkSigner::new refuses a claimed `alg` that disagrees with the
    // curve, so a mislabeled key never signs under a false name.
    if jwk.alg.is_none() {
        let crv = jwk.crv.clone().unwrap_or_default();
        jwk.alg = Some(siros_issuer_core::signer::alg_for_curve(&crv)?.to_owned());
    }
    if jwk.kid.is_none() {
        jwk.kid = Some(auth::thumbprint(&jwk).map_err(|e| Error::configuration(e.to_string()))?);
    }
    JwkSigner::new(jwk)
}

/// Load a PEM chain (DER, leaf first) for `signer`. The first certificate
/// must certify the signing key (RFC 7515 §4.1.6, RFC 9360 §2): a relying
/// party that trusts the key through the chain rejects every signature
/// otherwise, while the issuer looks healthy.
pub(crate) fn chain(name: &str, path: &Path, signer: &dyn Signer) -> Result<Vec<Vec<u8>>> {
    let refuse =
        |reason: String| Error::configuration(format!("{name} {}: {reason}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| refuse(e.to_string()))?;
    let mut chain = Vec::new();
    for block in text.split("-----END CERTIFICATE-----") {
        let Some((_, b64)) = block.split_once("-----BEGIN CERTIFICATE-----") else {
            continue;
        };
        let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        chain.push(
            siros_issuer_core::sdjwt_issue::b64_decode_std(&cleaned)
                .map_err(|e| refuse(e.to_string()))?,
        );
    }
    let leaf = chain
        .first()
        .ok_or_else(|| refuse("contains no certificates".to_owned()))?;
    let leaf = auth::LeafKey::leaf_verifying_key(leaf)
        .and_then(|key| key.to_jwk())
        .and_then(|jwk| auth::thumbprint(&jwk))
        .map_err(|e| refuse(e.to_string()))?;
    if leaf != auth::thumbprint(&signer.public_jwk()?).map_err(|e| refuse(e.to_string()))? {
        return Err(refuse(
            "the first certificate is not for the signing key (wrong chain, or not leaf first)"
                .to_owned(),
        ));
    }
    Ok(chain)
}
