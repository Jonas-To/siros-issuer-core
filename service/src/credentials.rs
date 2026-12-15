//! The hot-reloadable signing set (issue #61): the issuance key material
//! `[signing]` configures — the credential signer and its chain, the
//! signed-metadata signer and its chain, and the request-encryption key —
//! loaded at boot and reloaded on SIGHUP without a restart, mirroring
//! siros-verifier-core #111/#112.
//!
//! The registrar (a WRPAC-style registry) reissues the issuer's key files
//! whenever a spec changes and revokes the old ones; a running issuer kept
//! signing with the revoked material until restart. The reload contract:
//!
//! - re-read the files and re-run the SAME validation the boot runs —
//!   a parse failure, a wrong key, or a chain that does not certify the
//!   new signer refuses the whole reload;
//! - swap only on a fully valid set: any failure keeps the previous set
//!   live and logs the refusal (never a half-loaded set);
//! - in-flight issuance completes under the generation it started with:
//!   handlers snapshot the `Arc<SigningSet>` once per request, and an
//!   operation holding a snapshot keeps its signer until it finishes (the
//!   credential it signs and the chain it embeds come from one set).

use std::sync::{Arc, Mutex, RwLock};

use siros_issuer_core::{Error, Result};

use crate::api::MetadataSigner;
use crate::config::SigningCfg;
use crate::pkcs11::Pkcs11Tokens;
use crate::signers;

/// The signing set one request sees, whole: the credential signer and its
/// chain, the signed-metadata signer, and the request-encryption pair.
/// A snapshot is one consistent generation — the swap replaces every
/// member at once, never a mix of old and new.
#[derive(Clone)]
pub struct SigningSet {
    /// Signs credentials and status-service client assertions, and the
    /// issuer metadata when `metadata` is None. Alg-tagged at
    /// construction (the #166 readiness match): the Mode B JAR adapter
    /// takes the native kryptering form off this same object, so an
    /// HSM-backed credential signer signs the JAR through the same
    /// token.
    pub credential: Arc<crate::signers::AlgTaggedSigner>,
    /// The credential key's chain (DER, leaf first); empty when
    /// `cert_chain_path` is not set.
    pub credential_chain: Vec<Vec<u8>>,
    /// Signs the issuer metadata (Final §12.2.2), and only it.
    pub metadata: Option<MetadataSigner>,
    /// The published `credential_request_encryption.jwks` member's JWK
    /// (the raw value; the metadata generator redacts `d` before
    /// publishing — RFC 7517 §4).
    pub request_encryption_jwk: Option<serde_json::Value>,
    /// The request-encryption key (private material, in-memory only) for
    /// decrypting wallet requests sent as application/jwt (Final §10).
    pub request_encryption_key: Option<jose_rs::jwk::Jwk>,
    /// The RETAINED previous request-encryption key (one reload window):
    /// a wallet that fetched metadata before the swap encrypts its
    /// request to the old key, so the decrypt path falls back to this
    /// until the next successful reload retires it. The signing key
    /// needs no such window — an in-flight operation holds its snapshot.
    pub previous_request_encryption_key: Option<jose_rs::jwk::Jwk>,
}

/// The hot-reload core: a lock-protected set the request paths read
/// through. `reload` validates the NEW set completely before swapping;
/// any failure logs and keeps the old set (fail-safe: a bad file never
/// swaps in).
pub struct HotSigning {
    inner: RwLock<Arc<SigningSet>>,
    /// The recorded `[signing]` config: the paths and providers the
    /// reload re-reads. A path change is a restart, not a reload.
    cfg: SigningCfg,
    /// The boot's token-session pool, reused across reloads: a second
    /// `C_Login` on the same token fails, so the reloaded PKCS#11
    /// signers re-find their key handles through the existing sessions.
    tokens: Mutex<Pkcs11Tokens>,
}

impl HotSigning {
    /// Assemble the hot set around an already-built signing set — the
    /// boot's last step and the test harness's way in. The recorded cfg
    /// governs reloads: a surface its paths do not configure keeps the
    /// live signer over a reload (a reload never rotates a key nobody
    /// re-issued).
    pub fn from_set(initial: SigningSet, cfg: &SigningCfg) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(Arc::new(initial)),
            cfg: cfg.clone(),
            tokens: Mutex::new(Pkcs11Tokens::default()),
        })
    }

    /// Boot: build the initial set over a fresh token pool — the same
    /// validation a reload runs, plus the boot's ephemeral-dev-key
    /// fallback for an unconfigured credential surface. The pool the
    /// boot built with is the pool the reload rides: a second C_Login
    /// on the same token fails ("token already logged in"), so the
    /// reloaded PKCS#11 signers re-find their key handles through the
    /// boot's sessions.
    pub fn boot(cfg: &SigningCfg) -> Result<(Arc<Self>, Arc<SigningSet>)> {
        let mut tokens = Pkcs11Tokens::default();
        let signers = signers::from_config_with_tokens(&mut tokens, cfg)?;
        let (request_encryption_jwk, request_encryption_key) = read_request_encryption(cfg)?;
        let hot = Arc::new(Self {
            inner: RwLock::new(Arc::new(SigningSet {
                credential: signers.credential,
                credential_chain: signers.credential_chain,
                metadata: signers.metadata,
                request_encryption_jwk,
                request_encryption_key,
                previous_request_encryption_key: None,
            })),
            cfg: cfg.clone(),
            tokens: Mutex::new(tokens),
        });
        let set = hot.snapshot();
        Ok((hot, set))
    }

    /// Read the current set (the request path's one consistent snapshot
    /// — in-flight issuance completes under the set it started with).
    pub fn snapshot(&self) -> Arc<SigningSet> {
        // The poison recovery is the catalog's D9 discipline: the guarded
        // payload is an Arc swap, so whichever side of the swap a
        // panicking writer left, the set is a valid generation.
        self.inner
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Reload (SIGHUP): re-read and re-validate the configured material,
    /// then swap the whole set. `Ok` means a new generation is live;
    /// `Err` means the previous set never changed.
    pub fn reload(&self) -> Result<()> {
        let current = self.snapshot();
        let fresh = {
            let mut tokens = self
                .tokens
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            build_set(&self.cfg, &mut tokens, &current)?
        };
        // The retained-previous window: a changed request-encryption key
        // keeps the old one decryptable for one reload — the mid-flight
        // wallet that encrypted to it completes its flow. An unchanged
        // key retains nothing.
        let old_key_changed = match (
            &current.request_encryption_key,
            &fresh.request_encryption_key,
        ) {
            (Some(old), Some(new)) => jwk_thumbprint(old).ok() != jwk_thumbprint(new).ok(),
            _ => false,
        };
        let mut fresh = fresh;
        if old_key_changed {
            fresh.previous_request_encryption_key = current.request_encryption_key.clone();
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Arc::new(fresh);
        Ok(())
    }
}

/// Build a fresh set from the config — the SAME validation the boot runs,
/// with the reload's carry-over rule: a surface with nothing configured
/// (the boot's ephemeral dev key) keeps the live signer, because a reload
/// never rotates a key nobody re-issued.
fn build_set(
    cfg: &SigningCfg,
    tokens: &mut Pkcs11Tokens,
    current: &SigningSet,
) -> Result<SigningSet> {
    // The #166 readiness tag rides the fresh provider's boundary: a
    // reloaded signer is alg-tagged here; a kept-live signer is already
    // tagged from boot.
    let (credential, credential_chain) = match signers::credential_provider(tokens, cfg)? {
        Some(signer) => {
            let chain = match &cfg.cert_chain_path {
                Some(path) => signers::chain("signing.cert_chain_path", path, signer.as_ref())?,
                None => Vec::new(),
            };
            (
                std::sync::Arc::new(crate::signers::AlgTaggedSigner::new(signer))
                    as std::sync::Arc<crate::signers::AlgTaggedSigner>,
                chain,
            )
        }
        None => {
            tracing::info!(
                "no signing.jwk_path configured: the reload keeps the live credential signer"
            );
            (current.credential.clone(), current.credential_chain.clone())
        }
    };
    let metadata = signers::metadata_provider(tokens, cfg)?;
    let (request_encryption_jwk, request_encryption_key) = read_request_encryption(cfg)?;
    Ok(SigningSet {
        credential,
        credential_chain,
        metadata,
        request_encryption_jwk,
        request_encryption_key,
        previous_request_encryption_key: None,
    })
}

/// Read and validate the request-encryption key (the boot's two-step:
/// the raw JWK value for the published metadata, the parsed private Jwk
/// for the decrypt path — one file, both shapes, both validated now).
fn read_request_encryption(
    cfg: &SigningCfg,
) -> Result<(Option<serde_json::Value>, Option<jose_rs::jwk::Jwk>)> {
    let Some(path) = &cfg.request_encryption_jwk_path else {
        return Ok((None, None));
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::configuration(format!("reading {path:?}: {e}")))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| Error::configuration(format!("parsing {path:?}: {e}")))?;
    let jwk: jose_rs::jwk::Jwk = serde_json::from_value(value.clone())
        .map_err(|e| Error::configuration(format!("request encryption jwk: {e}")))?;
    Ok((Some(value), Some(jwk)))
}

fn jwk_thumbprint(jwk: &jose_rs::jwk::Jwk) -> Result<String> {
    jose_rs::jwk::thumbprint::thumbprint_sha256(jwk)
        .map_err(|e| Error::configuration(format!("jwk thumbprint: {e}")))
}

/// A `Signer` that always rides the set's CURRENT credential signer
/// (issue #61) — for the long-lived out-of-request consumers (the
/// status-service client's RFC 7523 assertions): each operation
/// delegates to the live generation, so a reloaded key signs new
/// assertions immediately, without the consumer holding its own
/// snapshot.
pub struct CredentialSignerProxy(pub Arc<HotSigning>);

impl siros_issuer_core::signer::Signer for CredentialSignerProxy {
    fn alg(&self) -> &'static str {
        self.0.snapshot().credential.alg()
    }

    fn sign(
        &self,
        header: &jose_rs::JoseHeader,
        payload: &[u8],
    ) -> siros_issuer_core::Result<String> {
        self.0.snapshot().credential.sign(header, payload)
    }

    fn sign_raw(&self, tbs: &[u8]) -> siros_issuer_core::Result<Vec<u8>> {
        self.0.snapshot().credential.sign_raw(tbs)
    }

    fn public_jwk(&self) -> siros_issuer_core::Result<jose_rs::jwk::Jwk> {
        self.0.snapshot().credential.public_jwk()
    }
}
