//! Wallet attestation (WIA/KA) — attestation-based client authentication
//! (design §12.1, §16.2): a faithful port of vc's
//! `pkg/trust/wallet_attestation.go` `WalletAttestationEvaluator`.
//!
//! The split, exactly vc's:
//!
//! 1. **Signature verification is local.** The evaluator verifies the WIA's
//!    own signature against its own key material — x5c (ETSI TS 119 472-3),
//!    an embedded `jwk` header, or `kid` + JWKS discovery at the `iss`
//!    (IETF draft-ietf-oauth-attestation-based-client-auth). The PDP never
//!    verifies signatures.
//! 2. **Trust is external.** The go-trust PDP decides whether the
//!    already-verified key belongs to a trusted wallet provider
//!    (`TrustPdp::permit_wallet_provider`, action `wallet_provider` —
//!    vc's `RoleWalletProvider`).
//! 3. **Tier authorization is the policy layer.** After trust, the
//!    `AttestationPolicy` decides attestation_source → scope (vc's SPOCP
//!    `WalletAttestationPolicyEngine`; `WildcardRulesPolicy` is the native
//!    rule shape, `PdpAttestationPolicy` the AuthZEN path).
//!
//! Two WIA trust models (vc's `Mode`): `etsi` (x5c-based — identity from the
//! leaf cert's SAN/CN, `iss` must be consistent with it) and `ietf`
//! (`iss`/JWKS-based). Pinned by config; unpinned accepts either, as the
//! WIA itself determines.
//!
//! PoP (draft §5.2, `EvaluateWithPoP`): `typ: oauth-client-attestation-pop+jwt`,
//! signature against the WIA's `cnf.jwk`, `aud` containing this AS,
//! `exp`/`iat` windows. The legacy form-body mode carries no PoP.

use serde_json::Value;
use siros_issuer_core::error::code;
use siros_issuer_core::sdjwt_issue::{b64_decode_std, b64u_decode};
use siros_issuer_core::trust::WalletProviderTrustQuery;
use siros_issuer_core::{Error, Result};

use crate::client_auth::{AttestationAttributes, AttestationPolicy};
use crate::pdp::TrustPdp;
use std::sync::Arc;

/// The WIA trust models (vc `WIAModeETSI`/`WIAModeIETF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WiaMode {
    /// ETSI TS 119 472-3: x5c-based — identity from the leaf certificate.
    Etsi,
    /// IETF draft: `iss`/JWKS-based.
    Ietf,
    /// Unpinned: accept either, as the WIA itself determines (vc's
    /// pre-Mode default).
    #[default]
    Either,
}

impl WiaMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "etsi" => Ok(Self::Etsi),
            "ietf" => Ok(Self::Ietf),
            "" => Ok(Self::Either),
            other => Err(Error::configuration(format!(
                "unknown wallet attestation mode {other:?} (etsi, ietf, or empty)"
            ))),
        }
    }
}

/// The outcome of a successful evaluation (vc `WalletAttestationResult`,
/// trusted subset — the PDP's reason/framework details stay in the PDP).
#[derive(Debug, Clone)]
pub struct WalletAttestationResult {
    /// The wallet provider identifier (`iss` claim or x5c leaf SAN/CN).
    pub issuer: String,
    /// The wallet instance identifier (`sub` claim = JWK thumbprint).
    pub subject: String,
    /// The attestation tier (e.g. "backend_attested") — may be empty.
    pub attestation_source: String,
}

/// The evaluator (vc `WalletAttestationEvaluator`): verify → trust → tier.
pub struct WalletAttestationEvaluator {
    pdp: Arc<dyn TrustPdp>,
    policy: Arc<dyn AttestationPolicy>,
    mode: WiaMode,
    /// This AS's issuer URL — the PoP `aud` (vc `PublicURL`).
    audience: String,
    /// The JWKS HTTP resolver (IETF `iss` mode).
    jwks: JwksResolver,
    /// The accepted signature algorithms (issue #78): the deployment's
    /// configured allowlist — what the WIA and PoP verification accepts
    /// and the AS metadata advertises.
    accepted_algs: Vec<String>,
}

impl WalletAttestationEvaluator {
    /// Builder-style construction, vc's `NewWalletAttestationEvaluator`.
    pub fn new(
        pdp: Arc<dyn TrustPdp>,
        policy: Arc<dyn AttestationPolicy>,
        mode: WiaMode,
        audience: url::Url,
        accepted_algs: Vec<String>,
    ) -> Self {
        Self {
            pdp,
            policy,
            mode,
            audience: siros_issuer_core::oid4vci::issuer_identifier(&audience).to_owned(),
            jwks: JwksResolver::new(reqwest::Client::new()),
            accepted_algs,
        }
    }

    /// Verify a WIA, evaluate wallet-provider trust (PDP), and run the tier
    /// policy (vc `Evaluate` + the token handler's `Authorize` call).
    ///
    /// `scope`: the credential scope the authorization is for — the bound
    /// code's scope (what was authorized at PAR/offer time), never a
    /// caller-supplied wildcard (vc re-checks against the bound scope).
    pub async fn evaluate(
        &self,
        attestation: &str,
        scope: &str,
    ) -> Result<WalletAttestationResult> {
        // 1. Identity (vc parseAttestationIdentity): iss / x5c, fail-closed
        //    on malformed x5c (an x5c WIA's identity is its leaf; `iss`
        //    is not compared with it).
        let identity = parse_attestation_identity(attestation)?;

        // 2. Mode enforcement BEFORE any signature verification (vc
        //    Evaluate's switch): a mismatched WIA is rejected cheaply and
        //    never reaches the PDP with the wrong model's key data.
        match self.mode {
            WiaMode::Etsi if !identity.has_x5c => {
                return Err(Error::new(
                    code::INVALID_INPUT,
                    "this deployment requires the etsi (x5c) trust model, but the WIA has no x5c header",
                ));
            }
            WiaMode::Ietf if identity.has_x5c => {
                return Err(Error::new(
                    code::INVALID_INPUT,
                    "this deployment requires the ietf (iss/JWKS) trust model, but the WIA has an x5c header",
                ));
            }
            _ => {}
        }

        // 3. Signature verification, local (vc VerifyJWTSignature): x5c
        //    leaf / jwk header / kid+JWKS at iss. The verified key
        //    material is what the PDP judges.
        let key = self.verify_signature(attestation, &identity).await?;

        // Belt-and-suspenders (vc's check): for iss-only WIAs the generic
        // resolution's issuer must match the identity extraction's.
        if !identity.has_x5c {
            if let (Some(verified_iss), Some(iss)) = (&key.issuer, &identity.iss) {
                if verified_iss != iss {
                    return Err(Error::new(
                        code::INVALID_INPUT,
                        format!(
                            "wallet attestation issuer mismatch: iss claim {iss:?} does not match verified key issuer {verified_iss:?}"
                        ),
                    ));
                }
            }
        }
        let issuer = identity
            .cert_identity
            .clone()
            .or(identity.iss.clone())
            .or_else(|| key.issuer.clone())
            .ok_or_else(|| {
                Error::new(
                    code::INVALID_INPUT,
                    "wallet attestation has neither an iss claim nor x5c identity",
                )
            })?;

        // 4. Wallet-provider trust — the PDP decides (vc
        //    RoleWalletProvider). Fail-closed by the trait.
        let query = if identity.has_x5c {
            WalletProviderTrustQuery::new(issuer.clone(), identity.x5c.clone(), Value::Null)
        } else {
            WalletProviderTrustQuery::new(
                issuer.clone(),
                Vec::new(),
                serde_json::to_value(&key.jwk).map_err(|e| {
                    Error::new(code::INVALID_INPUT, format!("attestation key: {e}"))
                })?,
            )
        };
        self.pdp.permit_wallet_provider(&query).await.map_err(|e| {
            Error::new(
                code::PDP_DENIED,
                format!("wallet provider {issuer:?} not trusted: {e}"),
            )
        })?;

        // sub is required (vc's post-decision check).
        let subject = identity.sub.clone().ok_or_else(|| {
            Error::new(
                code::INVALID_INPUT,
                "wallet attestation missing required 'sub' claim",
            )
        })?;

        let result = WalletAttestationResult {
            issuer,
            subject,
            attestation_source: identity.attestation_source.unwrap_or_default(),
        };

        // 5. Tier authorization (vc's token-handler Authorize call, after
        //    trust): attestation_source → scope, default-open when the
        //    policy has no rules.
        self.policy
            .authorize(&AttestationAttributes {
                attestation_source: result.attestation_source.clone(),
                scope: scope.to_owned(),
                issuer: result.issuer.clone(),
            })
            .await?;
        Ok(result)
    }

    /// Verify the WIA and its PoP (vc `EvaluateWithPoP`): the WIA first
    /// (trust + tier), then the PoP JWT — `typ:
    /// oauth-client-attestation-pop+jwt`, signature against the WIA's
    /// `cnf.jwk`, `aud` containing this AS, `exp`/`iat` windows.
    ///
    /// An empty `pop` is the legacy form-body mode (PoP not required) —
    /// exactly vc's compatibility carve-out.
    pub async fn evaluate_with_pop(
        &self,
        attestation: &str,
        pop: &str,
        scope: &str,
    ) -> Result<WalletAttestationResult> {
        let result = self.evaluate(attestation, scope).await?;
        if pop.is_empty() {
            // Legacy form-body mode (vc): WIA only.
            return Ok(result);
        }
        validate_attestation_pop(attestation, pop, &self.audience)?;
        Ok(result)
    }

    /// Signature verification (vc VerifyJWTSignature, scoped to the WIA's
    /// resolution strategies): x5c leaf / embedded jwk / kid+JWKS(iss).
    async fn verify_signature(
        &self,
        attestation: &str,
        identity: &AttestationIdentity,
    ) -> Result<VerifiedKey> {
        let mut parts = attestation.split('.');
        let (h, p, s) = match (parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s)) if parts.next().is_none() => (h, p, s),
            _ => {
                return Err(Error::new(
                    code::INVALID_INPUT,
                    "wallet attestation is not a compact JWT",
                ))
            }
        };
        let header: Value = serde_json::from_slice(
            &b64u_decode(h).map_err(|_| Error::new(code::INVALID_INPUT, "attestation header"))?,
        )
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation header: {e}")))?;
        let alg: String = header
            .get("alg")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        crate::auth::require_jws_alg(&alg, &self.accepted_algs, "attestation")?;

        // x5c: verify against the leaf (ETSI). The chain's trust is the
        // PDP's to judge (this is signature verification only). The
        // leaf may be P-256 or P-384 (issue #78) — the signature's
        // length follows the curve.
        if identity.has_x5c {
            let leaf_b64 = identity.x5c.first().ok_or_else(|| {
                Error::new(
                    code::INVALID_INPUT,
                    "x5c header present but carries no certificates",
                )
            })?;
            let leaf_der = b64_decode_std(leaf_b64)
                .map_err(|_| Error::new(code::INVALID_INPUT, "x5c leaf not base64"))?;
            let leaf = crate::auth::LeafKey::leaf_verifying_key(&leaf_der)?;
            let tbs = format!("{h}.{p}");
            let sig = b64u_decode(s)
                .map_err(|_| Error::new(code::INVALID_INPUT, "attestation signature"))?;
            match &leaf {
                crate::auth::LeafKey::P256(key) => {
                    let signature = p256::ecdsa::Signature::from_slice(&sig).map_err(|_| {
                        Error::new(code::INVALID_INPUT, "attestation signature form")
                    })?;
                    use p256::ecdsa::signature::Verifier as _;
                    key.verify(tbs.as_bytes(), &signature)
                }
                crate::auth::LeafKey::P384(key) => {
                    let signature = p384::ecdsa::Signature::from_slice(&sig).map_err(|_| {
                        Error::new(code::INVALID_INPUT, "attestation signature form")
                    })?;
                    use p384::ecdsa::signature::Verifier as _;
                    key.verify(tbs.as_bytes(), &signature)
                }
            }
            .map_err(|_| {
                Error::new(
                    code::INVALID_INPUT,
                    "attestation signature verification failed",
                )
            })?;
            return Ok(VerifiedKey {
                jwk: leaf.to_jwk()?,
                issuer: identity.cert_identity.clone(),
            });
        }

        // jwk header: verify against the embedded key.
        if let Some(jwk_value) = header.get("jwk").filter(|v| v.is_object()) {
            let jwk: jose_rs::jwk::Jwk = serde_json::from_value(jwk_value.clone())
                .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation jwk: {e}")))?;
            if jwk.d.is_some() {
                return Err(Error::new(
                    code::INVALID_INPUT,
                    "attestation jwk carries private material",
                ));
            }
            let _ = jose_rs::jws::compact::verify_with_jwk(&jwk, attestation).map_err(|_| {
                Error::new(
                    code::INVALID_INPUT,
                    "attestation signature verification failed",
                )
            })?;
            return Ok(VerifiedKey {
                jwk,
                issuer: identity.iss.clone(),
            });
        }

        // kid + JWKS at iss (IETF): resolve by kid, verify against the match.
        let kid = header.get("kid").and_then(Value::as_str).ok_or_else(|| {
            Error::new(
                code::INVALID_INPUT,
                "attestation resolves by neither x5c, jwk header, nor kid",
            )
        })?;
        let iss = identity.iss.clone().ok_or_else(|| {
            Error::new(
                code::INVALID_INPUT,
                "kid resolution needs the iss claim (JWKS discovery)",
            )
        })?;
        let jwk = self.jwks.resolve(&iss, kid).await?;
        let _ = jose_rs::jws::compact::verify_with_jwk(&jwk, attestation).map_err(|_| {
            Error::new(
                code::INVALID_INPUT,
                "attestation signature verification failed",
            )
        })?;
        Ok(VerifiedKey {
            jwk,
            issuer: Some(iss),
        })
    }
}

/// The WIA's verified signing key + its issuer resolution.
struct VerifiedKey {
    jwk: jose_rs::jwk::Jwk,
    issuer: Option<String>,
}

/// The parsed identity (vc `attestationIdentity`).
struct AttestationIdentity {
    iss: Option<String>,
    sub: Option<String>,
    attestation_source: Option<String>,
    has_x5c: bool,
    x5c: Vec<String>,
    /// The x5c leaf's SAN/CN identity (ETSI).
    cert_identity: Option<String>,
}

/// JWKS resolution at the issuer (vc `JWKSKeyResolver`, scoped to the WIA
/// path): `{iss}/.well-known/jwks.json` → the `kid` match. Bounded fetch
/// (30s), https-only.
/// The per-issuer JWKS cache entry: the fetched keys and the fetch
/// time. D21 (deployability): every `kid` lookup used to re-fetch
/// `{iss}/.well-known/jwks.json` — a per-token outbound fetch, and a
/// third party's availability inside the token path. A five-minute
/// TTL bounds it; key rotation at that cadence or slower is the
/// ecosystem's own norm.
struct JwksResolver {
    http: reqwest::Client,
    cache: std::sync::Mutex<std::collections::HashMap<String, (i64, Vec<jose_rs::jwk::Jwk>)>>,
}

const JWKS_CACHE_TTL_SECONDS: i64 = 300;

/// The JWKS body's hard ceiling (the security review): 256 KiB — a
/// wallet provider's key set is a handful of keys; anything larger is
/// refused BEFORE allocation (the AGENTS streaming rule: budgets
/// before allocation, and a remote URL is hostile I/O).
const JWKS_MAX_BYTES: u64 = 256 * 1024;

impl JwksResolver {
    fn new(http: reqwest::Client) -> Self {
        Self {
            http,
            cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    async fn resolve(&self, iss: &str, kid: &str) -> Result<jose_rs::jwk::Jwk> {
        let base = url::Url::parse(iss)
            .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation iss: {e}")))?;
        // https only — a wallet provider on plain HTTP is refused, the
        // same discipline as every other issuer URL the service touches.
        if base.scheme() != "https" {
            return Err(Error::new(
                code::INVALID_INPUT,
                format!("attestation iss scheme {:?} is not https", base.scheme()),
            ));
        }
        let jwks_url = base
            .join(".well-known/jwks.json")
            .map_err(|e| Error::new(code::INVALID_INPUT, format!("jwks url: {e}")))?;
        // D21: the cache first — same issuer, fresh keys, one fetch.
        {
            let cache = self
                .cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((fetched_at, keys)) = cache.get(jwks_url.as_str()) {
                if crate::status::now_unix().saturating_sub(*fetched_at) < JWKS_CACHE_TTL_SECONDS {
                    if let Some(jwk) = keys.iter().find(|key| key.kid.as_deref() == Some(kid)) {
                        return Ok(jwk.clone());
                    }
                }
            }
        }
        let response = self
            .http
            .get(jwks_url.as_str())
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| Error::new(code::TRANSPORT, format!("jwks fetch: {e}")))?;
        if !response.status().is_success() {
            return Err(Error::new(
                code::TRANSPORT,
                format!("jwks fetch answered HTTP {}", response.status()),
            ));
        }
        // The byte bound (the security review): declared size checked
        // before allocation, streamed with a hard cap — the budget
        // precedes the allocation, never follows it.
        if let Some(length) = response.content_length() {
            if length > JWKS_MAX_BYTES {
                return Err(Error::new(
                    code::TRANSPORT,
                    "the provider's JWKS exceeds the byte budget",
                ));
            }
        }
        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| Error::new(code::TRANSPORT, format!("jwks read: {e}")))?
        {
            if (body.len() + chunk.len()) as u64 > JWKS_MAX_BYTES {
                return Err(Error::new(
                    code::TRANSPORT,
                    "the provider's JWKS exceeds the byte budget",
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let jwks: Value = serde_json::from_slice(&body)
            .map_err(|e| Error::new(code::TRANSPORT, format!("jwks parse: {e}")))?;
        let mut keys = Vec::new();
        for key in jwks["keys"].as_array().cloned().unwrap_or_default() {
            let jwk: jose_rs::jwk::Jwk = serde_json::from_value(key)
                .map_err(|e| Error::new(code::TRANSPORT, format!("jwk: {e}")))?;
            if jwk.d.is_some() {
                return Err(Error::new(
                    code::TRANSPORT,
                    "the provider's JWKS carries private material",
                ));
            }
            keys.push(jwk);
        }
        // D21: cache the set — the next resolution of this issuer is a
        // map read, not an outbound fetch into the token path.
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                jwks_url.as_str().to_owned(),
                (crate::status::now_unix(), keys.clone()),
            );
        if let Some(jwk) = keys.iter().find(|key| key.kid.as_deref() == Some(kid)) {
            return Ok(jwk.clone());
        }
        Err(Error::new(
            code::TRANSPORT,
            format!("no key {kid:?} in the provider's JWKS"),
        ))
    }
}

/// Parse the WIA's identity (vc `parseAttestationIdentity`): iss / x5c
/// with the fail-closed discipline on malformed x5c and on iss↔cert
/// disagreement.
fn parse_attestation_identity(attestation: &str) -> Result<AttestationIdentity> {
    let payload = attestation
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "attestation is not a compact JWT"))?;
    let claims: Value = serde_json::from_slice(
        &b64u_decode(payload).map_err(|_| Error::new(code::INVALID_INPUT, "attestation claims"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation claims: {e}")))?;
    let header: Value = serde_json::from_slice(
        &b64u_decode(attestation.split('.').next().unwrap_or_default())
            .map_err(|_| Error::new(code::INVALID_INPUT, "attestation header"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation header: {e}")))?;

    let mut identity = AttestationIdentity {
        iss: claims.get("iss").and_then(Value::as_str).map(str::to_owned),
        sub: claims.get("sub").and_then(Value::as_str).map(str::to_owned),
        attestation_source: claims
            .get("attestation_source")
            .and_then(Value::as_str)
            .map(str::to_owned),
        has_x5c: false,
        x5c: Vec::new(),
        cert_identity: None,
    };

    if let Some(x5c_raw) = header.get("x5c") {
        // Fail closed (vc): a malformed x5c array never masquerades as an
        // iss-only WIA (that would slip past the ietf mode's rejection).
        let certs = x5c_raw
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                Error::new(
                    code::INVALID_INPUT,
                    "x5c header present but malformed (not a non-empty array)",
                )
            })?;
        identity.has_x5c = true;
        identity.x5c = certs
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if identity.x5c.is_empty() {
            return Err(Error::new(
                code::INVALID_INPUT,
                "x5c header present but contains no certificate strings",
            ));
        }

        // Identity from the leaf (vc issuerFromX5CLeaf: SAN DNS > SAN URI > CN).
        let leaf_der = b64_decode_std(&identity.x5c[0])
            .map_err(|_| Error::new(code::INVALID_INPUT, "x5c leaf not base64"))?;
        // An x5c WIA's identity is the leaf alone; `iss` is not compared
        // with it (a deliberate deviation from vc's issMatchesCertIdentity).
        // draft-ietf-oauth-attestation-based-client-auth dropped `iss` from
        // the Client Attestation JWT in -08 and trusts x5c by its chain
        // (-12 §10.8); OpenID4VCI 1.0 Appendix E and HAIP 1.0 §4.4.1 ask
        // only for a trusted x5c signer. Wallets put unrelated values there
        // (an instance UUID, where the leaf is the provider's host). The
        // PDP judges the certificate, so an `iss` naming a trusted provider
        // never helps an untrusted chain.
        identity.cert_identity = Some(issuer_from_x5c_leaf(&leaf_der)?);
    }

    if identity.iss.is_none() && !identity.has_x5c {
        return Err(Error::new(
            code::INVALID_INPUT,
            "wallet attestation has neither an iss claim nor x5c identity",
        ));
    }

    Ok(identity)
}

/// A JWS header's alg must be the one alg this module speaks (ES256) —
/// one refusal shape across the attestation header checks (Sonar's
/// duplication gate: the same 4-line check appeared twice).
/// The x5c leaf's wallet-provider identity (vc `issuerFromX5CLeaf`):
/// SAN DNS name > SAN URI > Subject CN.
///
/// The SAN order is over the WHOLE extension — a URI listed before a
/// DNS name does not win; DNS beats URI whichever order the names
/// appear in (issue #17: the URI case was documented but never
/// implemented, and a wallet-provider leaf identifying by SAN URI —
/// this ecosystem's own issuer-leaf convention — fell through as if
/// no SAN existed).
fn issuer_from_x5c_leaf(der: &[u8]) -> Result<String> {
    use x509_cert::der::Decode;
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|_| Error::new(code::INVALID_INPUT, "x5c leaf not a certificate"))?;

    // SAN (2.5.29.17): DNS name > URI.
    use x509_cert::der::asn1::ObjectIdentifier;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::SubjectAltName;
    let san_oid = ObjectIdentifier::new_unwrap("2.5.29.17");
    let mut san_uri: Option<String> = None;
    for extension in cert.tbs_certificate.extensions.iter().flatten() {
        if extension.extn_id != san_oid {
            continue;
        }
        let san = SubjectAltName::from_der(extension.extn_value.as_bytes())
            .map_err(|_| Error::new(code::INVALID_INPUT, "x5c leaf SAN"))?;
        for name in &san.0 {
            match name {
                // First DNS name wins outright.
                GeneralName::DnsName(dns) => return Ok(dns.to_string()),
                // The first URI, remembered — the fallback when the
                // whole SAN carries no DNS name.
                GeneralName::UniformResourceIdentifier(uri) if san_uri.is_none() => {
                    san_uri = Some(uri.to_string());
                }
                _ => {}
            }
        }
    }
    if let Some(uri) = san_uri {
        return Ok(uri);
    }
    // Subject CN (2.5.4.3): RdnSequence → each RDN's ATV set.
    let cn_oid = ObjectIdentifier::new_unwrap("2.5.4.3");
    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid != cn_oid {
                continue;
            }
            if let Some(cn) = directory_string(&atv.value) {
                return Ok(cn);
            }
        }
    }
    Err(Error::new(
        code::INVALID_INPUT,
        "x5c leaf has no SAN or CN to derive issuer identity",
    ))
}

/// A CN's DirectoryString value (RFC 5280 §4.1.2.4 leaves the encoding
/// open — the Any carries any of them): decode whichever the CA minted.
///
/// Issue #17's live proof: openssl writes ASCII CN values as
/// **PrintableString** (DER tag 19) by default, so a Utf8String-only
/// reader never sees them — the gdc wallet-provider leaf (`CN = E2E
/// Test Wallet Provider`, PrintableString) reported "no SAN or CN".
/// (Worse: the old code fed `Any::value()` — the CONTENT bytes — to a
/// full-TLV parser, so even a UTF-8 CN could not parse; `decode_as` is
/// the API that handles the tag.) BMPString (30) carried for
/// completeness — the wide-alphabet encodings real CAs emit.
fn directory_string(any: &x509_cert::der::asn1::Any) -> Option<String> {
    use x509_cert::der::asn1::{BmpString, PrintableStringRef, Utf8StringRef};
    if let Ok(value) = any.decode_as::<Utf8StringRef>() {
        return Some(value.to_string());
    }
    if let Ok(value) = any.decode_as::<PrintableStringRef>() {
        return Some(value.to_string());
    }
    if let Ok(value) = any.decode_as::<BmpString>() {
        return Some(value.to_string());
    }
    None
}

/// PoP validation (draft §5.2, vc `validateAttestationPoP`): typ, signature
/// against the WIA's cnf.jwk, aud, exp/iat.
fn validate_attestation_pop(attestation: &str, pop: &str, expected_audience: &str) -> Result<()> {
    // cnf.jwk from the (already-trusted) WIA.
    let payload = attestation.split('.').nth(1).unwrap_or_default();
    let claims: Value = serde_json::from_slice(
        &b64u_decode(payload).map_err(|_| Error::new(code::INVALID_INPUT, "attestation claims"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("attestation claims: {e}")))?;
    let cnf_jwk = claims["cnf"]["jwk"].clone();
    let cnf: jose_rs::jwk::Jwk = serde_json::from_value(cnf_jwk)
        .map_err(|_| Error::new(code::INVALID_INPUT, "WIA cnf missing a usable jwk"))?;
    if cnf.d.is_some() {
        return Err(Error::new(
            code::INVALID_INPUT,
            "WIA cnf.jwk carries private material",
        ));
    }

    // The PoP header: typ is the attestation-PoP media type.
    let pop_header: Value = serde_json::from_slice(
        &b64u_decode(pop.split('.').next().unwrap_or_default())
            .map_err(|_| Error::new(code::INVALID_INPUT, "pop header"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("pop header: {e}")))?;
    if pop_header.get("typ").and_then(Value::as_str) != Some("oauth-client-attestation-pop+jwt") {
        return Err(Error::new(
            code::INVALID_INPUT,
            "pop typ is not oauth-client-attestation-pop+jwt",
        ));
    }

    // Signature against cnf.jwk (ES256 — the one alg this AS accepts).
    let pop_claims: Value = serde_json::from_slice(
        &jose_rs::jws::compact::verify_with_jwk(&cnf, pop)
            .map_err(|_| Error::new(code::INVALID_INPUT, "pop signature verification failed"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("pop claims: {e}")))?;

    // aud contains this AS (vc contains the issuer URL), in either
    // RFC 7519 §4.1.3 encoding (issue #10): the single-string form every
    // common JWT builder emits for one audience — Nimbus's
    // `.audience(String)`, jose's `setAudience(string)` — equals the
    // one-element array.
    let auds = crate::auth::aud_strings(&pop_claims);
    if !auds.contains(&expected_audience) {
        return Err(Error::new(
            code::INVALID_INPUT,
            format!("pop aud {auds:?} does not contain {expected_audience:?}"),
        ));
    }

    // exp required, not past (leeway 30s); iat present.
    let now = crate::status::now_unix();
    let exp = pop_claims["exp"]
        .as_i64()
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "pop missing exp claim"))?;
    if now >= exp + 30 {
        return Err(Error::new(code::INVALID_INPUT, "pop expired"));
    }
    if pop_claims["iat"].is_null() {
        return Err(Error::new(code::INVALID_INPUT, "pop missing iat claim"));
    }
    Ok(())
}
