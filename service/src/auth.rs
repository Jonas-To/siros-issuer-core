//! Integrator authentication for the backend session API (design §6):
//! a Bearer JWT client assertion (RFC 7523-shaped), signed by a key embedded
//! in the JOSE header (`jwk`) or referenced by `x5c`. No pre-registration;
//! the PDP decides whether the key may issue anything.
//!
//! Verified here: signature, `aud` == this issuer, `iss` == `sub`,
//! `exp`/`iat` windows. The subject id is the RFC 7638 thumbprint of the
//! asserting key — the PDP's subject.

use jose_rs::jwk::Jwk;
use jose_rs::JoseHeader;
use serde_json::Value;
use siros_issuer_core::error::code;
use siros_issuer_core::{Error, Result};

/// RFC 7519 §4.1.3 `aud` as its claim-value list: a single StringOrURI
/// equals the one-element array (the form every common JWT builder —
/// Nimbus, jose, Go — emits for one audience). Issue #10: consuming
/// either encoding alone fails the other; this normalizes both.
///
/// **SUNET/vc alignment**: every vc `aud` consumption accepts both
/// encodings through golang-jwt v5's `ClaimStrings` — the WIA PoP
/// (`pkg/trust/wallet_attestation.go`: `slices.Contains(claims.Audience,
/// …)`), the client assertion (`pkg/oauth2/client_assertion_verifier.go`:
/// `jwt.WithAudience` **plus** an explicit `switch claims["aud"].(type)`
/// over `string`/`[]any`), and the integrator middleware
/// (`pkg/httphelpers/middleware_jwt.go`: `jwt.WithAudience`). This
/// normalizer is that behavior.
pub(crate) fn aud_strings(claims: &Value) -> Vec<&str> {
    match claims.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// A JWS header's alg must be among the algorithms this surface accepts
/// (the deployment's configured allowlist, validated against
/// [`siros_issuer_core::signer::JWS_ALGS`] at startup — issue #78: ES384
/// may ride alongside ES256) — one refusal shape across the
/// assertion/proof/attestation header checks (Sonar's duplication gate:
/// the same check appeared in three modules).
pub(crate) fn require_jws_alg(
    alg: &str,
    accepted: &[String],
    what: &str,
) -> siros_issuer_core::Result<()> {
    use siros_issuer_core::Error;
    if !accepted.iter().any(|a| a == alg) {
        return Err(Error::new(
            siros_issuer_core::error::code::INVALID_INPUT,
            format!("{what} alg {alg} is none of {accepted:?} (as advertised)"),
        ));
    }
    Ok(())
}

/// `claims.aud` contains `expected` (either RFC 7519 encoding — issue
/// #10): the one shared `aud` check, `what` names the artifact in the
/// refusal.
pub(crate) fn require_aud(claims: &Value, expected: &str, what: &str) -> Result<()> {
    let auds = aud_strings(claims);
    if auds.is_empty() {
        return Err(Error::new(
            code::INVALID_INPUT,
            format!("{what} has no aud"),
        ));
    }
    if !auds.contains(&expected) {
        return Err(Error::new(
            code::INVALID_INPUT,
            format!("{what} aud mismatch"),
        ));
    }
    Ok(())
}

pub struct IntegratorIdentity {
    /// The integrator's ENTITY identity — the assertion's `iss` — what
    /// an entity-keyed trust registry (go-trust's whitelist: URL lists
    /// per action) matches the subject against. The KEY binding rides
    /// `jwk` (the resource): the registry fingerprint-checks it
    /// against the entity's registered JWKS keys.
    pub subject_id: String,
    pub client_id: String,
    /// The asserting key's public JWK, for PDP evidence (`resource.key`).
    pub jwk: serde_json::Value,
}

/// Verify a Bearer client-assertion JWT. `expected_aud` is the credential
/// issuer's own URL (the session API's audience).
pub fn verify_bearer_assertion(
    token: &str,
    expected_aud: &url::Url,
    now: i64,
    leeway_secs: i64,
    accepted_algs: &[String],
) -> Result<IntegratorIdentity> {
    let mut parts = token.split('.');
    let (h, _p, _s) = match (parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s)) if parts.next().is_none() => (h, p, s),
        _ => {
            return Err(Error::new(
                code::INVALID_INPUT,
                "assertion is not a compact JWT",
            ))
        }
    };
    let header: JoseHeader = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(h)
            .map_err(|_| Error::new(code::INVALID_INPUT, "assertion header is not base64url"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("assertion header: {e}")))?;
    require_jws_alg(&header.alg, accepted_algs, "assertion")?;
    let jwk_value = header
        .jwk
        .clone()
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "assertion header carries no jwk"))?;
    let jwk: Jwk = serde_json::from_value(jwk_value)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("assertion jwk: {e}")))?;
    if jwk.d.is_some() {
        return Err(Error::new(
            code::INVALID_INPUT,
            "assertion jwk carries private material",
        ));
    }
    let payload = jose_rs::jws::compact::verify_with_jwk(&jwk, token)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("assertion signature: {e}")))?;
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("assertion claims: {e}")))?;

    // §12.2.3 byte-identity: the identifier carries no empty-path slash
    // (`Url`'s Display would add one), and assertions are signed with the
    // configured form. `aud` in either RFC 7519 encoding (issue #10).
    require_aud(
        &claims,
        &siros_issuer_core::oid4vci::issuer_identifier(expected_aud),
        "assertion",
    )?;
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "assertion has no iss"))?;
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "assertion has no sub"))?;
    if iss != sub {
        return Err(Error::new(code::INVALID_INPUT, "assertion iss != sub"));
    }
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "assertion has no exp"))?;
    if now >= exp + leeway_secs {
        return Err(Error::new(code::INVALID_INPUT, "assertion expired"));
    }
    if let Some(iat) = claims.get("iat").and_then(Value::as_i64) {
        if iat > now + leeway_secs {
            return Err(Error::new(
                code::INVALID_INPUT,
                "assertion issued in the future",
            ));
        }
    }

    // The ENTITY identity, not the key fingerprint: go-trust's whitelist
    // is entity-keyed (URL lists per action — subject.id matches the
    // list), with the key binding checked via the resource's key
    // against the entity's registered JWKS keys (fingerprint match).
    // Proven live on gdc: subject.id = the deployment URL + resource
    // key = its own JWKS key ⇒ Permit from the real go-trust; the
    // fingerprint-as-subject form matched no list.
    let subject_id = iss.to_owned();
    Ok(IntegratorIdentity {
        subject_id,
        client_id: iss.to_owned(),
        jwk: serde_json::to_value(jwk).map_err(|e| {
            Error::new(code::INVALID_INPUT, format!("assertion jwk serialize: {e}"))
        })?,
    })
}

/// RFC 7638 thumbprint of an EC public JWK — the PDP subject id.
pub fn thumbprint(jwk: &Jwk) -> Result<String> {
    jose_rs::jwk::thumbprint::thumbprint_sha256(jwk)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("thumbprint: {e}")))
}

/// Verify a wallet's JWT proof (OpenID4VCI ID1 §7.2 jwt proof type): ES256,
/// key embedded in the JOSE header, `aud` == the credential issuer,
/// `nonce` == the session's current c_nonce, `iat` inside the window.
/// Returns the holder key (the SD-JWT `cnf`).
pub fn verify_jwt_proof(
    proof: &str,
    expected_aud: &url::Url,
    expected_nonce: &str,
    now: i64,
    leeway_secs: i64,
    accepted_algs: &[String],
) -> Result<Jwk> {
    let mut parts = proof.split('.');
    let (h, _p, _s) = match (parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s)) if parts.next().is_none() => (h, p, s),
        _ => {
            return Err(Error::new(
                code::INVALID_INPUT,
                "proof is not a compact JWT",
            ))
        }
    };
    let header: JoseHeader = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(h)
            .map_err(|_| Error::new(code::INVALID_INPUT, "proof header is not base64url"))?,
    )
    .map_err(|e| Error::new(code::INVALID_INPUT, format!("proof header: {e}")))?;
    require_jws_alg(&header.alg, accepted_algs, "proof")?;
    let jwk_value = header
        .jwk
        .clone()
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "proof header carries no jwk"))?;
    let jwk: Jwk = serde_json::from_value(jwk_value)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("proof jwk: {e}")))?;
    if jwk.d.is_some() {
        return Err(Error::new(
            code::INVALID_INPUT,
            "proof jwk carries private material",
        ));
    }
    let payload = jose_rs::jws::compact::verify_with_jwk(&jwk, proof)
        .map_err(|e| Error::new(code::INVALID_PROOF, format!("proof signature: {e}")))?;
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|e| Error::new(code::INVALID_INPUT, format!("proof claims: {e}")))?;
    // `aud` in either RFC 7519 encoding (issue #10).
    require_aud(
        &claims,
        &siros_issuer_core::oid4vci::issuer_identifier(expected_aud),
        "proof",
    )?;
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(code::INVALID_PROOF, "proof has no nonce"))?;
    if nonce != expected_nonce {
        // A wrong c_nonce value is `invalid_nonce`; a missing one is
        // `invalid_proof` (OID4VCI 1.0 Final §8.3.1.1 error registry).
        return Err(Error::new(code::INVALID_NONCE, "proof nonce mismatch"));
    }
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::new(code::INVALID_INPUT, "proof has no iat"))?;
    if iat > now + leeway_secs || now >= iat + 5 * leeway_secs {
        return Err(Error::new(
            code::INVALID_INPUT,
            "proof iat outside the window",
        ));
    }
    Ok(jwk)
}

/// The `auxiliary_data` entries a key proof carries — the wallet's
/// to_issuer commitments (the Credential Auxiliary Data extension; vc
/// #850: the entries ride the verified proof's payload, `jwt` and
/// `attestation` proofs alike). Absent member = none. The proof MUST
/// already be verified — this only reads the payload.
pub fn proof_auxiliary_data(proof: &str) -> Result<Vec<siros_issuer_core::zk::AuxiliaryDataEntry>> {
    let payload_b64 = proof
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::new(code::INVALID_PROOF, "proof is not a compact JWT"))?;
    let payload = siros_issuer_core::sdjwt_issue::b64u_decode(payload_b64)
        .map_err(|_| Error::new(code::INVALID_PROOF, "proof payload is not base64url"))?;
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|e| Error::new(code::INVALID_PROOF, format!("proof claims: {e}")))?;
    match claims.get("auxiliary_data") {
        None => Ok(Vec::new()),
        Some(Value::Array(entries)) => entries
            .iter()
            .map(|entry| {
                serde_json::from_value(entry.clone()).map_err(|e| {
                    Error::new(
                        code::INVALID_PROOF,
                        format!("auxiliary_data: the entry does not parse: {e}"),
                    )
                })
            })
            .collect(),
        Some(_) => Err(Error::new(
            code::INVALID_PROOF,
            "auxiliary_data: the claim is not an array",
        )),
    }
}

/// An attestation proof (OpenID4VCI 1.0 Appendix D.1): a JWT whose
/// `attested_keys` claim carries the device key(s) and whose signature
/// verifies against its own `x5c` leaf (self-consistency — trust in the
/// attestation issuer is the PDP's job, vc `ProofAttestation.Verify`).
///
/// Verify an attestation proof (OpenID4VCI 1.0 ID1 Appendix D.1) and
/// return **all** its attested keys: `attested_keys` carries the device
/// key(s) the credential binds to — one credential per key in batch
/// issuance (vc `Proofs.ExtractAllJWKs`: "For Attestation, all keys
/// from the attested_keys claim are returned"); the c_nonce binding
/// rides the `nonce` claim like the JWT proof's.
pub fn verify_attestation_proof_all(
    proof: &str,
    expected_aud: &url::Url,
    expected_nonce: &str,
    now: i64,
    leeway_secs: i64,
    accepted_algs: &[String],
) -> Result<Vec<Jwk>> {
    let mut parts = proof.split('.');
    let (h, _p, _s) = match (parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s)) if parts.next().is_none() => (h, p, s),
        _ => {
            return Err(Error::new(
                code::INVALID_PROOF,
                "attestation proof is not a compact JWT",
            ))
        }
    };
    let header: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(h)
            .map_err(|_| Error::new(code::INVALID_PROOF, "attestation header"))?,
    )
    .map_err(|e| Error::new(code::INVALID_PROOF, format!("attestation header: {e}")))?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // The alg is pinned against the advertised allowlist before any
    // verification runs so the token's own choice is never trusted
    // (issue #78: the allowlist is the deployment's configured set —
    // what the mso_mdoc configurations advertise verbatim).
    if !accepted_algs.iter().any(|a| a == alg) {
        return Err(Error::new(
            code::INVALID_PROOF,
            format!("attestation alg {alg:?} is none of {accepted_algs:?} (as advertised)"),
        ));
    }
    if header.get("typ").and_then(Value::as_str) != Some("key-attestation+jwt") {
        return Err(Error::new(
            code::INVALID_PROOF,
            "attestation typ is not key-attestation+jwt",
        ));
    }

    // Signature against the x5c leaf's key — self-consistency (Appendix
    // D.1/F.3; trust in the attestation issuer itself goes to the PDP,
    // mirroring vc's boundary). RFC 7515 §4.1.6 x5c: standard base64 DER.
    let x5c = header
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            Error::new(
                code::INVALID_PROOF,
                "attestation has no x5c header (no kid-based resolution is supported)",
            )
        })?;
    let leaf_b64 = x5c[0]
        .as_str()
        .ok_or_else(|| Error::new(code::INVALID_PROOF, "attestation x5c[0] not base64"))?;
    let leaf_der = siros_issuer_core::sdjwt_issue::b64u_decode(leaf_b64)
        .or_else(|_| siros_issuer_core::sdjwt_issue::b64_decode_std(leaf_b64))
        .map_err(|_| Error::new(code::INVALID_PROOF, "attestation x5c[0] not base64"))?;
    let leaf = LeafKey::leaf_verifying_key(&leaf_der)?;
    let leaf_jwk = leaf.to_jwk()?;
    // jose_rs applies the full JWS-layer binding (raw ES256/ES384 r||s
    // handling, alg/key consistency) — the same path the jwt proof uses.
    let payload = jose_rs::jws::compact::verify_with_jwk(&leaf_jwk, proof)
        .map_err(|e| Error::new(code::INVALID_PROOF, format!("attestation signature: {e}")))?;

    // Claims from the verified bytes. `attested_keys` carries the device
    // key(s) this issuance binds to — **all** of them for batch issuance
    // (vc `ExtractAllJWKs`: "For Attestation, all keys from the
    // attested_keys claim are returned", one credential per key); nonce
    // + aud + expiry carry the §7.1 policy (the OIDF suite's attestation
    // sets iat/exp/attested_keys/nonce and no aud — aud is checked when
    // present, never demanded).
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|e| Error::new(code::INVALID_PROOF, format!("attestation claims: {e}")))?;
    let attested: &[Value] = claims
        .get("attested_keys")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| Error::new(code::INVALID_PROOF, "attested_keys missing or empty"))?;
    let mut device_jwks = Vec::with_capacity(attested.len());
    for key in attested {
        let jwk: Jwk = serde_json::from_value(key.clone())
            .map_err(|e| Error::new(code::INVALID_PROOF, format!("attested key: {e}")))?;
        if jwk.d.is_some() {
            return Err(Error::new(
                code::INVALID_PROOF,
                "attested key carries private material",
            ));
        }
        device_jwks.push(jwk);
    }

    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if nonce.is_empty() {
        return Err(Error::new(code::INVALID_PROOF, "attestation has no nonce"));
    }
    if nonce != expected_nonce {
        return Err(Error::new(
            code::INVALID_NONCE,
            "attestation nonce mismatch",
        ));
    }
    let aud = claims.get("aud").and_then(Value::as_str);
    if let Some(aud) = aud {
        if aud != siros_issuer_core::oid4vci::issuer_identifier(expected_aud) {
            return Err(Error::new(code::INVALID_PROOF, "attestation aud mismatch"));
        }
    }
    if let Some(exp) = claims.get("exp").and_then(Value::as_i64) {
        if now >= exp + leeway_secs {
            return Err(Error::new(code::INVALID_PROOF, "attestation expired"));
        }
    }
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::new(code::INVALID_PROOF, "attestation has no iat"))?;
    if iat > now + leeway_secs {
        return Err(Error::new(
            code::INVALID_PROOF,
            "attestation issued in the future",
        ));
    }
    Ok(device_jwks)
}

/// Single-key attestation verification (Appendix D.1): the first
/// attested key — the single-issuance path's device key.
pub fn verify_attestation_proof(
    proof: &str,
    expected_aud: &url::Url,
    expected_nonce: &str,
    now: i64,
    leeway_secs: i64,
    accepted_algs: &[String],
) -> Result<Jwk> {
    let mut keys = verify_attestation_proof_all(
        proof,
        expected_aud,
        expected_nonce,
        now,
        leeway_secs,
        accepted_algs,
    )?;
    Ok(keys.remove(0))
}

/// An x5c leaf's curve-typed verifying key (issue #78): the SPKI point
/// length selects the curve — 65 bytes = P-256, 97 = P-384 — and the
/// JWK form carries the curve so jose-rs verifies under it. A leaf on
/// any other curve refuses.
#[derive(Debug, Clone)]
pub(crate) enum LeafKey {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
}

impl LeafKey {
    pub(crate) fn leaf_verifying_key(der: &[u8]) -> Result<Self> {
        use x509_cert::der::{Decode, Encode};
        let cert = x509_cert::Certificate::from_der(der)
            .map_err(|_| Error::new(code::INVALID_PROOF, "x5c leaf not a certificate"))?;
        let spki = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|_| Error::new(code::INVALID_PROOF, "x5c leaf SPKI"))?;
        let sec1 = spki_raw_bytes(&spki)
            .ok_or_else(|| Error::new(code::INVALID_PROOF, "x5c leaf key not P-256/P-384"))?;
        if sec1.len() == 65 {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map(LeafKey::P256)
                .map_err(|_| Error::new(code::INVALID_PROOF, "x5c leaf key not P-256/P-384"))
        } else {
            p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map(LeafKey::P384)
                .map_err(|_| Error::new(code::INVALID_PROOF, "x5c leaf key not P-256/P-384"))
        }
    }

    /// The leaf as a public JWK (no alg pin — jose_rs checks the header
    /// alg against the key's curve) for `verify_with_jwk`.
    pub(crate) fn to_jwk(&self) -> Result<Jwk> {
        let (crv, x, y): (&str, Vec<u8>, Vec<u8>) = match self {
            LeafKey::P256(key) => {
                let bytes = key.to_encoded_point(false).as_bytes().to_vec();
                ("P-256", bytes[1..33].to_vec(), bytes[33..].to_vec())
            }
            LeafKey::P384(key) => {
                let bytes = key.to_encoded_point(false).as_bytes().to_vec();
                ("P-384", bytes[1..49].to_vec(), bytes[49..].to_vec())
            }
        };
        serde_json::from_value(serde_json::json!({
            "kty": "EC",
            "crv": crv,
            "x": siros_issuer_core::sdjwt_issue::b64u(&x),
            "y": siros_issuer_core::sdjwt_issue::b64u(&y),
        }))
        .map_err(|e| Error::new(code::INVALID_PROOF, format!("leaf jwk: {e}")))
    }
}

/// Extract the raw SEC1 point bytes from a DER SubjectPublicKeyInfo:
/// the uncompressed point 0x04 || X || Y — 65 bytes for P-256, 97 for
/// P-384 (issue #78). Anything else is not a key this build verifies.
fn spki_raw_bytes(spki_der: &[u8]) -> Option<Vec<u8>> {
    use x509_cert::der::Decode;
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(spki_der).ok()?;
    // der 0.7's `raw_bytes` is the BIT STRING content without the
    // unused-bits count (verifier-core's mdoc leaf uses the same).
    let point = spki.subject_public_key.raw_bytes();
    if !matches!(point.len(), 65 | 97) || point[0] != 0x04 {
        return None;
    }
    Some(point.to_vec())
}
