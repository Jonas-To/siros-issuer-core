//! The ZK capability layer (design §8.3).
//!
//! General, rulebook-driven machinery: seeds, commitments, and the
//! IssuerSignedItem salt policy. `nym_auth` is the first rulebook built on
//! these; a second rulebook must require only a new module against these
//! traits, never changes inside them.
//!
//! The salt policy translates verbatim from vc's `zkcircuit` semantics:
//! `SaltPolicy::default_sizing` sizes salts per element (16 bytes, 8 for
//! the 32-byte `pseudonym_seed` value, per zk-cred-longfellow's total-item
//! ceiling); a rulebook that names zk systems resolves a pinned length from
//! the circuit catalog instead — fail-closed on a catalog that cannot
//! answer, and never letting a pin override a live refusal.

pub mod circuit;

use crate::error::{code, Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

pub use circuit::{
    circuit_alg, resolve_algs, resolve_salt, AlgResolution, CircuitDescriptor, CircuitManifest,
    SaltResolution, SystemConstraints, PARAM_SALT_BYTES, STATUS_ACTIVE,
};

/// The lower and upper bounds a catalog-published salt length may take
/// (vc `zkcircuit.MinSaltBytes`/`MaxSaltBytes`).
pub const MIN_SALT_BYTES: usize = 8;
pub const MAX_SALT_BYTES: usize = 64;

/// The per-element default salt lengths (vc `mso.WithSaltBytes(0)`):
/// 16 bytes for a claim, 8 for the 32-byte `pseudonym_seed` value, whose
/// size plus a 16-byte salt would blow zk-cred-longfellow's ~119-byte
/// total IssuerSignedItem ceiling.
pub const DEFAULT_SALT_BYTES: usize = 16;
pub const PSEUDONYM_SEED_SALT_BYTES: usize = 8;

/// How an IssuerSignedItem salt is sized (design §8.3 item 1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaltPolicy {
    /// Per-element sizing: 16 bytes, 8 for `pseudonym_seed`.
    #[default]
    DefaultSizing,
    /// Every element's salt is exactly this many bytes (a catalog-pinned
    /// length — e.g. zk-cred-vega's 32, whose circuit hardcodes the byte
    /// offset of the digestID/element fields on that assumption).
    Fixed(#[serde(default)] usize),
}

impl SaltPolicy {
    /// The salt length for one element under this policy.
    pub fn salt_bytes_for(&self, element_id: &str) -> Result<usize> {
        match self {
            SaltPolicy::DefaultSizing => Ok(if element_id == "pseudonym_seed" {
                PSEUDONYM_SEED_SALT_BYTES
            } else {
                DEFAULT_SALT_BYTES
            }),
            SaltPolicy::Fixed(n) => {
                // Enforced here rather than trusting config validation
                // alone, mirroring vc's builder-side check: a Fixed(0)
                // would silently mean "default" in vc's encoding, and a
                // value out of range mints credentials no circuit verifies.
                if *n < MIN_SALT_BYTES || *n > MAX_SALT_BYTES {
                    return Err(Error::invalid_input(format!(
                        "salt length {n} outside [{MIN_SALT_BYTES}, {MAX_SALT_BYTES}]"
                    )));
                }
                Ok(*n)
            }
        }
    }
}

/// A hash commitment (design §8.3 item 3): SHA-256 of the opening.
pub fn hash_commitment(alg: &str, opening: &[u8]) -> Result<Vec<u8>> {
    if opening.is_empty() {
        return Err(Error::invalid_input(
            "hash_commitment: the opening is empty",
        ));
    }
    match alg {
        "sha-256" => Ok(Sha256::digest(opening).to_vec()),
        other => Err(Error::invalid_input(format!(
            "auxiliary data: alg {other:?} is not sha-256"
        ))),
    }
}

/// How a to_wallet commitment opening is derived (vc `OpeningArgs`,
/// generalized; exactly one variant set).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Opening {
    /// HKDF-SHA256 (RFC 5869) keyed with a secret, over the input claim
    /// values in order (vc `HKDFOpeningArgs`).
    Hkdf {
        /// The secret: base64url, decoding to at least 32 bytes.
        secret_b64url: String,
        /// The source-claim names whose values feed the derivation, in
        /// order (part of the derivation).
        inputs: Vec<String>,
        /// **Domain separation** (§8.3 item 2, the `SeedProvider`
        /// derivation contract): strings that bind the opening to its
        /// role — rulebook + credential + transform — so one secret never
        /// serves two derivations unseparated. Rides the HKDF message
        /// after the label, each field length-prefixed like the rest.
        /// Empty for vc-shaped in-line openings (no separation was
        /// configured).
        #[serde(default)]
        domain_info: Vec<String>,
        /// The opening length in bytes, 16 to 64.
        bytes: usize,
    },
    /// A random opening (vc `RandomOpeningArgs`).
    Random { bytes: usize },
    /// The opening is a source claim's value: base64url, 16 to 64 bytes
    /// (vc `ClaimOpeningArgs`).
    Claim { input: String },
}

impl Opening {
    /// The domain-separation label (vc `keyedFunction.label()`).
    const HKDF_LABEL: &'static str = "vc/hash_commitment/hkdf/v1";

    /// Produce the opening from the source claims (the presented PID's
    /// claims in Mode B, or the session's subject data otherwise).
    pub fn open(&self, claims: &BTreeMap<String, serde_json::Value>) -> Result<Vec<u8>> {
        match self {
            Opening::Random { bytes } => {
                if *bytes < 16 || *bytes > 64 {
                    return Err(Error::invalid_input(
                        "random opening: bytes outside [16, 64]",
                    ));
                }
                let mut buf = vec![0u8; *bytes];
                getrandom::fill(&mut buf)
                    .map_err(|e| Error::new(code::TRANSPORT, format!("OS randomness: {e}")))?;
                Ok(buf)
            }
            Opening::Claim { input } => {
                let value = claims
                    .get(input.as_str())
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        Error::invalid_input(format!(
                            "claim opening: source claim {input:?} missing or not text"
                        ))
                    })?;
                let bytes = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    value,
                )
                .map_err(|_| Error::invalid_input("claim opening: not base64url"))?;
                if bytes.len() < 16 || bytes.len() > 64 {
                    return Err(Error::invalid_input(
                        "claim opening: decoded length outside [16, 64]",
                    ));
                }
                Ok(bytes)
            }
            Opening::Hkdf {
                secret_b64url,
                inputs,
                domain_info,
                bytes,
            } => {
                if *bytes < 16 || *bytes > 64 {
                    return Err(Error::invalid_input("hkdf opening: bytes outside [16, 64]"));
                }
                let secret = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    secret_b64url,
                )
                .map_err(|_| Error::invalid_input("hkdf opening: secret not base64url"))?;
                if secret.len() < 32 {
                    return Err(Error::invalid_input(
                        "hkdf opening: secret decodes under 32 bytes",
                    ));
                }
                // Message: label, length in decimal, then each input value,
                // each field two-byte-big-endian-length-prefixed (vc
                // `appendField`) so no concatenation of distinct values
                // can collide.
                let mut message = Vec::new();
                append_field(&mut message, Self::HKDF_LABEL);
                append_field(&mut message, &bytes.to_string());
                // Domain separation rides before the claim inputs: the
                // role-binding strings, length-prefixed like every field
                // (§8.3 item 2 — the SeedProvider derivation contract).
                for info in domain_info {
                    append_field(&mut message, info);
                }
                for input in inputs {
                    let value = claims
                        .get(input.as_str())
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            Error::invalid_input(format!(
                                "hkdf opening: input claim {input:?} missing or not text"
                            ))
                        })?;
                    append_field(&mut message, value);
                }
                let mut okm = vec![0u8; *bytes];
                hkdf::Hkdf::<Sha256>::new(None, &secret)
                    .expand(&message, &mut okm)
                    .map_err(|_| Error::invalid_input("hkdf opening: expand"))?;
                Ok(okm)
            }
        }
    }
}

/// vc `appendField`: two-byte length prefix, then the field bytes.
fn append_field(message: &mut Vec<u8>, field: &str) {
    let len = u16::try_from(field.len()).unwrap_or(u16::MAX);
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(field.as_bytes());
}

/// One auxiliary-data entry (vc `AuxiliaryDataEntry`, generalized). `type`
/// is fixed at `hash_commitment` — the one type the extension defines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuxiliaryDataEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub alg: String,
    pub path: Vec<String>,
    /// Set in a to_issuer entry the wallet sends (its commitment).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    /// Set in a to_wallet entry the issuer returns (its opening).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opening: Option<String>,
    /// to_issuer: the wallet MUST send a commitment for this path.
    /// Defaultable: a wallet entry omits it (the response members never
    /// travel back — vc #850's member rule).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    /// How the claim at Path carries the commitment in the credential:
    /// "base64url", "base64" or "hex".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

/// Encode a commitment for the credential claim at Path (vc
/// `EncodeCommitment`).
pub fn encode_commitment(encoding: &str, commitment: &[u8]) -> Result<String> {
    match encoding {
        "base64url" => Ok(base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            commitment,
        )),
        "base64" => Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            commitment,
        )),
        "hex" => Ok(hex(commitment)),
        other => Err(Error::invalid_input(format!(
            "auxiliary data encoding {other:?} is none of base64url, base64, hex"
        ))),
    }
}

/// Decode a commitment the wallet sent (base64url; the to_issuer shape).
pub fn decode_commitment(value: &str) -> Result<Vec<u8>> {
    base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, value)
        .map_err(|_| Error::invalid_input("wallet commitment not base64url"))
}

/// The wallet's entries checked against the plan's `to_issuer` entries —
/// vc #850's contract (SUNET/vc "nym_auth issuance with Credential
/// Auxiliary Data", merged; the alignment issue #68):
///
/// - each entry the wallet sends must match a `to_issuer` entry by
///   `type` and `path`, and its `alg` must be the matched entry's;
/// - the `commitment` decodes as base64url and is a SHA-256 hash (32
///   bytes);
/// - the wallet sends every `required` entry;
/// - a wallet entry that carries an `opening`, an `encoding` or
///   `required` is refused: the wallet sends `{type, alg, path,
///   commitment}` only (the response members never travel back).
///
/// Returns the matched plan entries with their decoded commitments, in
/// the wallet's order. Every refusal is `invalid_proof` with vc's
/// descriptions (`auxiliary_data: …`).
pub fn wallet_commitments<'a>(
    to_issuer: &'a [AuxiliaryDataEntry],
    from_wallet: &[AuxiliaryDataEntry],
) -> Result<Vec<(&'a AuxiliaryDataEntry, Vec<u8>)>> {
    let invalid =
        |description: String| Error::invalid_proof(format!("auxiliary_data: {description}"));
    fn entry_like<'a>(
        entries: &'a [AuxiliaryDataEntry],
        like: &AuxiliaryDataEntry,
    ) -> Option<&'a AuxiliaryDataEntry> {
        entries
            .iter()
            .find(|entry| entry.kind == like.kind && entry.path == like.path)
    }
    let mut out = Vec::with_capacity(from_wallet.len());
    for entry in from_wallet {
        // The wallet sends {type, alg, path, commitment} only.
        if entry.opening.is_some() {
            return Err(invalid(format!(
                "the entry for {:?} carries an opening",
                entry.path
            )));
        }
        if entry.encoding.is_some() {
            return Err(invalid(format!(
                "the entry for {:?} carries an encoding",
                entry.path
            )));
        }
        if entry.required {
            return Err(invalid(format!(
                "the entry for {:?} carries required",
                entry.path
            )));
        }
        let Some(want) = entry_like(to_issuer, entry) else {
            return Err(invalid(format!(
                "to_issuer of this credential lists no entry for {:?}",
                entry.path
            )));
        };
        if entry.alg != want.alg {
            return Err(invalid(format!(
                "the entry for {:?} must use alg {}",
                entry.path, want.alg
            )));
        }
        let Some(commitment) = entry.commitment.as_deref() else {
            return Err(invalid(format!(
                "the entry for {:?} carries no commitment",
                entry.path
            )));
        };
        let value = decode_commitment(commitment).map_err(|_| {
            invalid(format!(
                "the commitment for {:?} must be a base64url sha-256 hash",
                entry.path
            ))
        })?;
        if value.len() != 32 {
            return Err(invalid(format!(
                "the commitment for {:?} must be a base64url sha-256 hash",
                entry.path
            )));
        }
        out.push((want, value));
    }
    for want in to_issuer {
        if want.required
            && !from_wallet
                .iter()
                .any(|sent| sent.kind == want.kind && sent.path == want.path)
        {
            return Err(invalid(format!(
                "the entry for {:?} is required",
                want.path
            )));
        }
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
