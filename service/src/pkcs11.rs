//! The PKCS#11 signer provider (design §11.1): the production signing
//! path — keys live on an HSM (or a SoftHSM slot for dev/tests), and no
//! issuer code path may require private key material in memory.
//!
//! All issuer signatures — compact ES256 JWTs (SD-JWT credentials, the
//! status-service client assertion, signed metadata) and RFC 9052
//! Sig_structures (mdoc issuerAuth) — cross `signer::Signer` exactly as
//! they do with the in-memory JWK provider; the issuance code cannot
//! tell the providers apart (that is the trait's point).
//!
//! kryptering's `Pkcs11Signer` signs with `CKM_ECDSA` over the
//! pre-hashed data and returns **raw `r || s`** — the shapes both JWS
//! compact ES256 and COSE ES256 want, so no DER/raw translation is
//! needed on either path.
//!
//! `public_jwk()` reads the token's public key (CKA_EC_POINT +
//! CKA_EC_PARAMS) and converts it to a JWK — public material, served
//! for JWKS/evidence/thumbprints; the private key never leaves the
//! token.

use std::path::{Path, PathBuf};

use kryptering::pkcs11::{Pkcs11Provider, Pkcs11Session, Pkcs11Signer as KrypteringSigner};

use siros_issuer_core::error::code;
use siros_issuer_core::signer::Signer;
use siros_issuer_core::{Error, Result};

/// PKCS#11 signing configuration (`[signing.pkcs11]`,
/// `[signing.metadata_pkcs11]`). Present ⇒ the PKCS#11 provider replaces
/// the in-memory JWK for that signing surface (the two are mutually
/// exclusive: one signing key, one provider).
#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11Cfg {
    /// The PKCS#11 module (vendor `.so` path; `/usr/lib/softhsm/
    /// libsofthsm2.so` for dev/tests).
    pub module_path: String,
    /// Token slot id. Absent = the provider picks the first slot with a
    /// token present.
    #[serde(default)]
    pub slot_id: Option<u64>,
    /// The token's user PIN (SO PIN never). Production deployments
    /// inject it via the secret manager / environment, never the config
    /// file; absent works with read-only sessions where the vendor
    /// permits it.
    #[serde(default)]
    pub pin: Option<String>,
    /// The private key's CKA_LABEL.
    pub key_label: String,
    /// The `kid` the issuer advertises (JWKS, header `kid`). From
    /// configuration — never derived from private key material
    /// (design §11.1: `kid`s come from config or the public handle).
    pub kid: String,
}

/// The PKCS#11 `signer::Signer` provider: an authenticated session to
/// a token, a private-key handle found by label, and kryptering's
/// `Pkcs11Signer` doing the C_Sign work. The session and handle are
/// opened at startup; `sign` only locks and signs.
/// The provider is Clone (the algorithm-agility audit): it carries the
/// Arc'd session and the public JWK, NOT the signer handle — the handle
/// opens per operation from the key's curve, so the mechanism is never
/// a construction-time pin.
#[derive(Clone)]
pub struct Pkcs11SignerProvider {
    public: jose_rs::jwk::Jwk,
    /// The token's session (Arc'd) and the key's label — the mechanism
    /// re-selects per operation from the key's curve (a P-384 key signs
    /// ECDSA-SHA384, and a stale handle is never used silently).
    session: std::sync::Arc<Pkcs11Session>,
    key_label: String,
}

impl Pkcs11SignerProvider {
    /// Connect `[signing.pkcs11]` alone.
    pub fn connect(cfg: &Pkcs11Cfg) -> Result<Self> {
        Pkcs11Tokens::default().signer("signing.pkcs11", cfg)
    }

    /// The kryptering signer FOR THE KEY'S OWN CURVE (the algorithm-
    /// agility audit): a P-384 key selects the ECDSA-SHA384 mechanism
    /// here — the mechanism the token signs with is the one the key
    /// declares, never a construction-time pin. A fresh handle is
    /// opened per operation so a swapped key re-reads its curve.
    fn mechanism_signer(&self) -> Result<KrypteringSigner> {
        let alg = jose_rs::JwsAlgorithm::from_str(self.alg())
            .expect("the key's own alg is a known JWS algorithm")
            .to_crypto()
            .expect("the key's own alg maps to a crypto algorithm");
        KrypteringSigner::new(&self.session, &self.key_label, alg)
            .map_err(|e| Error::new(code::CONFIGURATION, format!("the token key: {e}")))
    }

    /// The native kryptering handle for the JAR adapter and the
    /// algorithm audit's oracle: the key's own mechanism, not a generic
    /// ECDSA. A fresh handle (the mechanism is re-selected from the
    /// curve) — Pkcs11Signer is not Clone, so this is the per-operation
    /// form.
    pub fn inner_kryptering_signer(&self) -> Result<KrypteringSigner> {
        self.mechanism_signer()
    }

    /// The token's Arc'd session (the mechanism audit's oracle — a
    /// second provider against the same token is a second LOGIN, which
    /// PKCS#11 forbids: the counterweight must ride the provider's own
    /// session).
    pub fn token_session(&self) -> std::sync::Arc<Pkcs11Session> {
        self.session.clone()
    }
}

/// The tokens logged in to during startup, so that keys on one token share
/// its session. PKCS#11 login state belongs to the application and the
/// token, not to the session: a second `C_Login` on the same token fails
/// with `CKR_USER_ALREADY_LOGGED_IN` without checking the PIN (PKCS#11
/// v2.40 §5.6, `C_Login`).
#[derive(Default)]
pub struct Pkcs11Tokens(Vec<Token>);

struct Token {
    module: PathBuf,
    slot: u64,
    pin: Option<String>,
    /// The token's session is Arc'd (the algorithm-agility audit): the
    /// provider clones the Arc, and the fresh signer handle opens per
    /// operation from the key's curve — the session is shared, the
    /// handle is not.
    session: std::sync::Arc<Pkcs11Session>,
}

impl Pkcs11Tokens {
    /// Open the session (or reuse the token's), find the key, and read the
    /// public JWK: startup work, so a misconfigured module/key fails fast
    /// at boot — never at first issuance. `section` names the configuration
    /// section in refusals.
    pub fn signer(&mut self, section: &str, cfg: &Pkcs11Cfg) -> Result<Pkcs11SignerProvider> {
        let session = self.session(section, cfg)?;

        // The public JWK from the token (public material): the private
        // key never leaves it. Issue #78: the token key's OWN curve names
        // its algorithm — a P-384 key (a 97-byte point) signs ES384 via
        // kryptering's ECDSA-SHA384 mechanism; kryptering validates the
        // curve (CKA_EC_PARAMS) against the mechanism at handle time.
        let public = public_jwk(section, session.as_ref(), &cfg.key_label, &cfg.kid)?;
        let alg = public
            .alg
            .as_deref()
            .ok_or_else(|| Error::configuration("the token key's algorithm did not resolve"))?;
        // The startup check: the mechanism resolves for THIS key's
        // curve at handle time (a misconfigured module/key fails fast
        // at boot — never at first issuance). The provider then carries
        // the session, NOT the handle: the mechanism re-selects per
        // operation (the algorithm-agility audit).
        let algorithm = jose_rs::JwsAlgorithm::from_str(alg)
            .expect("the key's curve maps to a known JWS algorithm")
            .to_crypto()
            .expect("the key's curve maps to a crypto algorithm");
        KrypteringSigner::new(session.as_ref(), &cfg.key_label, algorithm)
            .map_err(|e| Error::configuration(format!("{section} key {:?}: {e}", cfg.key_label)))?;

        // The algorithm is NOT pinned at construction alone (the
        // algorithm-agility audit): the provider carries the session +
        // label so the mechanism re-selects per operation from the
        // key's curve — the same agility the software signer has.
        Ok(Pkcs11SignerProvider {
            public,
            session,
            key_label: cfg.key_label.clone(),
        })
    }

    /// The authenticated session on the token `cfg` selects.
    fn session(&mut self, section: &str, cfg: &Pkcs11Cfg) -> Result<std::sync::Arc<Pkcs11Session>> {
        if !Path::new(&cfg.module_path).is_file() {
            return Err(Error::configuration(format!(
                "{section}.module_path {} is not a file",
                cfg.module_path
            )));
        }
        let module = Path::new(&cfg.module_path).canonicalize().map_err(|e| {
            Error::configuration(format!("{section} module {}: {e}", cfg.module_path))
        })?;
        let started = std::time::Instant::now();
        let provider = match cfg.slot_id {
            Some(slot) => Pkcs11Provider::new_with_slot_id(&module, slot),
            None => Pkcs11Provider::new(&module),
        }
        .map_err(|e| Error::configuration(format!("{section} module {}: {e}", cfg.module_path)))?;
        let elapsed = started.elapsed();
        if elapsed > std::time::Duration::from_secs(5) {
            // kryptering has no logging dependency — the caller warns.
            tracing::warn!(
                seconds = elapsed.as_secs(),
                "pkcs11 module initialization was slow (a healthy local SoftHSM takes milliseconds; a network HSM client should be well under a second)"
            );
        }

        // The resolved slot, not the configured one: an absent slot_id and
        // an explicit one can select the same token.
        let slot = provider.slot_id();
        if let Some(index) = self
            .0
            .iter()
            .position(|token| token.module == module && token.slot == slot)
        {
            // The token would not check this PIN, so a different one is
            // refused here.
            if self.0[index].pin != cfg.pin {
                return Err(Error::configuration(format!(
                    "{section}.pin differs from the PIN already used for the same token (slot {slot})"
                )));
            }
            return Ok(self.0[index].session.clone());
        }

        let session = match cfg.pin.as_deref() {
            Some(pin) => provider.open_session(pin),
            None => provider.open_session_bytes(b""),
        }
        .map_err(|e| Error::configuration(format!("{section} session on slot {slot}: {e}")))?;
        self.0.push(Token {
            module,
            slot,
            pin: cfg.pin.clone(),
            session: std::sync::Arc::new(session),
        });
        Ok(self.0.last().expect("just pushed").session.clone())
    }
}

impl Signer for Pkcs11SignerProvider {
    /// The token key's own algorithm — derived from its curve at
    /// provider construction (P-256 → ES256, P-384 → ES384).
    fn alg(&self) -> &'static str {
        match self.public.crv.as_deref() {
            Some("P-384") => "ES384",
            _ => "ES256",
        }
    }

    /// Compact JWT: kryptering digests (the mechanism's hash — SHA-256
    /// for ES256, SHA-384 for ES384) and C_Signs, returning raw
    /// `r || s` (RFC 7515 §5.2's exact shape — kryptering validates the
    /// length); the compact form is assembled here.
    fn sign(&self, header: &jose_rs::JoseHeader, payload: &[u8]) -> Result<String> {
        use kryptering::Signer as _;
        // RFC 7515 §5.2: the JWS Signing Input is the ASCII
        // `b64(header) || "." || b64(payload)` — kryptering prehashes
        // with the mechanism the key's curve selected and C_Signs
        // exactly those bytes (raw `r || s` out).
        let header_bytes =
            serde_json::to_vec(header).map_err(|e| Error::invalid_input(format!("{e}")))?;
        let h = siros_issuer_core::sdjwt_issue::b64u(&header_bytes);
        let p = siros_issuer_core::sdjwt_issue::b64u(payload);
        let signing_input = format!("{h}.{p}");
        // The algorithm-agility audit: the mechanism is re-selected per
        // operation from the key's curve (a P-384 key signs ECDSA-SHA384
        // here), so a stale handle after a key swap is never used
        // silently — the same agility the software signer has.
        let signature = self
            .mechanism_signer()?
            .sign(signing_input.as_bytes())
            .map_err(|e| Error::new(code::TRANSPORT, format!("pkcs11 signing: {e}")))?;
        let s = siros_issuer_core::sdjwt_issue::b64u(&signature);
        Ok(format!("{h}.{p}.{s}"))
    }

    /// RFC 9052 Sig_structure (mdoc issuerAuth, status CWTs): the tbs
    /// bytes signed raw — the same C_Sign, no JWS envelope.
    fn sign_raw(&self, tbs: &[u8]) -> Result<Vec<u8>> {
        use kryptering::Signer as _;
        self.mechanism_signer()?
            .sign(tbs)
            .map_err(|e| Error::new(code::TRANSPORT, format!("pkcs11 raw signing: {e}")))
    }

    /// The token's public key as a JWK (`kid` from configuration).
    fn public_jwk(&self) -> Result<jose_rs::jwk::Jwk> {
        Ok(self.public.clone())
    }
}

/// Read the token's public key (found by the private key's label) and
/// convert it to a P-256 JWK. Public material only.
fn public_jwk(
    section: &str,
    session: &Pkcs11Session,
    label: &str,
    kid: &str,
) -> Result<jose_rs::jwk::Jwk> {
    let handle = session
        .find_public_key(label)
        .map_err(|e| Error::configuration(format!("{section} public key {label:?}: {e}")))?;
    let inner = session.session();
    let guard = inner
        .lock()
        .map_err(|e| Error::configuration(format!("pkcs11 session lock poisoned: {e}")))?;
    use cryptoki::object::AttributeType;
    let attributes = guard
        .get_attributes(handle, &[AttributeType::EcPoint])
        .map_err(|e| Error::configuration(format!("reading the public key: {e}")))?;
    let mut ec_point = None;
    for attribute in attributes {
        if let cryptoki::object::Attribute::EcPoint(bytes) = attribute {
            ec_point = Some(bytes);
        }
    }
    let ec_point =
        ec_point.ok_or_else(|| Error::configuration("the public key has no CKA_EC_POINT"))?;
    // SEC1 uncompressed point: 0x04 || X || Y — 65 bytes for P-256, 97
    // for P-384 (issue #78). PKCS#11 v2.40 publishes CKA_EC_POINT
    // **DER-encoded** — most vendors (incl. SoftHSM) wrap it in an OCTET
    // STRING (`04 41 <point>` for P-256, `04 61 <point>` for P-384); a
    // raw point is accepted too.
    let mut point: &[u8] = ec_point.as_ref();
    if point.len() == 67 && point[0] == 0x04 && point[1] == 65 {
        point = &point[2..];
    }
    if point.len() == 99 && point[0] == 0x04 && point[1] == 97 {
        point = &point[2..];
    }
    let bytes: &[u8] = point;
    if bytes[0] != 0x04 {
        return Err(Error::configuration(
            "the token's public key is not an uncompressed EC point",
        ));
    }
    // The point length names the curve (32/48-byte coordinates); the
    // curve names the algorithm — one truth, the same as every key.
    let (crv, alg, coord_len) = match bytes.len() {
        65 => ("P-256", "ES256", 33usize),
        97 => ("P-384", "ES384", 49),
        other => {
            return Err(Error::configuration(format!(
                "the token's public key point is {other} bytes — neither P-256 (65) nor P-384 (97)"
            )))
        }
    };
    let (x, y) = (&bytes[1..coord_len], &bytes[coord_len..]);
    serde_json::from_value(serde_json::json!({
        "kty": "EC",
        "crv": crv,
        "x": siros_issuer_core::sdjwt_issue::b64u(x),
        "y": siros_issuer_core::sdjwt_issue::b64u(y),
        "kid": kid,
        "alg": alg,
        "use": "sig",
    }))
    .map_err(|e| Error::configuration(format!("public jwk: {e}")))
}
