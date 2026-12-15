//! Service configuration (design §4.3). TOML, matching verifier-core's
//! deployment schema convention. Deployment settings never leak into the
//! core.

use serde::Deserialize;
use siros_issuer_core::{Error, Result};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// OpenTelemetry-line observability (gap 5): `[telemetry]` — the
    /// tracing spine (EnvFilter/RUST_LOG) + the optional OTLP exporter
    /// (the `otlp` feature; the endpoint without the feature refuses
    /// at startup). Absent ⇒ logs only.
    #[serde(default)]
    pub telemetry: crate::telemetry::TelemetryCfg,
    /// The issuer's own identity and its metadata posture.
    pub issuer: IssuerCfg,
    /// The signing surfaces (§11.1): the credential key (file or PKCS#11), its
    /// chain, the signed-metadata key, and the request-encryption key.
    #[serde(default)]
    pub signing: SigningCfg,
    /// The authorization server surface (§12.2): pre-registered clients, the scope
    /// map, the client-auth and attestation postures, the grants.
    #[serde(default)]
    pub authorization: AuthorizationCfg,
    /// The working catalog's source (§8.1): exactly one of a static fixture dir or
    /// live registry mirrors — anything else refuses at startup.
    #[serde(default)]
    pub catalog: CatalogCfg,
    /// The session store backend (§6.4): absent = in-memory (tests, single-process
    /// dev); `[storage.mongodb]` = the multi-replica production store.
    #[serde(default)]
    pub storage: StorageCfg,
    /// Wallet-surface rate limiting (§11): vc's defaults unless set.
    #[serde(default)]
    pub rate_limit: crate::rate_limit::RateLimitCfg,
    /// The ZK layer (§8.3): the circuit catalog, the rulebooks, the seed providers,
    /// the auxiliary-data advertisement.
    #[serde(default)]
    pub zk: ZkCfg,
    /// The issuance posture (§7): credential lifetimes, batch and deferred
    /// issuance, the response metadata knob.
    #[serde(default)]
    pub issuance: IssuanceCfg,
    /// The service's own knobs (§4): the bind, the concurrency ceiling, the body
    /// limit.
    #[serde(default)]
    pub service: ServiceCfg,
    /// The session machine's knobs (§6): TTLs, retention, the vault key, the
    /// tx_code grinding lockout, the nonce ring.
    #[serde(default)]
    pub session: SessionCfg,
    /// The siros-status-service (§9): allocation and revocation. Absent: issuance
    /// fails closed (no revocation handle).
    #[serde(default)]
    pub status_service: Option<StatusServiceCfg>,
    /// The go-trust PDP (§11): every issuance decision crosses it, fail-closed.
    /// Absent: every decision is `pdp_unavailable`.
    #[serde(default)]
    pub pdp: Option<PdpCfg>,
}

/// `[authorization.pre_auth_binding]` (§6.5 v2): the pre-authorized
/// grant's strong binding.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreAuthBindingCfg {
    /// The credential configuration the wallet must **present** (the
    /// PID, resolved from the catalog for the DCQL request — the
    /// presented credential, not the one being issued).
    pub presentation_credential: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationCfg {
    /// **Pre-auth strong binding (design §6.5 v2)**: present ⇒ the
    /// pre-authorized grant demands a presentation before token
    /// issuance. A bound session starts `awaiting_authorization` — the
    /// code claim requires `offered`, so the existing state machine
    /// enforces presentation-before-redemption with no new states. The
    /// integrator supplies the `identity_match` rule per session (vc
    /// `PrepareIssuance`: required, not omittable — an unbound issuance
    /// is the plain pre-authorized grant, asked for by name). Absent ⇒
    /// the v1 pre-auth behavior (the conformance profile).
    #[serde(default)]
    pub pre_auth_binding: Option<PreAuthBindingCfg>,
    /// Mode A login handoff target (design §7.2). None: wallet-initiated
    /// issuance is disabled (the authorize endpoint refuses).
    pub login_url: Option<String>,
    /// Pre-registered clients (design §12.2, resolved): client_id → JWK
    /// set + redirect_uri allowlist. The OIDF issuer plan verifies
    /// private_key_jwt against these.
    #[serde(default)]
    pub clients: crate::client_auth::ClientRegistry,
    /// §5.1.2 scope-based credential requests: scope →
    /// credential_configuration_id (the OIDF plan's client.scope form).
    #[serde(default)]
    pub scopes: std::collections::HashMap<String, String>,
    /// The attestation policy layer (vc translation): rules = default-open
    /// wildcard rules; a PDP provider is the production path.
    #[serde(default)]
    pub attestation: AttestationCfg,
    /// The client-authentication posture for the **pre-authorized grant**
    /// (issue #6): `required` (the default — the conformance profile's
    /// private_key_jwt/WIA on every token request) or `optional` (vc's
    /// deployment posture: the single-use pre-authorized code — hashed
    /// at rest, atomically claimed — plus the optional tx_code is the
    /// security mechanism, and wallet engines de-facto send no client
    /// auth on this grant). Optional ≠ unauthenticated-anarchy: an
    /// auth method PRESENT is still verified, and a bad assertion
    /// refuses — only ABSENCE is tolerated. The authorization_code
    /// grant never relaxes (its client was authenticated at PAR).
    #[serde(default)]
    pub pre_authorized_client_auth: PreAuthorizedClientAuth,
    /// RFC 6749 §6 refresh tokens (design §12.1's third grant, gap 1):
    /// absent ⇒ the refresh_token grant is OFF — `unsupported_grant_type`
    /// at /token, no refresh token minted, nothing advertised in the AS
    /// metadata (every existing deployment unchanged). Present ⇒
    /// enabled: DPoP-bound token issuances mint a refresh token
    /// (sender-constrained to the issuance-time key — ARF 3.0
    /// §6.6.6.2.2, vc's posture; an unbound session's token could never
    /// be refreshed, so none is minted) and the grant rotates it
    /// single-use.
    #[serde(default)]
    pub refresh_token: Option<RefreshTokenCfg>,
}

/// The refresh-token grant's deployment configuration (gap 1).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshTokenCfg {
    /// Seconds a refresh token lives; each rotation extends it.
    pub duration: i64,
}

/// The pre-authorized grant's client-auth posture (issue #6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PreAuthorizedClientAuth {
    /// Client auth required on every token request (the conformance
    /// profile — the OIDF issuer plan always speaks private_key_jwt).
    #[default]
    Required,
    /// Absence tolerated on the pre-authorized grant (vc's posture);
    /// presence still verified.
    #[serde(rename = "optional")]
    Optional,
}

/// A rulebook (design §8.3 item 5): the bundle that makes a credential
/// ZK-provable. **General**: a rulebook governs any set of credentials,
/// binds them to zk proof systems (resolved through the circuit catalog,
/// §8.3 item 1), and carries the auxiliary-data plan. nym_auth is rulebook
/// #1 — configured here as data; new rulebooks need no code changes
/// unless they need a new derivation primitive.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulebookCfg {
    /// The credential configuration ids (vct / doctype) this rulebook
    /// governs. General: a rulebook may govern several; a credential may
    /// match at most one (ambiguity is a startup refusal).
    #[serde(default)]
    pub credentials: Vec<String>,
    /// The zk proof systems the credentials are provable under (e.g.
    /// "vega-mc"). The circuit catalog resolves their issuance parameters
    /// (§8.3 item 1); this is the general proof-system binding, never a
    /// credential name.
    #[serde(default)]
    pub zk_systems: Vec<String>,
    /// Optional pinned salt length (vc `zk_salt_bytes` override): stands
    /// in when the catalog cannot answer (unreachable, system not
    /// published), wins-but-logs against a disagreeing live answer, and
    /// **never** overrides a live catalog refusal.
    #[serde(default)]
    pub pinned_salt_bytes: Option<usize>,
    /// Auxiliary data: to_wallet entries (openings the issuer derives and
    /// returns) and to_issuer entries (commitments the wallet sends).
    #[serde(default)]
    pub auxiliary_data: AuxiliaryDataCfg,
}

/// Auxiliary data configuration (vc `AuxiliaryDataSupported` shape).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuxiliaryDataCfg {
    /// The openings the issuer derives and returns (the Credential Auxiliary Data
    /// extension): each entry's commitment rides the credential at its path, the
    /// opening rides the response (encrypted — never in the clear).
    #[serde(default)]
    pub to_wallet: Vec<AuxiliaryEntryCfg>,
    /// The commitments the wallet sends in its key proofs (the extension's entries
    /// ride the verified proofs); the credential carries them at their path — only
    /// when sent (the removal rule: a source value at an entry's path never rides).
    #[serde(default)]
    pub to_issuer: Vec<AuxiliaryEntryCfg>,
}

/// One auxiliary-data entry (vc `AuxiliaryDataEntry`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuxiliaryEntryCfg {
    /// sha-256 (the one alg the extension defines).
    pub alg: String,
    /// The claims path the commitment is written to.
    pub path: Vec<String>,
    /// How the opening is derived (to_wallet only).
    #[serde(default)]
    pub opening: Option<OpeningCfg>,
    /// How the commitment is encoded in the document claim.
    #[serde(default)]
    pub encoding: Option<String>,
    /// `unique` (vc #854/siros-vc PR #19, issue #69): the commitment is
    /// unique per key value — `key` lists the credential claims that
    /// key the record (none = one commitment per entry across all
    /// subjects; one claim; or several). The issuer reserves the first
    /// commitment per key value as the last step before signing, keeps
    /// the record once the credential issues (all-or-none per
    /// credential; a failed issuance records nothing), and refuses a
    /// different commitment for a recorded value —
    /// `auxiliary_data_conflict` on a to_issuer entry,
    /// `credential_request_denied` on a to_wallet entry.
    #[serde(default)]
    pub unique: Option<UniqueCfg>,
}

/// The uniqueness key of an entry (vc #854's `unique`): the credential
/// claims whose values key the record.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UniqueCfg {
    /// The key claims' paths, in order (none = a single record for the
    /// entry). Each names a declared claim; the entry's own path must
    /// not appear among them.
    #[serde(default)]
    pub key: Vec<Vec<String>>,
}

/// How a to_wallet opening is derived (vc `OpeningArgs`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpeningCfg {
    #[default]
    None,
    Hkdf {
        secret_b64url: String,
        inputs: Vec<String>,
        bytes: usize,
    },
    Random {
        bytes: usize,
    },
    Claim {
        input: String,
    },
    /// A `SeedProvider` ref (§8.3 item 2): the opening derives from a
    /// named provider's secret — HKDF with **domain separation**: `info`
    /// (the role-binding strings: rulebook + credential + transform)
    /// and `inputs` (the source-claim names) both ride the derivation,
    /// so one provider secret never serves two roles unseparated. The
    /// in-line `hkdf`/`random` shapes remain for fixtures/dev; a
    /// provider ref is the production path — never a secret in config.
    Seed {
        provider: String,
        info: Vec<String>,
        inputs: Vec<String>,
        bytes: usize,
    },
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AttestationCfg {
    /// vc's rule shape as native config; empty = default open.
    #[serde(default)]
    pub rules: Vec<crate::client_auth::AttestationRule>,
    /// Route tier authorization through the PDP instead of local rules.
    #[serde(default)]
    pub use_pdp: bool,
    /// **Wallet attestation auth (WIA/KA)**: present ⇒ the token endpoint
    /// accepts attestation-based client auth (`OAuth-Client-Attestation`
    /// headers per draft-ietf-oauth-attestation-based-client-auth §3.1,
    /// PoP required; the legacy form-body mode has no PoP), on the same
    /// policy layer as the rules above. Absent ⇒ private_key_jwt only
    /// (the conformance profile). The WIA's signature verifies locally
    /// (x5c/jwk/kid+JWKS), wallet-provider trust goes to go-trust
    /// (action `wallet_provider`), then the tier policy.
    #[serde(default)]
    pub wallet: Option<WalletAttestationCfg>,
}

/// `[authorization.attestation.wallet]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletAttestationCfg {
    /// The WIA trust model to accept (design §12.1, vc's Mode): "etsi"
    /// (x5c-based), "ietf" (iss/JWKS-based), or empty = either.
    #[serde(default)]
    pub mode: String,
}

/// The ZK layer's deployment configuration (design §8.3): where circuit
/// constraints come from, and the rulebooks. General: systems and
/// rulebooks are data — the code is the engine.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ZkCfg {
    /// The circuit catalog (§8.3 item 1): the source of zk issuance
    /// parameters. Exactly one source mode, like `[catalog]`.
    #[serde(default)]
    pub circuits: ZkCircuitsCfg,
    /// Rulebooks (§8.3 item 5): name → bundle. nym_auth is #1.
    #[serde(default)]
    pub rulebooks: std::collections::HashMap<String, RulebookCfg>,
    /// Advertise `auxiliary_data_supported` (the Credential Auxiliary
    /// Data extension, §8.3 item 3) on rulebook-governed configurations,
    /// derived from each rulebook's `[zk.rulebooks.<name>].auxiliary_data`
    /// at startup. **Default false** — the OIDF metadata schema's 1.0
    /// branch has no such member (an extra member warns as an unknown
    /// extension), so the conformance profile's metadata stays
    /// byte-identical with the toggle off; deployments with wallets that
    /// read the extension turn it on.
    #[serde(default)]
    pub advertise_auxiliary_data: bool,
    /// Seed providers (§8.3 item 2): name → provider. Rulebook openings
    /// may reference a provider (`opening = {seed = …}`) instead of an
    /// in-line secret — production rulebooks want secret-manager refs,
    /// never secrets in config.
    #[serde(default)]
    pub seeds: std::collections::HashMap<String, SeedProviderCfg>,
}

/// One seed provider (§8.3 item 2, `SeedProvider`): generation and
/// derivation of the secrets rulebooks need. The v1 provider is
/// file-backed — the secret lives in a file the service reads (0600,
/// deployment-managed: a mounted secret, not config), and every
/// derivation is HKDF with domain separation (`info` binds rulebook +
/// credential + purpose), so one file secret never serves two roles
/// unseparated.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedProviderCfg {
    /// The file holding the provider secret (raw bytes; 0600, deployment
    /// managed). Loaded at startup — a missing/unreadable file is a
    /// startup refusal, fail-closed like every other secret.
    pub secret_path: String,
}

/// Storage configuration (design §6.4): the session store backend —
/// MongoDB is the production deployment, the in-memory store the default
/// (tests, single-process dev). One backend, exclusively.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StorageCfg {
    /// The MongoDB connection: present ⇒ the Mongo backend serves
    /// `SessionStore` (database/collection are the deployment's clean
    /// separation — one tenant per database, purely from config).
    /// Absent ⇒ in-memory.
    #[serde(default)]
    pub mongodb: Option<MongoCfg>,
}

/// `[storage.mongodb]`.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct MongoCfg {
    /// The connection URI (`mongodb://…`). HTTP-only URIs are refused
    /// in production by the URL policy; `mongodb+srv` needs the
    /// dns-resolver feature — the default service build resolves
    /// hostnames via the URI's.
    pub uri: String,
    /// One tenant per database, purely from config (design §6.4).
    pub database: String,
    /// The sessions collection.
    #[serde(default = "default_sessions_collection")]
    pub collection: String,
}
fn default_true() -> bool {
    true
}

fn default_sessions_collection() -> String {
    "sessions".to_owned()
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ZkCircuitsCfg {
    /// Static fixture mode (air-gapped / tests): a directory of circuit
    /// manifest JSON files, loaded at startup.
    pub static_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningCfg {
    /// Path to the SD-JWT signing key (JWK JSON). Absent: an ephemeral
    /// dev key is generated at startup and the credential_issuer metadata
    /// advertises it — fine for development, never for production.
    pub jwk_path: Option<std::path::PathBuf>,
    /// The PKCS#11 (HSM) signing provider (design §11.1): present ⇒ the
    /// token's key signs every issuer signature (the metadata excepted
    /// when it has its own key below) and **`jwk_path` must be
    /// absent** — one signing key, one provider, and an HSM deployment
    /// must never silently fall back to a file key.
    #[serde(default)]
    pub pkcs11: Option<crate::pkcs11::Pkcs11Cfg>,
    /// Request-encryption key (JWK JSON): published as
    /// credential_request_encryption.jwks, used to decrypt wallet
    /// requests sent as application/jwt (Final §8.2/§12.2.4). Absent:
    /// credential_request_encryption is omitted from metadata (the
    /// metadata suite warns then, in plain variants).
    pub request_encryption_jwk_path: Option<std::path::PathBuf>,
    /// The issuer's certificate chain (PEM, leaf first): the mdoc
    /// IssuerSigned x5chain. Required for mso_mdoc issuance.
    pub cert_chain_path: Option<std::path::PathBuf>,
    /// A separate key (JWK JSON) for the signed credential-issuer
    /// metadata (Final §12.2.2) only. Absent: the issuing key signs it.
    /// A trust framework may anchor the metadata signer on a different
    /// list than the attestation signer (WE BUILD: the WRP access
    /// certificate on the WRPAC Providers list). Must come with
    /// `metadata_cert_chain_path`.
    #[serde(default)]
    pub metadata_jwk_path: Option<std::path::PathBuf>,
    /// The metadata key on a PKCS#11 token instead of in a file: the same
    /// provider selection as `pkcs11`, and mutually exclusive with
    /// `metadata_jwk_path`. May be on the same token as `pkcs11`. Must come
    /// with `metadata_cert_chain_path`.
    #[serde(default)]
    pub metadata_pkcs11: Option<crate::pkcs11::Pkcs11Cfg>,
    /// The metadata key's certificate chain (PEM, leaf first): the
    /// signed metadata's x5c. Required with, and only with, a metadata key
    /// (`metadata_jwk_path` or `metadata_pkcs11`).
    #[serde(default)]
    pub metadata_cert_chain_path: Option<std::path::PathBuf>,
    /// The signature algorithms the proof, DPoP, client-assertion and
    /// attestation endpoints ACCEPT from wallets and clients (issue
    /// #78): advertised verbatim in the issuer and AS metadata
    /// (`proof_signing_alg_values_supported`,
    /// `dpop_signing_alg_values_supported`, the client-attestation
    /// lists). JOSE names from this build's vocabulary (ES256, ES384).
    /// NOT the credential signing algorithm — that is the signing key's
    /// own curve, never configured apart from it. Default: both.
    #[serde(default = "default_accepted_algs")]
    pub accepted_algs: Vec<String>,
    /// The curve of the ephemeral development signing key generated when
    /// no `jwk_path` and no `pkcs11` are configured (issue #78): "P-256"
    /// (the default) or "P-384" — a development-only knob; restarts
    /// rotate the key either way.
    #[serde(default = "default_dev_key_curve")]
    pub dev_key_curve: String,
    /// The curve of the ephemeral response-encryption key (verifier-core
    /// #165's pattern): absent = P-256 (the default — the German V-14
    /// mandate), "P-384" = the P-384-minimum spec move. The response
    /// JWE's ephemeral key is generated on this curve; unknown curves
    /// refuse at arm.
    #[serde(default)]
    pub response_encryption_curve: Option<String>,
}

/// The accepted-algs default (issue #78): this build's full vocabulary —
/// the verification paths accept both, and the metadata advertises both.
fn default_accepted_algs() -> Vec<String> {
    vec!["ES256".to_owned(), "ES384".to_owned()]
}

fn default_dev_key_curve() -> String {
    "P-256".to_owned()
}

/// The struct-level default agrees with the serde field defaults
/// (issue #78): a config without a `[signing]` section accepts both
/// algorithms and develops on P-256 — every construction route the
/// same posture.
impl Default for SigningCfg {
    fn default() -> Self {
        Self {
            jwk_path: None,
            pkcs11: None,
            request_encryption_jwk_path: None,
            cert_chain_path: None,
            metadata_jwk_path: None,
            metadata_pkcs11: None,
            metadata_cert_chain_path: None,
            accepted_algs: default_accepted_algs(),
            dev_key_curve: default_dev_key_curve(),
            response_encryption_curve: None,
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IssuanceCfg {
    /// SD-JWT VC lifetime (`exp` − `iat`).
    #[serde(default = "default_credential_validity")]
    pub credential_validity_seconds: i64,
    /// The access token's TTL (Final §7.1).
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl_seconds: i64,
    /// The c_nonce freshness window (Final §7.1).
    #[serde(default = "default_c_nonce_ttl")]
    pub c_nonce_ttl_seconds: i64,
    /// Batch issuance (Final §12.2.2): the advertised `batch_size`,
    /// enabling the batch endpoint. Absent = batch issuance not
    /// supported (the metadata omits `batch_credential_issuance` and
    /// the suite's batch module skips — permitted). Must be ≥ 2.
    #[serde(default)]
    pub batch_size: Option<u32>,
    /// Deferred issuance (design §7.6, Final §9): when true, `/credential`
    /// arms a `transaction_id` and answers pending (`{transaction_id,
    /// interval}`) instead of issuing; the wallet polls
    /// `/deferred-credential`. Advertises `deferred_credential_endpoint`.
    #[serde(default)]
    pub deferred: bool,
    /// Final §9 `interval` guidance (seconds) in the pending response.
    #[serde(default = "default_deferred_interval")]
    pub deferred_interval_seconds: u64,
    /// Issue #41 (OpenID4VCI 1.0 ID1 §12.2.4; vc's
    /// `Delivery.EmitCredentialMetadataOnResponse`, the
    /// ported-semantics reference — design doc Appendix A; default
    /// false): emit the response-level `credential_metadata`
    /// display members — `display` (the localized display objects) and
    /// `claims` (the §12.2.4 Appendix B.2 claim descriptions), mapped
    /// from the credential's TS11 catalog document — alongside
    /// `auxiliary_data` on Credential Responses. Off by default: the
    /// members are an extension of the Final's response shape, and the
    /// OIDF suite's response schema has a closed member set (a
    /// `credential_metadata` on a non-rulebook credential is an
    /// unknown member — the conformance fixture leaves this unset). A
    /// deployment serving wallets that render from the response (the
    /// gdc web wallet's `DisplayOnlyCredentialMetadataSerializer`)
    /// opts in.
    #[serde(default)]
    pub emit_credential_metadata_on_response: bool,
}

fn default_deferred_interval() -> u64 {
    5
}

fn default_credential_validity() -> i64 {
    3600
}
fn default_access_token_ttl() -> i64 {
    300
}
fn default_c_nonce_ttl() -> i64 {
    300
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerCfg {
    /// HTTPS, or HTTP on loopback for development.
    pub url: String,
    /// What a wallet shows as the issuer: the issuer-level `display`
    /// name of the metadata (OID4VCI 1.0 Final §12.2.4). Presentation
    /// only — `url` stays the identifier. Omitted when unset.
    #[serde(default)]
    pub display_name: Option<String>,
    /// The authorization servers advertised in the credential-issuer metadata
    /// (Final §12.2.1).
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    /// The response-encryption posture (issue #21): the issuer
    /// ANNOUNCES and REQUIRES encrypted credential responses by
    /// default — encryption is used as much as possible. An explicit
    /// `false` opts the deployment out (the conformance profile's
    /// plain variant; a wallet fleet that cannot). `false` together
    /// with a to_wallet auxiliary-data plan is a CONFIGURATION ERROR
    /// at startup (api::validate_response_encryption): an opening
    /// never crosses the wire in the clear, whatever the knob says.
    #[serde(default = "default_true")]
    pub response_encryption_required: bool,
    /// The ARF embedded disclosure policies (gap 3): per-credential
    /// tables `[issuer.disclosure_policies.<credential_id>]`, the
    /// vc/ARF shape (CIR 2024/2979 Annex III; ETSI TS 119 472-3 §4.2.5).
    /// Absent by default — the conformance schema's closed set is only
    /// exercised when a deployment configures one.
    #[serde(default)]
    pub disclosure_policies:
        std::collections::BTreeMap<String, siros_issuer_core::oid4vci::DisclosurePolicy>,
    /// Local-test-only: allow plain-HTTP non-loopback URLs (the conformance
    /// compose network). The verifier-core conformance fixtures carry the
    /// same escape hatch (allow_invalid_status_list_certificates). Never
    /// set this outside a test deployment.
    #[serde(default)]
    pub allow_insecure_url: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CatalogCfg {
    /// TS11 registry mirrors, tried in order; the first that answers wins
    /// (design §8.1). Empty when `static_dir` is used.
    #[serde(default)]
    pub mirrors: Vec<String>,
    /// Development/fixture mode: load the catalog from this directory and
    /// never touch the network. Exactly one of this and `mirrors` is valid.
    pub static_dir: Option<PathBuf>,
    /// The serve selection (issue #76): only these credential types are
    /// loaded, resolved, and advertised — the deployment's allow-list
    /// against a full registry mirror (a credential is selected when
    /// its IDENTIFIER — the vct or doctype — or its SCHEMA ID appears
    /// here). A full-registry mirror legitimately carries entries the
    /// deployment never issues (two PID mdoc schemas share the doctype
    /// `eu.europa.ec.eudi.pid.1`, a collision a non-PID deployment does
    /// not serve); the selection keeps the fail-closed collision check
    /// for the types actually served. A listed name the mirror does not
    /// carry is a startup error — never a silently empty catalog. The
    /// identifier collisions WITHIN the selected set still refuse.
    ///
    /// **REQUIRED for live-mirror deployments** (the operator's
    /// directive: a registry is not assumed duplicate-free — the issuer
    /// MUST be configured with the list of supported VCTs that
    /// determines what to issue). Also a security control: an issuer
    /// must never accidentally issue a credential type it was not
    /// configured for — nothing outside this list is loaded, advertised,
    /// resolved, or issued. Empty (unset) on a mirror deployment is a
    /// startup refusal naming this requirement; the fixture mode
    /// (`static_dir`) does not require it (the fixture IS the list).
    #[serde(default)]
    pub serve: Vec<String>,
    /// Refresh interval for the working catalog. 0 disables refresh.
    #[serde(default = "default_refresh_seconds")]
    pub refresh_seconds: u64,
}

fn default_refresh_seconds() -> u64 {
    300
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceCfg {
    /// The service's bind address.
    pub bind: String,
    /// D7 (deployability): the in-flight ceiling — over it, the
    /// service answers 503 `temporarily_unavailable` instead of
    /// queueing work it cannot finish. 0 = unlimited (the default:
    /// no operator choice, no behavior change).
    #[serde(default)]
    pub max_concurrency: usize,
    /// D6 (deployability): the request body limit in bytes, applied
    /// explicitly (axum's own default is 2 MiB; this makes it a
    /// documented, configurable operator choice).
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

fn default_max_body_bytes() -> usize {
    2 * 1024 * 1024
}

impl Default for ServiceCfg {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8080".to_owned(),
            max_concurrency: 0,
            max_body_bytes: default_max_body_bytes(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionCfg {
    /// The session TTL default (D17).
    pub default_ttl_seconds: u64,
    /// The session TTL ceiling (D17).
    pub max_ttl_seconds: u64,
    /// The finalized session's retention window (the subject data's bounded
    /// retention; the sweeper purges after it).
    pub retention_after_final_seconds: u64,
    /// The retention sweeper's period (design §6.3): every pass expires
    /// TTL-lapsed sessions, purges sealed data off final records, and
    /// hard-deletes past `retention_after_final_seconds`. 0 disables
    /// the sweeper (expiry then happens lazily at access).
    #[serde(default = "default_sweep_interval_seconds")]
    pub sweep_interval_seconds: u64,
    /// D2 (deployability): the sealed-subject vault's persisted key —
    /// a 32-byte file. Absent: a per-process random key (the single-
    /// replica posture; a restart loses pending sealed sessions, and
    /// a second replica cannot unseal what the first sealed). Set it
    /// for any multi-replica deployment; the operator owns the file's
    /// secrecy (0600, or a secret manager in production).
    #[serde(default)]
    pub vault_key_path: Option<std::path::PathBuf>,
    /// D12 (deployability): the wrong-`tx_code` grinding threshold —
    /// the Nth wrong attempt against a pre-authorized code BURNS the
    /// code (fail-closed: a captured code cannot be ground for its
    /// whole TTL; the claim is single-use only on success, so nothing
    /// else bounded the grinding but the global token budget). 0 =
    /// unlimited (the old posture).
    #[serde(default = "default_tx_code_max_attempts")]
    pub tx_code_max_attempts: u32,
    /// D11 (deployability): the public-nonce ring size — how many live
    /// nonces the issuer remembers for proof verification. The
    /// hardcoded 8 let nine concurrent minters evict the first wallet's
    /// nonce mid-proof; size it for the real mint concurrency (the
    /// staleness check bounds it by `c_nonce_ttl_seconds`).
    #[serde(default = "default_public_nonce_slots")]
    pub public_nonce_slots: usize,
}

fn default_sweep_interval_seconds() -> u64 {
    60
}

fn default_public_nonce_slots() -> usize {
    8
}

fn default_tx_code_max_attempts() -> u32 {
    5
}

impl Default for SessionCfg {
    fn default() -> Self {
        Self {
            default_ttl_seconds: 300,
            max_ttl_seconds: 3600,
            retention_after_final_seconds: 86_400,
            sweep_interval_seconds: default_sweep_interval_seconds(),
            vault_key_path: None,
            public_nonce_slots: default_public_nonce_slots(),
            tx_code_max_attempts: default_tx_code_max_attempts(),
        }
    }
}

/// The status-service authentication and token surface (the operator's
/// directive): the client assertion — a JWK of the right shape signed
/// with the issuer's signing key — is the CORRECT way and the default;
/// the knobs make the pieces configurable.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusServiceCfg {
    /// The status AS (the token endpoint base): the client-assertion exchange's
    /// target.
    pub as_url: String,
    /// The status ingestion API base: allocation (`POST /allocate`) and updates
    /// ride it.
    pub ingestion_url: String,
    /// A dedicated signing key for the client assertions (a JWK file,
    /// 0600 deployment-managed): absent = the credential signer — the
    /// default, and the correct way (the assertion rides the hot
    /// signing generation: a reloaded key signs new assertions
    /// immediately).
    #[serde(default)]
    pub assertion_jwk_path: Option<std::path::PathBuf>,
    /// The client-assertion lifetime, seconds. Default 300.
    #[serde(default = "default_assertion_ttl_seconds")]
    pub assertion_ttl_seconds: i64,
    /// The AS's token endpoint path (appended to `as_url`).
    /// Default "/token" (siros-status-service's
    /// clientassertion.Verify checks BASE_URL + "/token").
    #[serde(default = "default_status_token_path")]
    pub token_path: String,
    /// A static bearer token (a file, 0600 deployment-managed — the
    /// mounted-secret discipline): present = the static posture, no
    /// client-assertion flow; absent = the assertion flow. For status
    /// services that take a simple token instead of the AS dance.
    #[serde(default)]
    pub static_token_path: Option<std::path::PathBuf>,
}

pub fn default_assertion_ttl_seconds() -> i64 {
    300
}

pub fn default_status_token_path() -> String {
    "/token".to_owned()
}

impl StatusServiceCfg {
    /// The startup validation (fail-closed, like every secret-bearing
    /// knob): the two auth postures are mutually exclusive — a static
    /// token beside a dedicated assertion key is a configuration that
    /// can only be a mistake.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.static_token_path.is_some() && self.assertion_jwk_path.is_some() {
            return Err(
                "[status_service]: static_token_path and assertion_jwk_path are two \
                 authentication postures — configure one"
                    .to_owned(),
            );
        }
        if self.assertion_ttl_seconds < 30 {
            return Err(
                "[status_service]: assertion_ttl_seconds must be at least 30 (a token \
                 that expires before the AS can verify it serves no one)"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdpCfg {
    /// The go-trust PDP's AuthZEN endpoint. Every issuance decision crosses it,
    /// fail-closed.
    pub url: String,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::configuration(format!("reading {}: {e}", path.display())))?;
        Self::from_toml_str(&text)
    }

    pub fn from_toml_str(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text)
            .map_err(|e| Error::configuration(format!("invalid configuration: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Fail-closed startup validation (design §11). With
    /// `allow_insecure_url`, plain-HTTP non-loopback URLs are accepted —
    /// a documented local-test escape hatch, never a production setting.
    fn validate(&self) -> Result<()> {
        let url_check = |label: &str, value: &str| -> Result<()> {
            let result = if self.issuer.allow_insecure_url {
                url::Url::parse(value)
                    .map(|_| ())
                    .map_err(|e| Error::configuration(format!("{label}: {e}")))
            } else {
                siros_verifier_core::ts11::https_url(value)
                    .map(|_| ())
                    .map_err(|e| Error::configuration(format!("{label}: {e}")))
            };
            result
        };
        url_check("issuer.url", &self.issuer.url)?;

        let has_mirrors = !self.catalog.mirrors.is_empty();
        let has_static = self.catalog.static_dir.is_some();
        if has_mirrors == has_static {
            return Err(Error::configuration(
                "catalog must have exactly one of static_dir (dev) or mirrors (live)",
            ));
        }
        // The operator's directive: a registry is not assumed
        // duplicate-free — the issuer MUST be configured with the list
        // of supported VCTs that determines what to issue. On a
        // live-mirror deployment an empty serve list is a startup
        // refusal (the fixture mode's own list is its static_dir).
        if has_mirrors && self.catalog.serve.is_empty() {
            return Err(Error::configuration(
                "catalog.serve must name the supported VCTs (identifier or schema id) a live-mirror deployment issues — a registry is not assumed duplicate-free, so the deployment's supported-VCT list is required",
            ));
        }
        for mirror in &self.catalog.mirrors {
            siros_verifier_core::ts11::https_url(mirror)
                .map_err(|e| Error::configuration(format!("catalog mirror {mirror}: {e}")))?;
        }
        for server in &self.issuer.authorization_servers {
            url_check("authorization server", server)?;
        }
        if let Some(status) = &self.status_service {
            url_check("status_service.as_url", &status.as_url)?;
            url_check("status_service.ingestion_url", &status.ingestion_url)?;
        }
        if let Some(pdp) = &self.pdp {
            url_check("pdp.url", &pdp.url)?;
        }
        if let Some(login) = &self.authorization.login_url {
            url_check("authorization.login_url", login)?;
        }
        // One signing key, one provider, for each signing surface: a PKCS#11
        // configuration is an HSM deployment and must never silently fall
        // back to a file key.
        for (jwk_name, jwk_path, pkcs11_name, pkcs11) in [
            (
                "signing.jwk_path",
                &self.signing.jwk_path,
                "signing.pkcs11",
                &self.signing.pkcs11,
            ),
            (
                "signing.metadata_jwk_path",
                &self.signing.metadata_jwk_path,
                "signing.metadata_pkcs11",
                &self.signing.metadata_pkcs11,
            ),
        ] {
            if let Some(path) = jwk_path {
                if !path.is_file() {
                    return Err(Error::configuration(format!(
                        "{jwk_name} {} does not exist",
                        path.display()
                    )));
                }
            }
            if let Some(pkcs11) = pkcs11 {
                if jwk_path.is_some() {
                    return Err(Error::configuration(format!(
                        "{jwk_name} and {pkcs11_name} are mutually exclusive — the HSM provider signs or the file key does, never both",
                    )));
                }
                if pkcs11.key_label.is_empty() || pkcs11.module_path.is_empty() {
                    return Err(Error::configuration(format!(
                        "{pkcs11_name} needs module_path and key_label",
                    )));
                }
            }
        }
        // The metadata signer is a key and its chain: a key without a chain
        // has nothing to be trusted by, a chain without its key would ride
        // under the attestation key.
        let metadata_key =
            self.signing.metadata_jwk_path.is_some() || self.signing.metadata_pkcs11.is_some();
        if metadata_key != self.signing.metadata_cert_chain_path.is_some() {
            return Err(Error::configuration(
                "signing.metadata_cert_chain_path must be set together with signing.metadata_jwk_path or signing.metadata_pkcs11",
            ));
        }
        if let Some(chain) = &self.signing.metadata_cert_chain_path {
            if !chain.is_file() {
                return Err(Error::configuration(format!(
                    "signing.metadata_cert_chain_path {} does not exist",
                    chain.display()
                )));
            }
        }
        // Issue #78: the accepted-algs allowlist is this build's
        // vocabulary, never wider (what is advertised is what the
        // endpoints verify — a metadata lie is its own bug class), and
        // never empty (an issuer that accepts nothing accepts no
        // client).
        if self.signing.accepted_algs.is_empty() {
            return Err(Error::configuration(
                "signing.accepted_algs must name at least one of ES256, ES384",
            ));
        }
        for alg in &self.signing.accepted_algs {
            if !siros_issuer_core::signer::JWS_ALGS.contains(&alg.as_str()) {
                return Err(Error::configuration(format!(
                    "signing.accepted_algs entry {alg:?} is none of {:?} (this build's verification vocabulary)",
                    siros_issuer_core::signer::JWS_ALGS
                )));
            }
        }
        if !matches!(self.signing.dev_key_curve.as_str(), "P-256" | "P-384") {
            return Err(Error::configuration(format!(
                "signing.dev_key_curve {:?} is none of P-256, P-384",
                self.signing.dev_key_curve
            )));
        }
        // The response-encryption curve (verifier-core #165's pattern):
        // absent (P-256) or "P-384" — the spec-move readiness arm;
        // anything else refuses at startup, never at issuance time.
        if let Some(curve) = &self.signing.response_encryption_curve {
            if curve != "P-384" {
                return Err(Error::configuration(format!(
                    "signing.response_encryption_curve {curve:?} is none of absent (P-256), \"P-384\""
                )));
            }
        }
        if self.session.default_ttl_seconds == 0
            || self.session.default_ttl_seconds > self.session.max_ttl_seconds
        {
            return Err(Error::configuration(
                "session.default_ttl_seconds must be in 1..=max_ttl_seconds",
            ));
        }
        // A credential governed by two rulebooks is ambiguous — which
        // bundle governs its issuance? Refused at startup, never picked
        // (design §8.3 item 5: resolution is unambiguous or refused).
        let mut governed_by: std::collections::HashMap<&str, &str> =
            std::collections::HashMap::new();
        for (name, rulebook) in &self.zk.rulebooks {
            if rulebook.credentials.is_empty() {
                return Err(Error::configuration(format!(
                    "zk.rulebooks.{name} governs no credentials"
                )));
            }
            for credential in &rulebook.credentials {
                if let Some(other) = governed_by.insert(credential, name) {
                    return Err(Error::configuration(format!(
                        "credential {credential:?} is governed by both rulebook {other:?} and {name:?} — exactly one must govern it"
                    )));
                }
            }
            if let Some(pin) = rulebook.pinned_salt_bytes {
                if !(siros_issuer_core::zk::MIN_SALT_BYTES..=siros_issuer_core::zk::MAX_SALT_BYTES)
                    .contains(&pin)
                {
                    return Err(Error::configuration(format!(
                        "zk.rulebooks.{name}.pinned_salt_bytes {pin} is outside [{}, {}]",
                        siros_issuer_core::zk::MIN_SALT_BYTES,
                        siros_issuer_core::zk::MAX_SALT_BYTES
                    )));
                }
            }
        }
        Ok(())
    }
}
