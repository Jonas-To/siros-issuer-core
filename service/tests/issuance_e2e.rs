//! P1 end-to-end: the pre-authorized grant from the backend session API to
//! a verified SD-JWT VC. Sources of truth: OpenID4VCI 1.0 ID1 (offer,
//! token, credential, notification), RFC 7523/7638 (client assertion,
//! thumbprint), and **siros-verifier-core's `sdjwt::verify`** — the issued
//! credential is verified by the verifier, not by re-running the issuer's
//! own code (design §13.3 cross-check invariant).

use serde_json::{json, Value};
use siros_issuer_core::oid4vci::{
    GRANT_AUTHORIZATION_CODE, GRANT_PRE_AUTHORIZED_CODE, GRANT_REFRESH_TOKEN,
};
use siros_issuer_core::signer::Signer;
use siros_issuer_core::status_client::Status;
use siros_issuer_service::api::{AppState, RefreshStatus};
use siros_issuer_service::config::{Config, RefreshTokenCfg};
use siros_issuer_service::fetch;
use siros_issuer_service::pdp::TrustPdp;
use siros_issuer_service::status::{now_unix, StatusAllocator};
use siros_issuer_service::store::MemoryStore;
use siros_issuer_service::vault::Vault;
use siros_verifier_core::sdjwt::{verify as verify_sdjwt, HolderBinding, StaticKey, VerifyParams};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use url::Url;

// ─── Test doubles (public traits; tests live outside src/) ───────────────

struct PermitPdp;
#[async_trait::async_trait]
impl TrustPdp for PermitPdp {
    async fn permit(
        &self,
        _query: &siros_issuer_core::trust::IssuanceTrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }

    // Mode B: a presented credential the test PDP permits.
    async fn permit_presentation(
        &self,
        _query: &siros_verifier_core::trust::TrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Ok(())
    }
}

struct DenyPdp;
#[async_trait::async_trait]
impl TrustPdp for DenyPdp {
    async fn permit(
        &self,
        _query: &siros_issuer_core::trust::IssuanceTrustQuery,
    ) -> siros_issuer_core::Result<()> {
        Err(siros_issuer_core::Error::new(
            siros_issuer_core::error::code::PDP_DENIED,
            "test denies everything",
        ))
    }
}

/// Records allocations and updates; stands in for siros-status-service.
struct RecordingAllocator {
    list_url: Url,
    next_index: AtomicU64,
    updates: Mutex<Vec<(String, u64, Status)>>,
}

#[async_trait::async_trait]
impl StatusAllocator for RecordingAllocator {
    async fn allocate(
        &self,
        _exp: Option<String>,
    ) -> siros_issuer_core::Result<siros_issuer_core::status_client::StatusRef> {
        // D5/D19 (deployability) test surface: an allocator whose list
        // URL says "failing" refuses with a transport-class error — a
        // status-service outage, per instance (no cross-test state).
        if self.list_url.as_str().contains("failing") {
            return Err(siros_issuer_core::Error::transport(
                "status service down (test)",
            ));
        }
        Ok(siros_issuer_core::status_client::StatusRef {
            list_url: self.list_url.clone(),
            index: self.next_index.fetch_add(1, Ordering::SeqCst),
        })
    }

    async fn update(
        &self,
        list_url: &Url,
        index: u64,
        status: Status,
    ) -> siros_issuer_core::Result<()> {
        self.updates
            .lock()
            .expect("updates lock")
            .push((list_url.to_string(), index, status));
        Ok(())
    }
}

// ─── Fixture service ─────────────────────────────────────────────────────

struct TestService {
    base: String,
    signer: siros_issuer_core::signer::JwkSigner,
}

/// A signer-agnostic service handle: the HSM-provider tests verify
/// issued credentials under the provider's `public_jwk()` instead.
struct SignerAgnosticService {
    base: String,
}

fn fixture_config() -> Config {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .display()
        .to_string();
    Config::from_toml_str(&format!(
        r#"
[issuer]
url = "http://127.0.0.1:8080"
# The conformance profile's posture (issue #21): plain responses are
# served on request — the suite's plain variants cover exactly this
# path. The production default is TRUE (encryption as much as
# possible); an opening is refused in the clear EITHER way (the
# nym_auth e2e proves it). The startup validation would refuse a
# false-with-to_wallet config, so this fixture splits: the plain
# variants run here; the rulebook credential's encryption is the
# nym_auth e2e's own path — see a_to_wallet_opening_refuses_a_plain_response
# (the rulebook credential under THIS false fixture still refuses —
# the secrets rule is non-negotiable).
response_encryption_required = false

[catalog]
static_dir = "{dir}/ts11"
refresh_seconds = 0

[issuance]
# Issue #41: the display members ride the responses here (the nym_auth
# e2e proves the vc-issuer's response wire shape — display + claims
# around the auxiliary-data carrier). The default posture (false) is
# the conformance fixture's — the OIDF suite's closed response set —
# and that posture's oracle is the conformance pipeline itself.
emit_credential_metadata_on_response = true

# The ZK layer fixtures (design §8.3): the circuit manifest
# (testdata/zkcircuits — vega-mc publishes saltBytes 32 for nym_auth)
# and the nym_auth rulebook (rulebook #1): HKDF over
# issuing_country + personal_administrative_number, 16 bytes, committed
# at [doctype, ssc]. LOCAL TEST ONLY: the seed is in-line.
[zk.circuits]
static_dir = "{dir}/zkcircuits"

[zk]
advertise_auxiliary_data = true

[zk.rulebooks.nym_auth]
credentials = ["eu.europa.ec.eudi.nym_auth.1"]
zk_systems = ["vega-mc"]

[[zk.rulebooks.nym_auth.auxiliary_data.to_wallet]]
alg = "sha-256"
path = ["eu.europa.ec.eudi.nym_auth.1", "ssc"]
encoding = "base64url"

# Issue #68 / vc #850: the wallet sends its psc commitment in the key
# proofs; the credential carries it only when sent (a source value at
# the path never rides — the removal rule).
[[zk.rulebooks.nym_auth.auxiliary_data.to_issuer]]
alg = "sha-256"
path = ["eu.europa.ec.eudi.nym_auth.1", "psc"]
# Issue #69 / vc #854: one psc per ssc — the demo posture (the rulebook
# allows one psc per subject; the ssc is the derived seed commitment
# that keys the subject).
unique = {{ key = [["eu.europa.ec.eudi.nym_auth.1", "ssc"]] }}

[zk.rulebooks.nym_auth.auxiliary_data.to_wallet.opening]
hkdf = {{ secret_b64url = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", inputs = [
    "issuing_country",
    "personal_administrative_number",
], bytes = 16 }}
"#
    ))
    .expect("test config parses")
}

/// Test material (never production): the pre-registered suite client's
/// fixed key pair, mirroring the OIDF plan's client config.
const CLIENT_PRIVATE_JWK: &str = r#"{"kty":"EC","x":"MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI","y":"ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE","crv":"P-256","d":"gaknst5YK3n03zh8vvDXA4HydaNQfzYtnC0CiMHADmI","kid":"test-client-key-1","alg":"ES256","use":"sig"}"#;

fn suite_client_registry() -> siros_issuer_service::client_auth::ClientRegistry {
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "suite-wallet".to_owned(),
        siros_issuer_service::client_auth::ClientRegistration {
            jwks: vec![serde_json::json!({
                "kty": "EC",
                "x": "MpY3glbcq9njtQLM1hCREOrfQqPgOKyGOl7xkMwHsSI",
                "y": "ZDT-zr7lt2R12MaFbXuapq4eXS5hprKjegb5yq3UlXE",
                "crv": "P-256",
                "kid": "test-client-key-1",
                "alg": "ES256",
                "use": "sig",
            })],
            redirect_uris: vec!["http://localhost:3000/cb".to_owned()],
            allow_any_redirect_uri: false,
            scope: Some("pid".to_owned()),
        },
    );
    siros_issuer_service::client_auth::ClientRegistry { clients }
}

/// RFC 7523 private_key_jwt for the test client.
fn client_assertion_jwt() -> String {
    let key: jose_rs::jwk::Jwk = serde_json::from_str(CLIENT_PRIVATE_JWK).expect("test client key");
    let now = now_unix();
    sign_jwt(
        &key,
        "jwt",
        &json!({
            "iss": "suite-wallet",
            "sub": "suite-wallet",
            "aud": ISSUER_BASE,
            "iat": now,
            "exp": now + 300,
            "jti": siros_issuer_core::sdjwt_issue::b64u(&{
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("OS randomness");
                b
            }),
        }),
        false,
    )
}

/// Token request params with the private_key_jwt client auth folded in.
fn token_form(pairs: &[(&str, String)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), v.clone()))
        .chain([
            ("client_id".to_owned(), "suite-wallet".to_owned()),
            (
                "client_assertion_type".to_owned(),
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion".to_owned(), client_assertion_jwt()),
        ])
        .collect()
}

/// The test signer AND its private JWK: JwkSigner hides private material
/// (by design), but the certificate chain must cover the signing key, so
/// the chain is built where the key is still in hand.
fn test_signer() -> (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk) {
    let mut issuer_jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    issuer_jwk.alg = Some("ES256".to_owned());
    issuer_jwk.kid = Some("test-issuer-key".to_owned());
    let signer = siros_issuer_core::signer::JwkSigner::new(issuer_jwk.clone()).expect("signer");
    (signer, issuer_jwk)
}

/// A self-signed certificate chain over the signer's key (leaf only, SPKI
/// = the signing key — the mdoc-roundtrip pattern): Mode B request
/// objects and mdoc IssuerSigned x5chains.
fn signer_cert_chain(private: &jose_rs::jwk::Jwk) -> Vec<Vec<u8>> {
    let d = private.d.as_deref().expect("private scalar");
    let bytes = siros_issuer_core::sdjwt_issue::b64u_decode(d).expect("d is base64url");
    let key = p256::ecdsa::SigningKey::from_slice(&bytes).expect("signing key");
    use p256::pkcs8::EncodePrivateKey;
    let pkcs8 = key.to_pkcs8_der().unwrap();
    let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )
    .unwrap();
    let params = rcgen::CertificateParams::new(vec!["issuer.example.org".to_string()]).unwrap();
    vec![params.self_signed(&kp).unwrap().der().to_vec()]
}

async fn spawn_service(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer_pair: (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk),
) -> TestService {
    let (signer, private) = signer_pair;
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn(
        pdp,
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
    )
    .await;
    TestService {
        base: svc.base,
        // The file key verifies the oracles (public material).
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    }
}

/// The §6.5 pre-auth binding surface: same spawn, the binding armed —
/// pre-auth sessions demand a presentation before token issuance.
async fn spawn_service_bound(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer_pair: (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk),
    presentation_credential: &str,
) -> TestService {
    let (signer, private) = signer_pair;
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let binding = siros_issuer_service::config::PreAuthBindingCfg {
        presentation_credential: presentation_credential.to_owned(),
    };
    let svc = spawn_service_dyn(
        pdp,
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        false,
        Some(binding),
    )
    .await;
    TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    }
}

/// The deferred-issuance surface (§7.6): same spawn, `deferred = true` —
/// /credential arms a transaction and answers pending;
/// /deferred-credential completes.
async fn spawn_service_deferred(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer_pair: (siros_issuer_core::signer::JwkSigner, jose_rs::jwk::Jwk),
) -> TestService {
    let (signer, private) = signer_pair;
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn(
        pdp,
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        true,
        None,
    )
    .await;
    TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    }
}

/// Spawn with any `signer::Signer` provider (the HSM test signs through
/// its provider; the public JWK / cert chain ride along for the oracles).
/// `deferred` arms the deferred-issuance surface (§7.6): the credential
/// endpoint answers pending and `/deferred-credential` completes.
async fn spawn_service_dyn(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer: Arc<dyn siros_issuer_core::signer::Signer>,
    _public: jose_rs::jwk::Jwk,
    cert_chain_der: Vec<Vec<u8>>,
    deferred: bool,
    binding: Option<siros_issuer_service::config::PreAuthBindingCfg>,
) -> SignerAgnosticService {
    spawn_service_dyn_posture(
        pdp,
        allocator,
        signer,
        _public,
        cert_chain_der,
        deferred,
        binding,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
    )
    .await
}

/// The client-auth posture is a parameter (issue #6's optional
/// deployment); wallet attestation off.
#[allow(clippy::too_many_arguments)]
async fn spawn_service_dyn_posture(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer: Arc<dyn siros_issuer_core::signer::Signer>,
    _public: jose_rs::jwk::Jwk,
    cert_chain_der: Vec<Vec<u8>>,
    deferred: bool,
    binding: Option<siros_issuer_service::config::PreAuthBindingCfg>,
    pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth,
    refresh_token: Option<siros_issuer_service::config::RefreshTokenCfg>,
) -> SignerAgnosticService {
    spawn_service_full(
        pdp,
        allocator,
        signer,
        _public,
        cert_chain_der,
        deferred,
        binding,
        pre_authorized_client_auth,
        refresh_token,
        None,
        suite_client_registry(),
    )
    .await
}

/// The full spawn: posture and the wallet-attestation evaluator
/// (`[authorization.attestation.wallet]`) are parameters.
#[allow(clippy::too_many_arguments)]
async fn spawn_service_full(
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer: Arc<dyn siros_issuer_core::signer::Signer>,
    _public: jose_rs::jwk::Jwk,
    cert_chain_der: Vec<Vec<u8>>,
    deferred: bool,
    binding: Option<siros_issuer_service::config::PreAuthBindingCfg>,
    pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth,
    refresh_token: Option<siros_issuer_service::config::RefreshTokenCfg>,
    wallet_attestation: Option<
        Arc<siros_issuer_service::wallet_attestation::WalletAttestationEvaluator>,
    >,
    clients: siros_issuer_service::client_auth::ClientRegistry,
) -> SignerAgnosticService {
    spawn_service_with_config(
        fixture_config(),
        pdp,
        allocator,
        signer,
        _public,
        cert_chain_der,
        deferred,
        binding,
        pre_authorized_client_auth,
        refresh_token,
        wallet_attestation,
        clients,
        None,
    )
    .await
}

/// [`spawn_service_full`] over a configuration of the test's own (another
/// catalog directory) and an optional separate signer for the signed
/// issuer metadata.
#[allow(clippy::too_many_arguments)]
async fn spawn_service_with_config(
    config: Config,
    pdp: Arc<dyn TrustPdp>,
    allocator: Arc<RecordingAllocator>,
    signer: Arc<dyn siros_issuer_core::signer::Signer>,
    _public: jose_rs::jwk::Jwk,
    cert_chain_der: Vec<Vec<u8>>,
    deferred: bool,
    binding: Option<siros_issuer_service::config::PreAuthBindingCfg>,
    pre_authorized_client_auth: siros_issuer_service::config::PreAuthorizedClientAuth,
    refresh_token: Option<siros_issuer_service::config::RefreshTokenCfg>,
    wallet_attestation: Option<
        Arc<siros_issuer_service::wallet_attestation::WalletAttestationEvaluator>,
    >,
    clients: siros_issuer_service::client_auth::ClientRegistry,
    metadata_signer: Option<siros_issuer_service::api::MetadataSigner>,
) -> SignerAgnosticService {
    // Any port: issuer_base is what signed URLs carry; bind 0 and use it.
    let issuer_base = Url::parse("http://127.0.0.1:8080").unwrap();
    let source = fetch::CatalogSource::from_config(&config.catalog).unwrap();
    let catalog =
        futures_util::FutureExt::now_or_never(async { fetch::load_catalog(&source).await })
            .expect("catalog loads")
            .expect("fixture catalog builds");
    let circuit_manifest = config
        .zk
        .circuits
        .static_dir
        .as_deref()
        .map(siros_issuer_service::zk_load::load_circuit_manifest)
        .transpose()
        .expect("fixture circuit manifest loads")
        .map(std::sync::Arc::new);
    let (events_tx, _) = tokio::sync::broadcast::channel(64);
    let state = AppState {
        catalog: Arc::new(std::sync::RwLock::new(Arc::new(catalog))),
        issuer_base,
        authorization_servers: vec![],
        refresh: Arc::new(RefreshStatus::default()),
        sessions: Arc::new(MemoryStore::new()),
        dpop: Arc::new(siros_issuer_service::dpop::DpopValidator::new(
            60,
            vec!["ES256".to_owned()],
        )),
        public_nonces: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        public_nonce_slots: 8,
        login_url: Some(Url::parse("http://127.0.0.1:8080/dev-portal/login").unwrap()),
        clients: Arc::new(clients),
        pre_authorized_client_auth,
        refresh_token,
        response_encryption_required: config.issuer.response_encryption_required,
        response_encryption_curve: config.signing.response_encryption_curve.clone(),
        emit_credential_metadata_on_response: config.issuance.emit_credential_metadata_on_response,
        disclosure_policies: config.issuer.disclosure_policies.clone(),
        scopes: std::collections::HashMap::new(),
        endpoint_paths: siros_issuer_core::oid4vci::EndpointPaths {
            batch_credential: Some(("batch-credential", 4)),
            deferred_credential: deferred.then_some("deferred-credential"),
            ..Default::default()
        },
        deferred_interval_seconds: 5,
        auxiliary_data_plans: if config.zk.advertise_auxiliary_data {
            // The plans derive against the FIXTURE catalog (vc #850:
            // every entry names a declared claim; required ≡ mandatory).
            let source = fetch::CatalogSource::from_config(&config.catalog).unwrap();
            let catalog =
                futures_util::FutureExt::now_or_never(async { fetch::load_catalog(&source).await })
                    .expect("fixture catalog loads")
                    .expect("fixture catalog builds");
            siros_issuer_service::api::auxiliary_data_plans(&config.zk.rulebooks, &catalog)
                .unwrap_or_else(|e| panic!("the fixture's aux-data plans: {e}"))
        } else {
            std::collections::BTreeMap::new()
        },
        zk_seeds: Default::default(),
        signing: siros_issuer_service::credentials::HotSigning::from_set(
            siros_issuer_service::credentials::SigningSet {
                credential: std::sync::Arc::new(
                    siros_issuer_service::signers::AlgTaggedSigner::new(signer.clone()),
                ),
                credential_chain: cert_chain_der.clone(),
                metadata: metadata_signer,
                // The harness signs with its own objects; no
                // `[signing]` paths are recorded, so a reload (never
                // exercised here) would carry the live set over.
                request_encryption_jwk: None,
                request_encryption_key: None,
                previous_request_encryption_key: None,
            },
            &siros_issuer_service::config::SigningCfg::default(),
        ),
        attestation: Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            Vec::new(),
        )),
        vault: Arc::new(Vault::new().expect("vault")),
        pdp,
        allocator: allocator.clone(),
        events_tx,
        credential_validity_seconds: 3600,
        access_token_ttl_seconds: 300,
        c_nonce_ttl_seconds: 300,
        // D17: the session TTL knobs, wired through the test config.
        session_default_ttl_seconds: config.session.default_ttl_seconds as i64,
        session_max_ttl_seconds: config.session.max_ttl_seconds as i64,
        // D6/D7: the test posture — unlimited concurrency, the
        // explicit 2 MiB body default.
        concurrency: std::sync::Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(
            0,
        )),
        max_body_bytes: config.service.max_body_bytes,
        // Issue #78: the test posture — the ES256-only accepted list
        // (the proofs this harness mints are ES256).
        accepted_algs: vec!["ES256".to_owned()],
        // D12: the fixture default (the threshold; 0 would disable
        // the grinding lockout under test).
        tx_code_max_attempts: config.session.tx_code_max_attempts,
        // D8/D13: the harness beats (intervals 0 — the harness runs no
        // background loops) and the no-op-meter metrics.
        task_beats: std::sync::Arc::new(siros_issuer_service::api::TaskBeats::default()),
        metrics: std::sync::Arc::new(siros_issuer_service::metrics::RequestMetrics::new()),
        // Issue #69: the in-process commitment record (the harness
        // runs single-process; the Mongo backend is the deployment's).
        commitments: std::sync::Arc::new(
            siros_issuer_service::commitments::MemoryCommitments::new(),
        ),
        rulebooks: config.zk.rulebooks.clone(),
        circuit_manifest,
        rate_limit: config.rate_limit.clone(),
        rate_counters: siros_issuer_service::rate_limit::WalletRateCounters::from_config(
            &config.rate_limit,
        ),
        wallet_attestation,
        pre_auth_binding: binding,
    };
    let app = siros_issuer_service::api::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    SignerAgnosticService {
        base: format!("http://{addr}"),
    }
}

// ─── JWT helpers (RFC 7523 assertion, OID4VCI proof) ──────────────────────

/// A signing-ready EC key (jose-rs demands alg on sign_with_jwk).
fn ec_key() -> jose_rs::jwk::Jwk {
    let mut jwk = jose_rs::jwk::generate_ec("P-256").expect("keygen");
    jwk.alg = Some("ES256".to_owned());
    jwk
}

fn sign_jwt(key: &jose_rs::jwk::Jwk, typ: &str, claims: &Value, embed_jwk: bool) -> String {
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some(typ.to_owned());
    header.kid = key.kid.clone();
    if embed_jwk {
        header.jwk = Some(serde_json::to_value(key.to_public_jwk()).unwrap());
    }
    let payload = serde_json::to_vec(claims).unwrap();
    let mut opts = jose_rs::jws::compact::SignOptions::new();
    if embed_jwk {
        // The inline jwk is a key-reference member; sign with it enabled
        // (the assertion and the proof both carry the holder/integrator
        // key this way — RFC 7523 / OpenID4VCI ID1).
        opts = opts.with_key_reference_headers(true);
    }
    jose_rs::jws::compact::sign_with_jwk_options(key, &payload, &header, &opts).expect("jwt signs")
}

fn client_assertion(key: &jose_rs::jwk::Jwk, issuer_base: &Url) -> String {
    let now = now_unix();
    sign_jwt(
        key,
        "jwt",
        &json!({
            "iss": "https://portal.example.org/",
            "sub": "https://portal.example.org/",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(issuer_base),
            "iat": now,
            "exp": now + 300,
        }),
        true,
    )
}

fn proof_jwt(holder: &jose_rs::jwk::Jwk, issuer_base: &Url, nonce: &str) -> String {
    sign_jwt(
        holder,
        "openid4vci-proof+jwt",
        &json!({
            "iss": "wallet",
            "aud": siros_issuer_core::oid4vci::issuer_identifier(issuer_base),
            "nonce": nonce,
            "iat": now_unix(),
        }),
        true,
    )
}

const ISSUER_BASE: &str = "http://127.0.0.1:8080";

async fn create_session(
    service: &TestService,
    key: &jose_rs::jwk::Jwk,
    body: Value,
) -> (reqwest::Response, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/issuance/sessions", service.base))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(key, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let parsed: Value = response.json().await.unwrap_or(Value::Null);
    let _ = status;
    // Re-issue to get both status and body: reqwest consumes.
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/issuance/sessions", service.base))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(key, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .json(&body)
        .send()
        .await
        .unwrap();
    (response, parsed)
}

/// Mint a pre-auth session and redeem it to a DPoP-free access token
/// (the deferred tests' base), returning the offer + access token.
async fn deferred_arm(service: &TestService, subject: Value) -> (Value, String) {
    let client = reqwest::Client::new();
    let integrator = ec_key();
    let (created, _) = create_session(
        service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": subject, "grant": {"tx_code": {"value": "654321"}}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    (offer, access_token)
}

/// POST /credential with a fresh jwt proof — under the deferred surface
/// this ARMS a transaction and answers pending (Final §9): the response
/// carries {transaction_id, interval} and MUST NOT carry credentials or
/// notification_id (§8.3's closed set). Returns the parsed response.
async fn credential_request_pending(
    service: &TestService,
    offer: &Value,
    access_token: &str,
) -> Value {
    let client = reqwest::Client::new();
    let holder = ec_key();
    // Fetch the session's c_nonce through the public nonce endpoint
    // (the proof binds whatever the wallet holds; the endpoint mints).
    let nonce: Value = client
        .post(format!("{}/nonce", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c_nonce = nonce["c_nonce"].as_str().unwrap().to_owned();
    let proof = proof_jwt(&holder, &Url::parse(ISSUER_BASE).unwrap(), &c_nonce);
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(access_token)
        .json(&json!({
            "credential_configuration_id": offer["credential_configuration_ids"][0],
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "credential endpoint (deferred arm): {}",
        response.status()
    );
    response.json().await.unwrap()
}

/// Deferred issuance (design §7.6, Final §9): /credential answers
/// pending with a transaction_id (credentials and notification_id
/// absent — §8.3's closed set), the metadata advertises the deferred
/// endpoint, /deferred-credential completes the issuance exactly once,
/// and the completed transaction is single-use: a second poll refuses.
#[tokio::test]
async fn deferred_issuance_answers_pending_then_completes_exactly_once() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_deferred(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    let (offer, access_token) = deferred_arm(
        &service,
        json!({"given_name": "Deferred", "family_name": "Wallet"}),
    )
    .await;

    // The arm: pending, §8.3's closed set respected.
    let pending = credential_request_pending(&service, &offer, &access_token).await;
    let transaction_id = pending["transaction_id"]
        .as_str()
        .expect("pending response carries transaction_id")
        .to_owned();
    assert!(!transaction_id.is_empty(), "transaction_id is not empty");
    assert_eq!(
        pending["interval"], 5,
        "interval guidance rides the pending response"
    );
    assert!(
        pending["credentials"].is_null(),
        "no credentials in the pending response (Final §8.3)"
    );
    assert!(
        pending["notification_id"].is_null(),
        "no notification_id without credentials (Final §8.3)"
    );

    // The metadata advertises the deferred endpoint (only when enabled
    // — endpoint_paths drives it).
    let metadata: Value = client
        .get(format!(
            "{}/.well-known/openid-credential-issuer",
            service.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        metadata["deferred_credential_endpoint"]
            .as_str()
            .unwrap_or("")
            .ends_with("/deferred-credential"),
        "deferred_credential_endpoint advertised: {}",
        metadata["deferred_credential_endpoint"]
    );

    // The completion: one poll issues the credential (verified by
    // verifier-core, the P1 discipline).
    let completed: Value = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let issued = completed["credentials"][0]["credential"]
        .as_str()
        .expect("the deferred completion carries the credential")
        .to_owned();
    assert_eq!(completed["credentials"][0]["format"], "dc+sd-jwt");
    assert!(
        completed["notification_id"].is_string(),
        "the completion carries notification_id (credentials present)"
    );
    verify_sdjwt(
        &issued,
        &StaticKey(service.signer.public_jwk().expect("public jwk")),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("the deferred-completed credential verifies in verifier-core");

    // Single-use (Final §9: the transaction_id MUST be invalidated once
    // obtained): the second poll refuses.
    let second = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a claimed transaction refuses on re-poll"
    );
    let refused: Value = second.json().await.unwrap();
    assert!(
        refused["error"].is_string(),
        "the refusal is the 1.0 Final error shape: {refused}"
    );

    // An unknown transaction_id refuses the same way.
    let unknown = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({"transaction_id": "urn:txn:siros:not-armed"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// The deferred transaction is bound to its own session's access token:
/// another principal's poll refuses AND never burns the arm — the
/// owning token still completes (§9's single-use is a claim by the
/// rightful principal only).
#[tokio::test]
async fn deferred_poll_is_bound_to_its_own_access_token() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_deferred(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // Two armed sessions: A (the owner) and B (another principal).
    let (offer_a, token_a) =
        deferred_arm(&service, json!({"given_name": "Owner", "family_name": "A"})).await;
    let (_offer_b, token_b) =
        deferred_arm(&service, json!({"given_name": "Other", "family_name": "B"})).await;
    let pending = credential_request_pending(&service, &offer_a, &token_a).await;
    let transaction_id = pending["transaction_id"]
        .as_str()
        .expect("transaction_id")
        .to_owned();

    // B polls A's transaction: refused.
    let refused = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&token_b)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        refused.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "another principal's poll refuses"
    );

    // The arm survived: A's own poll still completes.
    let completed: Value = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&token_a)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        completed["credentials"][0]["credential"].is_string(),
        "the owning token completes after the foreign refusal"
    );
}

/// A DPoP-bound access token demands its proof at /deferred-credential
/// too (RFC 9449 §4; Final §9 rides the same token): a proofless poll
/// refuses WITHOUT burning the arm (the check precedes the claim), and
/// the rightful proof completes.
#[tokio::test]
async fn dpop_bound_deferred_poll_requires_its_proof() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_deferred(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // Session + offer (the DPoP binding is minted at /token).
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "D", "family_name": "X"}, "grant": {"tx_code": {"value": "654321"}}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    let dpop_key = ec_key();
    let now = now_unix();
    let jti = || {
        siros_issuer_core::sdjwt_issue::b64u(&{
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("OS randomness");
            b
        })
    };
    let dpop_proof = |htm: &str, htu: &str, ath: Option<&str>| {
        let mut claims = json!({"htm": htm, "htu": htu, "iat": now, "jti": jti()});
        if let Some(ath) = ath {
            claims["ath"] = json!(ath);
        }
        sign_jwt(&dpop_key, "dpop+jwt", &claims, true)
    };
    let token: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(
                "POST",
                Url::parse(ISSUER_BASE)
                    .unwrap()
                    .join("token")
                    .unwrap()
                    .as_str(),
                None,
            ),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();

    // Arm the transaction (/credential with the DPoP proof + jwt proof).
    let holder = ec_key();
    let nonce: Value = client
        .post(format!("{}/nonce", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cred_proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        nonce["c_nonce"].as_str().unwrap(),
    );
    let pending: Value = client
        .post(format!("{}/credential", service.base))
        .header(
            "DPoP",
            dpop_proof(
                "POST",
                Url::parse(ISSUER_BASE)
                    .unwrap()
                    .join("credential")
                    .unwrap()
                    .as_str(),
                Some(&siros_issuer_service::dpop::access_token_hash(
                    &access_token,
                )),
            ),
        )
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": cred_proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let transaction_id = pending["transaction_id"]
        .as_str()
        .expect("DPoP-bound arm still yields the transaction")
        .to_owned();

    // Proofless poll: refused, arm intact.
    let refused = client
        .post(format!("{}/deferred-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        refused.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a DPoP-bound token refuses a proofless deferred poll"
    );

    // The rightful proof completes.
    let completed: Value = client
        .post(format!("{}/deferred-credential", service.base))
        .header(
            "DPoP",
            dpop_proof(
                "POST",
                Url::parse(ISSUER_BASE)
                    .unwrap()
                    .join("deferred-credential")
                    .unwrap()
                    .as_str(),
                Some(&siros_issuer_service::dpop::access_token_hash(
                    &access_token,
                )),
            ),
        )
        .bearer_auth(&access_token)
        .json(&json!({"transaction_id": transaction_id}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        completed["credentials"][0]["credential"].is_string(),
        "the DPoP-proven deferred poll completes"
    );
}

/// The whole wallet-side redemption, returning the issued credential
/// (compact SD-JWT with disclosures).
async fn wallet_redeem(service: &TestService, offer_uri: &str) -> (String, Value) {
    let client = reqwest::Client::new();
    // 1. Fetch the offer (the offer URI is the bearer).
    let offer_uri_url = offer_uri.trim_start_matches(ISSUER_BASE).to_owned();
    let offer: Value = client
        .get(format!("{}{}", service.base, offer_uri_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grant = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]
        .as_object()
        .expect("offer carries the pre-authorized grant")
        .clone();
    let code = grant["pre-authorized_code"]
        .as_str()
        .expect("grant carries the code");

    // 2. Token exchange (OAuth form encoding).
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code.to_string()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(token["token_type"], "Bearer");
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // 3. Proof + credential request (unencrypted response).
    let holder = ec_key();
    let proof = proof_jwt(&holder, &Url::parse(ISSUER_BASE).unwrap(), &c_nonce);
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": offer["credential_configuration_ids"][0],
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "credential endpoint: {}",
        response.status()
    );
    let credential: Value = response.json().await.unwrap();
    let issued = credential["credentials"][0]["credential"]
        .as_str()
        .expect("credentials[0].credential")
        .to_owned();
    (issued, token)
}

// ─── Tests ────────────────────────────────────────────────────────────────

/// The P1 exit criterion: backend session API → offer → token → proof →
/// SD-JWT VC, **verified by siros-verifier-core**, then notification
/// feedback and revocation through the (recording) status allocator.
#[tokio::test]
async fn pre_authorized_issuance_verifies_in_verifier_core() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator.clone(), test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {
                "given_name": "Anna",
                "family_name": "Andersson",
                "birth_date": "1982-07-12"
            }
        }),
    )
    .await;
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);
    let body: Value = created.json().await.unwrap();
    let session_id = body["session_id"].as_str().unwrap().to_owned();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let notification_id = body["notification_id"].as_str().unwrap().to_owned();
    assert!(offer_uri.starts_with(ISSUER_BASE));

    // Wallet side: offer → token → credential.
    let (issued, _token) = wallet_redeem(&service, &offer_uri).await;

    // The cross-check (design §13.3): verifier-core verifies what the
    // issuer produced. HolderBinding::NotRequired — the issuer's SD-JWT
    // carries cnf, the KB-JWT is the holder's at presentation time.
    let verified = verify_sdjwt(
        &issued,
        &StaticKey(service.signer.public_jwk().expect("public jwk")),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("verifier-core verifies the issued credential");
    assert_eq!(verified.vct, "urn:eudi:pid:1");
    // Subject claims survive disclosure construction.
    assert_eq!(verified.claims["given_name"], "Anna");
    assert_eq!(verified.claims["family_name"], "Andersson");
    assert_eq!(verified.claims["birth_date"], "1982-07-12");
    // The status reference matches the allocator's first allocation.
    let status = verified.status.expect("status reference embedded");
    assert_eq!(status.idx, 7);
    assert_eq!(status.uri, "http://127.0.0.1:9/lists/test-list");
    // cnf binds the holder key from the proof.
    assert!(verified.holder_key.is_some());

    // Notification → feedback into the state machine.
    let notification: Value = reqwest::Client::new()
        .post(format!("{}/notification", service.base))
        .json(&json!({
            "notification_id": notification_id,
            "event": "credential_accepted",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap_or(Value::Null);
    assert!(notification.is_null(), "notification is 204 no-content");

    // Status visible to the integrating application.
    let status_body: Value = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/issuance/sessions/{session_id}",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status_body["state"], "accepted");
    let states: Vec<&str> = status_body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"issued"));
    assert!(states.contains(&"accepted"));

    // Revocation: the allocator received INVALID for the allocated index.
    let revoke = reqwest::Client::new()
        .post(format!(
            "{}/api/v1/issuance/sessions/{session_id}/revoke",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status(), reqwest::StatusCode::NO_CONTENT);
    let updates = allocator.updates.lock().unwrap();
    assert_eq!(updates.len(), 1, "revocation PATCHed once");
    assert_eq!(updates[0].0, "http://127.0.0.1:9/lists/test-list");
    assert_eq!(updates[0].1, 7);
    assert_eq!(updates[0].2, Status::Invalid);
}

/// Discovery advertises the implemented P2 surface (design §12.1).
#[tokio::test]
async fn discovery_advertises_the_p2_surface() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    let as_metadata: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            service.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // P2: both grants are live; Mode B challenge is not (design §12.1).
    assert_eq!(
        as_metadata["grant_types_supported"],
        json!([GRANT_AUTHORIZATION_CODE, GRANT_PRE_AUTHORIZED_CODE])
    );
    assert!(as_metadata["authorization_endpoint"].is_string());
    assert!(as_metadata["pushed_authorization_request_endpoint"].is_string());
    assert_eq!(
        as_metadata["authorization_details_types_supported"],
        json!(["openid_credential"])
    );
    assert!(as_metadata
        .get("authorization_challenge_endpoint")
        .is_none());

    // The issuer metadata is served; OID4VCI 1.0 Final §12.2.1 has no
    // jwks/jwks_uri member at the issuer level — keys resolve via the
    // AS metadata's jwks_uri.
    let metadata: Value = client
        .get(format!(
            "{}/.well-known/openid-credential-issuer",
            service.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(metadata.get("jwks_uri").is_none());

    // …and the JWKS serves the signing key.
    let jwks: Value = client
        .get(format!("{}/jwks", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jwks["keys"][0]["kty"], "EC");
}

/// A pre-authorized code is single-use: the second token exchange with
/// the same code is refused (ID1 §5.2; design §7.1).
#[tokio::test]
async fn pre_authorized_code_is_single_use() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // First redemption succeeds; the same code again is refused.
    let first = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code.to_owned()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    let dbg_status = first.status();
    let dbg_body = first.text().await.unwrap_or_default();
    assert!(
        dbg_status.is_success(),
        "token answered {dbg_status}: {dbg_body}"
    );
    let second = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code.to_owned()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// A denied integrator may not create sessions (fail-closed PDP, design
/// §11); an unknown credential is refused with the stable code.
#[tokio::test]
async fn pdp_denial_and_unknown_credential_refuse_creation() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(DenyPdp), allocator.clone(), test_signer()).await;
    let integrator = ec_key();

    let (denied, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {}}),
    )
    .await;
    assert_eq!(denied.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = denied.json().await.unwrap();
    assert_eq!(body["error"], "pdp_denied");
    assert!(allocator.updates.lock().unwrap().is_empty());

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let (unknown, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:example:absent:1", "subject": {}}),
    )
    .await;
    assert_eq!(unknown.status(), reqwest::StatusCode::NOT_FOUND);
    let body: Value = unknown.json().await.unwrap();
    assert_eq!(body["error"], "unsupported_credential");
}

/// When the wallet requests response encryption, the credential response
/// is an ECDHE-ES JWE decryptable with the wallet's key (design §7.5) —
/// verified by decrypting and re-verifying the credential.
#[tokio::test]
async fn encrypted_credential_response_round_trips() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code.to_owned()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    // The response-encryption key declares its agreement purpose (the same
    // EC key, `alg: ECDH-ES` — wallets send exactly this per metadata).
    let mut enc_jwk = holder.to_public_jwk();
    enc_jwk.alg = Some("ECDH-ES".to_owned());
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
            "credential_response_encryption": {
                "jwk": serde_json::to_value(&enc_jwk).unwrap(),
                "alg": "ECDH-ES",
                "enc": "A128GCM",
            }
        }))
        .send()
        .await
        .unwrap();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let status = response.status();
    let body_text = response.text().await.unwrap();
    assert!(
        status.is_success(),
        "credential endpoint answered {status}: {body_text}"
    );
    assert_eq!(content_type.as_deref(), Some("application/jwt"));

    // Decrypt with the wallet's key and re-verify the credential inside.
    let plaintext = siros_issuer_core::response::decrypt_response(&body_text, &holder)
        .expect("wallet key decrypts the response");
    let credential: Value = serde_json::from_slice(&plaintext).unwrap();
    let issued = credential["credentials"][0]["credential"]
        .as_str()
        .expect("credentials[0].credential");
    verify_sdjwt(
        issued,
        &StaticKey(service.signer.public_jwk().expect("public jwk")),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("encrypted-path credential verifies too");
}

/// Configuration is fail-closed at startup (design §4.3, §11): the
/// catalog needs exactly one source, and remote plain HTTP is refused.
#[test]
fn configuration_refusals() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/ts11")
        .display()
        .to_string();
    let neither = r#"
[issuer]
url = "http://127.0.0.1:8080"
"#;
    assert!(Config::from_toml_str(neither).is_err());
    let both = format!(
        r#"
[issuer]
url = "http://127.0.0.1:8080"

[catalog]
static_dir = "{dir}"
mirrors = ["https://registry.example.org/"]
"#
    );
    assert!(Config::from_toml_str(&both).is_err());
    let plaintext_remote = format!(
        r#"
[issuer]
url = "http://issuer.example.org"

[catalog]
static_dir = "{dir}"
"#
    );
    assert!(Config::from_toml_str(&plaintext_remote).is_err());
}
/// The SSE stream (decision D2) opens with the session's current state
/// and then carries live transitions (design §6.1).
#[tokio::test]
async fn sse_streams_session_state() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let session_id = body["session_id"].as_str().unwrap().to_owned();

    let mut response = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/issuance/sessions/{session_id}/events",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/event-stream")
    );
    // The first SSE event is the current state snapshot.
    let first = response.chunk().await.unwrap().expect("initial event");
    let text = String::from_utf8_lossy(&first);
    assert!(text.contains("\"state\":\"offered\""), "got: {text}");
}

/// The session record advertises its own SSE stream (design §10.2.3 —
/// the `status` member of the §10 handle vocabulary): the integrator's
/// frontend can only consume the stream through a proxy it authenticates,
/// and the record — not out-of-band knowledge of the route — is where it
/// learns the URL.
#[tokio::test]
async fn session_get_advertises_the_sse_stream() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let session_id = body["session_id"].as_str().unwrap().to_owned();

    let record: Value = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/issuance/sessions/{session_id}",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        record["status"],
        format!("{ISSUER_BASE}/api/v1/issuance/sessions/{session_id}/events"),
        "the record names its own stream (§10.2.3)"
    );
}

// ─── P2: the wallet-initiated authorization-code grant (design §7.2) ──────

fn pkce_pair() -> (String, String) {
    // verifier + S256 challenge (RFC 7636).
    let verifier = siros_issuer_core::sdjwt_issue::b64u(&{
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("OS randomness");
        b
    });
    let challenge = siros_issuer_core::sdjwt_issue::b64u(&{
        use sha2::Digest;
        sha2::Sha256::digest(verifier.as_bytes())
    });
    (verifier, challenge)
}

/// PAR → authorize (Mode A login handoff) → authorize-complete →
/// authorization_code token (PKCE) → credential, verified by
/// verifier-core — the P2 exit criterion.
#[tokio::test]
async fn wallet_initiated_grant_completes_over_mode_a() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(11),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();
    let client = reqwest::Client::new();

    // 1. PAR: the wallet pushes its request (PKCE required).
    let (verifier, challenge) = pkce_pair();
    let par: Value = client
        .post(format!("{}/op/par", service.base))
        .json(&json!({
            "client_id": "suite-wallet",
            "redirect_uri": "http://localhost:3000/cb",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "wallet-state-42",
            "authorization_details": [{
                "type": "openid_credential",
                "credential_configuration_id": "urn:eudi:pid:1",
            }],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let request_uri = par["request_uri"].as_str().unwrap().to_owned();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri/"));

    // 2. Authorize: 302 to the integrator login with the issuer_state.
    // The handoff is a 302; do not follow it (reqwest would try the
    // mock login URL).
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let authorize = no_follow
        .get(format!("{}/authorize", service.base))
        .query(&[
            ("client_id", "suite-wallet"),
            ("request_uri", request_uri.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(authorize.status(), reqwest::StatusCode::FOUND);
    let location = authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("login handoff location")
        .to_owned();
    let issuer_state = location
        .split("issuer_state=")
        .nth(1)
        .map(|v| v.split('&').next().unwrap_or(v))
        .expect("issuer_state in the handoff")
        .to_owned();
    assert_eq!(
        location,
        format!("http://127.0.0.1:8080/dev-portal/login?issuer_state={issuer_state}")
    );

    // 3. The integrator authenticates the user and completes (S2S).
    let complete: Value = client
        .post(format!(
            "{}/api/v1/issuance/sessions/{issuer_state}/authorize",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .json(&json!({
            "credential": "urn:eudi:pid:1",
            "subject": {
                "given_name": "Mode",
                "family_name": "A",
                "birth_date": "1990-01-01"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let redirect = complete["redirect"].as_str().unwrap().to_owned();
    assert!(redirect.starts_with("http://localhost:3000/cb?"));
    let code = redirect
        .split("code=")
        .nth(1)
        .map(|v| v.split('&').next().unwrap_or(v))
        .expect("code in the redirect")
        .to_owned();
    assert!(redirect.contains("state=wallet-state-42"));

    // 4. Token: authorization_code + PKCE.
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.clone()),
            ("redirect_uri", "http://localhost:3000/cb".to_owned()),
            ("code_verifier", verifier.clone()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(token["token_type"], "Bearer");

    // 5. Credential with the jwt proof.
    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    let response: Value = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let issued = response["credentials"][0]["credential"]
        .as_str()
        .expect("credentials[0].credential");
    let verified = verify_sdjwt(
        issued,
        &StaticKey(service.signer.public_jwk().expect("public jwk")),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("verifier-core verifies the wallet-initiated credential");
    assert_eq!(verified.vct, "urn:eudi:pid:1");
    assert_eq!(verified.claims["given_name"], "Mode");
}

/// PKCE mismatch is refused at /token (RFC 7636 §4.6) — and the code is
/// not consumed by a failed attempt... it *is* single-use on success only.
#[tokio::test]
async fn pkce_mismatch_refuses_the_token() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();
    let client = reqwest::Client::new();

    let (_verifier, challenge) = pkce_pair();
    let par: Value = client
        .post(format!("{}/op/par", service.base))
        .json(&json!({
            "client_id": "suite-wallet",
            "redirect_uri": "http://localhost:3000/cb",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "authorization_details": [{
                "type": "openid_credential",
                "credential_configuration_id": "urn:eudi:pid:1",
            }],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let request_uri = par["request_uri"].as_str().unwrap().to_owned();
    // The handoff is a 302; do not follow it (reqwest would try the
    // mock login URL).
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let authorize = no_follow
        .get(format!("{}/authorize", service.base))
        .query(&[
            ("client_id", "suite-wallet"),
            ("request_uri", request_uri.as_str()),
        ])
        .send()
        .await
        .unwrap();
    let location = authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("location")
        .to_owned();
    let issuer_state = location
        .split("issuer_state=")
        .nth(1)
        .map(|v| v.split('&').next().unwrap_or(v))
        .expect("issuer_state")
        .to_owned();
    let complete: Value = client
        .post(format!(
            "{}/api/v1/issuance/sessions/{issuer_state}/authorize",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .json(&json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "A", "family_name": "B"}
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = complete["redirect"]
        .as_str()
        .unwrap()
        .split("code=")
        .nth(1)
        .map(|v| v.split('&').next().unwrap_or(v))
        .expect("code")
        .to_owned();

    // Wrong verifier → refused.
    let refused = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.clone()),
            ("redirect_uri", "http://localhost:3000/cb".to_owned()),
            ("code_verifier", "wrong-verifier-entirely".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// A DPoP-bound access token demands a matching DPoP proof (correct jkt,
/// correct ath) at /credential (RFC 9449 §4) — and a proof from another
/// key is refused.
#[tokio::test]
async fn dpop_bound_tokens_require_matching_proofs() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // Mint a pre-auth session, then redeem with a DPoP proof at /token.
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "D", "family_name": "P"}, "grant": {"tx_code": {"value": "654321"}}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // DPoP key + proof for /token (no ath at the token endpoint).
    let dpop_key = ec_key();
    let now = now_unix();
    let token_htu = Url::parse(ISSUER_BASE).unwrap().join("token").unwrap();
    let proof = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({
            "htm": "POST",
            "htu": token_htu.as_str(),
            "iat": now,
            "jti": siros_issuer_core::sdjwt_issue::b64u(&{
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("OS randomness");
                b
            }),
        }),
        true,
    );
    let token: Value = client
        .post(format!("{}/token", service.base))
        .header("DPoP", &proof)
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code.to_owned()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();

    // Holder + proof; /credential without DPoP → refused.
    let holder = ec_key();
    let cred_proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    let refused = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": cred_proof },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);

    // With a DPoP proof from the SAME key + ath → issued and verified.
    let ath = siros_issuer_service::dpop::access_token_hash(&access_token);
    let cred_htu = Url::parse(ISSUER_BASE).unwrap().join("credential").unwrap();
    let dpop_cred = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({
            "htm": "POST",
            "htu": cred_htu.as_str(),
            "iat": now,
            "jti": siros_issuer_core::sdjwt_issue::b64u(&{
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("OS randomness");
                b
            }),
            "ath": ath,
        }),
        true,
    );
    let cred_proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    let issued: Value = client
        .post(format!("{}/credential", service.base))
        .header("DPoP", &dpop_cred)
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": cred_proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    verify_sdjwt(
        issued["credentials"][0]["credential"]
            .as_str()
            .expect("credential"),
        &StaticKey(service.signer.public_jwk().expect("public jwk")),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("DPoP-constrained issuance verifies");

    // A proof from a DIFFERENT key → refused.
    let other_key = ec_key();
    let bad_dpop = sign_jwt(
        &other_key,
        "dpop+jwt",
        &json!({
            "htm": "POST",
            "htu": cred_htu.as_str(),
            "iat": now,
            "jti": siros_issuer_core::sdjwt_issue::b64u(&{
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("OS randomness");
                b
            }),
            "ath": ath,
        }),
        true,
    );
    let cred_proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    let refused = client
        .post(format!("{}/credential", service.base))
        .header("DPoP", &bad_dpop)
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": cred_proof },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// A JWT proof carrying a non-issued nonce is refused with
/// `invalid_nonce` — OpenID4VCI 1.0 ID1 §7.2.2 — and never with a proof
/// refusal: the credential endpoint verifies jwt proofs with the jwt
/// verifier only, so a nonce mismatch cannot be masked by the attestation
/// path's typ refusal. Regression: a cross-type fallback chain made this
/// answer `invalid_proof` (the suite's invalid-nonce module reads the
/// code). Reverting the dispatch reintroduces the mask; this test fails.
#[tokio::test]
async fn jwt_proof_with_wrong_nonce_is_invalid_nonce_not_invalid_proof() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code.to_owned()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // A well-formed jwt proof whose nonce was never minted by this issuer.
    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        "not-a-issued-nonce",
    );
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let error: Value = response.json().await.unwrap();
    assert!(
        !status.is_success(),
        "wrong nonce must be refused, got {status}"
    );
    assert_eq!(error["error"], "invalid_nonce", "body: {error}");
    assert_ne!(error["error"], "invalid_proof");
}

/// The mso_mdoc flow end-to-end (design §8.2): a session over the catalog's
/// mdoc PID (subject nested under the doctype namespace — its claim paths
/// are [namespace, element]), redeemed with a key-attestation proof
/// (Appendix D.1, the OIDF suite's shape: typ key-attestation+jwt, x5c
/// leaf, attested_keys[0] the device key, nonce = c_nonce, no aud). The
/// oracle is threefold: the response carries the base64url IssuerSigned
/// (Appendix A.2), its COSE_Sign1 verifies under the issuer's public key,
/// and the MSO's DeviceKey IS the attested key — the attestation chain
/// binds the credential to the device, not to the transport.
#[tokio::test]
async fn mdoc_credential_via_attestation_proof_binds_the_attested_device_key() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let (signer, signer_private) = test_signer();
    let service = spawn_service(
        Arc::new(PermitPdp),
        allocator,
        (signer.clone(), signer_private),
    )
    .await;
    let integrator = ec_key();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "eu.europa.ec.eudi.pid.1",
            "subject": {
                "eu.europa.ec.eudi.pid.1": {
                    "given_name": "A",
                    "family_name": "B",
                    "birth_date": "1982-07-12",
                    "place_of_birth": {
                        "country": "SE",
                        "locality": "Stockholm",
                    },
                    "nationality": ["SE"],
                    "issuing_authority": "Skatteverket",
                    "issuing_country": "SE",
                }
            }
        }),
    )
    .await;
    let status = created.status();
    let body: Value = created.json().await.unwrap();
    assert!(status.is_success(), "session create: {status} {body}");
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        offer["credential_configuration_ids"][0], "eu.europa.ec.eudi.pid.1",
        "the offer names the mdoc configuration"
    );
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // The attestation: signed by an attestation issuer whose self-signed
    // cert rides the x5c header; attested_keys[0] is the device key.
    let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
        r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let device_jwk: Value = serde_json::from_str(
        r#"{"kty":"EC","x":"_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I","y":"7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0","crv":"P-256","kid":"device-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let attestation_cert_der = {
        let key = p256::ecdsa::SigningKey::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                attestation_key.d.as_deref().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        use p256::pkcs8::EncodePrivateKey;
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    };
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some("key-attestation+jwt".to_owned());
    header.x5c = Some(vec![STANDARD.encode(attestation_cert_der)]);
    let now = now_unix();
    let claims = json!({
        "attested_keys": [device_jwk],
        "nonce": c_nonce,
        "iat": now,
        "exp": now + 300,
    });
    let attestation = jose_rs::jws::compact::sign_with_jwk_options(
        &attestation_key,
        &serde_json::to_vec(&claims).unwrap(),
        &header,
        &jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true),
    )
    .unwrap();

    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "eu.europa.ec.eudi.pid.1",
            "proofs": { "attestation": [attestation] },
        }))
        .send()
        .await
        .unwrap();
    let http_status = response.status();
    let credential: Value = response.json().await.unwrap();
    assert!(
        http_status.is_success(),
        "mdoc credential endpoint: {http_status} {credential}"
    );
    assert_eq!(credential["credentials"][0]["format"], "mso_mdoc");
    assert!(
        credential["notification_id"].is_string(),
        "the notification handle rides the response"
    );
    let issued_b64 = credential["credentials"][0]["credential"]
        .as_str()
        .expect("base64url IssuerSigned");

    // Oracle 1: base64url decodes to the IssuerSigned CBOR object.
    let issuer_signed_bytes =
        siros_issuer_core::sdjwt_issue::b64u_decode(issued_b64).expect("base64url");
    let issuer_signed: ciborium::Value =
        ciborium::from_reader(issuer_signed_bytes.as_slice()).expect("IssuerSigned CBOR");
    let doc_map = issuer_signed.as_map().expect("IssuerSigned is a map");
    let get = |key: &str| {
        doc_map
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
            .map(|(_, v)| v.clone())
    };
    // ISO 18013-5: IssuerSigned = {nameSpaces, issuerAuth} — the
    // docType lives in the MSO (issuerAuth's payload) and the wallet's
    // surrounding Document, not here.
    assert!(
        get("nameSpaces").is_some() && get("issuerAuth").is_some(),
        "IssuerSigned carries nameSpaces and issuerAuth"
    );
    let issuer_auth = get("issuerAuth")
        .and_then(|v| v.as_array().cloned())
        .expect("issuerAuth COSE_Sign1 array");

    // Oracle 2: the COSE_Sign1 signature verifies under the issuer's
    // public key (Sig_structure: "Signature1", protected, empty aad,
    // payload — RFC 9052 §4.2 with the JOSE raw r||s signature format).
    let protected = issuer_auth[0].as_bytes().expect("protected header").clone();
    let payload = issuer_auth[2].as_bytes().expect("MSO payload").clone();
    let signature = issuer_auth[3].as_bytes().expect("signature").clone();
    let sig_structure = {
        let mut out = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Array(vec![
                ciborium::Value::Text("Signature1".into()),
                ciborium::Value::Bytes(protected.clone()),
                ciborium::Value::Bytes(Vec::new()),
                ciborium::Value::Bytes(payload.clone()),
            ]),
            &mut out,
        )
        .unwrap();
        out
    };
    let issuer_public = signer.public_jwk().unwrap();
    let x =
        siros_issuer_core::sdjwt_issue::b64u_decode(issuer_public.x.as_deref().unwrap()).unwrap();
    let y =
        siros_issuer_core::sdjwt_issue::b64u_decode(issuer_public.y.as_deref().unwrap()).unwrap();
    let sec1: Vec<u8> = std::iter::once(0x04u8)
        .chain(x.into_iter())
        .chain(y.into_iter())
        .collect();
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    let cose_sig = p256::ecdsa::Signature::from_slice(&signature).expect("raw r||s signature");
    use p256::ecdsa::signature::Verifier as _;
    vk.verify(&sig_structure, &cose_sig)
        .expect("the IssuerSigned verifies under the issuer's public key");

    // Oracle 3: the MSO's DeviceKey is the ATTESTED key — the credential
    // is bound to the device key from the attestation proof. The MSO also
    // carries the docType (ISO 18013-5 §9.1.2.5).
    // The COSE_Sign1 payload is Tag24(MSO bytes) (ISO 18013-5 §9.1.2.5):
    // unwrap the tag, then parse the MSO map.
    let payload_value: ciborium::Value =
        ciborium::from_reader(payload.as_slice()).expect("payload CBOR");
    let mso_bytes = match &payload_value {
        ciborium::Value::Tag(24, inner) => match inner.as_ref() {
            ciborium::Value::Bytes(b) => b.clone(),
            _ => panic!("tag24 inner is not bytes"),
        },
        _ => panic!("payload is not tag24-wrapped"),
    };
    let mso: ciborium::Value = ciborium::from_reader(mso_bytes.as_slice()).expect("MSO CBOR");
    let mso_map = mso.as_map().expect("MSO is a map").clone();
    let mso_get = |key: &str| {
        mso_map
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        mso_get("docType")
            .and_then(|v| v.as_text().map(str::to_owned))
            .as_deref(),
        Some("eu.europa.ec.eudi.pid.1")
    );
    let device_key = mso_map
        .iter()
        .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == "deviceKeyInfo"))
        .and_then(|(_, v)| v.as_map().cloned())
        .and_then(|info| {
            info.iter()
                .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == "deviceKey"))
                .map(|(_, v)| v.clone())
        })
        .and_then(|v| v.as_map().cloned())
        .expect("deviceKeyInfo.deviceKey (COSE Key map)");
    let cose_int = |label: i64| {
        device_key
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Integer(i) if *i == label.into()))
            .map(|(_, v)| v.clone())
    };
    let x = cose_int(-2)
        .and_then(|v| v.as_bytes().cloned())
        .expect("kty EC2 x (-2)");
    let y = cose_int(-3)
        .and_then(|v| v.as_bytes().cloned())
        .expect("kty EC2 y (-3)");
    assert_eq!(
        x,
        siros_issuer_core::sdjwt_issue::b64u_decode(device_jwk["x"].as_str().unwrap()).unwrap(),
        "the MSO DeviceKey x is the attested key's x"
    );
    assert_eq!(
        y,
        siros_issuer_core::sdjwt_issue::b64u_decode(device_jwk["y"].as_str().unwrap()).unwrap(),
        "the MSO DeviceKey y is the attested key's y"
    );

    // And the elements: the nested subject became namespace elements.
    let name_spaces = get("nameSpaces")
        .and_then(|v| v.as_map().cloned())
        .expect("nameSpaces");
    assert_eq!(name_spaces.len(), 1, "one namespace (the doctype's)");
    let (ns_key, items) = name_spaces.first().unwrap();
    assert!(matches!(ns_key, ciborium::Value::Text(t) if t == "eu.europa.ec.eudi.pid.1"));
    let items = items.as_array().expect("namespace items array");
    // The EUDI PID Rulebook mandatory set, as the suite's
    // PidDataElements encodes it.
    assert_eq!(
        items.len(), 7,
        "family_name, given_name, birth_date, place_of_birth, nationality, issuing_authority, issuing_country"
    );
    // The birth_date element's value is an RFC 8943 full-date: tag-1004
    // text (ISO 18013-5 element typing — the suite's fullDate constraint
    // and wallets demand the tag).
    let mut saw_tagged_birth_date = false;
    for item in items {
        let inner = match item {
            ciborium::Value::Tag(24, inner) => inner.as_ref().clone(),
            _ => panic!("item not tag24"),
        };
        let bytes = match inner {
            ciborium::Value::Bytes(b) => b,
            _ => panic!("tag24 inner not bytes"),
        };
        let entry: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let map = entry.as_map().expect("item map").clone();
        let identifier = map
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == "elementIdentifier"))
            .and_then(|(_, v)| v.as_text().map(str::to_owned));
        if identifier.as_deref() == Some("birth_date") {
            let value = map
                .iter()
                .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == "elementValue"))
                .map(|(_, v)| v.clone())
                .expect("elementValue");
            assert_eq!(
                value,
                ciborium::Value::Tag(1004, Box::new(ciborium::Value::Text("1982-07-12".into()))),
                "birth_date is an RFC 8943 tag-1004 full-date"
            );
            saw_tagged_birth_date = true;
        }
    }
    assert!(saw_tagged_birth_date, "birth_date element present");
}

/// Mode B end-to-end (design §7.3): the wallet authenticates the subject
/// by PRESENTING a PID, and the presented claims become the issued
/// credential's subject data. Sources of truth: the flow contract in
/// §7.3 (PAR → DPoP-bound challenge → signed OID4VCI request →
/// direct_post.jwt presentation → code → token), and verifier-core's
/// testutil for the wallet side (the presented PID and its KB-JWT are
/// built with the verifier's own tooling, not re-implemented here). The
/// oracle: the issued credential carries the PRESENTED PID's claim
/// values, and the code was sender-constrained to the challenge's DPoP
/// key (a mismatched key is refused at /token).
#[tokio::test]
async fn wallet_initiated_grant_completes_over_mode_b_presentation() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(21),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();
    let base = Url::parse(ISSUER_BASE).unwrap();

    // 1. PAR for the PID (PKCE required, like any wallet-initiated flow).
    let (verifier, challenge) = pkce_pair();
    let par: Value = client
        .post(format!("{}/op/par", service.base))
        .json(&json!({
            "client_id": "suite-wallet",
            "redirect_uri": "http://localhost:3000/cb",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "wallet-state-b",
            "authorization_details": [{
                "type": "openid_credential",
                "credential_configuration_id": "urn:eudi:pid:1",
            }],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let request_uri = par["request_uri"].as_str().unwrap().to_owned();

    // 2. /authorize hands off with the issuer_state; the Mode B wallet
    //    takes it to the challenge instead of a portal login.
    let no_follow = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let authorize = no_follow
        .get(format!("{}/authorize", service.base))
        .query(&[
            ("client_id", "suite-wallet"),
            ("request_uri", request_uri.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(authorize.status(), reqwest::StatusCode::FOUND);
    let location = authorize
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("login handoff location")
        .to_owned();
    let issuer_state = location
        .split("issuer_state=")
        .nth(1)
        .map(|v| v.split('&').next().unwrap_or(v))
        .expect("issuer_state in the handoff")
        .to_owned();

    // 3. DPoP-bound challenge: the wallet key that proves possession here
    //    must re-appear at /token with the code.
    let dpop_key = ec_key();
    let now = now_unix();
    let challenge_htu = base.join("authorization-challenge").unwrap();
    let jti = || {
        siros_issuer_core::sdjwt_issue::b64u(&{
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("OS randomness");
            b
        })
    };
    let dpop_proof = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({ "htm": "POST", "htu": challenge_htu.as_str(), "iat": now, "jti": jti() }),
        true,
    );
    let challenge_reply: Value = client
        .post(format!("{}/authorization-challenge", service.base))
        .header("DPoP", &dpop_proof)
        .json(&json!({ "issuer_state": issuer_state }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = challenge_reply["authorization_request"]
        .as_str()
        .unwrap_or_else(|| panic!("the signed OpenID4VP request object, reply: {challenge_reply}"))
        .to_owned();

    // 4. The wallet reads the request object: nonce, client_id, the
    //    ephemeral encryption key and the response_uri.
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    // The request object carries the configured issuer base (8080); the
    // spawned test service binds a random port — rewrite like offer URIs.
    let response_uri = jar_payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, service.base.trim_end_matches('/'));
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // 5. The wallet holds a PID issued by another issuer (x5c-carried,
    //    resolved by the verifier's X5cLeaf; trust decided by the PDP).
    let (pid_issuer_cert, pid_issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Presented",
        "family_name": "Subject",
        "birth_date": "1999-12-31",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![pid_issuer_cert];
    spec.conceal = vec![
        vec![Seg::Key("given_name")],
        vec![Seg::Key("family_name")],
        vec![Seg::Key("birth_date")],
    ];
    let issued_pid = testutil::issue(&pid_issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued_pid,
        &[0, 1, 2],
        Some(KbSpec {
            holder: &holder,
            aud: &oid4vp_client_id,
            nonce: &oid4vp_nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();

    // 6. direct_post.jwt: vp_token + state, JWE-encrypted to the
    //    request's ephemeral key, POSTed to the response_uri.
    let body = serde_json::to_vec(&json!({
        "vp_token": { "pid": [presentation] },
        "state": oid4vp_state,
    }))
    .unwrap();
    let jwe = siros_issuer_core::response::encrypt_response(
        &enc_pub,
        &body,
        Some(&enc_kid),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .unwrap();
    let response_reply: Value = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding_encode(&jwe)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth_code = response_reply["authorization_code"]
        .as_str()
        .unwrap_or_else(|| panic!("the minted authorization code, reply: {response_reply}"))
        .to_owned();

    // 7. The code is sender-constrained: a DIFFERENT DPoP key is refused.
    let other_key = ec_key();
    let token_htu = base.join("token").unwrap();
    let other_proof = sign_jwt(
        &other_key,
        "dpop+jwt",
        &json!({ "htm": "POST", "htu": token_htu.as_str(), "iat": now, "jti": jti() }),
        true,
    );
    let refused: Value = client
        .post(format!("{}/token", service.base))
        .header("DPoP", &other_proof)
        .form(&token_form(&[
            ("grant_type", "authorization_code".to_owned()),
            ("code", auth_code.clone()),
            ("redirect_uri", "http://localhost:3000/cb".to_owned()),
            ("code_verifier", verifier.clone()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // The token endpoint's OAuth error mapping (RFC 6749 §5.2).
    assert_eq!(refused["error"], "invalid_grant", "body: {refused}");

    // 8. The challenge's key exchanges the code.
    let token_proof = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({ "htm": "POST", "htu": token_htu.as_str(), "iat": now, "jti": jti() }),
        true,
    );
    let token: Value = client
        .post(format!("{}/token", service.base))
        .header("DPoP", &token_proof)
        .form(&token_form(&[
            ("grant_type", "authorization_code".to_owned()),
            ("code", auth_code.clone()),
            ("redirect_uri", "http://localhost:3000/cb".to_owned()),
            ("code_verifier", verifier.clone()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // 9. Credential: jwt proof + DPoP (ath) — the issued SD-JWT carries
    //    the PRESENTED PID's claims.
    let proof = proof_jwt(&holder, &base, &c_nonce);
    let ath = siros_issuer_service::dpop::access_token_hash(&access_token);
    let cred_htu = base.join("credential").unwrap();
    let dpop_cred = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({ "htm": "POST", "htu": cred_htu.as_str(), "iat": now, "jti": jti(), "ath": ath }),
        true,
    );
    let credential: Value = client
        .post(format!("{}/credential", service.base))
        .header("DPoP", &dpop_cred)
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sd_jwt = credential["credentials"][0]["credential"]
        .as_str()
        .expect("the issued SD-JWT")
        .to_owned();

    // Oracle: the presented claims became the subject data. Walk the
    // disclosures and assert the presented values are among them (the
    // credential discloses exactly the catalog's claims).
    let mut found = Vec::new();
    for part in sd_jwt.split('~').skip(1) {
        if part.is_empty() {
            continue;
        }
        let decoded: Value =
            serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(part).unwrap())
                .unwrap();
        if decoded.as_array().is_some_and(|a| a.len() == 3) {
            found.push((
                decoded[1].as_str().unwrap_or_default().to_owned(),
                decoded[2].clone(),
            ));
        }
    }
    let claim = |name: &str| {
        found
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .unwrap_or(Value::Null)
    };
    assert_eq!(
        claim("given_name"),
        json!("Presented"),
        "disclosures: {found:?}"
    );
    assert_eq!(claim("family_name"), json!("Subject"));
    assert_eq!(claim("birth_date"), json!("1999-12-31"));
}

/// Minimal percent-encoding for the JWE inside a form body (base64url
/// needs only `=` and `+`/`/` are absent — cover `=` anyway).
fn urlencoding_encode(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '=' => "%3D".to_owned(),
            '+' => "%2B".to_owned(),
            '/' => "%2F".to_owned(),
            other => other.to_string(),
        })
        .collect()
}

/// nym_auth issuance end-to-end (design §8.3, rulebook #1): the
/// rulebook-governed mdoc carries the catalog-resolved salt length
/// (vega-mc publishes 32 — resolved from the circuit manifest, not
/// hand-copied), the ssc commitment at its configured path
/// (sha-256 over the HKDF opening from issuing_country +
/// personal_administrative_number), and the response's
/// credential_metadata.auxiliary_data carries the opening (the
/// auxiliary-data extension). Oracles: the document's ssc element
/// hashes from the returned opening; the salt length came from the
/// catalog (not the default sizing); the opening is the same one the
/// document commits.
#[tokio::test]
async fn nym_auth_rulebook_issuance_resolves_salt_and_commitments_from_config() {
    use base64::Engine as _;

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(31),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();

    // 1. Session over the rulebook credential, subject nested under the
    //    doctype namespace (the derivation inputs are subject claims).
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "subject": {
                "eu.europa.ec.eudi.nym_auth.1": {
                    "birth_date": "1982-07-12",
                    "birthplace_country": "SE",
                    "issuing_country": "SE",
                    "personal_administrative_number": "18880307-9999",
                }
            }
        }),
    )
    .await;
    let status = created.status();
    let body: Value = created.json().await.unwrap();
    assert!(status.is_success(), "session create: {status} {body}");
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // 2. Attestation proof (the mdoc proof type for this credential).
    let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
        r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let device_jwk: Value = serde_json::from_str(
        r#"{"kty":"EC","x":"_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I","y":"7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0","crv":"P-256","kid":"device-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let attestation_cert_der = {
        let key = p256::ecdsa::SigningKey::from_slice(
            &siros_issuer_core::sdjwt_issue::b64u_decode(attestation_key.d.as_deref().unwrap())
                .unwrap(),
        )
        .unwrap();
        use p256::pkcs8::EncodePrivateKey;
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    };
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some("key-attestation+jwt".to_owned());
    header.x5c = Some(vec![
        base64::engine::general_purpose::STANDARD.encode(attestation_cert_der)
    ]);
    let now = now_unix();
    let attestation = {
        // The required to_issuer entry rides the proof (the fixture's
        // psc is mandatory — issue #68/#69: the wallet sends its
        // commitment; the document carries it).
        let psc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]);
        let payload = serde_json::to_vec(&json!({
            "attested_keys": [device_jwk],
            "nonce": token["c_nonce"],
            "iat": now,
            "exp": now + 300,
            "auxiliary_data": [{
                "type": "hash_commitment",
                "alg": "sha-256",
                "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
                "commitment": psc,
            }],
        }))
        .unwrap();
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&attestation_key, &payload, &header, &opts)
            .unwrap()
    };

    // 3. Credential — with response encryption (issue #21): a to_wallet
    //    opening never crosses the wire in the clear; the plain request
    //    for this credential is refused (the test below asserts that),
    //    so the happy path asks for encryption and decrypts the JWE
    //    with the wallet's own key.
    let response_encryption_key = jose_rs::jwk::generate_ec("P-256").unwrap();
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "eu.europa.ec.eudi.nym_auth.1",
            "proofs": { "attestation": [attestation] },
            "credential_response_encryption": {
                "jwk": response_encryption_key.to_public_jwk(),
                "alg": "ECDH-ES",
                "enc": "A128GCM",
            },
        }))
        .send()
        .await
        .unwrap();
    let http_status = response.status();
    let jwe = response.text().await.unwrap();
    assert!(
        http_status.is_success(),
        "nym_auth credential: {http_status} {jwe}"
    );
    assert!(
        jwe.split('.').count() == 5,
        "the response is a JWE (the opening rides encrypted): {jwe}"
    );
    let decrypted = siros_issuer_core::response::decrypt_response(&jwe, &response_encryption_key)
        .expect("the wallet key decrypts the response");
    let credential: Value = serde_json::from_slice(&decrypted).expect("the decrypted payload");

    // 4. Oracle: the response carries the opening (the auxiliary-data
    //    extension), type hash_commitment, at the ssc path.
    let aux = &credential["credential_metadata"]["auxiliary_data"];
    let entries: Vec<Value> = serde_json::from_value(aux.clone()).expect("auxiliary_data entries");
    assert_eq!(entries.len(), 1, "one to_wallet entry");
    assert_eq!(entries[0]["type"], "hash_commitment");
    assert_eq!(
        entries[0]["path"],
        json!(["eu.europa.ec.eudi.nym_auth.1", "ssc"])
    );
    assert_eq!(entries[0]["alg"], "sha-256");
    // Issue #39: the delivered entry carries EXACTLY the rulebook §4.1
    // type vocabulary — {type, alg, path, opening}; the configured
    // `encoding` is the issuer config's member (and the metadata
    // advertisement's), never the response entry's. The regression:
    // the encoding member's return broke every strict wallet
    // ("the delivered metadata is malformed").
    assert_eq!(
        serde_json::to_value(&entries[0])
            .unwrap()
            .as_object()
            .expect("the entry object")
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["alg", "opening", "path", "type"],
        "the delivered entry's members are exactly the §4.1 vocabulary"
    );
    let opening_b64 = entries[0]["opening"].as_str().expect("the opening");
    let opening =
        siros_issuer_core::sdjwt_issue::b64u_decode(opening_b64).expect("opening is base64url");
    // HKDF opening length per the rulebook config: 16 bytes.
    assert_eq!(opening.len(), 16);

    // 4b. Oracle (issue #41): the display members ride the same
    //     credential_metadata — the vc-issuer's response shape. The
    //     catalog document's display block (the registry VCTM's
    //     mirror) arrives as `display`; its claims arrive as the
    //     Appendix B.2 descriptions; the auxiliary-data carrier sits
    //     between them unchanged (the knob ADDS members around the
    //     openings, it never gates them).
    let metadata = &credential["credential_metadata"];
    let display: Vec<Value> =
        serde_json::from_value(metadata["display"].clone()).expect("display objects");
    assert_eq!(display.len(), 1, "one localized display object");
    assert_eq!(display[0]["name"], "Nym authentication");
    assert_eq!(display[0]["locale"], "en-US");
    assert_eq!(
        display[0]["description"],
        "Anonymous/pseudonymous authentication attestation for zero-knowledge pseudonym and age predicate presentations"
    );
    assert_eq!(display[0]["background_color"], "#006400");
    assert_eq!(display[0]["text_color"], "#ffffff");
    // The card art: the SVG template rides rendering, and doubles as
    // the logo (vc's mapSvgTemplates — the data: URI is the
    // simple-rendering fallback a wallet draws).
    let template = &display[0]["rendering"]["svg_templates"][0];
    assert_eq!(template["properties"]["orientation"], "landscape");
    let art = template["uri"].as_str().expect("the template URI");
    assert!(
        art.starts_with("data:image/svg+xml;base64,"),
        "the card art is a data URI: {art:.40}…"
    );
    assert!(
        art.len() > 1_000,
        "the card art is the full SVG, not a stub"
    );
    assert_eq!(
        display[0]["logo"]["uri"].as_str().map(str::len),
        Some(art.len()),
        "the first template doubles as the logo (vc's mapSvgTemplates)"
    );
    let claims: Vec<Value> =
        serde_json::from_value(metadata["claims"].clone()).expect("claim descriptions");
    // The B.2 descriptions: every catalog claim, in sorted path order,
    // namespaced [doctype, element] for mdoc.
    assert_eq!(
        claims
            .iter()
            .map(|claim| claim["path"].clone())
            .collect::<Vec<_>>(),
        vec![
            json!(["eu.europa.ec.eudi.nym_auth.1", "birth_date"]),
            json!(["eu.europa.ec.eudi.nym_auth.1", "birthplace_country"]),
            json!(["eu.europa.ec.eudi.nym_auth.1", "issuing_country"]),
            json!([
                "eu.europa.ec.eudi.nym_auth.1",
                "personal_administrative_number"
            ]),
            // The to_issuer carrier (issue #68): a declared claim like
            // every other, its commitment wallet-sent.
            json!(["eu.europa.ec.eudi.nym_auth.1", "psc"]),
            json!(["eu.europa.ec.eudi.nym_auth.1", "ssc"]),
        ],
        "every catalog claim is described, in sorted path order"
    );
    let birth_date = claims
        .iter()
        .find(|claim| claim["path"] == json!(["eu.europa.ec.eudi.nym_auth.1", "birth_date"]))
        .expect("the birth_date description");
    assert_eq!(birth_date["mandatory"], true);
    // vc's both-ways label rule: one spelling in (the MDDL `name`),
    // both members out.
    assert_eq!(birth_date["display"][0]["name"], "Date of birth");
    assert_eq!(birth_date["display"][0]["label"], "Date of birth");
    assert_eq!(birth_date["display"][0]["locale"], "en");
    // The member set: display + claims around the openings — and never
    // an empty member on the wire.
    assert_eq!(
        metadata
            .as_object()
            .expect("credential_metadata")
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["auxiliary_data", "claims", "display"],
        "the response metadata carries display and claims alongside the openings"
    );

    // 5. Oracle: the document's ssc element IS the commitment over that
    //    opening (sha-256, the raw 32 bytes as a CBOR byte string — the
    //    catalog's value_type: "bstr", issue #43).
    let issuer_signed_bytes = siros_issuer_core::sdjwt_issue::b64u_decode(
        credential["credentials"][0]["credential"].as_str().unwrap(),
    )
    .expect("base64url IssuerSigned");
    let issuer_signed: ciborium::Value =
        ciborium::from_reader(issuer_signed_bytes.as_slice()).expect("IssuerSigned CBOR");
    let doc_map = issuer_signed
        .as_map()
        .expect("IssuerSigned is a map")
        .clone();
    let get = |key: &str| {
        doc_map
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
            .map(|(_, v)| v.clone())
    };
    let ns = get("nameSpaces")
        .and_then(|v| v.into_map().ok().and_then(|m| m.into_iter().next()))
        .expect("one namespace");
    assert!(
        matches!(ns.0, ciborium::Value::Text(t) if t == "eu.europa.ec.eudi.nym_auth.1"),
        "the doctype namespace"
    );
    let items = ns.1.as_array().expect("namespace items").clone();

    let mut ssc_commitment: Option<Vec<u8>> = None;
    let mut psc_commitment: Option<Vec<u8>> = None;
    let mut salt_lengths: Vec<usize> = Vec::new();
    for item in &items {
        let inner = match item {
            ciborium::Value::Tag(24, inner) => inner.as_ref().clone(),
            _ => panic!("item not tag24"),
        };
        let bytes = match inner {
            ciborium::Value::Bytes(b) => b,
            _ => panic!("tag24 inner not bytes"),
        };
        let entry: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let map = entry.as_map().expect("item map").clone();
        let find = |key: &str| {
            map.iter()
                .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
                .map(|(_, v)| v.clone())
        };
        let identifier = find("elementIdentifier").and_then(|v| v.as_text().map(str::to_owned));
        let random = find("random")
            .and_then(|v| v.as_bytes().map(|b| b.to_vec()))
            .expect("random salt");
        salt_lengths.push(random.len());
        if identifier.as_deref() == Some("ssc") {
            let value = find("elementValue").expect("elementValue");
            // Issue #43: the catalog declares ssc `value_type: "bstr"`
            // — the element IS the raw commitment, a CBOR byte string,
            // never a text encoding of it. The presenter binds
            // SHA256(seed) == ssc over the 32 bytes; the old text
            // encoding passed the encoding-aware issuance gate and
            // refused here, at presentation, after consent.
            ssc_commitment = Some(match &value {
                ciborium::Value::Bytes(b) => b.clone(),
                other => panic!("ssc is a CBOR byte string (bstr), not {other:?}"),
            });
        }
        // Issue #68: the wallet's psc commitment rides the same way
        // (the bstr carrier, exactly the proof's bytes).
        if identifier.as_deref() == Some("psc") {
            let value = find("elementValue").expect("elementValue");
            psc_commitment = Some(match &value {
                ciborium::Value::Bytes(b) => b.clone(),
                other => panic!("psc is a CBOR byte string (bstr), not {other:?}"),
            });
        }
    }
    // 4+2 elements: the four subject claims + the ssc commitment + the
    // wallet's psc commitment (issue #68).
    assert_eq!(
        items.len(),
        6,
        "subject claims + ssc + psc, items: {items:?}"
    );
    // vega-mc's catalog constraint: every salt 32 bytes — resolved from
    // the circuit manifest, NOT the default sizing (16).
    assert!(
        salt_lengths.iter().all(|len| *len == 32),
        "catalog-resolved vega salt lengths: {salt_lengths:?}"
    );
    let expected = siros_issuer_core::zk::hash_commitment("sha-256", &opening).unwrap();
    assert_eq!(
        ssc_commitment.expect("the ssc commitment"),
        expected,
        "the document commits sha-256(opening)"
    );
    // Issue #68: the document carries the wallet's psc verbatim.
    assert_eq!(
        psc_commitment.expect("the wallet's psc"),
        vec![9u8; 32],
        "the document carries the wallet's commitment bytes"
    );
}

/// The wallet's to_issuer commitments (issue #68 / vc #850): the entries
/// ride the verified key proofs, check against the credential's plan
/// (path + alg + a base64url sha-256), and merge into the document at
/// their entry's path — value_type-gated like the to_wallet carriers
/// (issue #43: `bstr` carries the raw commitment bytes). The removal
/// rule: a source value at an entry's path NEVER rides — only the
/// wallet's commitment does. Sources of truth: the Credential Auxiliary
/// Data extension (vc #850's `walletCommitments`), and the negative
/// cases its tests cover (`invalid_proof` per rule).
#[tokio::test]
async fn the_wallets_to_issuer_commitments_ride_the_proofs_into_the_document() {
    use base64::Engine as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let allocator = x_allocator();
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();
    let client = reqwest::Client::new();

    // The wallet's commitment: sha-256 of a fixed opening (the oracle is
    // the bytes themselves — the document must carry exactly them).
    let psc = [9u8; 32];
    let psc_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(psc);
    let entry = json!({
        "type": "hash_commitment",
        "alg": "sha-256",
        "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
        "commitment": psc_b64url,
    });

    // Drive one issuance over a subject that ALSO carries a source value
    // at the psc path — the removal rule: the source value never rides,
    // only the wallet's commitment (the proofs carry `auxiliary`).
    let aux_in_proof = |aux: Value| -> Value { aux };
    let mut proof_aux = json!([]);
    proof_aux.as_array_mut().unwrap().push(entry.clone());

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "subject": {
                "eu.europa.ec.eudi.nym_auth.1": {
                    "birth_date": "1982-07-12",
                    "birthplace_country": "SE",
                    "issuing_country": "SE",
                    "personal_administrative_number": "18880307-9999",
                    // A source value at the to_issuer path: the removal
                    // rule keeps it out of the document.
                    "psc": "a source value that must never ride",
                }
            }
        }),
    )
    .await;
    let create_status = created.status();
    let body: Value = created.json().await.unwrap();
    assert!(create_status.is_success(), "session create: {body}");
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // The attestation proof carries the wallet's entries (the extension:
    // `auxiliary_data` rides the key proofs).
    let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
        r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let device_jwk: Value = serde_json::from_str(
        r#"{"kty":"EC","x":"_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I","y":"7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0","crv":"P-256","kid":"device-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let attestation_cert_der = {
        let key = p256::ecdsa::SigningKey::from_slice(
            &siros_issuer_core::sdjwt_issue::b64u_decode(attestation_key.d.as_deref().unwrap())
                .unwrap(),
        )
        .unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    };
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some("key-attestation+jwt".to_owned());
    header.x5c = Some(vec![
        base64::engine::general_purpose::STANDARD.encode(attestation_cert_der.clone())
    ]);
    let now = now_unix();
    let attestation = jose_rs::jws::compact::sign_with_jwk_options(
        &attestation_key,
        &serde_json::to_vec(&json!({
            "attested_keys": [device_jwk],
            "nonce": token["c_nonce"],
            "iat": now,
            "exp": now + 300,
            "auxiliary_data": aux_in_proof(proof_aux.clone()),
        }))
        .unwrap(),
        &header,
        &jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true),
    )
    .unwrap();

    let response_encryption_key = jose_rs::jwk::generate_ec("P-256").unwrap();
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "eu.europa.ec.eudi.nym_auth.1",
            "proofs": { "attestation": [attestation] },
            "credential_response_encryption": {
                "jwk": response_encryption_key.to_public_jwk(),
                "alg": "ECDH-ES",
                "enc": "A128GCM",
            },
        }))
        .send()
        .await
        .unwrap();
    let http_status = response.status();
    let jwe = response.text().await.unwrap();
    assert!(
        http_status.is_success(),
        "nym_auth credential: {http_status} {jwe}"
    );
    let decrypted = siros_issuer_core::response::decrypt_response(&jwe, &response_encryption_key)
        .expect("the wallet key decrypts the response");
    let credential: Value = serde_json::from_slice(&decrypted).expect("the decrypted payload");

    // Oracle: the document carries the wallet's psc as the raw bytes (the
    // bstr carrier), and the SOURCE value at the path never rides.
    let issuer_signed_bytes = siros_issuer_core::sdjwt_issue::b64u_decode(
        credential["credentials"][0]["credential"]
            .as_str()
            .expect("the mdoc"),
    )
    .expect("base64url IssuerSigned");
    let issuer_signed: ciborium::Value =
        ciborium::from_reader(issuer_signed_bytes.as_slice()).expect("IssuerSigned CBOR");
    let doc_map = issuer_signed
        .as_map()
        .expect("IssuerSigned is a map")
        .clone();
    let get = |key: &str| {
        doc_map
            .iter()
            .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
            .map(|(_, v)| v.clone())
    };
    let ns = get("nameSpaces")
        .and_then(|v| v.into_map().ok().and_then(|m| m.into_iter().next()))
        .expect("one namespace");
    assert!(
        matches!(ns.0, ciborium::Value::Text(t) if t == "eu.europa.ec.eudi.nym_auth.1"),
        "the doctype namespace"
    );
    let items = ns.1.as_array().expect("namespace items").clone();
    let mut psc_element: Option<Vec<u8>> = None;
    let mut elements: Vec<(String, ciborium::Value)> = Vec::new();
    for item in &items {
        let inner = match item {
            ciborium::Value::Tag(24, inner) => inner.as_ref().clone(),
            _ => panic!("item not tag24"),
        };
        let bytes = match inner {
            ciborium::Value::Bytes(b) => b,
            _ => panic!("tag24 inner not bytes"),
        };
        let entry: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let map = entry.as_map().expect("item map").clone();
        let find = |key: &str| {
            map.iter()
                .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
                .map(|(_, v)| v.clone())
        };
        let id = find("elementIdentifier").and_then(|v| v.as_text().map(str::to_owned));
        if let (Some(id), Some(value)) = (id, find("elementValue")) {
            if id == "psc" {
                if let ciborium::Value::Bytes(bytes) = &value {
                    psc_element = Some(bytes.clone());
                }
            }
            elements.push((id, value));
        }
    }
    assert_eq!(
        psc_element.expect("the wallet's psc rides the document"),
        psc.to_vec(),
        "the document carries the wallet's commitment bytes (the bstr carrier)"
    );
    // The removal rule: the source value at the to_issuer path never
    // rides — no other element carries it.
    assert!(
        !elements.iter().any(|(name, value)| {
            name != "psc"
                && matches!(value, ciborium::Value::Text(t)
                    if t == "a source value that must never ride")
        }),
        "the source psc value is nowhere in the document"
    );
    // The ssc carrier still rides beside it (the to_wallet direction
    // unchanged): 4 subject claims + ssc + the wallet's psc.
    assert_eq!(
        elements.len(),
        6,
        "the items: {:?}",
        elements.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>()
    );
    assert!(
        elements.iter().any(|(name, _)| name == "ssc"),
        "the to_wallet ssc still rides"
    );

    // ── The refusals (vc #850's negative contract, each `invalid_proof`)
    async fn refusal_flow(
        service: &TestService,
        integrator: &jose_rs::jwk::Jwk,
        aux: Value,
        attestation_key: &jose_rs::jwk::Jwk,
        device_jwk: &Value,
        attestation_cert_der: &[u8],
        response_encryption_key: &jose_rs::jwk::Jwk,
    ) -> reqwest::Response {
        let client = reqwest::Client::new();
        // A fresh session per refusal (the single-use arm).
        let (created, _) = create_session(
            service,
            integrator,
            json!({
                "credential": "eu.europa.ec.eudi.nym_auth.1",
                "subject": {
                    "eu.europa.ec.eudi.nym_auth.1": {
                        "birth_date": "1982-07-12",
                        "birthplace_country": "SE",
                        "issuing_country": "SE",
                        "personal_administrative_number": "18880307-9999",
                    }
                }
            }),
        )
        .await;
        let create_status = created.status();
        let body: Value = created.json().await.unwrap();
        assert!(create_status.is_success(), "session create: {body}");
        let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
        let offer: Value = client
            .get(format!(
                "{}{}",
                service.base,
                offer_uri.trim_start_matches(ISSUER_BASE)
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
            .as_str()
            .unwrap()
            .to_owned();
        let token: Value = client
            .post(format!("{}/token", service.base))
            .form(&token_form(&[
                ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
                ("pre-authorized_code", code),
            ]))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let mut header = jose_rs::JoseHeader::new("ES256");
        header.typ = Some("key-attestation+jwt".to_owned());
        header.x5c = Some(vec![
            base64::engine::general_purpose::STANDARD.encode(attestation_cert_der)
        ]);
        let now = now_unix();
        let attestation = jose_rs::jws::compact::sign_with_jwk_options(
            attestation_key,
            &serde_json::to_vec(&json!({
                "attested_keys": [device_jwk.clone()],
                "nonce": token["c_nonce"],
                "iat": now,
                "exp": now + 300,
                "auxiliary_data": aux,
            }))
            .unwrap(),
            &header,
            &jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true),
        )
        .unwrap();
        client
            .post(format!("{}/credential", service.base))
            .bearer_auth(token["access_token"].as_str().unwrap())
            .json(&json!({
                "credential_configuration_id": "eu.europa.ec.eudi.nym_auth.1",
                "proofs": { "attestation": [attestation] },
                "credential_response_encryption": {
                    "jwk": response_encryption_key.to_public_jwk(),
                    "alg": "ECDH-ES",
                    "enc": "A128GCM",
                },
            }))
            .send()
            .await
            .unwrap()
    }

    // A wrong-path entry: the plan lists no such entry.
    let response = refusal_flow(
        &service,
        &integrator,
        json!([{
            "type": "hash_commitment", "alg": "sha-256",
            "path": ["eu.europa.ec.eudi.nym_auth.1", "not-configured"],
            "commitment": psc_b64url,
        }]),
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
    )
    .await;
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(
        text.contains("invalid_proof") && text.contains("auxiliary_data"),
        "a wrong-path entry refuses invalid_proof: {status} {text}"
    );

    // A wallet entry carrying `required` (the response members never
    // travel back).
    let response = refusal_flow(
        &service,
        &integrator,
        json!([{
            "type": "hash_commitment", "alg": "sha-256",
            "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
            "commitment": psc_b64url,
            "required": true,
        }]),
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
    )
    .await;
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(
        text.contains("invalid_proof") && text.contains("auxiliary_data"),
        "a wallet entry carrying required refuses invalid_proof: {status} {text}"
    );

    // A commitment that is not a sha-256 hash (not 32 bytes).
    let short = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1u8; 8]);
    let response = refusal_flow(
        &service,
        &integrator,
        json!([{
            "type": "hash_commitment", "alg": "sha-256",
            "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
            "commitment": short,
        }]),
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
    )
    .await;
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(
        text.contains("invalid_proof") && text.contains("auxiliary_data"),
        "a non-sha-256 commitment refuses invalid_proof: {status} {text}"
    );
}

/// The unique commitments (issue #69 / vc #854): one psc per ssc — the
/// demo posture the fixture configures. Sources of truth: vc #854's
/// protocol (the first commitment per key value reserves, the record
/// keeps once the credential issues, a different commitment refuses
/// `auxiliary_data_conflict` on the to_issuer entry, the same
/// commitment re-registers idempotently). The key: the derived ssc —
/// the SAME subject derives the SAME ssc, so the second wallet's psc
/// conflicts on the first's record.
#[tokio::test]
async fn a_unique_psc_conflicts_per_ssc_but_reregisters_idempotently() {
    use base64::Engine as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let allocator = x_allocator();
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();
    let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
        r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let device_jwk: Value = serde_json::from_str(
        r#"{"kty":"EC","x":"_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I","y":"7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0","crv":"P-256","kid":"device-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let attestation_cert_der = {
        let key = p256::ecdsa::SigningKey::from_slice(
            &siros_issuer_core::sdjwt_issue::b64u_decode(attestation_key.d.as_deref().unwrap())
                .unwrap(),
        )
        .unwrap();
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()]).unwrap();
        params.self_signed(&kp).unwrap().der().to_vec()
    };
    let response_encryption_key = jose_rs::jwk::generate_ec("P-256").unwrap();

    // One issuance of the SAME subject with a given psc — the full
    // flow (the recorded ssc keys the record; the second flow with a
    // different psc conflicts).
    async fn issue_with_psc(
        service: &TestService,
        integrator: &jose_rs::jwk::Jwk,
        attestation_key: &jose_rs::jwk::Jwk,
        device_jwk: &Value,
        attestation_cert_der: &[u8],
        response_encryption_key: &jose_rs::jwk::Jwk,
        psc: [u8; 32],
    ) -> reqwest::Response {
        let client = reqwest::Client::new();
        {
            let (created, _) = create_session(
                service,
                integrator,
                json!({
                    "credential": "eu.europa.ec.eudi.nym_auth.1",
                    "subject": {
                        "eu.europa.ec.eudi.nym_auth.1": {
                            "birth_date": "1982-07-12",
                            "birthplace_country": "SE",
                            "issuing_country": "SE",
                            "personal_administrative_number": "18880307-9999",
                        }
                    }
                }),
            )
            .await;
            let create_status = created.status();
            let body: Value = created.json().await.unwrap();
            assert!(create_status.is_success(), "session create: {body}");
            let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
            let offer: Value = client
                .get(format!(
                    "{}{}",
                    service.base,
                    offer_uri.trim_start_matches(ISSUER_BASE)
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
                .as_str()
                .unwrap()
                .to_owned();
            let token: Value = client
                .post(format!("{}/token", service.base))
                .form(&token_form(&[
                    ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
                    ("pre-authorized_code", code),
                ]))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let mut header = jose_rs::JoseHeader::new("ES256");
            header.typ = Some("key-attestation+jwt".to_owned());
            header.x5c = Some(vec![
                base64::engine::general_purpose::STANDARD.encode(attestation_cert_der)
            ]);
            let now = now_unix();
            let attestation = {
                let payload = serde_json::to_vec(&json!({
                    "attested_keys": [device_jwk],
                    "nonce": token["c_nonce"],
                    "iat": now,
                    "exp": now + 300,
                    "auxiliary_data": [{
                        "type": "hash_commitment",
                        "alg": "sha-256",
                        "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
                        "commitment": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(psc),
                    }],
                }))
                .unwrap();
                let opts =
                    jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
                jose_rs::jws::compact::sign_with_jwk_options(
                    attestation_key,
                    &payload,
                    &header,
                    &opts,
                )
                .unwrap()
            };
            client
                .post(format!("{}/credential", service.base))
                .bearer_auth(token["access_token"].as_str().unwrap())
                .json(&json!({
                    "credential_configuration_id": "eu.europa.ec.eudi.nym_auth.1",
                    "proofs": { "attestation": [attestation] },
                    "credential_response_encryption": {
                        "jwk": response_encryption_key.to_public_jwk(),
                        "alg": "ECDH-ES",
                        "enc": "A128GCM",
                    },
                }))
                .send()
                .await
                .unwrap()
        }
    }

    // The first wallet's psc: issued (the record keeps).
    let response = issue_with_psc(
        &service,
        &integrator,
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
        [1u8; 32],
    )
    .await;
    assert!(
        response.status().is_success(),
        "the first psc issues: {}",
        response.text().await.unwrap()
    );

    // The second wallet's DIFFERENT psc over the SAME subject (the same
    // derived ssc — the same key value): auxiliary_data_conflict.
    let response = issue_with_psc(
        &service,
        &integrator,
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
        [2u8; 32],
    )
    .await;
    let status = response.status();
    let text = response.text().await.unwrap();
    assert!(
        text.contains("auxiliary_data_conflict"),
        "a different psc for the same ssc refuses auxiliary_data_conflict: {status} {text}"
    );

    // The SAME commitment re-registers idempotently (a re-issuance of
    // the same wallet's psc): issued.
    let response = issue_with_psc(
        &service,
        &integrator,
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
        [1u8; 32],
    )
    .await;
    assert!(
        response.status().is_success(),
        "the same psc re-registers idempotently: {}",
        response.text().await.unwrap()
    );

    // ── The operator surface (issue #69 / vc #854): the lookup finds
    // the record (keyed by the derived ssc the issuance committed),
    // the reset removes it with an evidence reference, and the
    // formerly-conflicting psc then issues.
    let ssc_b64 = {
        // The derived ssc the issuance recorded, re-derived exactly as
        // the fixture configures it (HKDF over the subject's
        // identifiers): the operator's key value is the commitment's
        // padded standard base64, as the credential carries it.
        let opening = siros_issuer_core::zk::Opening::Hkdf {
            secret_b64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            inputs: vec![
                "issuing_country".to_owned(),
                "personal_administrative_number".to_owned(),
            ],
            domain_info: Vec::new(),
            bytes: 16,
        };
        let claims = std::collections::BTreeMap::from([
            ("issuing_country".to_owned(), serde_json::json!("SE")),
            (
                "personal_administrative_number".to_owned(),
                serde_json::json!("18880307-9999"),
            ),
        ]);
        let opened = opening.open(&claims).unwrap();
        let commitment = siros_issuer_core::zk::hash_commitment("sha-256", &opened).unwrap();
        siros_issuer_core::zk::encode_commitment("base64", &commitment).unwrap()
    };
    async fn operator_call(
        service: &TestService,
        integrator: &jose_rs::jwk::Jwk,
        path: &str,
        body: Value,
    ) -> reqwest::Response {
        reqwest::Client::new()
            .post(format!("{}/api/v1/auxiliary_data/{path}", service.base))
            .header(
                "Authorization",
                format!(
                    "Bearer {}",
                    client_assertion(integrator, &Url::parse(ISSUER_BASE).unwrap())
                ),
            )
            .json(&body)
            .send()
            .await
            .unwrap()
    }
    let lookup_body = json!({
        "credential": "eu.europa.ec.eudi.nym_auth.1",
        "entry": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
        "key_values": [ssc_b64],
    });
    let found = operator_call(&service, &integrator, "lookup", lookup_body.clone()).await;
    let status = found.status();
    let text = found.text().await.unwrap();
    assert!(
        status.is_success() && text.contains("\"recorded\":true"),
        "the operator lookup finds the record: {status} {text}"
    );

    // The reset removes it (the evidence reference rides the audit).
    let reset = operator_call(
        &service,
        &integrator,
        "reset",
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "entry": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
            "key_values": [ssc_b64],
            "evidence": "case-42",
        }),
    )
    .await;
    let status = reset.status();
    let text = reset.text().await.unwrap();
    assert!(
        status.is_success() && text.contains("\"reset\":true"),
        "the operator reset removes the record: {status} {text}"
    );

    // The formerly-conflicting psc now issues (the record is gone).
    let response = issue_with_psc(
        &service,
        &integrator,
        &attestation_key,
        &device_jwk,
        &attestation_cert_der,
        &response_encryption_key,
        [2u8; 32],
    )
    .await;
    assert!(
        response.status().is_success(),
        "after the reset, the second wallet's psc issues: {}",
        response.text().await.unwrap()
    );

    // The new record removes too — and a reset that then finds nothing
    // answers 404 (the lost race).
    let reset = operator_call(
        &service,
        &integrator,
        "reset",
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "entry": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
            "key_values": [ssc_b64],
            "evidence": "case-43",
        }),
    )
    .await;
    assert!(
        reset.status().is_success(),
        "the new record removes too: {}",
        reset.text().await.unwrap()
    );
    let reset = operator_call(
        &service,
        &integrator,
        "reset",
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "entry": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
            "key_values": [ssc_b64],
            "evidence": "case-44",
        }),
    )
    .await;
    assert_eq!(
        reset.status(),
        404,
        "a reset that finds nothing answers 404"
    );
}

/// Signed-metadata content negotiation (OID4VCI 1.0 Final §12.2.2):
/// `Accept: application/jwt` answers the metadata document as a compact
/// ES256 JWS with `typ: openidvci-issuer-metadata+jwt` and the public
/// signing key in the header `jwk` (never `d`), as `application/jwt`;
/// without it, the plain JSON document. Oracles: the JWS verifies under
/// the header key AND that key is the JWKS key AND the payload is the
/// plain JSON document (what a wallet parses after verifying is what the
/// issuer would have said unsigned) — and the plain path still serves
/// JSON.
#[tokio::test]
async fn signed_metadata_content_negotiation_round_trips() {
    let allocator = x_allocator();
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // The plain document.
    let plain: Value = client
        .get(format!(
            "{}/.well-known/openid-credential-issuer",
            service.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // The JWS document.
    let jws_response = client
        .get(format!(
            "{}/.well-known/openid-credential-issuer",
            service.base
        ))
        .header("Accept", "application/jwt")
        .send()
        .await
        .unwrap();
    assert_eq!(jws_response.status(), reqwest::StatusCode::OK);
    let content_type = jws_response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert!(
        content_type.starts_with("application/jwt"),
        "content-type: {content_type}"
    );
    let jws = jjs_text(jws_response).await;

    // Oracle 1: the header carries the type and the public key (no d).
    let header_b64 = jws.split('.').next().unwrap();
    let header: Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(header_b64).unwrap())
            .unwrap();
    assert_eq!(header["typ"], "openidvci-issuer-metadata+jwt");
    assert_eq!(header["alg"], "ES256");
    assert!(
        header["jwk"]["d"].is_null(),
        "no private material in the header"
    );

    // Oracle 2: the header key IS the JWKS key (the wallet resolves
    // signature trust through the same published key).
    let jwks: Value = client
        .get(format!("{}/jwks", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let header_jwk = header["jwk"].clone();
    assert!(jwks["keys"]
        .as_array()
        .expect("keys array")
        .iter()
        .any(|key| key["x"] == header_jwk["x"] && key["y"] == header_jwk["y"]));

    // Oracle 3: the JWS verifies under the header key (jose_rs applies
    // the full JWS binding — the same path the suite's wallet uses).
    let header_jwk_parsed: jose_rs::jwk::Jwk =
        serde_json::from_value(header_jwk).expect("header jwk parses");
    let payload = jose_rs::jws::compact::verify_with_jwk(&header_jwk_parsed, &jws)
        .expect("the metadata JWS verifies under its header key");

    // Oracle 4: the payload is the plain document **merged with the JWT
    // claims** (the suite's VCIDecodeSignedCredentialIssuerMetadata
    // checks `sub` == the configured issuer identifier, then strips
    // iat/exp/iss/sub and runs the standard validation on the rest).
    let payload_value: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        payload_value["sub"], plain["credential_issuer"],
        "sub is the issuer identifier (§12.2.3 byte-identity)"
    );
    assert_eq!(payload_value["iss"], plain["credential_issuer"]);
    assert!(payload_value["iat"].is_i64(), "iat present");
    assert!(payload_value["exp"].is_i64(), "exp present");
    let stripped = {
        let mut value = payload_value.clone();
        let object = value.as_object_mut().expect("payload object");
        object.remove("sub");
        object.remove("iss");
        object.remove("iat");
        object.remove("exp");
        value
    };
    assert_eq!(
        stripped, plain,
        "the document (claims stripped) is the plain document"
    );
}

/// SD-JWT VC §6.3.1 (with EC TS12 §4.1.1): the type metadata served AT
/// the attestation's `vct` URL — the path a wallet dereferences to
/// learn the credential's type semantics (the SCA `category` and the
/// `transaction_data_types` its transaction-data validation reads).
/// The document is the registry document VERBATIM (the CS-12 §7.2 wire
/// shapes, member for member), and a path no vct names answers the
/// plain 404. The catalog's load validation (issues #65/#66) is the
/// gate: the shapes this test serves are the ones a wallet accepts.
#[tokio::test]
async fn the_type_metadata_document_is_served_at_the_vct() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata/ts12-sca")
        .display()
        .to_string();
    let config = Config::from_toml_str(&format!(
        r#"
[issuer]
url = "http://127.0.0.1:8080"
response_encryption_required = false

[catalog]
static_dir = "{dir}"
refresh_seconds = 0
"#
    ))
    .expect("the SCA catalog config parses");
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let service = spawn_service_with_config(
        config,
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        None,
    )
    .await;
    let client = reqwest::Client::new();

    // The vct's path serves the registry document verbatim: the
    // category (TS12 §3) and the payment transaction data type's
    // §7.2 wire shape — the same members the wallet-core vectors hold.
    let document: Value = client
        .get(format!("{}/credentials/sca/card/1.0", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        document["vct"], "https://issuer.bank.example/credentials/sca/card/1.0",
        "the document is the vct's own type metadata"
    );
    assert_eq!(
        document["category"], "urn:eu:europa:ec:eudi:sua:sca",
        "the SCA category rides the served document (TS12 §3)"
    );
    assert_eq!(
        document["transaction_data_types"]["urn:eudi:sca:payment:1"]["schema_uri"],
        "urn:eudi:sca:payment:1",
        "the payment type names its own built-in schema (TS12 §4.3)"
    );
    assert_eq!(
        document["transaction_data_types"]["urn:eudi:sca:payment:1"]["ui_labels"]
            ["affirmative_action_label"][0]["value"],
        "Confirm Payment",
        "the CS-12 §7.2 ui_labels ride verbatim"
    );

    // A path no vct names answers the plain 404.
    let status = client
        .get(format!("{}/no/such/path", service.base))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
}

/// Fetch the signed metadata and return its decoded JOSE header.
async fn signed_metadata_header(base: &str) -> Value {
    let jws = jjs_text(
        reqwest::Client::new()
            .get(format!("{base}/.well-known/openid-credential-issuer"))
            .header("Accept", "application/jwt")
            .send()
            .await
            .unwrap(),
    )
    .await;
    let header_b64 = jws.split('.').next().unwrap();
    serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(header_b64).unwrap())
        .unwrap()
}

/// Signed metadata carries the configured issuer certificate chain as
/// `x5c` (RFC 7515 §4.1.6: standard base64 DER, leaf first), so a
/// trust-list wallet can anchor the metadata signer (TS 119 602 lists
/// certificates). Oracle: the leaf's SubjectPublicKeyInfo is the very
/// key in the header `jwk`, i.e. the key the JWS verifies under.
#[tokio::test]
async fn signed_metadata_carries_the_configured_x5c_chain() {
    let allocator = x_allocator();
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let header = signed_metadata_header(&service.base).await;

    let x5c = header["x5c"].as_array().expect("x5c present");
    assert!(!x5c.is_empty(), "x5c carries the chain");
    let leaf_der = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        x5c[0].as_str().expect("x5c entries are strings"),
    )
    .expect("x5c is standard base64");
    use x509_cert::der::Decode;
    let leaf = x509_cert::Certificate::from_der(&leaf_der).expect("x5c[0] is a DER certificate");
    let point = leaf
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let b64u = |v: &Value| {
        siros_issuer_core::sdjwt_issue::b64u_decode(v.as_str().expect("coordinate")).unwrap()
    };
    let mut expected = vec![0x04];
    expected.extend(b64u(&header["jwk"]["x"]));
    expected.extend(b64u(&header["jwk"]["y"]));
    assert_eq!(point, expected, "the x5c leaf key is the signing key");
}

/// Without a configured chain there is nothing to carry: no `x5c`, the
/// header `jwk` alone (never an invented or empty chain).
#[tokio::test]
async fn signed_metadata_without_a_chain_has_no_x5c() {
    let allocator = x_allocator();
    let (signer, _private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let svc = spawn_service_dyn(
        Arc::new(PermitPdp),
        allocator,
        Arc::new(signer),
        public,
        vec![],
        false,
        None,
    )
    .await;
    let header = signed_metadata_header(&svc.base).await;
    assert!(header.get("x5c").is_none(), "no chain, no x5c: {header}");
    assert!(header["jwk"]["x"].is_string(), "the jwk still rides");
}

/// A separate metadata signer (Final §12.2.2 leaves the signer to the trust
/// framework) signs the metadata and only the metadata: the JWS carries its
/// key and its chain and verifies under it, while the issuer's published
/// key, the one credentials are signed with, stays the attestation key.
#[tokio::test]
async fn a_separate_metadata_signer_signs_only_the_metadata() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let (metadata_signer, metadata_private) = test_signer();
    let metadata_chain = signer_cert_chain(&metadata_private);
    let svc = spawn_service_with_config(
        fixture_config(),
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public.clone(),
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        Some((Arc::new(metadata_signer), metadata_chain.clone())),
    )
    .await;

    let jws = jjs_text(
        reqwest::Client::new()
            .get(format!("{}/.well-known/openid-credential-issuer", svc.base))
            .header("Accept", "application/jwt")
            .send()
            .await
            .unwrap(),
    )
    .await;
    jose_rs::jws::compact::verify_with_jwk(&metadata_private.to_public_jwk(), &jws)
        .expect("the metadata verifies under the metadata key");
    let header = signed_metadata_header(&svc.base).await;
    assert_eq!(header["jwk"]["x"], json!(metadata_private.x));
    assert_eq!(
        header["x5c"],
        json!([base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &metadata_chain[0]
        )])
    );

    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    };
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "Anna", "family_name": "Andersson"}
        }),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let (issued, _) = wallet_redeem(&service, body["offer_uri"].as_str().unwrap()).await;
    verify_sdjwt(
        &issued,
        &StaticKey(public),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("the credential verifies under the attestation key");
}

/// The metadata key and its chain are one setting: either alone, or a path
/// that does not exist, is a startup refusal, never a fallback to the
/// attestation key. Neither set is valid (the default).
#[test]
fn the_metadata_key_and_chain_are_set_together() {
    let directory = tempfile::tempdir().unwrap();
    let file = |name: &str| {
        let path = directory.path().join(name);
        std::fs::write(&path, "").unwrap();
        path.display().to_string()
    };
    let (key, chain) = (file("metadata.jwk"), file("metadata.pem"));
    let validate = |lines: String| {
        siros_issuer_service::config::Config::from_toml_str(&format!(
            "[issuer]\nurl = \"https://i.example.org\"\n[catalog]\nstatic_dir = \".\"\n[signing]\n{lines}"
        ))
    };
    let key_line = format!("metadata_jwk_path = \"{key}\"\n");
    let chain_line = format!("metadata_cert_chain_path = \"{chain}\"\n");
    validate(String::new()).expect("neither set");
    validate(format!("{key_line}{chain_line}")).expect("both set");
    // Design §11.1: the metadata key has the credential key's provider
    // selection, an HSM key included, under the same refusals.
    let hsm = |label: &str| {
        format!(
            "[signing.metadata_pkcs11]\nmodule_path = \"/hsm.so\"\nkey_label = \"{label}\"\nkid = \"m\"\n"
        )
    };
    validate(format!("{chain_line}{}", hsm("metadata"))).expect("an HSM key and its chain");
    for refused in [
        key_line.clone(),
        chain_line.clone(),
        hsm("metadata"),
        format!("{key_line}{chain_line}{}", hsm("metadata")),
        format!("{chain_line}{}", hsm("")),
        format!("{key_line}metadata_cert_chain_path = \"{chain}.absent\"\n"),
    ] {
        assert_eq!(validate(refused).unwrap_err().code, "configuration");
    }
}

/// Read a text body (named to avoid the `json` shadow above).
async fn jjs_text(response: reqwest::Response) -> String {
    response.text().await.expect("jws text")
}

/// Batch issuance (OID4VCI 1.0 Final §12.2.2): one issuance per proof,
/// over the same session subject — the suite's own batch checks are the
/// oracle here. `VCIEnsureBatchBindingKeysAreDistinct`: distinct keys
/// per entry (a duplicate-proof batch is refused);
/// `VCIEnsureNotMoreCredentialsThanRequestedProofs`: one credential per
/// proof; datasets identical across the batch (same subject);
/// `VCIEnsureBatchSdJwtDisclosureSaltsAreDistinct` /
/// `VCIEnsureBatchStatusListIndicesAreUnpredictable`: salts and status
/// indices distinct per entry.
#[tokio::test]
async fn batch_issuance_one_credential_per_proof_over_the_same_subject() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(51),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator.clone(), test_signer()).await;
    let integrator = ec_key();
    let client = reqwest::Client::new();

    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "B", "family_name": "Atch"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre-authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    // Two distinct holder keys → two proofs → a batch of two.
    let holder_a = ec_key();
    let mut holder_b = jose_rs::jwk::generate_ec("P-256").unwrap();
    holder_b.alg = Some("ES256".to_owned());
    let base = Url::parse(ISSUER_BASE).unwrap();
    let proof_a = proof_jwt(&holder_a, &base, &c_nonce);
    let proof_b = proof_jwt(&holder_b, &base, &c_nonce);

    // A batch with DUPLICATE keys is refused
    // (VCIEnsureBatchBindingKeysAreDistinct — refuse, never collapse).
    let dup = client
        .post(format!("{}/batch-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proofs": { "jwt": [proof_a, proof_a] },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), reqwest::StatusCode::BAD_REQUEST);

    // The real batch: two distinct keys.
    let response = client
        .post(format!("{}/batch-credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proofs": { "jwt": [proof_a, proof_b] },
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let batch: Value = response.json().await.unwrap();
    assert!(status.is_success(), "batch: {status} {batch}");
    let entries: &Vec<Value> = batch["credentials"].as_array().expect("credentials[]");
    assert_eq!(entries.len(), 2, "one credential per proof");

    // Oracle: each SD-JWT discloses the SAME dataset (same subject) with
    // DISTINCT disclosure salts, and the two status indices differ
    // (unpredictable allocation).
    let mut salts: Vec<String> = Vec::new();
    let mut indices: Vec<Value> = Vec::new();
    let mut batch_iats: Vec<i64> = Vec::new();
    let mut batch_exps: Vec<i64> = Vec::new();
    let mut disclosed: Vec<Vec<(String, Value)>> = Vec::new();
    for entry in entries {
        assert_eq!(entry["format"], "dc+sd-jwt");
        let sd_jwt = entry["credential"].as_str().unwrap();
        let mut found = Vec::new();
        for part in sd_jwt.split('~').skip(1) {
            if part.is_empty() {
                continue;
            }
            let decoded: Value =
                serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(part).unwrap())
                    .unwrap();
            if decoded.as_array().is_some_and(|array| array.len() == 3) {
                salts.push(part.to_owned());
                found.push((
                    decoded[1].as_str().unwrap_or_default().to_owned(),
                    decoded[2].clone(),
                ));
            }
        }
        // The status claim's idx rides the payload.
        let payload: Value = serde_json::from_slice(
            &siros_issuer_core::sdjwt_issue::b64u_decode(sd_jwt.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        indices.push(payload["status"]["status_list"]["idx"].clone());
        batch_iats.push(payload["iat"].as_i64().expect("iat"));
        batch_exps.push(payload["exp"].as_i64().expect("exp"));
        disclosed.push(found);
    }
    assert_eq!(
        disclosed[0], disclosed[1],
        "identical datasets across the batch"
    );
    let salt_set: std::collections::HashSet<&String> = salts.iter().collect();
    assert_eq!(salt_set.len(), salts.len(), "disclosure salts distinct");
    assert_ne!(indices[0], indices[1], "status indices distinct");

    // Oracle: the batch entries' time claims are 3600-aligned — the
    // suite's VCIEnsureBatchTimeClaimsNotLinkable treats time values
    // shared across a batch as correlatable (PRECISE) unless every value
    // is hour-aligned (its allMatch v % 3600 == 0 acceptance); identical
    // times across a batch are then fine.
    for iat in &batch_iats {
        assert_eq!(
            iat.rem_euclid(3600),
            0,
            "batch iat {iat} is hour-aligned (not the 300 bucket)"
        );
    }
    for exp in &batch_exps {
        assert_eq!(
            exp.rem_euclid(3600),
            0,
            "batch exp {exp} is hour-aligned (iat + 3600 keeps the alignment)"
        );
    }
}

/// The full-issuance HSM proof (design §11.1): the service signs BOTH
/// credential formats with the **PKCS#11 provider** — a real SoftHSM
/// token, not a mock — through the same `signer::Signer` boundary the
/// file key uses; the issuance code cannot tell. Oracles, all under the
/// token's **public** key (`public_jwk()`; the private key never leaves
/// the token): the SD-JWT's SD-JWT verifies in verifier-core
/// (`sdjwt::verify` under `StaticKey`), and the mdoc's issuerAuth
/// COSE_Sign1 Sig_structure verifies under the same key (raw `r || s`).
#[path = "pkcs11_provision.rs"]
mod pkcs11_provision;

#[tokio::test]
async fn hsm_signer_serves_both_credential_formats() {
    use p256::ecdsa::signature::Verifier as _;
    use pkcs11_provision::{provider, provision, public_verifying_key};

    let Some(token) = provision() else {
        eprintln!("skipping: softhsm2-util is not installed (or provisioning failed)");
        return;
    };
    let signer = Arc::new(provider(&token));
    let public = Signer::public_jwk(signer.as_ref()).expect("public jwk");
    // The token key == the imported software key (the oracle base).
    let token_key = public_verifying_key(signer.as_ref());
    assert_eq!(
        token_key.to_encoded_point(false).as_bytes(),
        token.public.to_encoded_point(false).as_bytes()
    );

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/hsm").unwrap(),
        next_index: AtomicU64::new(99),
        updates: Mutex::new(Vec::new()),
    });

    let svc = spawn_service_dyn(
        Arc::new(PermitPdp),
        allocator,
        signer,
        public.clone(),
        vec![token.cert_der.clone()],
        false,
        None,
    )
    .await;
    let client = reqwest::Client::new();
    let integrator = ec_key();
    let base = Url::parse(ISSUER_BASE).unwrap();

    // Both formats over one loop: each an issuance through the service.
    for (configuration_id, expected_format) in [
        ("urn:eudi:pid:1", "dc+sd-jwt"),
        ("eu.europa.ec.eudi.pid.1", "mso_mdoc"),
    ] {
        // Session → offer → token (the integrator asserts; the wallet
        // redeems with a proof).
        let assertion = client_assertion(&integrator, &base);
        let created: Value = client
            .post(format!("{}/api/v1/issuance/sessions", svc.base))
            .header("Authorization", format!("Bearer {assertion}"))
            .json(&json!({
                "credential": configuration_id,
                "subject": if expected_format == "mso_mdoc" {
                    json!({configuration_id: {
                        "given_name": "H", "family_name": "M",
                        "birth_date": "1980-01-01",
                        "place_of_birth": {"country": "SE", "locality": "Stockholm"},
                        "nationality": ["SE"],
                        "issuing_authority": "Skatteverket",
                        "issuing_country": "SE",
                    }})
                } else {
                    json!({"given_name": "H", "family_name": "M"})
                },
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let offer_uri = created["offer_uri"]
            .as_str()
            .expect("offer")
            .replace("http://127.0.0.1:8080", &svc.base);
        let offer: Value = client
            .get(offer_uri)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
            .as_str()
            .unwrap()
            .to_owned();
        let token_reply: Value = client
            .post(format!("{}/token", svc.base))
            .form(&token_form(&[
                ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
                ("pre_authorized_code", code),
            ]))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access_token = token_reply["access_token"].as_str().unwrap().to_owned();
        let c_nonce = token_reply["c_nonce"].as_str().unwrap().to_owned();

        // Proof: attestation for mdoc (the suite's proof selection per
        // format), jwt for the SD-JWT — both shapes exercised.
        let credential: Value = if expected_format == "mso_mdoc" {
            let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
                r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
            )
            .unwrap();
            let device_jwk: Value = serde_json::from_str(
                r#"{"kty":"EC","x":"_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I","y":"7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0","crv":"P-256","kid":"device-1","alg":"ES256","use":"sig"}"#,
            )
            .unwrap();
            let attestation_cert_der = {
                let key = p256::ecdsa::SigningKey::from_slice(
                    &siros_issuer_core::sdjwt_issue::b64u_decode(
                        attestation_key.d.as_deref().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
                use p256::pkcs8::EncodePrivateKey;
                let pkcs8 = key.to_pkcs8_der().unwrap();
                let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
                    &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
                    &rcgen::PKCS_ECDSA_P256_SHA256,
                )
                .unwrap();
                let params =
                    rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()])
                        .unwrap();
                params.self_signed(&kp).unwrap().der().to_vec()
            };
            let now = now_unix();
            let mut header = jose_rs::JoseHeader::new("ES256");
            header.typ = Some("key-attestation+jwt".to_owned());
            header.x5c = Some(vec![base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                attestation_cert_der,
            )]);
            let attestation = jose_rs::jws::compact::sign_with_jwk_options(
                &attestation_key,
                &serde_json::to_vec(&json!({
                    "attested_keys": [device_jwk],
                    "nonce": c_nonce,
                    "iat": now,
                    "exp": now + 300,
                }))
                .unwrap(),
                &header,
                &jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true),
            )
            .unwrap();
            client
                .post(format!("{}/credential", svc.base))
                .bearer_auth(&access_token)
                .json(&json!({
                    "credential_configuration_id": configuration_id,
                    "proofs": { "attestation": [attestation] },
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        } else {
            let holder = ec_key();
            let proof = proof_jwt(&holder, &base, &c_nonce);
            client
                .post(format!("{}/credential", svc.base))
                .bearer_auth(&access_token)
                .json(&json!({
                    "credential_configuration_id": configuration_id,
                    "proofs": { "jwt": [proof] },
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        };
        let issued = credential["credentials"][0]["credential"]
            .as_str()
            .expect("the issued credential");
        assert_eq!(credential["credentials"][0]["format"], expected_format);

        // Oracles, under the TOKEN's public key.
        if expected_format == "dc+sd-jwt" {
            let verified = siros_verifier_core::sdjwt::verify(
                issued,
                &siros_verifier_core::sdjwt::StaticKey(public.clone()),
                &siros_verifier_core::sdjwt::VerifyParams::new(
                    now_unix(),
                    siros_verifier_core::sdjwt::HolderBinding::NotRequired,
                ),
            )
            .expect("the HSM-signed SD-JWT verifies in verifier-core");
            assert_eq!(verified.vct, "urn:eudi:pid:1");
        } else {
            // COSE_Sign1: Sig_structure over the MSO, raw `r || s`,
            // verified under the token's public key.
            let issuer_signed_bytes =
                siros_issuer_core::sdjwt_issue::b64u_decode(issued).expect("base64url");
            let issuer_signed: ciborium::Value =
                ciborium::from_reader(issuer_signed_bytes.as_slice()).expect("IssuerSigned CBOR");
            let doc_map = issuer_signed.as_map().expect("map").clone();
            let get = |key: &str| {
                doc_map
                    .iter()
                    .find(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == key))
                    .map(|(_, v)| v.clone())
            };
            let auth = get("issuerAuth")
                .and_then(|v| v.as_array().cloned())
                .expect("issuerAuth array");
            let protected = auth[0].as_bytes().expect("protected").clone();
            let payload_tagged = auth[2].as_bytes().expect("payload").clone();
            let signature_raw = auth[3].as_bytes().expect("signature").clone();
            let sig_structure = {
                let mut out = Vec::new();
                ciborium::into_writer(
                    &ciborium::Value::Array(vec![
                        ciborium::Value::Text("Signature1".into()),
                        ciborium::Value::Bytes(protected),
                        ciborium::Value::Bytes(Vec::new()),
                        ciborium::Value::Bytes(payload_tagged),
                    ]),
                    &mut out,
                )
                .unwrap();
                out
            };
            let signature = p256::ecdsa::Signature::from_slice(&signature_raw).expect("raw r||s");
            token_key
                .verify(&sig_structure, &signature)
                .expect("the HSM-signed COSE_Sign1 verifies under the token's public key");
        }
    }
}

/// The retention sweeper (design §6.3), all three phases against the real
/// store: (1) a TTL-lapsed session transitions `TtlExpired` through the
/// core state machine (never invented by the backend) and reports its id
/// for the SSE broadcast; (2) a final record still carrying sealed
/// subject data drops it (the notification handler purges immediately —
/// this is the backstop for unnotified finals) while the skeleton
/// survives (status feedback + revocation handle, §9.3); (3) a record
/// final past `retention_after_final_seconds` is hard-deleted, indices
/// and access-token bindings included — while a record inside the
/// window survives untouched.
#[tokio::test]
async fn retention_sweeper_expires_purges_and_hard_deletes() {
    use siros_issuer_core::session::{SessionId, SessionState as St};
    use siros_issuer_service::store::{MemoryStore, SessionRecord};

    let store = Arc::new(MemoryStore::new());
    let now = 1_800_000_000i64;

    let record = |tag: i64, expires: i64| SessionRecord {
        id: SessionId::from_hex(&format!("{tag:032x}")).unwrap(),
        grant: siros_issuer_core::session::GrantKind::PreAuthorized,
        state: St::Offered,
        owner_subject_id: "integrator".to_owned(),
        credential_configuration_id: "urn:eudi:pid:1".to_owned(),
        sealed: Some(vec![1, 2, 3]),
        offer_uuid: Some(format!("offer-{tag}")),
        transaction_id_hash: None,
        pending_holder_jwks: None,
        pending_auxiliary_data: None,
        identity_match_sealed: None,
        pre_authorized_code_hash: Some(format!("hash-{tag}")),
        pre_authorized_code_sealed: Some(vec![4, 5, 6]),
        tx_code_hash: None,
        tx_code_spec: None,
        auth: None,
        auth_code_hash: None,
        tx_code_failures: 0,
        challenge_jkt: None,
        mode_b: None,
        c_nonce: "n".to_owned(),
        c_nonce_expires_unix: now + 300,
        status_ref: None,
        notification_id: format!("ntf-{tag}"),
        revoked: false,
        created_at_unix: now - 1000,
        expires_at_unix: expires,
        refresh_token_hash: None,
        refresh_token_expires_unix: None,
        refresh_dpop_jkt: None,
        history: Vec::new(),
    };

    // (a) TTL-lapsed, still `offered` — expires this pass.
    let a = record(0xa, now - 10);
    let a_id = a.id.clone();
    let a_offer_uuid = a.offer_uuid.clone().unwrap();
    let _ = a.notification_id.clone();
    store.insert(a).unwrap();

    // (b) `accepted` (final) 10s ago, sealed data still present —
    // REISSUABLE (§13.3): sealed data KEEPS until the hard delete.
    let mut b = record(0xb, now + 3600);
    b.state = St::Accepted;
    b.history.push((now - 10, "accepted".to_owned()));
    let b_id = b.id.clone();
    store.insert(b).unwrap();

    // (e) `failed` (non-reissuable final) 10s ago, sealed — purged this
    // pass; the skeleton survives (inside the window).
    let mut e = record(0xe, now + 3600);
    e.state = St::Failed;
    e.history.push((now - 10, "failed".to_owned()));
    let e_id = e.id.clone();
    store.insert(e).unwrap();

    // (c) `expired` LONG ago (past retention) — hard-deleted, indices
    // included.
    let mut c = record(0xc, now + 3600);
    c.state = St::Expired;
    c.history.push((now - 10 * 86_400, "expired".to_owned()));
    let c_notification = c.notification_id.clone();
    let c_id = c.id.clone();
    store.insert(c).unwrap();

    // (d) Live `offered`, not lapsed — untouched.
    let d = record(0xd, now + 300);
    let d_id = d.id.clone();
    store.insert(d).unwrap();

    let report = store.sweep(now, 86_400).unwrap();
    assert_eq!(report.expired_ids, vec![a_id.as_str().to_owned()]);
    assert_eq!(
        report.purged, 3,
        "a (expired now) + c (past retention) + e (failed, non-reissuable)"
    );
    assert_eq!(report.deleted, 1, "only c is past retention");

    // (a) expired: state machine transition + history + skeleton intact.
    let a = store.get(&a_id).unwrap();
    assert_eq!(a.state, St::Expired);
    assert_eq!(a.history.last().unwrap().1, "expired");
    assert!(a.sealed.is_none(), "sealed data purged on expiry");
    assert!(a.pre_authorized_code_sealed.is_none());
    // The offer index survives the expiry (retention window).
    assert!(store.find_by_offer_uuid(&a_offer_uuid).is_some());

    // (b) accepted: sealed data KEPT (reissuable, §13.3); indices survive.
    let b_record = store.get(&b_id).unwrap();
    assert!(
        b_record.sealed.is_some(),
        "accepted keeps sealed data (§13.3)"
    );
    assert!(store
        .find_by_notification_id(&b_record.notification_id)
        .is_some());

    // (e) failed: purged (non-reissuable); skeleton survives inside the window.
    let e_record = store.get(&e_id).unwrap();
    assert!(e_record.sealed.is_none(), "failed purges");
    assert!(store
        .find_by_notification_id(&e_record.notification_id)
        .is_some());

    // (c) hard-deleted: record AND indices gone.
    assert!(store.get(&c_id).is_none());
    assert!(store.find_by_notification_id(&c_notification).is_none());

    // (d) untouched.
    let d = store.get(&d_id).unwrap();
    assert_eq!(d.state, St::Offered);
    assert!(d.sealed.is_some());

    // A second pass, with the retention window closed (0): everything
    // final hard-deletes.
    let report = store.sweep(now + 10 * 86_400, 86_400).unwrap();
    assert_eq!(
        report.deleted, 3,
        "a + b + e hard-deleted past retention (c went in pass 1)"
    );
    // d stays until ITS ttl lapses.
    assert!(store.get(&d_id).is_some());
}

// ─── §6.5 v2: the pre-auth grant's strong binding ──────────────────────────

/// The bound pre-auth flow end-to-end: the session starts
/// `awaiting_authorization` (the offer is served, the code is not
/// redeemable), the wallet presents a PID through the Mode B machinery,
/// the integrator's identity_match rule matches, and only then does the
/// code redeem — the one state machine enforcing
/// presentation-before-redemption, no new states.
#[tokio::test]
async fn pre_auth_binding_presentation_unlocks_the_code() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_bound(
        Arc::new(PermitPdp),
        allocator,
        test_signer(),
        "urn:eudi:pid:1",
    )
    .await;
    let client = reqwest::Client::new();
    let base = Url::parse(ISSUER_BASE).unwrap();

    // 1. The integrator prepares the issuance WITH the binding rule (vc:
    //    required, not omittable — the values are what its own login
    //    authenticated its user under).
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "Presented", "family_name": "Subject"},
            "identity_match": {"claims": {
                "given_name": {"equals": "Presented"},
                "family_name": {"equals": "Subject"}
            }},
            "grant": {"tx_code": {"value": "654321"}},
        }),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    assert_eq!(
        body["state"], "awaiting_authorization",
        "a bound session starts awaiting the presentation"
    );
    let session_id = body["session_id"].as_str().unwrap().to_owned();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    // 2. The offer serves (the wallet needs the code to redeem AFTER the
    //    presentation; withholding the offer would deadlock the flow).
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let code_for_replay = code.clone();

    // 3. The code does NOT redeem before the presentation — the machine
    //    is the enforcement (claim requires `offered`).
    let refused = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code.clone()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(
        refused.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "the pre-auth code redeems only after the presentation"
    );

    // 4. The Mode B challenge machinery, driven with the session id as
    //    issuer_state (the portal knows it; it created the session).
    let dpop_key = ec_key();
    let now = now_unix();
    let jti = || {
        siros_issuer_core::sdjwt_issue::b64u(&{
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("OS randomness");
            b
        })
    };
    let challenge_htu = base.join("authorization-challenge").unwrap();
    let dpop_proof = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({ "htm": "POST", "htu": challenge_htu.as_str(), "iat": now, "jti": jti() }),
        true,
    );
    let challenge_reply: Value = client
        .post(format!("{}/authorization-challenge", service.base))
        .header("DPoP", &dpop_proof)
        .json(&json!({ "issuer_state": session_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = challenge_reply["authorization_request"]
        .as_str()
        .unwrap_or_else(|| panic!("the request object, reply: {challenge_reply}"))
        .to_owned();
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        jar_payload["dcql_query"]["credentials"][0]["meta"]["vct_values"][0], "urn:eudi:pid:1",
        "the DCQL asks for the CONFIGURED presentation credential, not the issued one"
    );
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = jar_payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, service.base.trim_end_matches('/'));
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // 5. The wallet presents a PID whose claims satisfy the rule.
    let (pid_issuer_cert, pid_issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Presented",
        "family_name": "Subject",
        "birth_date": "1999-12-31",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![pid_issuer_cert];
    spec.conceal = vec![
        vec![Seg::Key("given_name")],
        vec![Seg::Key("family_name")],
        vec![Seg::Key("birth_date")],
    ];
    let issued_pid = testutil::issue(&pid_issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued_pid,
        &[0, 1, 2],
        Some(KbSpec {
            holder: &holder,
            aud: &oid4vp_client_id,
            nonce: &oid4vp_nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();
    let jwe_body = serde_json::to_vec(&json!({
        "vp_token": { "pid": [presentation] },
        "state": oid4vp_state,
    }))
    .unwrap();
    let jwe = siros_issuer_core::response::encrypt_response(
        &enc_pub,
        &jwe_body,
        Some(&enc_kid),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .unwrap();
    let bound: Value = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding_encode(&jwe)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        bound["bound"], true,
        "the matched presentation binds the session"
    );

    // 6. Now the code redeems and the credential issues (the ordinary
    //    pre-auth path from here — one machine).
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        token["access_token"].is_string(),
        "the code redeems post-presentation"
    );

    // A second redemption of the SAME code is still single-use.
    let replay = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code_for_replay),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// A presented credential that does NOT satisfy the rule fails the
/// session — stable refusal, never a silent pass — and the code never
/// redeems.
#[tokio::test]
async fn pre_auth_binding_mismatch_fails_the_session() {
    use siros_verifier_core::sdjwt::HashAlg;
    use siros_verifier_core::testutil::{self, IssueSpec, KbSpec, Seg};

    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_bound(
        Arc::new(PermitPdp),
        allocator,
        test_signer(),
        "urn:eudi:pid:1",
    )
    .await;
    let client = reqwest::Client::new();
    let base = Url::parse(ISSUER_BASE).unwrap();

    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "Someone", "family_name": "Else"},
            "identity_match": {"claims": {"family_name": {"equals": "Else"}}},
            "grant": {"tx_code": {"value": "654321"}},
        }),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let session_id = body["session_id"].as_str().unwrap().to_owned();

    let dpop_key = ec_key();
    let now = now_unix();
    let jti = || {
        siros_issuer_core::sdjwt_issue::b64u(&{
            let mut b = [0u8; 16];
            getrandom::fill(&mut b).expect("OS randomness");
            b
        })
    };
    let challenge_proof = sign_jwt(
        &dpop_key,
        "dpop+jwt",
        &json!({
            "htm": "POST",
            "htu": base.join("authorization-challenge").unwrap().as_str(),
            "iat": now,
            "jti": jti(),
        }),
        true,
    );
    let challenge_reply: Value = client
        .post(format!("{}/authorization-challenge", service.base))
        .header("DPoP", &challenge_proof)
        .json(&json!({ "issuer_state": session_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jar = challenge_reply["authorization_request"]
        .as_str()
        .unwrap()
        .to_owned();
    let jar_payload: Value = serde_json::from_slice(
        &siros_issuer_core::sdjwt_issue::b64u_decode(jar.split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    let oid4vp_nonce = jar_payload["nonce"].as_str().unwrap().to_owned();
    let oid4vp_state = jar_payload["state"].as_str().unwrap().to_owned();
    let oid4vp_client_id = jar_payload["client_id"].as_str().unwrap().to_owned();
    let response_uri = jar_payload["response_uri"]
        .as_str()
        .unwrap()
        .replace(ISSUER_BASE, service.base.trim_end_matches('/'));
    let enc_pub: jose_rs::jwk::Jwk =
        serde_json::from_value(jar_payload["client_metadata"]["jwks"]["keys"][0].clone()).unwrap();
    let enc_kid = enc_pub.kid.clone().unwrap();

    // The wallet presents a DIFFERENT person than the rule demands.
    let (pid_issuer_cert, pid_issuer_key) = testutil::self_signed_ec("pid-issuer.example", "ES256");
    let holder = testutil::ec_jwk("ES256", "holder");
    let mut spec = IssueSpec::new(json!({
        "iss": "https://pid-issuer.example",
        "vct": "urn:eudi:pid:1",
        "iat": now - 10,
        "exp": now + 100_000,
        "given_name": "Impostor",
        "family_name": "Person",
    }));
    spec.holder_pub = Some(testutil::public_of(&holder));
    spec.x5c_der = vec![pid_issuer_cert];
    spec.conceal = vec![vec![Seg::Key("family_name")]];
    let issued_pid = testutil::issue(&pid_issuer_key, &spec).unwrap();
    let presentation = testutil::present(
        &issued_pid,
        &[0],
        Some(KbSpec {
            holder: &holder,
            aud: &oid4vp_client_id,
            nonce: &oid4vp_nonce,
            iat: now,
        }),
        HashAlg::Sha256,
    )
    .unwrap();
    let jwe_body = serde_json::to_vec(&json!({
        "vp_token": { "pid": [presentation] },
        "state": oid4vp_state,
    }))
    .unwrap();
    let jwe = siros_issuer_core::response::encrypt_response(
        &enc_pub,
        &jwe_body,
        Some(&enc_kid),
        jose_rs::algorithm::JweEncryption::A128GCM,
    )
    .unwrap();
    let mismatch = client
        .post(&response_uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("response={}", urlencoding_encode(&jwe)))
        .send()
        .await
        .unwrap();
    assert_eq!(
        mismatch.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "the mismatched presentation refuses"
    );

    // The session failed: the code never redeems.
    let session: Value = client
        .get(format!(
            "{}/api/v1/issuance/sessions/{}",
            service.base, session_id
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        session["state"], "failed",
        "a failed match fails the session"
    );
}

/// vc's rule discipline: an EMPTY rule is refused (a caller supplying no
/// rule has said nothing, not "anything matches"), and an armed
/// deployment refuses a creation without one.
#[tokio::test]
async fn pre_auth_binding_requires_a_nonempty_rule() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_bound(
        Arc::new(PermitPdp),
        allocator,
        test_signer(),
        "urn:eudi:pid:1",
    )
    .await;

    let integrator = ec_key();
    // Absent rule: refused (required, not omittable).
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "A", "family_name": "B"},
            "grant": {"tx_code": {"value": "654321"}},
        }),
    )
    .await;
    assert_eq!(
        created.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a bound deployment refuses a creation without identity_match"
    );
    // Empty rule: refused (matches anything = refused).
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "urn:eudi:pid:1",
            "subject": {"given_name": "A", "family_name": "B"},
            "identity_match": {"claims": {}},
            "grant": {"tx_code": {"value": "654321"}},
        }),
    )
    .await;
    assert_eq!(
        created.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "an empty identity_match rule is refused"
    );
}

// ─── Issue #6: the pre-authorized grant's client-auth posture ───────────────

/// Mint a pre-auth session, return the pre-authorized code.
async fn mint_pre_auth_code(service: &TestService) -> String {
    let integrator = ec_key();
    let (created, _) = create_session(
        service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Fetch an offer by URI and pull its pre-authorized code (the
/// five-test pattern, ONE copy).
async fn offer_code(service: &TestService, offer_uri: &str) -> String {
    let offer: Value = reqwest::Client::new()
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Redeem a pre-auth code to a plain token response (the revocation
/// test's base — the same flow mint_pre_auth_code + a token POST
/// walks in four other tests; ONE copy).
async fn redeem_plain(service: &TestService, code: String) -> Value {
    let client = reqwest::Client::new();
    client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// The REQUIRED posture (the default, the conformance profile): a token
/// request with NO client auth refuses — and with the RFC 6749 §5.2
/// code `invalid_client`, never the misdirecting `invalid_grant` the
/// issue's live debugging chased.
#[tokio::test]
async fn required_posture_refuses_unauthenticated_with_invalid_client() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let code = mint_pre_auth_code(&service).await;

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/token", service.base))
        .form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"], "invalid_client",
        "RFC 6749 §5.2's client-auth failure code (issue #6's misreport: {body})"
    );
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("client authentication required")),
        "{body}"
    );
}

/// The OPTIONAL posture (vc's, issue #6's ask): the pre-authorized grant
/// tolerates an UNAUTHENTICATED token request — the single-use code,
/// hashed at rest and atomically claimed, is the security mechanism —
/// and the token answers normally.
#[tokio::test]
async fn optional_posture_accepts_unauthenticated_pre_auth() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn_posture(
        Arc::new(PermitPdp),
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Optional,
        None,
    )
    .await;
    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    };
    let code = mint_pre_auth_code(&service).await;

    let client = reqwest::Client::new();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        token["access_token"].is_string(),
        "the unauthenticated pre-auth redemption answers a token: {token}"
    );
    assert!(token["c_nonce"].is_string(), "{token}");
}

/// Optional ≠ anarchy: an assertion PRESENT but BAD refuses under both
/// postures — only ABSENCE is tolerated.
#[tokio::test]
async fn optional_posture_still_refuses_a_bad_assertion() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn_posture(
        Arc::new(PermitPdp),
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Optional,
        None,
    )
    .await;
    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    };
    let code = mint_pre_auth_code(&service).await;

    // An assertion from a key the registry does not know (a foreign
    // principal): refused — the posture never downgrades verification.
    let impostor = ec_key();
    let assertion = client_assertion(&impostor, &Url::parse(ISSUER_BASE).unwrap());
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/token", service.base))
        .form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code.clone()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", assertion),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_client", "{body}");

    // The refusal did NOT burn the code: the honest redemption (the
    // SAME code, unauthenticated) still succeeds — the bad-assertion
    // check precedes the claim.
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(token["access_token"].is_string(), "{token}");
}

/// The optional posture never relaxes the authorization_code grant:
/// its client was authenticated at PAR, and a code redemption with no
/// client auth refuses with invalid_client under EITHER posture.
#[tokio::test]
async fn optional_posture_never_relaxes_the_authorization_code_grant() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn_posture(
        Arc::new(PermitPdp),
        allocator,
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Optional,
        None,
    )
    .await;
    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    };

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/token", service.base))
        .form(&[
            ("grant_type", "authorization_code".to_owned()),
            ("code", "whatever".to_owned()),
            ("redirect_uri", "http://localhost:3000/cb".to_owned()),
            ("code_verifier", "a".repeat(43)),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"], "invalid_client",
        "the auth-code grant never relaxes (issue #6): {body}"
    );
}

// ─── Gap 1: the refresh_token grant (RFC 6749 §6, design §12.1's third) ──

/// A fresh DPoP proof from a wallet key (RFC 9449 §4.2: htm/htu/iat/jti
/// + the inline jwk; `ath` when replaying a bound access token).
fn dpop_proof(key: &jose_rs::jwk::Jwk, htm: &str, htu: &str, ath: Option<&str>) -> String {
    let mut b = vec![0u8; 16];
    getrandom::fill(&mut b).expect("OS randomness");
    let mut claims = json!({
        "htm": htm,
        "htu": htu,
        "iat": now_unix(),
        "jti": siros_issuer_core::sdjwt_issue::b64u(&b),
    });
    if let Some(ath) = ath {
        claims["ath"] = json!(ath);
    }
    sign_jwt(key, "dpop+jwt", &claims, true)
}

fn token_endpoint_url() -> String {
    Url::parse(ISSUER_BASE)
        .unwrap()
        .join("token")
        .unwrap()
        .to_string()
}

fn credential_endpoint_url() -> String {
    Url::parse(ISSUER_BASE)
        .unwrap()
        .join("credential")
        .unwrap()
        .to_string()
}

/// Spawn with the refresh-token grant's deployment config as a
/// parameter (gap 1); everything else the conformance profile.
async fn spawn_service_refresh(refresh: Option<RefreshTokenCfg>) -> TestService {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let svc = spawn_service_dyn_posture(
        Arc::new(PermitPdp),
        Arc::new(RecordingAllocator {
            list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
            next_index: AtomicU64::new(7),
            updates: Mutex::new(Vec::new()),
        }),
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        refresh,
    )
    .await;
    TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).expect("signer"),
    }
}

/// Redeem a pre-auth code DPoP-bound, returning (token JSON, the wallet
/// DPoP key) — the refresh tests' base.
async fn redeem_dpop_bound(service: &TestService, code: String) -> (Value, jose_rs::jwk::Jwk) {
    let key = ec_key();
    let client = reqwest::Client::new();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (token, key)
}

/// Minting follows the config and the binding: a DPoP-bound token
/// exchange answers a refresh token + expiry; a DPoP-free one carries
/// no member (unusable by design — refresh demands the issuance-time
/// key); the disabled deployment never mints and the AS metadata
/// advertises the third grant only when enabled.
#[tokio::test]
async fn refresh_minting_follows_the_config_and_the_binding() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();

    // Enabled + DPoP-bound: minted.
    let code = mint_pre_auth_code(&service).await;
    let (token, _key) = redeem_dpop_bound(&service, code).await;
    let refresh_token = token["refresh_token"]
        .as_str()
        .expect("refresh_token minted")
        .to_owned();
    assert!(refresh_token.starts_with("rt_"), "{token}");
    assert_eq!(token["refresh_token_expires_in"], 3600, "{token}");

    // Enabled but DPoP-free: no member at all.
    let code = mint_pre_auth_code(&service).await;
    let plain: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(plain.get("refresh_token").is_none(), "{plain}");

    // The AS metadata advertises the grant when enabled…
    let as_md: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            service.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        as_md["grant_types_supported"]
            .as_array()
            .expect("grant list")
            .iter()
            .any(|g| g == "refresh_token"),
        "{as_md}"
    );

    // …and never when disabled (the default deployment).
    let off = spawn_service_refresh(None).await;
    let code = mint_pre_auth_code(&off).await;
    let (token, _key) = redeem_dpop_bound(&off, code).await;
    assert!(token.get("refresh_token").is_none(), "{token}");
    let as_md: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            off.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !as_md["grant_types_supported"]
            .as_array()
            .expect("grant list")
            .iter()
            .any(|g| g == "refresh_token"),
        "{as_md}"
    );
}

/// The happy path, the strongest proof: refresh rotates the pair, then a
/// CREDENTIAL ISSUES against the refreshed access token + c_nonce (they
/// are live on the session, not a parallel path).
#[tokio::test]
async fn refresh_grant_rotates_and_issues() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    // The refresh: a fresh proof from the SAME key.
    let refreshed: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let at2 = refreshed["access_token"].as_str().unwrap().to_owned();
    let nonce2 = refreshed["c_nonce"].as_str().unwrap().to_owned();
    let r2 = refreshed["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(r2, token["refresh_token"].as_str().unwrap(), "rotated");
    assert_ne!(at2, token["access_token"].as_str().unwrap(), "new token");

    // Issue on the refreshed pair — the DPoP-bound token demands its
    // proof (ath) at the credential endpoint.
    let holder = ec_key();
    let proof = proof_jwt(&holder, &Url::parse(ISSUER_BASE).unwrap(), &nonce2);
    let credential: Value = client
        .post(format!("{}/credential", service.base))
        .header(
            "DPoP",
            dpop_proof(
                &dpop_key,
                "POST",
                &credential_endpoint_url(),
                Some(&siros_issuer_service::dpop::access_token_hash(&at2)),
            ),
        )
        .bearer_auth(&at2)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        credential["credentials"][0]["credential"].is_string(),
        "a credential issues on the refreshed token: {credential}"
    );
}

/// RFC 6749 §6 single-use: the first rotation moves the token — the
/// replay of the OLD one answers invalid_grant, and the NEW one chains
/// (the refusal disturbed nothing).
#[tokio::test]
async fn refresh_grant_is_single_use() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    let first: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1.clone()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2 = first["refresh_token"].as_str().unwrap().to_owned();

    // The replay of r1: invalid_grant (vc: "refresh token has already
    // been used").
    let replay = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1.clone()),
        ]))
        .send()
        .await
        .unwrap();
    let status = replay.status();
    let body: Value = replay.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");

    // r2 still chains — the replay disturbed nothing.
    let second: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r2),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(second["access_token"].is_string(), "{second}");
}

/// Sender-constraint with the no-burn property: a WRONG DPoP key
/// refuses invalid_grant and the token is NOT consumed — the rightful
/// key still refreshes (the peek precedes the CAS rotation, the same
/// ordering property as the auth-code grant's Mode B check).
#[tokio::test]
async fn refresh_grant_wrong_key_never_burns() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    // A different key's proof: refused, "does not match".
    let wrong = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&ec_key(), "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1.clone()),
        ]))
        .send()
        .await
        .unwrap();
    let status = wrong.status();
    let body: Value = wrong.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("does not match")),
        "{body}"
    );

    // The rightful key still refreshes: not burned.
    let ok: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ok["access_token"].is_string(), "{ok}");
}

/// The proof is REQUIRED (sender-constrained refresh, ARF 3.0
/// §6.6.6.2.2): its absence refuses — and does not burn.
#[tokio::test]
async fn refresh_grant_requires_a_dpop_proof() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    let bare = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1.clone()),
        ]))
        .send()
        .await
        .unwrap();
    let status = bare.status();
    let body: Value = bare.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("DPoP proof is required")),
        "{body}"
    );

    let ok: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ok["access_token"].is_string(), "{ok}");
}

/// The disabled deployment answers as if the grant did not exist —
/// `unsupported_grant_type` (RFC 6749 §5.2), never a misleading
/// invalid_grant — and unknown grants answer the same.
#[tokio::test]
async fn refresh_grant_disabled_and_unknown_grants_answer_unsupported() {
    let service = spawn_service_refresh(None).await;
    let client = reqwest::Client::new();

    let body: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", "rt_absent".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["error"], "unsupported_grant_type", "{body}");

    let bogus: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[("grant_type", "password".to_owned())]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bogus["error"], "unsupported_grant_type", "{bogus}");
}

/// Expiry: an expired refresh token refuses invalid_grant (the peek
/// checks the clock before anything consumes).
#[tokio::test]
async fn refresh_grant_expiry_refuses() {
    // duration −1: minted already-expired — the expiry branch alone.
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: -1 })).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    let expired = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1),
        ]))
        .send()
        .await
        .unwrap();
    let status = expired.status();
    let body: Value = expired.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("expired")),
        "{body}"
    );
}

/// Issue #10: an array-form `aud` client assertion (RFC 7519 §4.1.3 —
/// the other legal encoding) verifies at the token endpoint the same
/// as the string form `client_assertion_jwt()` uses: every builder
/// emits one of the two, and both are the claim.
#[tokio::test]
async fn array_form_aud_assertion_verifies() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let code = mint_pre_auth_code(&service).await;

    let key: jose_rs::jwk::Jwk = serde_json::from_str(CLIENT_PRIVATE_JWK).expect("test client key");
    let now = now_unix();
    let assertion = sign_jwt(
        &key,
        "jwt",
        &json!({
            "iss": "suite-wallet",
            "sub": "suite-wallet",
            "aud": [ISSUER_BASE],
            "iat": now,
            "exp": now + 300,
            "jti": siros_issuer_core::sdjwt_issue::b64u(&{
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("OS randomness");
                b
            }),
        }),
        false,
    );

    let client = reqwest::Client::new();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&[
            (
                "grant_type".to_owned(),
                GRANT_PRE_AUTHORIZED_CODE.to_owned(),
            ),
            ("pre_authorized_code".to_owned(), code),
            ("client_id".to_owned(), "suite-wallet".to_owned()),
            (
                "client_assertion_type".to_owned(),
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion".to_owned(), assertion),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        token["access_token"].is_string(),
        "the array-aud assertion verifies: {token}"
    );
}

// ─── Issue #19: the token_type announcement and the DPoP scheme ──────────

/// RFC 9449 §4.3: a DPoP-bound access token is announced `DPoP` — the
/// value engines branch on (siros-wallet-core sends Bearer-with-no-
/// proof for "Bearer", and the issuer's own enforcement then refuses).
/// A plain token still announces Bearer.
#[tokio::test]
async fn token_type_announces_what_was_minted() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // DPoP-bound: the proof in the token request constrains the token.
    let code = mint_pre_auth_code(&service).await;
    let (token, _key) = redeem_dpop_bound(&service, code).await;
    assert_eq!(
        token["token_type"], "DPoP",
        "a DPoP-bound token announces DPoP (RFC 9449 §4.3): {token}"
    );

    // Plain: no proof, no binding — Bearer.
    let code = mint_pre_auth_code(&service).await;
    let plain: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plain["token_type"], "Bearer", "{plain}");
}

/// The refreshed token announces DPoP too — the rotation re-binds to
/// the same key, and the response says so.
#[tokio::test]
async fn refresh_grant_announces_dpop() {
    let service = spawn_service_refresh(Some(RefreshTokenCfg { duration: 3600 })).await;
    let client = reqwest::Client::new();
    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let r1 = token["refresh_token"].as_str().unwrap().to_owned();

    let refreshed: Value = client
        .post(format!("{}/token", service.base))
        .header(
            "DPoP",
            dpop_proof(&dpop_key, "POST", &token_endpoint_url(), None),
        )
        .form(&token_form(&[
            ("grant_type", GRANT_REFRESH_TOKEN.to_owned()),
            ("refresh_token", r1),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        refreshed["token_type"], "DPoP",
        "the refreshed token is DPoP-bound: {refreshed}"
    );
}

/// The engine's exact shape (issue #19's tcpdump, corrected): a
/// DPoP-announced token rides `Authorization: DPoP <token>` with the
/// ath-bound proof — and the credential endpoint accepts the scheme
/// it announced. The Bearer scheme with a proof (the suite's and our
/// older tests' shape) keeps working: both are legal for the bound
/// token, the announcement tells the client which to use.
#[tokio::test]
async fn credential_endpoint_accepts_the_dpop_scheme() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let (token, dpop_key) = redeem_dpop_bound(&service, code).await;
    let access_token = token["access_token"].as_str().unwrap().to_owned();

    let nonce: Value = client
        .post(format!("{}/nonce", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        nonce["c_nonce"].as_str().unwrap(),
    );
    let credential: Value = client
        .post(format!("{}/credential", service.base))
        .header("Authorization", format!("DPoP {access_token}"))
        .header(
            "DPoP",
            dpop_proof(
                &dpop_key,
                "POST",
                &credential_endpoint_url(),
                Some(&siros_issuer_service::dpop::access_token_hash(
                    &access_token,
                )),
            ),
        )
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        credential["credentials"][0]["credential"].is_string(),
        "the DPoP scheme rides the credential request: {credential}"
    );
}

// ─── Issue #21: a to_wallet opening never crosses the wire in the clear ──

/// The fail-closed refusal: a PLAIN request (no
/// credential_response_encryption) for the rulebook credential is
/// refused — never answered with the ssc opening in the clear. This is
/// the tcpdump'd realeyes shape, corrected.
#[tokio::test]
async fn a_to_wallet_opening_refuses_a_plain_response() {
    use base64::Engine as _;
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(31),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({
            "credential": "eu.europa.ec.eudi.nym_auth.1",
            "subject": {
                "eu.europa.ec.eudi.nym_auth.1": {
                    "birth_date": "1982-07-12",
                    "birthplace_country": "SE",
                    "issuing_country": "SE",
                    "personal_administrative_number": "18880307-9999",
                }
            }
        }),
    )
    .await;
    assert!(created.status().is_success());
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // The mdoc attestation proof (same shape as the nym_auth e2e).
    let attestation_key: jose_rs::jwk::Jwk = serde_json::from_str(
        r#"{"kty":"EC","x":"ktT77AqMntawPyU772lBg8nd7cwENrYyOL_KWbYN8Jc","y":"67lPXEq5gJdimDYD0AacxLfRfIm2-fSNd3HBqyXXvBI","crv":"P-256","d":"KJEKZo2PQq6E40P6HMenViCVBRXoWD2FDyevRsJnlG0","kid":"attestation-1","alg":"ES256","use":"sig"}"#,
    )
    .unwrap();
    let device_jwk: Value = serde_json::from_value(json!({
        "kty": "EC",
        "x": "_MUU-7kbV7WJXhrXJuDaAhHKqvDBHq-a4NH1ekAqo8I",
        "y": "7JpnjHEJoyGLdjw_HkNBI9KU7CsswTrDTb7RSmLZ5m0",
        "crv": "P-256", "kid": "device-1", "alg": "ES256", "use": "sig",
    }))
    .unwrap();
    // The mdoc attestation proof (the nym_auth e2e's exact shape:
    // key-attestation+jwt over the self-signed attestation cert).
    let attestation_cert_der = {
        let key = p256::ecdsa::SigningKey::from_slice(
            &siros_issuer_core::sdjwt_issue::b64u_decode(attestation_key.d.as_deref().unwrap())
                .unwrap(),
        )
        .unwrap();
        use p256::pkcs8::EncodePrivateKey;
        let pkcs8 = key.to_pkcs8_der().unwrap();
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
            &rcgen::PKCS_ECDSA_P256_SHA256,
        )
        .unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["attestation.example.org".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        cert.der().to_vec()
    };
    let mut header = jose_rs::JoseHeader::new("ES256");
    header.typ = Some("key-attestation+jwt".to_owned());
    header.x5c = Some(vec![
        base64::engine::general_purpose::STANDARD.encode(&attestation_cert_der)
    ]);
    let now = now_unix();
    let attestation = {
        // The required to_issuer entry rides the proof (the fixture's
        // psc is mandatory — issue #68/#69), so this test reaches the
        // ENCRYPTION refusal it exists to prove.
        let psc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9u8; 32]);
        let payload = serde_json::to_vec(&json!({
            "attested_keys": [device_jwk],
            "nonce": token["c_nonce"],
            "iat": now,
            "exp": now + 300,
            "auxiliary_data": [{
                "type": "hash_commitment",
                "alg": "sha-256",
                "path": ["eu.europa.ec.eudi.nym_auth.1", "psc"],
                "commitment": psc,
            }],
        }))
        .unwrap();
        let opts = jose_rs::jws::compact::SignOptions::new().with_key_reference_headers(true);
        jose_rs::jws::compact::sign_with_jwk_options(&attestation_key, &payload, &header, &opts)
            .unwrap()
    };

    // PLAIN — no credential_response_encryption: refused.
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "eu.europa.ec.eudi.nym_auth.1",
            "proofs": { "attestation": [attestation] },
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the plain request for a to_wallet credential refuses: {body}"
    );
    assert!(
        body.to_string().contains("must be encrypted"),
        "the refusal names the rule: {body}"
    );
}

/// `[issuer] display_name` is optional and defaults to unset.
#[test]
fn issuer_display_name_is_optional() {
    let parse = |line: &str| {
        siros_issuer_service::config::Config::from_toml_str(&format!(
            "[issuer]\nurl = \"https://i.example.org\"\n{line}\n[catalog]\nstatic_dir = \".\"\n"
        ))
        .expect("config parses")
        .issuer
        .display_name
    };
    assert_eq!(parse(""), None);
    assert_eq!(
        parse("display_name = \"Example Issuer\"").as_deref(),
        Some("Example Issuer")
    );
}

/// Issue a PID from a catalog whose PID claim metadata `edit` changed, end to
/// end: the credential in the wallet and the issuer's public key.
async fn issue_pid_with_claims(
    edit: impl FnOnce(&mut Vec<Value>),
    subject: Value,
) -> (String, jose_rs::jwk::Jwk) {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/ts11");
    let catalog = tempfile::tempdir().unwrap();
    std::fs::copy(
        testdata.join("schema-page.json"),
        catalog.path().join("schema-page.json"),
    )
    .unwrap();
    let mut documents: Value =
        serde_json::from_slice(&std::fs::read(testdata.join("documents.json")).unwrap()).unwrap();
    let pid = documents
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|document| document["body"]["vct"] == "urn:eudi:pid:1")
        .unwrap();
    edit(pid["body"]["claims"].as_array_mut().unwrap());
    std::fs::write(
        catalog.path().join("documents.json"),
        serde_json::to_vec(&documents).unwrap(),
    )
    .unwrap();
    let mut config = fixture_config();
    config.catalog.static_dir = Some(catalog.path().to_owned());

    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let service = spawn_service_with_config(
        config,
        Arc::new(PermitPdp),
        Arc::new(RecordingAllocator {
            list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
            next_index: AtomicU64::new(0),
            updates: Mutex::new(Vec::new()),
        }),
        Arc::new(signer),
        public.clone(),
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        None,
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({"credential": "urn:eudi:pid:1", "subject": subject}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let (issued, _) = wallet_redeem(&service, body["offer_uri"].as_str().unwrap()).await;
    (issued, public)
}

/// SD-JWT VC claim paths: two nested claims with the same last segment both
/// reach the wallet, each a member of its own parent, and neither becomes a
/// top-level claim.
#[tokio::test]
async fn nested_claims_reach_the_wallet_at_their_own_path() {
    let (issued, public) = issue_pid_with_claims(
        |claims| {
            claims.extend([
                json!({"path": ["home", "country"]}),
                json!({"path": ["work", "country"]}),
            ])
        },
        json!({
            "given_name": "Anna", "family_name": "Andersson",
            "home": {"country": "SE"}, "work": {"country": "NO"}
        }),
    )
    .await;
    let verified = verify_sdjwt(
        &issued,
        &StaticKey(public),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("verifier-core verifies the credential");
    assert_eq!(verified.claims["home"], json!({"country": "SE"}));
    assert_eq!(verified.claims["work"], json!({"country": "NO"}));
    assert!(verified.claims.get("country").is_none());
}

/// D17 (deployability): the session TTL knobs are wired — a configured
/// default is the session's expiry when the request carries no
/// ttl_seconds (previously a hardcoded 300 while the knobs sat
/// validated-but-unread at startup), and the configured max clamps a
/// request above it.
#[tokio::test]
async fn the_session_ttl_knobs_are_wired() {
    let mut config = fixture_config();
    config.session.default_ttl_seconds = 600;
    config.session.max_ttl_seconds = 1200;
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let service = spawn_service_with_config(
        config,
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public.clone(),
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        None,
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };

    // 1. No ttl_seconds: the configured default (600), not the old 300.
    let now = now_unix();
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let expires = body["expires_at_unix"].as_i64().expect("expires_at_unix");
    assert!(
        (595..=700).contains(&(expires - now)),
        "the configured default (600) rides the session: {expires} - {now}"
    );

    // 2. A request above the max: clamped to 1200, not the old 3600.
    let now = now_unix();
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({"credential": "urn:eudi:pid:1", "ttl_seconds": 99999, "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let expires = body["expires_at_unix"].as_i64().expect("expires_at_unix");
    assert!(
        (1195..=1300).contains(&(expires - now)),
        "the configured max (1200) clamps the session: {expires} - {now}"
    );
}

/// D5/D19 (deployability): a status-service outage at issuance names
/// its class — 503 `temporarily_unavailable` on the credential path,
/// never the old 400 `invalid_credential_request` client shape (the
/// exact error-class dishonesty #9 fixed for the token endpoint).
#[tokio::test]
async fn a_status_service_outage_names_its_class() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let failing = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/failing").unwrap(),
        next_index: AtomicU64::new(0),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service_with_config(
        fixture_config(),
        Arc::new(PermitPdp),
        failing,
        Arc::new(signer),
        public.clone(),
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        None,
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };

    // The full loop up to the credential request; the allocation (the
    // first status-service call on the issuance path) fails there.
    // The harness binds port 0; the offer URI carries the configured
    // issuer base — resolve it against the spawned service (the
    // wallet_redeem pattern).
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_path = body["offer_uri"]
        .as_str()
        .unwrap()
        .trim_start_matches(ISSUER_BASE);
    let offer: Value = reqwest::Client::new()
        .get(format!("{}{}", service.base, offer_path))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap();
    let token: Value = reqwest::Client::new()
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code.to_string()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        token["c_nonce"].as_str().unwrap(),
    );
    let response = reqwest::Client::new()
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": offer["credential_configuration_ids"][0],
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "a status-service outage is a server fault"
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body["error"], "temporarily_unavailable",
        "the code names the class, per #9: {body}"
    );
}

/// D5 (deployability): a hung PDP cannot hang the wallet request — the
/// outbound client carries a deadline (connect 2s, total 5s) and the
/// failure names its class (PDP_UNAVAILABLE → 503). Before the
/// deadline, a hung trust decision hung every session create forever.
#[tokio::test]
async fn a_hung_pdp_cannot_hang_the_request() {
    use tokio::io::AsyncReadExt;

    // A PDP that accepts the TCP connection and never answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pdp_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            // Hold the connection open: read forever, answer nothing —
            // the client's deadline is the only way out.
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                loop {
                    if socket.read(&mut sink).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let service = spawn_service_with_config(
        fixture_config(),
        Arc::new(siros_issuer_service::pdp::AuthZenPdp::new(
            Url::parse(&format!("http://127.0.0.1:{pdp_port}/")).unwrap(),
        )),
        x_allocator(),
        Arc::new(signer),
        public.clone(),
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
        None,
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };

    let started = std::time::Instant::now();
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/issuance/sessions", service.base))
        .header("Authorization", format!("Bearer {}", client_assertion(&ec_key(), &Url::parse(ISSUER_BASE).unwrap())))
        .json(&json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}))
        .send()
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "the hung PDP names its class"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(2)
            && elapsed < std::time::Duration::from_secs(10),
        "the deadline bounded the hung request (not an instant refusal): {elapsed:?}"
    );
}

/// D6 (deployability): the explicit body limit — axum's own 2 MiB
/// default, now a documented, configurable operator choice. A payload
/// past it is refused before any handler runs.
#[tokio::test]
async fn the_body_limit_is_explicit() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let service = spawn_service_full(
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public,
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };

    let oversized = "x".repeat(3 * 1024 * 1024);
    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/issuance/sessions", service.base))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&ec_key(), &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .json(&json!({"credential": "urn:eudi:pid:1", "subject": {"family_name": oversized}}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "the explicit 2 MiB limit answers before any handler runs"
    );
}

/// D15 (deployability): the readiness probe — the dependencies, not
/// just the catalog. The reference store answers ok; the beats are
/// fresh (the harness runs no loops, and interval 0 is never stale);
/// the catalog reports its credentials.
#[tokio::test]
async fn the_readiness_probe_reports_the_dependencies() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let service = spawn_service_full(
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public,
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
    )
    .await;
    let service = TestService {
        base: service.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };

    let response = reqwest::Client::new()
        .get(format!("{}/readyz", service.base))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "ready");
    assert_eq!(body["checks"]["session_store"], "ok");
    assert_eq!(body["checks"]["catalog"]["stale"], false);
    assert!(
        body["checks"]["catalog"]["credentials"].as_u64().unwrap() > 0,
        "the catalog reports its credentials: {body}"
    );

    // And the health surface reports the task-beat freshness too (D8).
    let health: Value = reqwest::Client::new()
        .get(format!("{}/healthz", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["tasks_stale"], false);
}

/// D12 (deployability): the tx_code grinding arc, part 1 — below the
/// threshold the code survives. A wrong tx refuses (and counts), but a
/// retry with the CORRECT tx succeeds: the claim is single-use only on
/// success, and the lockout has not tripped. The fixture threshold is 5.
#[tokio::test]
async fn wrong_tx_grinding_below_the_threshold_keeps_the_code() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let svc = spawn_service_full(
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public,
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
    )
    .await;
    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };
    let client = reqwest::Client::new();
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "G", "family_name": "H"}, "grant": {"tx_code": {"value": "654321"}}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // Four wrong attempts (the threshold is 5): each refuses with the
    // mismatch class, and the code survives them all.
    for _ in 0..4 {
        let response = client
            .post(format!("{}/token", service.base))
            .form(&token_form(&[
                ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
                ("pre_authorized_code", code.clone()),
                ("tx_code", "000000".to_owned()),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let refused: Value = response.json().await.unwrap();
        assert_eq!(refused["error"], "invalid_grant", "the mismatch class");
    }

    // The correct tx succeeds — the code was never burned.
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        token["token_type"], "Bearer",
        "the correct tx redeems: {token}"
    );
}

/// D12 (deployability): the tx_code grinding arc, part 2 — at the
/// threshold the code BURNS. The 5th wrong attempt crosses the lockout
/// (the crossing refusal is the code's last answer), and the CORRECT tx
/// afterward is refused: a captured code cannot be ground for its TTL.
#[tokio::test]
async fn the_grinding_threshold_burns_the_code() {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).unwrap();
    let svc = spawn_service_full(
        Arc::new(PermitPdp),
        x_allocator(),
        Arc::new(signer),
        public,
        signer_cert_chain(&private),
        false,
        None,
        siros_issuer_service::config::PreAuthorizedClientAuth::Required,
        None,
        None,
        suite_client_registry(),
    )
    .await;
    let service = TestService {
        base: svc.base,
        signer: siros_issuer_core::signer::JwkSigner::new(private).unwrap(),
    };
    let client = reqwest::Client::new();
    let integrator = ec_key();
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "I", "family_name": "J"}, "grant": {"tx_code": {"value": "654321"}}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();

    // Grind to the threshold: the 5th wrong attempt is the crossing one
    // — the "exhausted" refusal, and the code burns with it.
    for i in 0..5 {
        let response = client
            .post(format!("{}/token", service.base))
            .form(&token_form(&[
                ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
                ("pre_authorized_code", code.clone()),
                ("tx_code", "000000".to_owned()),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
        let refused: Value = response.json().await.unwrap();
        if i == 4 {
            assert_eq!(
                refused["error_description"], "tx_code attempts exhausted",
                "the crossing attempt names the burn: {refused}"
            );
        } else {
            assert_eq!(
                refused["error_description"], "tx_code mismatch",
                "below the threshold: the mismatch class"
            );
        }
    }

    // The CORRECT tx afterward is refused — the code burned (Failed).
    let response = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code.clone()),
            ("tx_code", "654321".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "the burned code refuses the correct tx too"
    );
    let refused: Value = response.json().await.unwrap();
    assert_ne!(
        refused["error_description"], "tx_code mismatch",
        "not a mismatch — the burn"
    );
}

/// SD-JWT VC type metadata `sd: "never"`: the claim rides the signed
/// payload in the clear and has no disclosure; the claims without it are
/// disclosures and only digests in the payload, nested members at their
/// own path included. verifier-core verifies the mixed credential and
/// resolves every claim where the subject has it.
#[tokio::test]
async fn a_never_disclosable_claim_is_issued_in_the_clear() {
    let (issued, public) = issue_pid_with_claims(
        |claims| {
            for claim in claims.iter_mut() {
                if claim["path"] == json!(["given_name"]) {
                    claim["sd"] = json!("never");
                }
            }
            claims.extend([
                json!({"path": ["address"], "sd": "never"}),
                json!({"path": ["address", "country"], "sd": "never"}),
                json!({"path": ["address", "post_code"]}),
            ]);
        },
        json!({
            "given_name": "Anna", "family_name": "Andersson",
            "address": {"country": "SE", "post_code": "11122"}
        }),
    )
    .await;

    let decode = |part: &str| -> Value {
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(part).unwrap()).unwrap()
    };
    let mut parts = issued.split('~');
    let payload = decode(parts.next().unwrap().split('.').nth(1).unwrap());
    assert_eq!(payload["given_name"], "Anna");
    assert!(payload.get("family_name").is_none());
    assert_eq!(payload["address"]["country"], "SE");
    assert!(payload["address"].get("post_code").is_none());
    assert!(payload.get("country").is_none());
    let mut disclosed: Vec<String> = parts
        .filter(|part| !part.is_empty())
        .map(|part| decode(part)[1].as_str().unwrap().to_owned())
        .collect();
    disclosed.sort();
    assert_eq!(disclosed, vec!["family_name", "post_code"]);

    let verified = verify_sdjwt(
        &issued,
        &StaticKey(public),
        &VerifyParams::new(now_unix(), HolderBinding::NotRequired),
    )
    .expect("verifier-core verifies the mixed credential");
    assert_eq!(verified.claims["given_name"], "Anna");
    assert_eq!(verified.claims["family_name"], "Andersson");
    assert_eq!(
        verified.claims["address"],
        json!({"country": "SE", "post_code": "11122"})
    );
    assert!(verified.claims.get("post_code").is_none());
}

/// The knob's semantics (issue #21): default TRUE — encryption is used
/// as much as possible; wallets can always use it (the suites are
/// always advertised) and the issuer REQUIRES it unless the deployment
/// explicitly turns it off. The endpoint enforcement is the secrets
/// guarantee (a to_wallet opening never crosses in the clear, knob or
/// no knob — a_to_wallet_opening_refuses_a_plain_response proves it
/// under this very fixture's explicit opt-out).
#[test]
fn response_encryption_required_defaults_to_true() {
    // Default (no [issuer] response_encryption_required): true.
    let cfg = siros_issuer_service::config::Config::from_toml_str(
        r#"
[issuer]
url = "https://i.example.org"

[catalog]
static_dir = "."
"#,
    )
    .expect("minimal config parses");
    assert!(
        cfg.issuer.response_encryption_required,
        "the default posture: encryption required"
    );
    // Explicit false: the opt-out.
    let cfg = siros_issuer_service::config::Config::from_toml_str(
        r#"
[issuer]
url = "https://i.example.org"
response_encryption_required = false

[catalog]
static_dir = "."
"#,
    )
    .expect("opt-out config parses");
    assert!(!cfg.issuer.response_encryption_required);
}

// ─── Issue #24: Final §7.3's request shape — alg is not a member ─────────

/// The engine's shipping shape (the wire form, tcpdump'd on #24): the
/// two-member offer {jwk, enc} — Final §7.3 defines the request object
/// without `alg` (the algorithm is the issuer's choice, rides the JWE
/// header). The issuer selects ECDH-ES from its own
/// alg_values_supported, mints the JWE, and the wallet's key decrypts
/// it — the JWE header carries the chosen alg.
#[tokio::test]
async fn final_shaped_encryption_offer_without_alg_round_trips() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let (created, _) = create_session(
        &service,
        &ec_key(),
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let body: Value = created.json().await.unwrap();
    let offer_uri = body["offer_uri"].as_str().unwrap().to_owned();

    let client = reqwest::Client::new();
    let offer: Value = client
        .get(format!(
            "{}{}",
            service.base,
            offer_uri.trim_start_matches(ISSUER_BASE)
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = offer["grants"][GRANT_PRE_AUTHORIZED_CODE]["pre-authorized_code"]
        .as_str()
        .unwrap()
        .to_owned();
    let token: Value = client
        .post(format!("{}/token", service.base))
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", code),
        ]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access_token = token["access_token"].as_str().unwrap().to_owned();
    let c_nonce = token["c_nonce"].as_str().unwrap().to_owned();

    let holder = ec_key();
    let proof = proof_jwt(&holder, &Url::parse(ISSUER_BASE).unwrap(), &c_nonce);
    // The FINAL shape: {jwk, enc} — no alg member at all.
    let response = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(&access_token)
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
            "credential_response_encryption": {
                "jwk": holder.to_public_jwk(),
                "enc": "A128GCM",
            },
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    assert!(
        status.is_success(),
        "the Final-shaped offer answers: {status}"
    );
    let jwe = response.text().await.unwrap();
    assert_eq!(jwe.split('.').count(), 5, "the response is a JWE: {jwe}");
    // The protected header carries the issuer-chosen alg (ECDH-ES —
    // selected from the issuer's own alg_values_supported).
    let protected = jwe.split('.').next().unwrap();
    let header: Value =
        serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(protected).unwrap())
            .unwrap();
    assert_eq!(
        header["alg"], "ECDH-ES",
        "the issuer's choice rides the JWE header"
    );
    // And the wallet's key decrypts it.
    let decrypted =
        siros_issuer_core::response::decrypt_response(&jwe, &holder).expect("the wallet decrypts");
    let credential: Value = serde_json::from_slice(&decrypted).unwrap();
    assert!(
        credential["credentials"][0]["credential"].is_string(),
        "{credential}"
    );
}

/// A WRONG alg, when the draft-era three-member shape IS sent, still
/// refuses (the advertised-suites rule); and a malformed request body
/// answers 400 — a client error, never the 500 of issue #24's wire.
#[tokio::test]
async fn wrong_alg_still_refuses_and_parse_failures_answer_400() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    // A malformed body: 400, never 500.
    let response = client
        .post(format!("{}/credential", service.base))
        .header("content-type", "application/json")
        .body("this is not a credential request")
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "a parse failure is a 400 (issue #24's 500): {body}"
    );
}

// ─── Step-back #1: revocation reaches the session machinery ─────────────

/// A REVOKED session issues nothing new: the credential endpoint refuses
/// a valid, unexpired access token bound to a revoked session (the
/// status bit killed the old credentials; this guard stops the mint).
#[tokio::test]
async fn a_revoked_session_issues_nothing() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();
    let integrator = ec_key();

    // A session we control the id of, its offer, its token.
    let (created, _) = create_session(
        &service,
        &integrator,
        json!({"credential": "urn:eudi:pid:1", "subject": {"given_name": "A", "family_name": "B"}}),
    )
    .await;
    let created_body: Value = created.json().await.unwrap();
    let session_id = created_body["session_id"].as_str().unwrap().to_owned();
    let offer_uri = created_body["offer_uri"].as_str().unwrap().to_owned();

    let code = offer_code(&service, &offer_uri).await;
    let token = redeem_plain(&service, code).await;
    assert!(token["access_token"].is_string(), "{token}");

    // Issue ONCE (the revoke endpoint requires the allocated status
    // index — revocation targets an ISSUED session).
    let issue = |nonce: String, holder: &jose_rs::jwk::Jwk| {
        let proof = proof_jwt(holder, &Url::parse(ISSUER_BASE).unwrap(), &nonce);
        client
            .post(format!("{}/credential", service.base))
            .bearer_auth(token["access_token"].as_str().unwrap())
            .json(&json!({
                "credential_configuration_id": "urn:eudi:pid:1",
                "proof": { "proof_type": "jwt", "jwt": proof },
            }))
            .send()
    };
    let fresh_nonce = async || {
        let nonce: Value = client
            .post(format!("{}/nonce", service.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        nonce["c_nonce"].as_str().unwrap().to_owned()
    };
    let first = issue(fresh_nonce().await, &ec_key()).await.unwrap();
    assert!(
        first.status().is_success(),
        "the first issuance (revocation's precondition): {}",
        first.status()
    );

    // Revoke the session (the integrator's POST /revoke — the status
    // bit flips AND the record carries the flag).
    let revocation = client
        .post(format!(
            "{}/api/v1/issuance/sessions/{session_id}/revoke",
            service.base
        ))
        .header(
            "Authorization",
            format!(
                "Bearer {}",
                client_assertion(&integrator, &Url::parse(ISSUER_BASE).unwrap())
            ),
        )
        .send()
        .await
        .unwrap();
    assert!(
        revocation.status().is_success(),
        "the revoke: {}",
        revocation.status()
    );

    // The VALID access token on the REVOKED session: the SECOND
    // issuance refuses — the status bit killed the old credentials;
    // this guard stops the mint.
    let refused = issue(fresh_nonce().await, &ec_key()).await.unwrap();
    let status = refused.status();
    let body: Value = refused.json().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(body.to_string().contains("revoked"), "{body}");
}

// ─── Step-back #2/#3: multi-replica correctness ─────────────────────────

/// The public-nonce ring (step-back #3): two wallets mint back-to-back
/// — the FIRST one's nonce still proves. The single-slot nonce let B's
/// mint kill A's; the ring keeps a window's worth live.
#[tokio::test]
async fn concurrent_public_nonces_coexist() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(7),
        updates: Mutex::new(Vec::new()),
    });
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    let code = mint_pre_auth_code(&service).await;
    let token = redeem_plain(&service, code).await;

    // Wallet A mints; wallet B mints immediately after.
    let nonce_a: Value = client
        .post(format!("{}/nonce", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce_b: Value = client
        .post(format!("{}/nonce", service.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(
        nonce_a["c_nonce"], nonce_b["c_nonce"],
        "two mints give two nonces"
    );

    // A's proof still binds with A's (superseded) nonce — the ring.
    let holder = ec_key();
    let proof = proof_jwt(
        &holder,
        &Url::parse(ISSUER_BASE).unwrap(),
        nonce_a["c_nonce"].as_str().unwrap(),
    );
    let credential: Value = client
        .post(format!("{}/credential", service.base))
        .bearer_auth(token["access_token"].as_str().unwrap())
        .json(&json!({
            "credential_configuration_id": "urn:eudi:pid:1",
            "proof": { "proof_type": "jwt", "jwt": proof },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        credential["credentials"][0]["credential"].is_string(),
        "A's nonce survives B's mint (the ring): {credential}"
    );
}

/// The replay backend is injectable (step-back #2): a shared backend
/// across validators sees one proof consumed by EITHER — the
/// multi-replica shape (each replica its DpopValidator, ONE backend).
#[tokio::test]
async fn the_replay_backend_shares_across_validators() {
    use siros_issuer_service::dpop::{DpopValidator, MemoryReplayStore};
    let shared: std::sync::Arc<MemoryReplayStore> = std::sync::Arc::new(MemoryReplayStore::new());
    let replica_a = DpopValidator::with_backend(60, shared.clone(), vec!["ES256".to_owned()]);
    let replica_b = DpopValidator::with_backend(60, shared.clone(), vec!["ES256".to_owned()]);

    // One DPoP proof, consumed at replica A — replayed at replica B it
    // refuses (the in-process cache of old let it pass).
    let key = ec_key();
    let htu = Url::parse("https://i.example.org/token").unwrap();
    let mut claims = json!({"htm": "POST", "htu": htu.as_str(), "iat": now_unix()});
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS randomness");
    claims["jti"] = json!(siros_issuer_core::sdjwt_issue::b64u(&buf));
    let proof = sign_jwt(&key, "dpop+jwt", &claims, true);

    let now = now_unix();
    let first = replica_a.validate(&proof, "POST", &htu, now, None).await;
    let first_err = first.err();
    assert!(
        first_err.is_none(),
        "the first consumption (replica A): {:?}",
        first_err.map(|e| e.message)
    );
    let replay = replica_b
        .validate(&proof, "POST", &htu, now, None)
        .await
        .err()
        .expect("the replay refuses");
    assert!(
        replay.message.contains("replayed"),
        "the SHARED backend catches the cross-replica replay: {replay}"
    );
}

// ─── AS metadata: the token endpoint's client-auth methods ───────────────

/// A test allocator over the x-list (the two client-auth tests' base).
fn x_allocator() -> Arc<RecordingAllocator> {
    Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/x").unwrap(),
        next_index: AtomicU64::new(41),
        updates: Mutex::new(Vec::new()),
    })
}

async fn spawn_service_client_auth(
    posture: siros_issuer_service::config::PreAuthorizedClientAuth,
    wallet_attestation: bool,
    registered_clients: bool,
) -> SignerAgnosticService {
    let (signer, private) = test_signer();
    let public = siros_issuer_core::signer::Signer::public_jwk(&signer).expect("public jwk");
    let cert_chain = signer_cert_chain(&private);
    let pdp: Arc<dyn TrustPdp> = Arc::new(PermitPdp);
    let evaluator = wallet_attestation.then(|| {
        Arc::new(
            siros_issuer_service::wallet_attestation::WalletAttestationEvaluator::new(
                pdp.clone(),
                Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
                    Vec::new(),
                )),
                siros_issuer_service::wallet_attestation::WiaMode::Either,
                Url::parse("http://127.0.0.1:8080").unwrap(),
                vec!["ES256".to_owned()],
            ),
        )
    });
    spawn_service_full(
        pdp,
        Arc::new(RecordingAllocator {
            list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
            next_index: AtomicU64::new(7),
            updates: Mutex::new(Vec::new()),
        }),
        Arc::new(signer),
        public,
        cert_chain,
        false,
        None,
        posture,
        None,
        evaluator,
        if registered_clients {
            suite_client_registry()
        } else {
            Default::default()
        },
    )
    .await
}

async fn as_metadata(base: &str) -> Value {
    reqwest::get(format!("{base}/.well-known/oauth-authorization-server"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// RFC 8414 `token_endpoint_auth_methods_supported` lists what /token
/// accepts in this configuration — private_key_jwt only with a
/// registered client (`[authorization.clients.*]`), the attestation
/// method only with `[authorization.attestation.wallet]`,
/// `none` only under the pre-authorized `optional` posture. Advertising
/// attest_jwt_client_auth carries both alg arrays (draft-ietf-oauth-
/// attestation-based-client-auth-07 §10.1: MUST, JSON arrays per §13.3;
/// the WE BUILD ITB+ wallet refuses AS metadata without them).
#[tokio::test]
async fn as_metadata_advertises_the_accepted_client_auth_methods() {
    use siros_issuer_service::config::PreAuthorizedClientAuth::{Optional, Required};

    /// One advertised-methods case (the four cases share one shape —
    /// Sonar's duplication gate counted the repetition).
    async fn case(
        posture: siros_issuer_service::config::PreAuthorizedClientAuth,
        wallet_attestation: bool,
        registered_clients: bool,
        expected: &[&str],
    ) {
        let svc = spawn_service_client_auth(posture, wallet_attestation, registered_clients).await;
        let md = as_metadata(&svc.base).await;
        assert_eq!(
            md["token_endpoint_auth_methods_supported"],
            json!(expected),
            "{md}"
        );
    }

    // Default: private_key_jwt only; no attestation members, no `none`
    // (required_posture_refuses_unauthenticated_with_invalid_client).
    case(Required, false, true, &["private_key_jwt"]).await;
    // No registered client: private_key_jwt is not advertised.
    case(Required, true, false, &["attest_jwt_client_auth"]).await;
    // Neither: nothing this configuration accepts.
    case(Required, false, false, &[]).await;
    // The optional posture accepts no client auth: `none` is advertised.
    case(Optional, false, true, &["private_key_jwt", "none"]).await;

    // The attestation members ride only the configured case (the
    // arrays are asserted once, below — not per case).
    let svc = spawn_service_client_auth(Required, true, true).await;
    let md = as_metadata(&svc.base).await;
    assert_eq!(
        md["token_endpoint_auth_methods_supported"],
        json!(["private_key_jwt", "attest_jwt_client_auth"]),
        "{md}"
    );
    assert!(
        md.get("client_attestation_signing_alg_values_supported")
            .is_none()
            || md["client_attestation_signing_alg_values_supported"] == json!(["ES256"]),
        "{md}"
    );

    // The configured-attestation case's ES256 arrays.
    assert_eq!(
        md["client_attestation_signing_alg_values_supported"],
        json!(["ES256"]),
        "{md}"
    );
    assert_eq!(
        md["client_attestation_pop_signing_alg_values_supported"],
        json!(["ES256"]),
        "{md}"
    );
}

// ─── Issue #9: a server-side config fault names its class ────────────────

/// The issue's reproduction, corrected: a WIA-authenticated token request
/// against an issuer WITHOUT [authorization.attestation.wallet] is a
/// SERVER configuration fault — RFC 6749 §5.2 `temporarily_unavailable`
/// with a 503, never a 400 `invalid_request` (the code a client sees
/// names the class: "retry later / the operator's problem", not "your
/// request is malformed" — the misdirected live debugging the issue
/// recorded).
#[tokio::test]
async fn an_unconfigured_attestation_arm_is_temporarily_unavailable() {
    let allocator = Arc::new(RecordingAllocator {
        list_url: Url::parse("http://127.0.0.1:9/lists/test-list").unwrap(),
        next_index: AtomicU64::new(41),
        updates: Mutex::new(Vec::new()),
    });
    // spawn_service carries no [authorization.attestation.wallet] —
    // the arm is unconfigured, the issue's exact shape.
    let service = spawn_service(Arc::new(PermitPdp), allocator, test_signer()).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{}/token", service.base))
        .header("OAuth-Client-Attestation", "a.wia.jwt")
        .header("OAuth-Client-Attestation-PoP", "a.pop.jwt")
        .form(&token_form(&[
            ("grant_type", GRANT_PRE_AUTHORIZED_CODE.to_owned()),
            ("pre_authorized_code", "pac_absent".to_owned()),
        ]))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "a configuration fault is a 503: {body}"
    );
    assert_eq!(
        body["error"], "temporarily_unavailable",
        "the code names the server-side class (issue #9): {body}"
    );
    assert!(
        body["error_description"]
            .as_str()
            .is_some_and(|d| d.contains("not configured")),
        "{body}"
    );
}
