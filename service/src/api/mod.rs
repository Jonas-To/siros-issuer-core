//! HTTP surface (design §6, §7). Wallet-facing OID4VCI endpoints and the
//! backend session API share one session store and one event channel:
//! both grants and both authorization modes converge on the core state
//! machine, never a parallel path.

mod backend;
mod presentation_auth;
mod wallet;

use crate::pdp::TrustPdp;
use crate::status::StatusAllocator;
use crate::store::StateLabel;
use crate::vault::Vault;
use siros_issuer_core::session::{SessionEvent, SessionId};
use siros_issuer_core::signer::Signer;
use siros_issuer_core::{Error, Result};
use siros_verifier_core::ts11::Catalog;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::broadcast;
use url::Url;

#[derive(Debug, Default)]
pub struct RefreshStatus {
    /// Unix seconds of the last successful refresh; 0 = never.
    pub last_ok_unix: AtomicI64,
    /// Last refresh error; cleared on success.
    pub last_error: RwLock<Option<String>>,
}

/// D8 (deployability): the background tasks' heartbeats and intervals —
/// the loops beat on every tick; a dead loop is now VISIBLE (before, a
/// dead refresh froze the catalog with `/healthz` still "ok" — nothing
/// alerted, because nothing knew). The intervals judge staleness: a
/// beat older than twice the interval means the loop died mid-flight.
#[derive(Debug, Default)]
pub struct TaskBeats {
    /// Unix seconds of the last refresh-loop tick (set at startup too).
    pub refresh: AtomicI64,
    /// Unix seconds of the last sweeper tick (set at startup too).
    pub sweep: AtomicI64,
    /// The configured intervals (0 = the loop is off; never stale).
    pub refresh_interval_seconds: i64,
    pub sweep_interval_seconds: i64,
}

impl TaskBeats {
    pub fn stale(&self, now: i64) -> bool {
        let refresh_beat = self.refresh.load(Ordering::Relaxed);
        let sweep_beat = self.sweep.load(Ordering::Relaxed);
        let refresh_stale = self.refresh_interval_seconds > 0
            && now.saturating_sub(refresh_beat) > 2 * self.refresh_interval_seconds;
        let sweep_stale = self.sweep_interval_seconds > 0
            && now.saturating_sub(sweep_beat) > 2 * self.sweep_interval_seconds;
        refresh_stale || sweep_stale
    }
}

/// A session-state event for the SSE stream (and later, observers).
#[derive(Debug, Clone)]
pub struct SessionEventMessage {
    pub session_id: String,
    pub state: &'static str,
    pub unix: i64,
}

/// Derive the per-configuration `auxiliary_data_supported` plans (§8.3
/// item 3) from the rulebook config — the metadata member of the
/// Credential Auxiliary Data extension (vc
/// `pkg/openid4vci/auxiliary_data.go` `AuxiliaryDataSupported`).
///
/// In **metadata** an entry describes the mechanism only — no opening or
/// commitment values (those ride responses and key proofs): `type`,
/// `alg`, `path`, `required` (to_issuer), `encoding`. Validation is
/// fail-closed at startup: an unknown alg/encoding or an empty path
/// refuses rather than advertising a plan no wallet can satisfy.
/// The boot catalog joins the derivation (vc #850's contract, issue
/// #68): every entry names a claim the credential's type metadata
/// declares — `required` (to_issuer) is the claim's `mandatory` (they
/// always agree), an undeclared path refuses, a dc+sd-jwt claim must
/// be `sd: "always"` outside the builder-written claims with nothing
/// beneath it, and an mso_mdoc path is `[namespace, element]`.
pub fn auxiliary_data_plans(
    rulebooks: &std::collections::HashMap<String, crate::config::RulebookCfg>,
    catalog: &siros_verifier_core::ts11::Catalog,
) -> siros_issuer_core::Result<
    std::collections::BTreeMap<String, siros_issuer_core::oid4vci::AuxiliaryDataSupported>,
> {
    use siros_issuer_core::oid4vci::{AuxiliaryDataSupported, AuxiliaryDataWireEntry};

    let to_wire = |entries: &[crate::config::AuxiliaryEntryCfg]|
     -> siros_issuer_core::Result<Vec<AuxiliaryDataWireEntry>> {
        let mut out = Vec::new();
        for entry in entries {
            if entry.alg != "sha-256" {
                return Err(siros_issuer_core::Error::configuration(format!(
                    "auxiliary_data_supported: alg {:?} is not sha-256 (the one hash_commitment alg the extension defines)",
                    entry.alg
                )));
            }
            if entry.path.is_empty() {
                return Err(siros_issuer_core::Error::configuration(
                    "auxiliary_data_supported: an entry carries no path",
                ));
            }
            if let Some(encoding) = &entry.encoding {
                if !matches!(encoding.as_str(), "base64url" | "base64" | "hex") {
                    return Err(siros_issuer_core::Error::configuration(format!(
                        "auxiliary_data_supported: encoding {encoding:?} is none of base64url, base64, hex"
                    )));
                }
            }
            out.push(AuxiliaryDataWireEntry {
                entry_type: "hash_commitment".to_owned(),
                alg: Some(entry.alg.clone()),
                path: entry.path.clone(),
                // The plan's `required` resolves per-credential below
                // (the claim's `mandatory` — they always agree).
                required: false,
                encoding: entry.encoding.clone(),
            });
        }
        Ok(out)
    };

    let mut plans = std::collections::BTreeMap::new();
    for (name, rulebook) in rulebooks {
        let mut plan = AuxiliaryDataSupported {
            to_wallet: to_wire(&rulebook.auxiliary_data.to_wallet)?,
            to_issuer: to_wire(&rulebook.auxiliary_data.to_issuer)?,
        };
        // A rulebook may govern several credentials — each carries the
        // same plan; ambiguity between rulebooks over one credential is
        // already a startup refusal elsewhere (rulebook validation).
        for credential in &rulebook.credentials {
            // The placement checks + the required derivation run
            // against THIS credential's type metadata (vc #850):
            // every entry names a declared claim; to_issuer's
            // `required` is the claim's `mandatory`.
            let resolved =
                siros_issuer_core::catalog::resolve(catalog, credential).map_err(|e| {
                    siros_issuer_core::Error::configuration(format!(
                        "auxiliary_data_supported: the rulebook {name:?} governs credential \
                         {credential:?} the catalog does not resolve: {e}"
                    ))
                })?;
            let is_sd_jwt = resolved.format == siros_issuer_core::oid4vci::SD_JWT_FORMAT;
            let to_issuer_paths: Vec<Vec<String>> = rulebook
                .auxiliary_data
                .to_issuer
                .iter()
                .map(|entry| entry.path.clone())
                .collect();
            // The `unique` validation (issue #69 / vc #854's startup
            // rules): every key part names a declared claim, none holds
            // the entry itself, an SD-JWT key part the builder writes
            // refuses, and a unique to_issuer entry the type metadata
            // leaves optional refuses — the uniqueness of an entry that
            // may not arrive is ill-defined.
            for entry in rulebook
                .auxiliary_data
                .to_wallet
                .iter()
                .chain(rulebook.auxiliary_data.to_issuer.iter())
            {
                let Some(unique) = &entry.unique else {
                    continue;
                };
                for key_path in &unique.key {
                    if key_path == &entry.path {
                        return Err(siros_issuer_core::Error::configuration(format!(
                            "auxiliary_data_supported: the unique key of rulebook {name:?} \
                             holds the entry itself ({:?})",
                            entry.path
                        )));
                    }
                    if is_sd_jwt
                        && matches!(
                            key_path.first().map(String::as_str),
                            Some("iss" | "iat" | "exp" | "vct" | "status" | "cnf")
                        )
                    {
                        return Err(siros_issuer_core::Error::configuration(format!(
                            "auxiliary_data_supported: the unique key part {key_path:?} of \
                             rulebook {name:?} addresses a claim the SD-JWT builder writes"
                        )));
                    }
                    if claim_at_path(resolved, key_path).is_none() {
                        return Err(siros_issuer_core::Error::configuration(format!(
                            "auxiliary_data_supported: the unique key part {key_path:?} of \
                             rulebook {name:?} names no claim the credential {credential:?} \
                             declares"
                        )));
                    }
                }
                if to_issuer_paths.contains(&entry.path)
                    && claim_at_path(resolved, &entry.path)
                        .map(|claim| !claim.mandatory)
                        .unwrap_or(true)
                {
                    return Err(siros_issuer_core::Error::configuration(format!(
                        "auxiliary_data_supported: the unique to_issuer entry {:?} of rulebook \
                         {name:?} addresses a claim the type metadata leaves optional — a \
                         unique entry the wallet may leave out is ill-defined",
                        entry.path
                    )));
                }
            }
            for entry in plan.to_wallet.iter_mut().chain(plan.to_issuer.iter_mut()) {
                let claim = claim_at_path(resolved, &entry.path).ok_or_else(|| {
                    siros_issuer_core::Error::configuration(format!(
                        "auxiliary_data_supported: the entry path {:?} of rulebook {name:?} \
                         names no claim the credential {credential:?} declares",
                        entry.path
                    ))
                })?;
                if is_sd_jwt {
                    sd_jwt_placement(resolved, name, credential, &entry.path)?;
                } else if entry.path.len() != 2 {
                    // mso_mdoc: the commitment rides a namespace element
                    // (issue #43's carriers).
                    return Err(siros_issuer_core::Error::configuration(format!(
                        "auxiliary_data_supported: the mso_mdoc entry path {:?} of rulebook \
                         {name:?} is not [namespace, element]",
                        entry.path
                    )));
                }
                // to_issuer: the published `required` IS the claim's
                // `mandatory` (vc #850: they always agree).
                if to_issuer_paths.contains(&entry.path) {
                    entry.required = claim.mandatory;
                }
            }
            if plans.insert(credential.clone(), plan.clone()).is_some() {
                return Err(siros_issuer_core::Error::configuration(format!(
                    "auxiliary_data_supported: two rulebooks govern credential {credential:?} ({name:?} among them)"
                )));
            }
        }
    }
    Ok(plans)
}

/// The claim a credential's type metadata declares at an exact path.
fn claim_at_path<'a>(
    credential: &'a siros_verifier_core::ts11::CredentialType,
    path: &[String],
) -> Option<&'a siros_verifier_core::ts11::ClaimMetadata> {
    credential.claims.iter().find(|claim| {
        claim.path.len() == path.len()
            && claim
                .path
                .iter()
                .zip(path)
                .all(|(declared, wanted)| declared.as_deref() == Some(wanted.as_str()))
    })
}

/// The SD-JWT placement rule (vc #850): an entry's claim must be
/// declared `sd: "always"` (the commitment rides a disclosure), outside
/// the claims the SD-JWT builder writes, with nothing declared beneath
/// it. Refused at startup, never patched up.
fn sd_jwt_placement(
    credential: &siros_verifier_core::ts11::CredentialType,
    rulebook: &str,
    credential_id: &str,
    path: &[String],
) -> siros_issuer_core::Result<()> {
    use siros_issuer_core::Error;
    if matches!(
        path.first().map(String::as_str),
        Some("iss" | "iat" | "exp" | "vct" | "status" | "cnf")
    ) {
        return Err(Error::configuration(format!(
            "auxiliary_data_supported: the entry path {path:?} of rulebook {rulebook:?} \
             addresses a claim the SD-JWT builder writes"
        )));
    }
    let sd_always = credential
        .raw
        .get("claims")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .any(|claim| {
            claim.get("sd").and_then(serde_json::Value::as_str) == Some("always")
                && claim
                    .get("path")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|declared| {
                        declared.len() == path.len()
                            && declared
                                .iter()
                                .zip(path)
                                .all(|(d, w)| d.as_str() == Some(w.as_str()))
                    })
        });
    if !sd_always {
        return Err(Error::configuration(format!(
            "auxiliary_data_supported: the claim at {path:?} of credential {credential_id:?} \
             (rulebook {rulebook:?}) is not declared sd: \"always\" — the commitment must \
             ride a disclosure"
        )));
    }
    let beneath = credential.claims.iter().any(|claim| {
        claim.path.len() > path.len()
            && claim
                .path
                .iter()
                .zip(path)
                .all(|(d, w)| d.as_deref() == Some(w.as_str()))
    });
    if beneath {
        return Err(Error::configuration(format!(
            "auxiliary_data_supported: a claim is declared beneath {path:?} of credential \
             {credential_id:?} (rulebook {rulebook:?})"
        )));
    }
    Ok(())
}

/// Re-derive a plan's `required` flags against the LIVE catalog
/// snapshot (the boot plans carry the boot catalog's mandatory; a
/// refresh that changes a claim's mandatory must not publish a stale
/// `required`). vc #850: the published `required` and the claim's
/// `mandatory` always agree.
pub fn with_live_required(
    plan: &siros_issuer_core::oid4vci::AuxiliaryDataSupported,
    credential: &siros_verifier_core::ts11::CredentialType,
) -> siros_issuer_core::oid4vci::AuxiliaryDataSupported {
    let mut plan = plan.clone();
    for entry in &mut plan.to_issuer {
        if let Some(claim) = claim_at_path(credential, &entry.path) {
            entry.required = claim.mandatory;
        }
    }
    plan
}

/// The signed-metadata signer and its x5c chain (DER, leaf first).
pub type MetadataSigner = (Arc<dyn Signer>, Vec<Vec<u8>>);

/// The application state shared by every handler: the working catalog
/// snapshot, the session store, the signer effect interface, the PDP —
/// every boundary the handlers consume (design §4.3, §11).
#[derive(Clone)]
pub struct AppState {
    /// Current working catalog snapshot. Readers clone the Arc; the
    /// refresh task swaps the whole snapshot (design §8.1).
    pub catalog: Arc<RwLock<Arc<Catalog>>>,
    pub issuer_base: Url,
    pub authorization_servers: Vec<Url>,
    pub refresh: Arc<RefreshStatus>,
    /// The session store. A trait object: the in-memory backend serves
    /// tests and single-process dev; production runs MongoDB behind the
    /// same contract (design §6.4) — atomic single-use offer/code claims
    /// across replicas.
    pub sessions: Arc<dyn crate::store::SessionStore>,
    /// DPoP proof validation (RFC 9449): replay cache + freshness window.
    pub dpop: Arc<crate::dpop::DpopValidator>,
    /// The live public nonces (Final §7.1), where proofs bind before
    /// any session linkage exists. A bounded RING (the step-back
    /// review's #3: the single-slot nonce let concurrent sessions
    /// interleave — A's nonce died when B minted); every nonce minted
    /// inside the window is acceptable to a proof, the oldest falls
    /// out naturally.
    pub public_nonces: Arc<std::sync::Mutex<std::collections::VecDeque<(String, i64)>>>,
    /// How many public nonces live at once (the ring bound — a window's
    /// worth of concurrent pre-session proofs).
    pub public_nonce_slots: usize,
    /// Mode A login handoff target (design §7.2): the integrator's page.
    pub login_url: Option<url::Url>,
    /// Pre-registered clients for the AS surface (design §12.2-resolved).
    pub clients: std::sync::Arc<crate::client_auth::ClientRegistry>,
    /// The pre-authorized grant's client-auth posture (issue #6):
    /// `required` (the conformance profile) or `optional` (vc's
    /// deployment posture — absence tolerated on that grant alone;
    /// presence still verified; the auth-code grant never relaxes).
    pub pre_authorized_client_auth: crate::config::PreAuthorizedClientAuth,
    /// The attestation policy layer (vc translation).
    pub attestation: std::sync::Arc<dyn crate::client_auth::AttestationPolicy>,
    /// §5.1.2 scope → credential_configuration_id.
    pub scopes: std::collections::HashMap<String, String>,
    /// Endpoint paths + the request-encryption JWK (public members) for metadata.
    pub endpoint_paths: siros_issuer_core::oid4vci::EndpointPaths,
    /// Deferred issuance (design §7.6, Final §9): the `interval` guidance
    /// (seconds) emitted with the pending response's `transaction_id`.
    pub deferred_interval_seconds: u64,
    /// The per-configuration Credential-Auxiliary-Data plans (§8.3 item 3),
    /// derived from `[zk.rulebooks.<name>].auxiliary_data` at startup:
    /// `auxiliary_data_supported` is advertised on governed
    /// configurations only. Empty = none (the conformance profile).
    pub auxiliary_data_plans:
        std::collections::BTreeMap<String, siros_issuer_core::oid4vci::AuxiliaryDataSupported>,
    /// The hot-reloadable signing set (issue #61): the credential signer
    /// and its chain, the signed-metadata signer, and the
    /// request-encryption key — one consistent generation per snapshot.
    /// Readers call `signing_snapshot()` once per request, so in-flight
    /// issuance completes under the set it started with; SIGHUP
    /// (`service/src/credentials.rs`) validates a fresh set and swaps it
    /// whole, keeping the previous set on any validation failure.
    pub signing: Arc<crate::credentials::HotSigning>,
    pub vault: Arc<Vault>,
    pub pdp: Arc<dyn TrustPdp>,
    pub allocator: Arc<dyn StatusAllocator>,
    pub events_tx: broadcast::Sender<SessionEventMessage>,
    pub credential_validity_seconds: i64,
    pub access_token_ttl_seconds: i64,
    pub c_nonce_ttl_seconds: i64,
    /// D17 (deployability): the session TTL knobs, wired. The defaults
    /// are config's (`[session] default_ttl_seconds` / `max_ttl_seconds`)
    /// — previously validated at startup and then read by no handler,
    /// a config lie of the exact kind the #4 principle forbids.
    pub session_default_ttl_seconds: i64,
    pub session_max_ttl_seconds: i64,
    /// D7: the in-flight gauge (the saturation ceiling is inside it).
    pub concurrency: std::sync::Arc<crate::concurrency::ConcurrencyGauge>,
    /// D6: the explicit request body limit.
    pub max_body_bytes: usize,
    /// The accepted signature algorithms (issue #78): the deployment's
    /// configured allowlist for proofs, DPoP, client assertions and
    /// attestations — what the verification paths accept and the issuer
    /// and AS metadata advertise verbatim. NOT the credential signing
    /// algorithm (that is the signing key's own curve, from
    /// `signing`).
    pub accepted_algs: Vec<String>,
    /// D12: the wrong-tx grinding threshold (the claim's lockout; 0 =
    /// unlimited).
    pub tx_code_max_attempts: u32,
    /// D8: the background tasks' heartbeats (refresh + sweeper) — the
    /// loops beat on every tick; a dead loop is visible to health.
    pub task_beats: std::sync::Arc<TaskBeats>,
    /// D13: the request metrics instruments.
    pub metrics: std::sync::Arc<crate::metrics::RequestMetrics>,
    /// The unique-commitment record (issue #69 / vc #854): the
    /// multi-replica store behind a `unique` entry's one-commitment-per-
    /// key-value promise. The memory backend serves tests and
    /// single-process dev; the configured MongoDB is the production
    /// answer (the D10 shared-replay-store lesson).
    pub commitments: std::sync::Arc<dyn crate::commitments::CommitmentStore>,
    /// RFC 6749 §6 refresh tokens (gap 1, design §12.1's third grant):
    /// None ⇒ the grant is off — `unsupported_grant_type` at /token,
    /// nothing minted, nothing advertised in the AS metadata.
    pub refresh_token: Option<crate::config::RefreshTokenCfg>,
    /// The response-encryption posture (issue #21): announce and
    /// require encrypted credential responses (the deployment's
    /// default — as much encryption as possible); an explicit config
    /// false opts out. A to_wallet opening is refused in the clear
    /// EITHER way.
    pub response_encryption_required: bool,
    /// The response-encryption ephemeral curve (verifier-core #165's
    /// pattern): absent = P-256 (the German V-14 default), "P-384" =
    /// the spec-move readiness arm.
    pub response_encryption_curve: Option<String>,
    /// Issue #41: emit the response-level credential_metadata display
    /// members (config `issuance.emit_credential_metadata_on_response`,
    /// default false — the OIDF suite's closed response set stays
    /// clean; the display-bearing deployments opt in).
    pub emit_credential_metadata_on_response: bool,
    /// The ARF disclosure policies (gap 3): per-credential, config-
    /// gated, absent by default (the conformance closed set).
    pub disclosure_policies:
        std::collections::BTreeMap<String, siros_issuer_core::oid4vci::DisclosurePolicy>,
    /// ZK rulebooks (design §8.3 item 5): name → bundle. General data —
    /// issuance resolves the one bundle governing the session's
    /// credential (startup validation guarantees uniqueness).
    pub rulebooks: std::collections::HashMap<String, crate::config::RulebookCfg>,
    /// §6.5 v2: the pre-auth strong binding config. Present ⇒ pre-auth
    /// sessions demand a presentation (the configured credential) before
    /// token issuance; the session starts `awaiting_authorization`.
    pub pre_auth_binding: Option<crate::config::PreAuthBindingCfg>,
    /// Seed providers (§8.3 item 2): name → secret (base64url), loaded
    /// from `[zk.seeds.<name>]` files at startup. Rulebook openings
    /// reference a provider by name (`opening = {seed = …}`); an
    /// unknown name is a fail-closed issuance refusal, never a default.
    pub zk_seeds: crate::zk_seeds::SeedProviders,
    /// The circuit catalog (§8.3 item 1): zk issuance parameters by
    /// system+doctype. `None` = no source configured (a pinned rulebook
    /// stands in; unpinned zk_systems refuse).
    pub circuit_manifest: Option<std::sync::Arc<siros_issuer_core::zk::circuit::CircuitManifest>>,
    /// Wallet-surface rate limiting (§11): vc defaults unless configured.
    pub rate_limit: crate::rate_limit::RateLimitCfg,
    /// The per-endpoint rate counters (§11): in-process by default, a
    /// shared backend (Mongo, `--features mongo`) for multi-replica
    /// deployments — same contract, fail-closed either way.
    pub rate_counters: crate::rate_limit::WalletRateCounters,
    /// Wallet attestation (WIA/KA, §12.1): the evaluator (PDP trust +
    /// tier policy), `None` = attestation auth disabled (private_key_jwt
    /// only — the conformance profile).
    pub wallet_attestation:
        Option<std::sync::Arc<crate::wallet_attestation::WalletAttestationEvaluator>>,
}

impl AppState {
    /// The one rulebook governing a credential configuration (design
    /// §8.3 item 5), if any: a plain (non-ZK) credential has none.
    pub fn rulebook_for(
        &self,
        credential_configuration_id: &str,
    ) -> Option<(&str, &crate::config::RulebookCfg)> {
        self.rulebooks
            .iter()
            .find(|(_, rulebook)| {
                rulebook
                    .credentials
                    .iter()
                    .any(|credential| credential == credential_configuration_id)
            })
            .map(|(name, rulebook)| (name.as_str(), rulebook))
    }
}

impl AppState {
    /// §5.1.2: resolve a scope to a credential configuration id from the
    /// deployment's scope map.
    pub fn configuration_for_scope(&self, scope: &str) -> Option<String> {
        self.scopes.get(scope).cloned()
    }

    /// The registered client's first configured scope, for PAR requests
    /// that carry neither authorization_details nor a scope parameter.
    pub fn scopes_for_client(&self, client_id: &str) -> Option<String> {
        self.clients
            .clients
            .get(client_id)
            .and_then(|client| client.scope.clone())
    }

    pub fn catalog_snapshot(&self) -> Arc<Catalog> {
        // D9 (deployability): recover from lock poisoning instead of
        // cascading — a panic under the write lock poisons it and every
        // subsequent request `expect`ed (panicked) until restart. The
        // guarded payload is an Arc swap: whichever side of the swap a
        // panicking writer left, the catalog is a valid snapshot.
        self.catalog
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// One consistent signing generation (issue #61): the credential
    /// signer, its chain, the metadata signer, and the request-encryption
    /// key, all from the same swap. In-flight issuance completes under
    /// the set it started with — hold the snapshot for the operation's
    /// span, never re-read mid-flow.
    pub fn signing_snapshot(&self) -> Arc<crate::credentials::SigningSet> {
        self.signing.snapshot()
    }

    /// Apply a state-machine event and broadcast it. Every transition in
    /// every handler goes through here — the store checks legality, this
    /// publishes the result.
    pub async fn step(
        &self,
        id: &SessionId,
        event: SessionEvent,
    ) -> Result<crate::store::SessionRecord> {
        let now = crate::status::now_unix();
        let record = self.sessions.transition(id, event, now).await?;
        let _ = self.events_tx.send(SessionEventMessage {
            session_id: id.as_str().to_owned(),
            state: record.state.label(),
            unix: now,
        });
        Ok(record)
    }
}

pub fn router(state: AppState) -> axum::Router {
    let limits = crate::rate_limit::RateLimits {
        inner: std::sync::Arc::new(state.rate_counters.clone()),
    };
    // D7: the saturation gauge; D6: the explicit body limit.
    let gauge = state.concurrency.clone();
    let body_limit = axum::extract::DefaultBodyLimit::max(state.max_body_bytes);
    axum::Router::new()
        // Both spellings, for wallet compatibility (vc registers the
        // trailing-slash variant for the wwWallet; design §7.1).
        .route(
            "/.well-known/openid-credential-issuer",
            axum::routing::get(wallet::credential_issuer_metadata),
        )
        .route(
            "/.well-known/openid-credential-issuer/",
            axum::routing::get(wallet::credential_issuer_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            axum::routing::get(wallet::oauth_authorization_server),
        )
        .route("/jwks", axum::routing::get(wallet::jwks))
        .route(
            "/.well-known/jwt-vc-issuer",
            axum::routing::get(wallet::sd_jwt_vc_issuer_metadata),
        )
        .route("/healthz", axum::routing::get(wallet::health))
        // D15 (deployability): the readiness probe — the dependencies,
        // not just the catalog.
        .route("/readyz", axum::routing::get(wallet::readyz))
        // Wallet-facing issuance endpoints (P1: pre-authorized grant).
        .route(
            "/credential-offer/{uuid}",
            axum::routing::get(wallet::credential_offer),
        )
        .route("/nonce", axum::routing::post(wallet::nonce))
        // P2: the wallet-initiated authorization-code grant (design §7.2).
        .route("/op/par", axum::routing::post(wallet::par))
        // P3: Mode B — authorization via OpenID4VP presentation (§7.3).
        .route(
            "/authorization-challenge",
            axum::routing::post(presentation_auth::authorization_challenge),
        )
        .route(
            "/authorization-challenge/response/{challenge_handle}",
            axum::routing::post(presentation_auth::authorization_challenge_response),
        )
        .route("/authorize", axum::routing::get(wallet::authorize))
        .route("/token", axum::routing::post(wallet::token))
        .route("/credential", axum::routing::post(wallet::credential))
        // Deferred issuance (design §7.6, Final §9): the wallet polls with
        // the `transaction_id` from the pending credential response.
        // Routed only when advertised — but routing unconditionally keeps
        // the 404 honest when the toggle is off (metadata advertises the
        // endpoint only when configured).
        .route(
            "/deferred-credential",
            axum::routing::post(wallet::deferred_credential),
        )
        .route(
            "/batch-credential",
            axum::routing::post(wallet::batch_credential),
        )
        .route("/notification", axum::routing::post(wallet::notification))
        // Backend session API (design §6.1).
        .route(
            "/api/v1/issuance/sessions",
            axum::routing::post(backend::create_session),
        )
        .route(
            "/api/v1/issuance/sessions/{issuer_state}/authorize",
            axum::routing::post(backend::complete_authorization),
        )
        .route(
            "/api/v1/issuance/sessions/{id}",
            axum::routing::get(backend::get_session).delete(backend::delete_session),
        )
        .route(
            "/api/v1/issuance/sessions/{id}/events",
            axum::routing::get(backend::session_events),
        )
        .route(
            "/api/v1/issuance/sessions/{id}/revoke",
            axum::routing::post(backend::revoke_session),
        )
        .route(
            "/api/v1/issuance/sessions/{id}/preview",
            axum::routing::get(backend::preview_session),
        )
        // The unique-commitment operator surface (issue #69 / vc
        // #854): find when a key value's commitment was recorded, and
        // remove it with an evidence reference (the backend API's
        // integrator auth + the credential's PDP permit gate both).
        .route(
            "/api/v1/auxiliary_data/lookup",
            axum::routing::post(backend::auxiliary_data_lookup),
        )
        .route(
            "/api/v1/auxiliary_data/reset",
            axum::routing::post(backend::auxiliary_data_reset),
        )
        // SD-JWT VC §6.3.1 (EC TS12 §4.1.1): the type metadata served AT
        // the attestation's `vct` URL — the fallback path matches the
        // catalog's credential vct paths (arbitrary per the deployment's
        // published documents; no fixed route can name them), serving
        // the registry document verbatim. Everything unmatched 404s.
        .fallback(axum::routing::any(wallet::type_metadata))
        .layer(axum::middleware::from_fn_with_state(
            limits.clone(),
            crate::rate_limit::rate_limit_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            gauge,
            crate::concurrency::concurrency_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.metrics.clone(),
            crate::metrics::metrics_middleware,
        ))
        .layer(body_limit)
        .with_state(state)
}

/// Random handles: pre-auth codes, access tokens, nonces, offer uuids,
/// notification ids. All opaque, unguessable, and never derived from
/// subject data.
pub fn random_handle(prefix: &str, bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS randomness");
    format!("{prefix}{}", siros_issuer_core::sdjwt_issue::b64u(&buf))
}

pub fn session_id_from_str(value: &str) -> Result<SessionId> {
    SessionId::from_hex(value).map_err(|_| Error::invalid_input("malformed session id"))
}

/// Order the label rows for a consistent SSE/history JSON shape.
pub fn history_json(record: &crate::store::SessionRecord) -> serde_json::Value {
    serde_json::json!({
        "session_id": record.id.as_str(),
        "state": record.state.label(),
        "created_at_unix": record.created_at_unix,
        "expires_at_unix": record.expires_at_unix,
        "events": record.history.iter().map(|(unix, state)| {
            serde_json::json!({"unix": unix, "state": state})
        }).collect::<Vec<_>>(),
    })
}
