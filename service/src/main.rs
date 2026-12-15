//! siros-issuer-service: the deployable HTTP service around
//! siros-issuer-core. P0/P1 scope (design §13.1): config, catalog load +
//! refresh, wallet-facing well-knowns, the pre-authorized grant end to
//! end (offer → token → credential → notification), and the backend
//! session API behind client-assertion auth + PDP + status allocation.

use siros_issuer_service::{api, config, credentials, fetch, pdp, status, store, vault, zk_load};

use api::{AppState, RefreshStatus};
use config::Config;
use siros_verifier_core::ts11::Catalog;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use url::Url;

fn main() {
    let mut args = std::env::args();
    let _program = args.next();
    // Issue #83: `siros-issuer-service healthcheck` is the container
    // probe — the scratch image carries no curl, so the binary probes
    // its own /healthz over plain localhost HTTP (std-only: no TLS, no
    // new deps, fully static-friendly). An optional second word is the
    // address (deployments that bind elsewhere). Everything else is
    // the config path, exactly as before.
    let mut words = args;
    match words.next().as_deref() {
        Some("healthcheck") => {
            let addr = words
                .next()
                .unwrap_or_else(|| siros_issuer_service::healthcheck::DEFAULT_ADDR.to_owned());
            std::process::exit(siros_issuer_service::healthcheck::probe(&addr));
        }
        Some(config_path) => run_service(config_path),
        None => run_service("config.toml"),
    }
}

fn run_service(config_path: &str) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("building the tokio runtime");
    if let Err(error) = runtime.block_on(run(config_path)) {
        eprintln!("siros-issuer-service: {error}");
        std::process::exit(1);
    }
}

async fn run(config_path: &str) -> siros_issuer_core::Result<()> {
    use std::sync::{Arc, RwLock};

    let config = Config::load(std::path::Path::new(config_path))?;

    // Gap 5: the telemetry spine initializes when the config is in hand
    // (before anything serves); the guard lives for the run's lifetime
    // (dropping it flushes the exporter). A failed OTLP init downgrades
    // to logs-only; an endpoint without the `otlp` feature refuses.
    let _telemetry = siros_issuer_service::telemetry::init(&config.telemetry)?;
    let source = fetch::CatalogSource::from_config(&config.catalog)?;

    // Fail-closed startup: no catalog, no service (design §8.1).
    let catalog = fetch::load_catalog(&source).await?;
    tracing::info!(
        "catalog loaded: {} credential types",
        catalog.credentials.len()
    );

    let issuer_base = Url::parse(&config.issuer.url)
        .map_err(|e| siros_issuer_core::Error::configuration(format!("issuer.url: {e}")))?;
    let authorization_servers = config
        .issuer
        .authorization_servers
        .iter()
        .map(|server| {
            Url::parse(server).map_err(|e| {
                siros_issuer_core::Error::configuration(format!(
                    "authorization server {server}: {e}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let (events_tx, _) = tokio::sync::broadcast::channel(64);

    // Provider selection is configuration (design §11.1), one rule for
    // every signing surface; the issuance code cannot tell providers
    // apart. The hot-reloadable set (issue #61): the boot builds it,
    // SIGHUP re-validates and swaps it whole — the credential signer and
    // its chain, the signed-metadata signer, and the request-encryption
    // key, one consistent generation per snapshot.
    let (hot_signing, _initial_set) = credentials::HotSigning::boot(&config.signing)?;
    let endpoint_paths = siros_issuer_core::oid4vci::EndpointPaths {
        // The published request-encryption jwk lives in the signing set
        // (the metadata handler injects the set's CURRENT value — its
        // only reader); the static copy stays empty so no path can read
        // a stale key.
        request_encryption_jwk: None,
        issuer_display_name: config.issuer.display_name.clone(),
        // Deferred issuance (§7.6, Final §9): advertised when configured;
        // the credential endpoint then answers pending and
        // `/deferred-credential` completes the issuance.
        deferred_credential: config.issuance.deferred.then_some("deferred-credential"),
        // Batch issuance (Final §12.2.2): advertised when configured; the
        // configured size is the advertised batch_size (validated ≥ 2 at
        // startup below).
        batch_credential: config
            .issuance
            .batch_size
            .map(|size| ("batch-credential", size)),
        ..Default::default()
    };
    // The advertised batch size must be an integer ≥ 2 (the suite refuses
    // smaller — a batch of one is not a batch).
    if let Some(size) = config.issuance.batch_size {
        if size < 2 {
            eprintln!("siros-issuer-service: issuance.batch_size must be 2 or greater");
            std::process::exit(1);
        }
    }

    // Provider selection is configuration (§11.1): the same signing
    // surface for an HSM-resident key as for a JWK file.
    let pdp: Arc<dyn pdp::TrustPdp> = match &config.pdp {
        Some(pdp_cfg) => Arc::new(pdp::AuthZenPdp::new(
            Url::parse(&pdp_cfg.url)
                .map_err(|e| siros_issuer_core::Error::configuration(format!("pdp.url: {e}")))?,
        )),
        None => {
            tracing::warn!("no pdp configured: every issuance decision is pdp_unavailable");
            Arc::new(pdp::FailClosedPdp)
        }
    };
    let allocator: Arc<dyn status::StatusAllocator> = match &config.status_service {
        Some(status_cfg) => {
            status_cfg.validate().unwrap_or_else(|e| {
                eprintln!("siros-issuer-service: {e}");
                std::process::exit(1);
            });
            // The assertion signer (the operator's directive): the
            // credential signer by default — the correct way (the hot
            // generation signs new assertions immediately); a dedicated
            // key when the config names one.
            let assertion_signer: Arc<dyn siros_issuer_core::signer::Signer> = match &status_cfg
                .assertion_jwk_path
            {
                Some(path) => {
                    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
                        eprintln!(
                            "siros-issuer-service: reading the status assertion key {path:?}: {e}"
                        );
                        std::process::exit(1);
                    });
                    let jwk: jose_rs::jwk::Jwk = serde_json::from_str(&text).unwrap_or_else(|e| {
                        eprintln!(
                            "siros-issuer-service: parsing the status assertion key {path:?}: {e}"
                        );
                        std::process::exit(1);
                    });
                    Arc::new(
                        siros_issuer_core::signer::JwkSigner::new(jwk).unwrap_or_else(|e| {
                            eprintln!(
                                "siros-issuer-service: the status assertion key {path:?}: {e}"
                            );
                            std::process::exit(1);
                        }),
                    )
                }
                None => Arc::new(credentials::CredentialSignerProxy(hot_signing.clone())),
            };
            Arc::new(status::SirosStatusClient::from_config(
                status_cfg,
                assertion_signer,
                config.issuer.url.clone(),
            )?)
        }
        None => {
            tracing::warn!(
                "no status_service configured: issuance fails closed (no revocation handle)"
            );
            Arc::new(status::NoAllocator)
        }
    };
    // Storage backend selection (design §6.4): `[storage.mongodb]` ⇒
    // the Mongo `SessionStore` (atomic single-use claims across
    // replicas, TTL-indexed retention) — in the `mongo` feature build;
    // absent (or a build without the feature) ⇒ the in-memory store
    // (tests, single-process dev). One `SessionStore` trait object
    // either way.
    #[cfg(feature = "mongo")]
    let sessions_dyn: Arc<dyn store::SessionStore> = match &config.storage.mongodb {
        Some(mongo) => {
            let store = siros_issuer_service::mongo_store::MongoStore::connect(
                &mongo.uri,
                &mongo.database,
                &mongo.collection,
                config.session.retention_after_final_seconds as i64,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("siros-issuer-service: MongoDB connect: {e}");
                std::process::exit(1);
            });
            Arc::new(store)
        }
        None => Arc::new(store::MemoryStore::new()),
    };
    #[cfg(not(feature = "mongo"))]
    let sessions_dyn: Arc<dyn store::SessionStore> = {
        if config.storage.mongodb.is_some() {
            eprintln!(
                "siros-issuer-service: [storage.mongodb] configured but this build lacks the `mongo` feature — refusing to silently fall back to the in-memory store"
            );
            std::process::exit(1);
        }
        Arc::new(store::MemoryStore::new())
    };

    // The unique-commitment record (issue #69 / vc #854): the
    // multi-replica store behind a `unique` entry's one-commitment-per-
    // key-value promise — the same backend selection as the session
    // store (a uniqueness that held only per-process would let two
    // replicas record the same value).
    #[cfg(feature = "mongo")]
    let commitments_dyn: Arc<dyn siros_issuer_service::commitments::CommitmentStore> =
        match &config.storage.mongodb {
            Some(mongo) => {
                let client = mongodb::Client::with_uri_str(&mongo.uri)
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("siros-issuer-service: MongoDB connect (commitments): {e}");
                        std::process::exit(1);
                    });
                let store = siros_issuer_service::commitments::MongoCommitments::connect(
                    &client,
                    &mongo.database,
                )
                .await
                .unwrap_or_else(|e| {
                    eprintln!("siros-issuer-service: MongoDB connect (commitments): {e}");
                    std::process::exit(1);
                });
                Arc::new(store)
            }
            None => Arc::new(siros_issuer_service::commitments::MemoryCommitments::new()),
        };
    #[cfg(not(feature = "mongo"))]
    let commitments_dyn: Arc<dyn siros_issuer_service::commitments::CommitmentStore> =
        Arc::new(siros_issuer_service::commitments::MemoryCommitments::new());

    // Rate counters (§11): the in-process counter serves the
    // single-process default; a Mongo-backed deployment shares the
    // budget across replicas (`[storage.mongodb]` ⇒ shared counters,
    // same fail-closed contract — an unavailable counter is 503).
    let rate_counters = {
        #[cfg(feature = "mongo")]
        {
            if let Some(mongo) = &config.storage.mongodb {
                let client = mongodb::Client::with_uri_str(&mongo.uri)
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("siros-issuer-service: MongoDB connect (rate counters): {e}");
                        std::process::exit(1);
                    });
                async fn build(
                    client: &mongodb::Client,
                    database: &str,
                    limit: u64,
                ) -> std::sync::Arc<dyn siros_issuer_service::rate_limit::RateCounter>
                {
                    std::sync::Arc::new(
                        siros_issuer_service::mongo_rate::MongoRateCounter::connect(
                            client, database, limit,
                        )
                        .await
                        .unwrap_or_else(|e| {
                            eprintln!("siros-issuer-service: rate counter connect: {e}");
                            std::process::exit(1);
                        }),
                    )
                }
                let (offer, credential, token, challenge) = tokio::join!(
                    build(&client, &mongo.database, config.rate_limit.offer_per_minute),
                    build(
                        &client,
                        &mongo.database,
                        config.rate_limit.credential_per_minute
                    ),
                    build(&client, &mongo.database, config.rate_limit.token_per_minute),
                    build(
                        &client,
                        &mongo.database,
                        config.rate_limit.challenge_per_minute
                    ),
                );
                siros_issuer_service::rate_limit::WalletRateCounters {
                    offer,
                    credential,
                    token,
                    challenge,
                }
            } else {
                siros_issuer_service::rate_limit::WalletRateCounters::from_config(
                    &config.rate_limit,
                )
            }
        }
        #[cfg(not(feature = "mongo"))]
        {
            siros_issuer_service::rate_limit::WalletRateCounters::from_config(&config.rate_limit)
        }
    };

    // The attestation tier policy (design §12.1): the same layer serves
    // wallet attestation (WIA/KA) — vc's WalletAttestationPolicyEngine.
    let attestation_policy: std::sync::Arc<
        dyn siros_issuer_service::client_auth::AttestationPolicy,
    > = if config.authorization.attestation.use_pdp {
        Arc::new(siros_issuer_service::client_auth::PdpAttestationPolicy::new(pdp.clone()))
    } else {
        Arc::new(siros_issuer_service::client_auth::WildcardRulesPolicy::new(
            config.authorization.attestation.rules.clone(),
        ))
    };
    // Wallet attestation (§12.1): the evaluator over the same policy
    // layer — `None` when unconfigured (private_key_jwt only).
    let wallet_attestation = config
        .authorization
        .attestation
        .wallet
        .as_ref()
        .map(|wallet_cfg| {
            std::sync::Arc::new(
                siros_issuer_service::wallet_attestation::WalletAttestationEvaluator::new(
                    pdp.clone(),
                    attestation_policy.clone(),
                    siros_issuer_service::wallet_attestation::WiaMode::parse(&wallet_cfg.mode)
                        .unwrap_or_else(|e| {
                            eprintln!("siros-issuer-service: {e}");
                            std::process::exit(1);
                        }),
                    issuer_base.clone(),
                    config.signing.accepted_algs.clone(),
                ),
            )
        });

    // Seed providers (§8.3 item 2): load every [zk.seeds.<name>] file —
    // one unreadable or undersized secret refuses startup (fail-closed:
    // a rulebook referencing it would mint commitments no verifier
    // reproduces).
    let zk_seeds = siros_issuer_service::zk_seeds::SeedProviders::load(&config.zk.seeds)
        .unwrap_or_else(|e| {
            eprintln!("siros-issuer-service: {e}");
            std::process::exit(1);
        });
    // The per-configuration auxiliary-data plans (§8.3 item 3): the
    // `auxiliary_data_supported` metadata member on rulebook-governed
    // configurations, derived from each rulebook's plan — advertised
    // only when `advertise_auxiliary_data` is on (the OIDF 1.0 schema
    // branch has no such member; the conformance profile's metadata
    // stays byte-identical with the toggle off). The boot catalog joins
    // the derivation (vc #850: required ≡ the claim's mandatory, the
    // placement checks fail-closed).
    let auxiliary_data_plans = if config.zk.advertise_auxiliary_data {
        siros_issuer_service::api::auxiliary_data_plans(&config.zk.rulebooks, &catalog)
            .unwrap_or_else(|e| {
                eprintln!("siros-issuer-service: {e}");
                std::process::exit(1);
            })
    } else {
        std::collections::BTreeMap::new()
    };

    let state = AppState {
        catalog: Arc::new(RwLock::new(Arc::new(catalog))),
        issuer_base,
        authorization_servers,
        refresh: Arc::new(RefreshStatus::default()),
        sessions: sessions_dyn,
        dpop: {
            // D10: the shared replay store when the deployment runs
            // Mongo — a captured proof must fail against EVERY replica,
            // not just the one that saw it first.
            #[cfg(feature = "mongo")]
            let dpop = match &config.storage.mongodb {
                Some(mongo) => {
                    let client = mongodb::Client::with_uri_str(&mongo.uri)
                        .await
                        .map_err(|e| {
                            siros_issuer_core::Error::configuration(format!(
                                "storage.mongodb.uri (dpop): {e}"
                            ))
                        })?;
                    Arc::new(siros_issuer_service::dpop::DpopValidator::with_backend(
                        60,
                        std::sync::Arc::new(
                            siros_issuer_service::mongo_dpop::MongoReplayStore::connect(
                                &client,
                                &mongo.database,
                            )
                            .await?,
                        ),
                        config.signing.accepted_algs.clone(),
                    ))
                }
                None => Arc::new(siros_issuer_service::dpop::DpopValidator::new(
                    60,
                    config.signing.accepted_algs.clone(),
                )),
            };
            #[cfg(not(feature = "mongo"))]
            let dpop = Arc::new(siros_issuer_service::dpop::DpopValidator::new(
                60,
                config.signing.accepted_algs.clone(),
            ));
            dpop
        },
        public_nonces: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
        // D11: the configured ring size (previously a hardcoded 8 —
        // nine concurrent minters evicted the first wallet's nonce
        // mid-proof).
        public_nonce_slots: config.session.public_nonce_slots,
        login_url: config
            .authorization
            .login_url
            .as_deref()
            .map(|url| {
                Url::parse(url).map_err(|e| {
                    siros_issuer_core::Error::configuration(format!("authorization.login_url: {e}"))
                })
            })
            .transpose()?,
        clients: Arc::new(config.authorization.clients.clone()),
        pre_authorized_client_auth: config.authorization.pre_authorized_client_auth,
        refresh_token: config.authorization.refresh_token.clone(),
        response_encryption_required: config.issuer.response_encryption_required,
        response_encryption_curve: config.signing.response_encryption_curve.clone(),
        emit_credential_metadata_on_response: config.issuance.emit_credential_metadata_on_response,
        disclosure_policies: config.issuer.disclosure_policies.clone(),
        scopes: config.authorization.scopes.clone(),
        endpoint_paths,
        deferred_interval_seconds: config.issuance.deferred_interval_seconds,
        signing: hot_signing.clone(),
        attestation: attestation_policy.clone(),
        wallet_attestation,
        vault: Arc::new(match &config.session.vault_key_path {
            Some(path) => vault::Vault::from_file(path)?,
            None => vault::Vault::new()?,
        }),
        pdp,
        allocator,
        events_tx,
        credential_validity_seconds: config.issuance.credential_validity_seconds,
        session_default_ttl_seconds: config.session.default_ttl_seconds as i64,
        session_max_ttl_seconds: config.session.max_ttl_seconds as i64,
        concurrency: std::sync::Arc::new(siros_issuer_service::concurrency::ConcurrencyGauge::new(
            config.service.max_concurrency,
        )),
        max_body_bytes: config.service.max_body_bytes,
        // Issue #78: the accepted-algs allowlist — what the proof, DPoP,
        // assertion and attestation paths verify, and what the metadata
        // advertises verbatim.
        accepted_algs: config.signing.accepted_algs.clone(),
        tx_code_max_attempts: config.session.tx_code_max_attempts,
        // D8: the tasks' heartbeats (both set to now at startup; the
        // loops take over). D13: the request metrics instruments.
        task_beats: {
            let now = status::now_unix();
            std::sync::Arc::new(api::TaskBeats {
                refresh: std::sync::atomic::AtomicI64::new(now),
                sweep: std::sync::atomic::AtomicI64::new(now),
                refresh_interval_seconds: if config.catalog.refresh_seconds > 0 {
                    config.catalog.refresh_seconds as i64
                } else {
                    0
                },
                sweep_interval_seconds: if config.session.sweep_interval_seconds > 0 {
                    config.session.sweep_interval_seconds as i64
                } else {
                    0
                },
            })
        },
        metrics: std::sync::Arc::new(siros_issuer_service::metrics::RequestMetrics::new()),
        commitments: commitments_dyn,
        access_token_ttl_seconds: config.issuance.access_token_ttl_seconds,
        c_nonce_ttl_seconds: config.issuance.c_nonce_ttl_seconds,
        rulebooks: config.zk.rulebooks.clone(),
        pre_auth_binding: config.authorization.pre_auth_binding.clone(),
        zk_seeds,
        auxiliary_data_plans,
        circuit_manifest: config
            .zk
            .circuits
            .static_dir
            .as_deref()
            .map(zk_load::load_circuit_manifest)
            .transpose()?
            .map(std::sync::Arc::new),
        rate_limit: config.rate_limit.clone(),
        rate_counters,
    };
    mark_refresh_ok(&state.refresh);

    if config.catalog.refresh_seconds > 0 {
        // D8: supervised — a panicked refresh loop used to freeze the
        // catalog silently (healthz "ok", last_error None, forever).
        // The supervisor joins, logs, and restarts; the beat carries
        // the tick so health can see death.
        let beats = state.task_beats.clone();
        let catalog = state.catalog.clone();
        let refresh = state.refresh.clone();
        let interval = Duration::from_secs(config.catalog.refresh_seconds);
        tokio::spawn(supervise("catalog-refresh", move || {
            refresh_loop(
                source.clone(),
                catalog.clone(),
                refresh.clone(),
                beats.clone(),
                interval,
            )
        }));
    }

    // The retention sweeper (design §6.3): every pass expires
    // TTL-lapsed sessions (SSE broadcast — one state machine, two
    // audiences, §7.7), purges sealed subject data off final records
    // (the notification handler does it immediately; this is the
    // backstop for unnotified finals), and hard-deletes records final
    // past `retention_after_final_seconds`. 0 disables the loop.
    if config.session.sweep_interval_seconds > 0 {
        // D8: supervised, with the beat, like the refresh loop.
        let sessions = state.sessions.clone();
        let events_tx = state.events_tx.clone();
        let beats = state.task_beats.clone();
        let retention = config.session.retention_after_final_seconds as i64;
        let interval = Duration::from_secs(config.session.sweep_interval_seconds);
        tokio::spawn(supervise("retention-sweeper", move || {
            let sessions = sessions.clone();
            let events_tx = events_tx.clone();
            let beats = beats.clone();
            async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    beats.sweep.store(status::now_unix(), Ordering::Relaxed);
                    let now = status::now_unix();
                    match sessions.sweep(now, retention).await {
                        Ok(report) => {
                            for id in &report.expired_ids {
                                let _ = events_tx.send(api::SessionEventMessage {
                                    session_id: id.clone(),
                                    state: "expired",
                                    unix: now,
                                });
                            }
                            if report.purged > 0
                                || report.deleted > 0
                                || !report.expired_ids.is_empty()
                            {
                                tracing::debug!(
                                    expired = report.expired_ids.len(),
                                    purged = report.purged,
                                    deleted = report.deleted,
                                    "retention sweep"
                                );
                            }
                        }
                        Err(e) => {
                            tracing::error!("retention sweep failed: {e}");
                        }
                    }
                }
            }
        }));
    }

    let bind = config.service.bind.clone();
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| siros_issuer_core::Error::configuration(format!("binding {bind}: {e}")))?;
    tracing::info!("listening on {bind}");

    // SIGHUP: the signing-set hot-reload (issue #61). The registrar
    // reissues the issuer's key files and revokes the old ones; the
    // running service picks the new set up on SIGHUP — re-validated
    // completely, swapped whole, the previous set staying live on any
    // refusal (never a half-loaded set). In-flight issuance completes
    // under the generation it started with: handlers snapshot the set
    // per request.
    {
        let hot = hot_signing.clone();
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|e| {
                siros_issuer_core::Error::configuration(format!(
                    "installing the SIGHUP handler: {e}"
                ))
            })?;
        tokio::spawn(async move {
            while sighup.recv().await.is_some() {
                match hot.reload() {
                    Ok(()) => {
                        tracing::info!(
                            "signing set reloaded (the credential/metadata signers, the request-encryption key)"
                        )
                    }
                    Err(e) => {
                        tracing::warn!("signing reload refused — keeping the previous set: {e}")
                    }
                }
            }
        });
    }

    // D4 (deployability): the peer address rides the ConnectInfo
    // extension — the rate limiter keys per-client on it. Without this
    // every request keyed "unknown" and each budget was one global
    // pool across all wallets.
    axum::serve(
        listener,
        api::router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        tokio::signal::ctrl_c().await.ok();
    })
    .await
    .map_err(|e| siros_issuer_core::Error::transport(format!("server: {e}")))?;
    Ok(())
}

/// Keep the last good catalog on refresh failure (design §8.1): a broken
/// registry never empties the working metadata, and health reports it.
/// D8 (deployability): the background-task supervisor. A task that
/// panics used to die silently — a dead refresh loop froze the catalog
/// with `/healthz` "ok" (last_error stays None when the loop is DEAD,
/// not when the registry errs). The supervisor joins, logs, restarts;
/// the per-task heartbeat carries the tick to health.
async fn supervise<F, Fut>(name: &'static str, mut body: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    loop {
        let handle = tokio::spawn(body());
        if handle.await.is_err() {
            tracing::error!(task = name, "background task panicked; restarting");
            // A brief backoff so a deterministically-panicking task
            // does not become a fork bomb.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

async fn refresh_loop(
    source: fetch::CatalogSource,
    catalog: Arc<RwLock<Arc<Catalog>>>,
    refresh: Arc<RefreshStatus>,
    beats: Arc<api::TaskBeats>,
    interval: Duration,
) {
    loop {
        tokio::time::sleep(interval).await;
        beats.refresh.store(status::now_unix(), Ordering::Relaxed);
        match fetch::load_catalog(&source).await {
            Ok(next) => {
                // D9: recover from poisoning — the swap payload is a
                // valid snapshot whichever side a panicking writer left.
                *catalog
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(next);
                mark_refresh_ok(&refresh);
            }
            Err(error) => {
                tracing::warn!("catalog refresh failed, keeping last good: {error}");
                *refresh
                    .last_error
                    .write()
                    .expect("refresh status lock poisoned") = Some(error.to_string());
            }
        }
    }
}

fn mark_refresh_ok(refresh: &RefreshStatus) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    refresh.last_ok_unix.store(now, Ordering::Relaxed);
    *refresh
        .last_error
        .write()
        .expect("refresh status lock poisoned") = None;
}
