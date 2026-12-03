# Deployability and robustness analysis (issue #53)

Scope: siros-issuer-core + the deployable HTTP service, read from the deployment
point of view — what happens when this thing runs for real, behind a proxy, in a
container, next to another replica, against a hung dependency, under load. Every
finding cites its evidence; every finding carries a fix and, where the fix is not
scheduled yet, the interim operator caveat. The load-test kit that accompanies this
document lives in `loadtest/` (its README maps each scenario back to the findings).

Method: a full read of the service's state inventory, server construction, outbound
clients, panic surfaces, background tasks, telemetry, and config surface. Facts were
gathered against `main` at the v0.4.0 line.

## Deployment topologies

**Single replica (the shipped default).** The Docker image builds without the `mongo`
feature (`Dockerfile:13`), so `[storage.mongodb]` is refused at startup
(main.rs:173–176: "refusing to silently fall back to the in-memory store"). Sessions,
offers, codes, DPoP replay, nonces, rate budgets, and the sealed-subject vault all
live in the process. A restart loses every pending session. This is the only
topology the shipped artifact supports.

**Two+ replicas with Mongo.** Requires a locally built image with `--features mongo`
(D1). With it: sessions (atomic CAS claims, mongo_store.rs:288–311) and rate budgets
(mongo_rate.rs) become shared — a pre-authorized code minted on replica A redeems on
B. But four stateful surfaces remain per-process, so multi-replica still fails in
practice: the vault key (D2 — a session created on A cannot be unsealed on B),
DPoP replay (D10 — a captured proof replays against another replica, the code's own
comment at dpop.rs:21–22 says so), the public-nonce ring (D11), and the SSE event
broadcast (main.rs:65).

**The honest one-line summary:** today this is a single-replica service with a
well-factored path to more, and the path's remaining work is D1, D2, D10, D11.

## Findings

### P0 — deploy blockers and correctness-under-deploy

**D1 — the shipped image cannot use the replica-safe store.**
`Dockerfile:13` builds `-p siros-issuer-service` with no features; a build without
`mongo` **exits at startup** when `[storage.mongodb]` is configured. Evidence:
main.rs:152–179, Dockerfile:13.
*Impact:* the production artifact is single-replica and loses pending sessions on
every restart/rolling deploy.
*Fix:* build the published image with `--features mongo` (the feature is additive;
the no-mongo behavior stays available for dev), or publish a second `-mongo` tag.
*Caveat until then:* run locally built images for any Mongo deployment; expect
session loss on restarts with the shipped image.

**D2 — the vault key is per-process random.**
`vault.rs:19–27`: the AES-256-GCM key is `getrandom::fill` at process start; the
module's own header calls this "an acceptable dev/one-process posture for P1".
*Impact:* even with Mongo sessions shared, a session sealed on replica A fails on B
("vault decryption failed" → 500 via `err()`, wallet.rs:32–50), and every restart
invalidates all sealed pending sessions.
*Fix:* a config-gated persisted key (file path with 0600, or a KMS-backed provider
behind the same trait) — the production store the vault header itself anticipates.
*Caveat:* single replica only; pin the load balancer to sticky routing at your peril —
the correct interim is one replica per credential-issuer URL.

**D3 — SIGTERM is not handled; there is no drain.**
`main.rs:418–420`: graceful shutdown listens on `ctrl_c()` (SIGINT) only. Containers
and orchestrators send **SIGTERM** — default disposition, immediate death, no drain;
the Dockerfile runs the binary as PID 1 with no init (Dockerfile:23).
*Impact:* every rolling restart kills in-flight issuances mid-request; the session
state machine sees a session stuck in `redeeming` forever.
*Fix:* listen for SIGTERM alongside SIGINT (`tokio::select!` on both signals), add a
bounded drain timeout (the unbounded SSE streams otherwise block shutdown forever —
backend.rs:530), and either handle signals properly as PID 1 or add an init wrapper.
*Caveat:* orchestrate with a preStop sleep longer than the worst in-flight request;
accept the stuck-session window.

**D4 — `ConnectInfo` is not wired: every rate budget is one global pool.**
The rate-limit middleware keys on the peer socket address
(rate_limit.rs:200–204, 237–241) and its comment believes main wires it — it does
not: `main.rs:417` serves `axum::serve(listener, api::router(state))` plainly, never
`into_make_service_with_connect_info`. Every request keys as `"unknown"`.
*Impact:* the four budgets (`offer_per_minute` 20, `credential_per_minute` 30,
`token_per_minute` 20, `challenge_per_minute` 20) are **one shared budget per
endpoint across all clients**. One abusive wallet — or one load test (see
`loadtest/README.md`) — starves every wallet with 429 `rate_limit_exceeded`. The
defaults also mean a production issuer tops out at 30 credentials/minute **globally**.
*Fix:* wire `into_make_service_with_connect_info::<SocketAddr>()`; keep the
deliberate no-XFF-trust posture (rate_limit.rs:196–199) and document that the proxy
must not append client IPs the issuer would then trust. Make the budgets and the
window length config-visible (they are not: rate_limit.rs:31 fixes 60s).
*Caveat:* know that today's limits are per-endpoint-global; size them for the whole
fleet, and remember `POST /nonce` is not limited at all (§rate surfaces below).

**D5 — no outbound timeouts anywhere except one; a dependency outage hangs requests
and is reported as a client error.**
The catalog fetcher (fetch.rs:44–47), the PDP client (pdp.rs:99), and the
status-service client (status.rs:74) build `reqwest` clients with **no connect, read,
or total timeout**; only the WIA JWKS resolver sets one (30s,
wallet_attestation.rs:391–395). There is no per-request timeout layer either.
*Impact:* a hung PDP or status service hangs `/credential` indefinitely. Worse, the
status-service failure surfaces as `invalid_credential_request` — a **400** — on the
credential path (TRANSPORT falls to the `_ =>` arm, wallet.rs:58–81), the exact
error-class dishonesty #38 fixed for the token endpoint (a server fault must name
its class: `temporarily_unavailable`, 503).
*Fix:* every outbound client gets explicit connect/read/total timeouts (catalog,
PDP, status, Mongo pool — the driver defaults apply today, mongo_store.rs:112–116);
add a per-handler or global request timeout; map TRANSPORT on the credential path to
503 `temporarily_unavailable` like the token endpoint does.
*Caveat:* monitor the dependencies yourself; a status-service outage will look like
a client-error storm in wallet logs.

### P1 — robustness

**D6 — no HTTP server timeouts, no body-limit knobs.** No read/write/keep-alive
timeout anywhere (axum built with default features off, `service/Cargo.toml:37`);
axum's default 2 MiB body limit applies globally with no per-route overrides and no
knob (the subject-data endpoint therefore caps at 2 MiB whether the operator wants
that or not). A slow client holds a connection (and a worker) open indefinitely.
*Fix:* configurable timeouts + a documented body-limit policy.

**D7 — no concurrency limits or back-pressure.** No semaphore, no queue depth, no
tower-http. Under overload the service just queues.
*Fix:* a global in-flight gauge with 503 `temporarily_unavailable` at a configured
saturation point — the right overload answer already exists as an error class.

**D8 — the background tasks are unsupervised and health-invisible.** Exactly two
`tokio::spawn`s exist (main.rs:359, 374). If the refresh loop dies (its lock-poisoning
`expect`s, main.rs:438/446/461), the catalog **silently freezes** and `/healthz`
keeps answering `"status": "ok"` — it reports `last_error`, which stays `None`
(wallet.rs:272–291); there is no refresh-age staleness check. If the sweeper dies with
the memory store, sessions never expire and memory grows unboundedly (Mongo's TTL
index still hard-deletes, but the expire-transition and sealed-data purge stop).
*Fix:* keep the JoinHandles, restart on death, and make `/healthz` degrade on
refresh-staleness (age > 2× interval) and on a dead sweeper heartbeat. This is the
analysis' cheapest high-value fix.

**D9 — the poisoned-lock cascade.** Every handler runs
`catalog.read().expect("catalog lock poisoned")` (api/mod.rs:273); a single panic
under the write lock (e.g. in the refresh task, which holds it) poisons the lock and
**every subsequent request on that replica panics** until restart.
*Fix:* recover from poisoning (re-create the lock's payload from the last snapshot)
or add a panic-catch layer; at minimum, don't `expect` on the read path.

**D10 — DPoP replay is per-process.** The trait and the extension point exist
(dpop.rs:26–31, `with_backend` 88–93) but only `MemoryReplayStore` does; the
production wiring hardcodes it (main.rs:307) and Mongo does not implement the trait.
A captured DPoP proof replays successfully against another replica within the 60s
window (the code's own comment, dpop.rs:21–22).
*Fix:* a shared `DpopReplayStore` (Mongo marked docs with a TTL at `2 * window`).

**D11 — the public-nonce ring is global and per-process.** Eight slots shared by
every client (main.rs:308–309, api/mod.rs:139–142): nine concurrent minters and the
first wallet's nonce is evicted mid-proof. Cross-replica, a nonce minted on A fails
proofs submitted to B.
*Fix:* per-client rings (keyed by the attested wallet key) or a shared backend.

**D12 — `tx_code` attempts are unbounded.** The claim is atomic single-use **only on
success** (the tx_code check precedes the claim — mongo_store.rs:419–420, by design,
so a wrong tx never burns a code), but nothing counts failures: a captured code can
be ground against `tx_code` for its whole TTL, backstopped only by the global
20/min token budget (D4).
*Fix:* a per-code failure counter with a lockout.

**D13 — there are no metrics.** Traces ship via OTLP (telemetry.rs:77–108) but no
`MeterProvider` exists — zero application metrics (request rate/latency, issuance
counters, error classes). The load kit therefore measures from outside; a saturation
or error-class shift is invisible in-app.
*Fix:* an OTel meter on the existing spine: per-endpoint request histograms +
error-code counters (the stable refusal codes make these directly classable).

**D14 — telemetry init is fatal, contradicting its own contract.** The doc says
"telemetry must never kill the service" (telemetry.rs:17–18) but the exporter build
error propagates through `?` (telemetry.rs:81–85 → main.rs:40): a bad OTLP endpoint
at startup kills the process.
*Fix:* make init truly fallible-soft (log, continue without the exporter).

**D15 — `/healthz` probes nothing but the catalog.** It reports refresh status
only (wallet.rs:272–291): no Mongo probe, no PDP probe, no status-service probe, no
task heartbeats (D8). The Docker HEALTHCHECK therefore passes while sessions may be
unwritable.
*Fix:* dependency probes behind a `/readyz` (keep `/healthz` liveness-pure).

### P2 — hygiene and config honesty

**D16 — `config.example.toml` does not parse.** `[session]` is declared twice
(lines 19 and 136); a TOML 1.0 parser rejects it. The canonical example cannot be
copied into a working deployment. *Fix:* merge the sections.

**D17 — dead knobs.** `[session] default_ttl_seconds`/`max_ttl_seconds` are validated
at startup (config.rs:672–678) but read by no handler — the session TTL is hardcoded
`unwrap_or(300)`/`.clamp(1, 3600)` (backend.rs:163–164) and PAR expiry is hardcoded
3600 (wallet.rs:1664, 1681). A config lie of the exact kind the #4 principle forbids.
*Fix:* wire the knobs or remove them.

**D18 — Mongo server-side time bounds are inconsistent.** `.max_time(5s)` applies on
loads and some CAS paths but is absent on `insert`, the auth/pre-auth code claims,
access-token binding, refresh rotation, and the sweep updates (mongo_store.rs:363,
422, 449, 521, 558, 595, 645, 686, 924, 934). *Fix:* apply uniformly.

**D19 — the error-class map has three shapes.** The backend API maps `transport` →
502 (backend.rs:25–39); Mode B maps `PDP_UNAVAILABLE` → 403 (presentation_auth.rs:40–53)
where the backend API says 503; the credential path maps TRANSPORT → 400
(wallet.rs:58–81, see D5). *Fix:* one table, everywhere — `temporarily_unavailable`
for server-fault classes, consistently.

**D20 — SSE `Lagged` is silently ignored.** A slow subscriber silently misses
`expired` events (backend.rs:525). *Fix:* count and log the lag.

**D21 — the WIA JWKS resolver has no cache.** Every `kid` lookup re-fetches
`{iss}/.well-known/jwks.json` (wallet_attestation.rs:391–407, 102) — a per-token
outbound fetch, and a third party's availability inside your token path.
*Fix:* a small TTL cache keyed by issuer.

## What the load-test kit measures (and which findings it demonstrates)

`loadtest/` ships: a self-contained target (config + static catalog + signing key +
a permissive PDP stub + a status-service stub), k6 endpoint scenarios (metadata,
sessions, offers, tokens, deferred polls), and a Node full-loop driver that runs the
entire wallet path (session → offer → token → proof-carrying credential request) the
way a real wallet does. Its README maps the scenarios to the findings:

- the **offer/token scenarios** hit the D4 global budgets within a minute of load —
  the demonstration is a feature;
- the **credential loop** measures the real cost centers (proof verification, the
  status-service round-trip per credential, the ES256 issuance sign);
- the **deferred-poll scenario** shapes a stampede against a pending transaction;
- the **two-replica probe** (compose) demonstrates D2/D10/D11 empirically: the same
  session succeeds on one replica and fails on the other.

## Disposition (the fix line)

The findings landed as a three-PR cascade (all stacked on main after the
v0.4.0 line): the honesty batch (D4, D16, D17, D19, and **D22** — a further
window-keying defect the D4 test itself exposed: the rate window was keyed
by the raw request path, so the offer budget keyed per offer-uuid, never
firing across offers and instead throttling the same wallet's legitimate
re-fetches); the availability batch (D5, D6, D7, D9, D21); the
observability + multi-replica batch (D8, D13, D14, D15, D20, D1, D2, D10,
D11, D18). **All 21 findings fixed.** D12 (the `tx_code` per-code failure counter)
landed last: `SessionRecord` gained `tx_code_failures` (the additive,
serde-defaulted grinding counter), the claim counts wrong attempts and at
the configured threshold (`[session] tx_code_max_attempts`, default 5,
0 = unlimited) the code burns (`ErrorOccurred` → `Failed`) — the
service-crate record made the shape change release-free.

The one honest deviation inside D18: the driver's Update/InsertOne actions
expose no `max_time` at all (mongodb 3.9's own surface), so the uniform
server-side bound applies to the find family; the writes carry the
driver-default stream bound — documented in the code, not silently claimed.

## Recommended order

1. **D4** (one-line wiring; turns rate limiting from a foot-gun into a feature) and
   **D16/D17** (the config file and the dead knobs) — the honesty batch.
2. **D5** (timeouts + the credential-path error class) — the availability batch.
3. **D8 + D15** (supervision + real readiness) — the observability batch.
4. **D1 + D2** (the mongo image + the persisted vault key) — the multi-replica batch,
   with D10/D11 behind it.

Each batch is small, independently shippable, and independently testable with the
kit that rides with this document.
