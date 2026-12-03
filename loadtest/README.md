# The issuer load-test kit (issue #53, docs/deployability.md)

Scenarios and tooling to measure siros-issuer-core's real cost centers, and to
demonstrate the deployability findings empirically. Every scenario maps back to a
finding in `docs/deployability.md`.

LOCAL TEST ONLY. The target config runs plain HTTP with an in-file signing key, a
fail-open PDP stub and a fail-open status stub. Never deploy any of this.

## Layout

```
loadtest/
  gen-keys.mjs            key generation (issuer + integrator)
  driver.mjs              the full-loop driver (the heart of the kit)
  k6/endpoints.js         the endpoint scenarios (k6, run via docker)
  stubs/pdp-stub.mjs      a permissive AuthZEN PDP
  stubs/status-stub.mjs   the status-service contract (AS/allocate/update)
  target/                 the issuer configs (single, probe, replica-b) + ts11
  compose.yaml            the docker stack, incl. the two-replica probe
```

## Running the target

Docker (the published image — which is itself finding D1: no `mongo` feature):

```sh
cd loadtest
npm install
node gen-keys.mjs                                   # target/*.jwk
cp ../testdata/ts11/schema-page.json target/ts11/   # once, from the repo root
cp ../testdata/ts11/documents.json  target/ts11/
docker compose up -d pdp status target
curl -s localhost:8080/healthz                      # the catalog loads?
```

Or locally without docker (what the smoke test does):

```sh
node stubs/pdp-stub.mjs & node stubs/status-stub.mjs &
cargo run --offline -p siros-issuer-service -- target/config.toml   # from loadtest/
```

## The scenarios

**1. The full issuance loop** (driver.mjs) — the way a real wallet does it:
session-create → offer → token → an ES256 proof-carrying credential request. This is
where the cost centers live: the status-service round-trip per credential (D5 — note
there is no timeout on it), the per-request metadata build, the signing, the proof
verification.

```sh
node driver.mjs --concurrency 8 --iterations 200
```

Watch: per-step p50/p99 (where does the p99 come from? the credential step should
dominate), the error-class histogram (the issuer's stable refusal codes), and the
loop/s throughput. Scale concurrency until p99 degrades — that is the service's real
saturation shape (D7: there is no back-pressure, it just queues).

**2. The endpoint scenarios** (k6 via docker):

```sh
node driver.mjs --prepare k6/artifacts.json --count 300
docker run --rm --network host -i \
  -e ARTIFACTS="$(cat k6/artifacts.json)" -e BASE=http://127.0.0.1:8080 \
  grafana/k6:0.54.0 run - < k6/endpoints.js
```

- *discovery* — metadata/JWKS/healthz: the wallet-startup surface; the metadata is
  built per request (no cache).
- *authorize* — the session→offer→token chain on a pool of pre-minted integrator
  assertions (they live 300s; prepare a fresh pool per run).
- *nonce* — the unauthenticated mint at 50/s: rate-limit-free today (D4) — watch the
  nonce scenario's effect on the others' latency.
- *deferred stampede* — run with `--deferred-base` (and `[issuance] deferred = true`
  on the target) to arm; the teardown floods `/deferred-credential` with 200 polls on
  one transaction.

**3. The rate-budget demonstration** (D4, deliberately): restore the default budgets
in `target/config.toml` (20/30/20/20) and run any scenario harder than that — the
429 `rate_limit_exceeded` arrives within a minute, for EVERY client, because
`ConnectInfo` is not wired and every budget is one global pool. The demonstration
is a feature of the kit.

**4. The two-replica probe** (D2/D10/D11, empirically):

```sh
docker compose --profile two-replica up -d
node driver.mjs --base http://127.0.0.1:8090 --concurrency 8 --iterations 50
```

Both replicas declare the balancer URL as their issuer, so the audience checks
pass and the round-robin sends half of each flow to the "other" replica. Roughly
half the loops fail with vault-decryption / nonce / DPoP errors — the per-process
state findings, live. The same run against one replica is green; that contrast is
the demo.

## Reading the results

- k6's p90/p99 per scenario tag; the driver's per-step percentiles.
- `/healthz`'s `catalog_last_refresh_unix` (D8: a dead refresh loop freezes the
  value silently — kill -9 the refresh by pointing mirrors at a black hole and
  watch health stay "ok").
- The error-class histogram: the issuer's refusal codes are stable and machine-
  readable — a shift in the histogram IS the incident report (there are no in-app
  metrics today, D13; the histogram is the outside view).
- The deferred stampede: the pending-transaction poll path answers `transaction_id`
  pending responses — measure the poll cost and the queueing effect on live
  issuances.

## What this kit deliberately does not cover

- The encrypted-response variant (the JWE cost per credential): flip
  `response_encryption_required = true` on the target and extend the driver — the
  plain posture is the baseline, the encrypted one is a scenario of its own.
- The HSM signing path: the target signs with an in-file JWK; a PKCS#11 target
  (config `[signing.pkcs11]`) changes the credential step's cost entirely — run it
  against a SoftHSM to see the signing-bound shape.
- The WIA/attestation token path and the DPoP-bound variant (both add per-token
  verification cost); the conformance suite remains the correctness oracle, never
  the load tool.
