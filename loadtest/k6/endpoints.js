// The endpoint scenarios (k6). Covers every request surface that needs
// no wallet-side signing: the discovery documents, the public nonce
// mint, the session-create → offer → token chain (with a pool of
// pre-minted integrator assertions from the driver's --prepare mode —
// k6 cannot ES256-sign), and the deferred-poll stampede (with a
// pre-minted transaction id from a deferred-configured target).
//
// The full issuance loop (including the proof-carrying credential
// request — the signing cost center) is driver.mjs's job.
//
// Run (docker, per loadtest/README.md):
//   docker run --rm --network host -i grafana/k6 run - < k6/endpoints.js
// with k6/artifacts.json in place.

import http from 'k6/http';

// The prepared artifacts (the driver's --prepare output) ride an env
// var — file reads (k6/fs) are version-fragile across k6 images:
//   docker run ... -e ARTIFACTS="$(cat k6/artifacts.json)" ...
const artifacts = JSON.parse(__ENV.ARTIFACTS || '{}');
const BASE = __ENV.BASE || artifacts.base || 'http://127.0.0.1:8080';

export const options = {
  scenarios: {
    // 1. The discovery surface: the documents every wallet fetches at
    //    startup. Cheap per call, but the metadata build runs on every
    //    request (no cache — see docs/deployability.md, D13).
    discovery: {
      executor: 'ramping-vus',
      exec: 'discovery',
      startVUs: 0,
      stages: [
        { duration: '20s', target: 20 },
        { duration: '40s', target: 20 },
      ],
    },
    // 2. The full pre-authorization chain up to the proof wall:
    //    session-create → offer → token. Each iteration consumes one
    //    assertion from the pool (they live 300s — prepare a fresh
    //    pool per run).
    authorize: {
      executor: 'shared-iterations',
      exec: 'authorize',
      vus: 10,
      iterations: Math.min(artifacts.assertions.length, 500),
      startTime: '10s',
    },
    // 3. The public nonce mint: unauthenticated and rate-limit-free
    //    (docs/deployability.md, D4) — what does it cost, and what does
    //    hammering it do to the rest?
    nonce: {
      executor: 'constant-arrival-rate',
      exec: 'nonce',
      rate: 50,
      timeUnit: '1s',
      duration: '40s',
      preAllocatedVUs: 20,
      startTime: '20s',
    },
  },
  thresholds: {
    // The load-test kit's own sanity thresholds; tighten per finding.
    'http_req_duration{scenario:discovery}': ['p(99)<500'],
    'http_req_failed': ['rate<0.05'],
  },
};

let assertionIndex = 0;

export function discovery() {
  http.get(`${BASE}/.well-known/openid-credential-issuer`);
  http.get(`${BASE}/jwks`);
  http.get(`${BASE}/healthz`);
}

export function authorize() {
  const assertion = artifacts.assertions[assertionIndex++ % artifacts.assertions.length];
  const created = http.post(
    `${BASE}/api/v1/issuance/sessions`,
    JSON.stringify({ credential: 'urn:eudi:pid:1', subject: { given_name: 'Load', family_name: 'K6' } }),
    { headers: { Authorization: `Bearer ${assertion}`, 'Content-Type': 'application/json' } },
  );
  if (created.status !== 201 && created.status !== 200) return;
  const offer_uri = created.json('offer_uri');
  if (!offer_uri) return;
  const offer = http.get(offer_uri);
  if (offer.status !== 200) return;
  const code = offer.json('grants.urn:ietf:params:oauth:grant-type:pre-authorized_code.pre-authorized_code');
  if (!code) return;
  http.post(`${BASE}/token`,
    `grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code&pre_authorized_code=${encodeURIComponent(code)}`,
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
}

export function nonce() {
  http.post(`${BASE}/nonce`, '', { headers: { 'Content-Type': 'application/json' } });
}

export function teardown() {
  // The deferred stampede (only when --deferred-base was prepared and
  // the target runs [issuance] deferred = true): a wall of polls
  // against one pending transaction.
  if (artifacts.deferred) {
    for (let i = 0; i < 200; i += 1) {
      http.post(
        `${BASE}/deferred-credential`,
        JSON.stringify({ transaction_id: artifacts.deferred.transaction_id }),
        { headers: { 'Content-Type': 'application/json' } },
      );
    }
  }
}
