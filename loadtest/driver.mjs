#!/usr/bin/env node
// The full-loop load driver: one process, N concurrent virtual wallets,
// each running the entire issuance path the way a real wallet does
// (the e2e's wallet_redeem is the reference shape):
//
//   POST /api/v1/issuance/sessions   (integrator bearer assertion)
//   GET  {offer_uri}                 (the offer; the URI is the bearer)
//   POST /token                      (pre-authorized_code, form-encoded)
//   POST /credential                 (access token + an ES256 jwt proof)
//
// Reports per-step p50/p99 and the error-class histogram (the issuer's
// stable refusal codes make every failure directly classable).
//
// LOCAL TEST ONLY — it drives a target whose config is
// loadtest/target/config.toml (permissive stubs, plain responses).
//
// Usage:
//   node driver.mjs --base http://127.0.0.1:8080 \
//     --integrator target/integrator.jwk --concurrency 4 --iterations 25
//   node driver.mjs --prepare k6/artifacts.json --count 200
//     (mint short-lived integrator assertions + a deferred-poll
//      transaction id for the k6 scenarios)
import { readFileSync, writeFileSync } from 'node:fs';
import { SignJWT, importJWK, exportJWK, generateKeyPair } from 'jose';

const args = Object.fromEntries(
  process.argv.slice(2).map((a, i, all) => (a.startsWith('--') ? [a.slice(2), all[i + 1]] : [])),
);
const BASE = args.base || 'http://127.0.0.1:8080';
const CONCURRENCY = Number(args.concurrency || 4);
const ITERATIONS = Number(args.iterations || 25);
const CREDENTIAL = args.credential || 'urn:eudi:pid:1';

const now = () => Math.floor(Date.now() / 1000);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function loadPrivateJwk(path) {
  const raw = JSON.parse(readFileSync(path, 'utf8'));
  const privateKey = await importJWK(raw, 'ES256');
  // The assertion header carries the PUBLIC jwk only — strip `d`
  // (the issuer refuses private material in the header, as it must).
  const publicKey = { ...raw };
  delete publicKey.d;
  return { privateKey, publicKey };
}

// The integrator assertion (service/src/auth.rs verify_bearer_assertion):
// the PUBLIC jwk rides the header, aud is the issuer's identifier.
async function integratorAssertion(privateKey, publicKey) {
  return new SignJWT({ iss: 'load-integrator', sub: 'load-integrator', aud: BASE, iat: now(), exp: now() + 300, jti: crypto.randomUUID() })
    .setProtectedHeader({ alg: 'ES256', typ: 'jwt', jwk: publicKey })
    .sign(privateKey);
}

// The wallet's proof (the e2e's proof_jwt): openid4vci-proof+jwt, the
// public jwk in the header, aud the issuer, nonce the token's c_nonce.
async function proofJwt(key, nonce) {
  const pub = await exportJwkOr(key);
  return new SignJWT({ iss: 'wallet', aud: BASE, nonce, iat: now() })
    .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', jwk: pub })
    .sign(key.privateKey);
}

async function exportJwkOr(key) {
  return exportJWK(key.publicKey);
}

const stats = new Map(); // step -> number[] (ms)
const errors = new Map(); // error code/class -> count
function record(step, ms) {
  if (!stats.has(step)) stats.set(step, []);
  stats.get(step).push(ms);
}
function recordError(kind) {
  errors.set(kind, (errors.get(kind) || 0) + 1);
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  return sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))];
}

async function oneLoop(wallet, integrator) {
  const subject = {
    given_name: 'Anna',
    family_name: `Andersson-${crypto.randomUUID().slice(0, 8)}`,
  };
  // 1. Session create (the integrator identity).
  let t = performance.now();
  let response = await fetch(`${BASE}/api/v1/issuance/sessions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${integrator}`, 'content-type': 'application/json' },
    body: JSON.stringify({ credential: CREDENTIAL, subject }),
  });
  record('1-session', performance.now() - t);
  if (!response.ok) {
    recordError(`session:${await errorKind(response)}`);
    return;
  }
  const created = await response.json();
  // SSRF hygiene (and correctness for the probe topology): the driver
  // only follows offers on the target it was pointed at.
  if (typeof created.offer_uri !== 'string' || !created.offer_uri.startsWith(BASE)) {
    recordError('session:foreign-offer-uri');
    return;
  }

  // 2. The offer.
  t = performance.now();
  response = await fetch(created.offer_uri);
  record('2-offer', performance.now() - t);
  if (!response.ok) {
    recordError(`offer:${await errorKind(response)}`);
    return;
  }
  const offer = await response.json();
  const grant = offer.grants?.['urn:ietf:params:oauth:grant-type:pre-authorized_code'];
  const code = grant?.['pre-authorized_code'];
  if (!code) {
    recordError('offer:no-grant');
    return;
  }

  // 3. Token.
  t = performance.now();
  response = await fetch(`${BASE}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      pre_authorized_code: code,
    }),
  });
  record('3-token', performance.now() - t);
  if (!response.ok) {
    recordError(`token:${await errorKind(response)}`);
    return;
  }
  const token = await response.json();

  // 4. Credential (the proof is the per-request ES256 sign — as a real
  // wallet does it).
  const proof = await proofJwt(wallet.wallet, token.c_nonce);
  t = performance.now();
  response = await fetch(`${BASE}/credential`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token.access_token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      credential_configuration_id: offer.credential_configuration_ids[0],
      proof: { proof_type: 'jwt', jwt: proof },
    }),
  });
  record('4-credential', performance.now() - t);
  if (!response.ok) {
    recordError(`credential:${await errorKind(response)}`);
    return;
  }
  const issued = await response.json();
  if (!issued.credentials?.[0]?.credential) {
    recordError('credential:no-payload');
  }
}

async function errorKind(response) {
  try {
    const body = await response.json();
    return `${response.status}:${body.error || body.error_code || 'unknown'}`;
  } catch {
    return `${response.status}:non-json`;
  }
}

async function prepareMode(outPath, count) {
  // Mint the artifacts the k6 scenarios need (k6 cannot ES256-sign):
  // a pool of short-lived integrator assertions (the session-create
  // scenario) and one deferred-poll transaction id.
  const { privateKey, publicKey } = await loadPrivateJwk(args.integrator || 'target/integrator.jwk');
  const assertions = [];
  for (let i = 0; i < count; i += 1) {
    assertions.push(await integratorAssertion(privateKey, publicKey));
  }
  // One deferred session: configure [issuance] deferred = true on the
  // target before running the deferred scenario.
  const wallet = await generateKeyPair('ES256', { extractable: true });
  const artifacts = { base: BASE, assertions };
  if (args['deferred-base']) {
    const response = await fetch(`${args['deferred-base']}/api/v1/issuance/sessions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${await integratorAssertion(privateKey, publicKey)}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ credential: CREDENTIAL, subject: { given_name: 'Deferred', family_name: 'Poll' } }),
    });
    const created = await response.json();
    // Same SSRF hygiene: only follow offers on the deferred target.
    if (typeof created.offer_uri !== 'string' || !created.offer_uri.startsWith(args['deferred-base'])) {
      throw new Error(`deferred target returned a foreign offer_uri: ${created.offer_uri}`);
    }
    const offer = await (await fetch(created.offer_uri)).json();
    const code = offer.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'];
    const token = await (
      await fetch(`${args['deferred-base']}/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code', pre_authorized_code: code }),
      })
    ).json();
    const proof = await proofJwt(wallet, token.c_nonce);
    const pending = await (
      await fetch(`${args['deferred-base']}/credential`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token.access_token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          credential_configuration_id: offer.credential_configuration_ids[0],
          proof: { proof_type: 'jwt', jwt: proof },
        }),
      })
    ).json();
    artifacts.deferred = { base: args['deferred-base'], transaction_id: pending.transaction_id };
  }
  writeFileSync(outPath, JSON.stringify(artifacts, null, 1));
  console.log(`wrote ${outPath}: ${assertions.length} assertions${artifacts.deferred ? ' + 1 deferred transaction' : ''}`);
}

async function main() {
  if (args.prepare) {
    return prepareMode(args.prepare, Number(args.count || 200));
  }
  const { privateKey, publicKey } = await loadPrivateJwk(args.integrator || 'target/integrator.jwk');
  // Each worker gets its own wallet key; the integrator assertion is
  // minted per iteration (it lives 300s — a long run would outlive a
  // per-worker mint, and one ES256 sign is nothing against four HTTP
  // round-trips).
  const workers = [];
  for (let w = 0; w < CONCURRENCY; w += 1) {
    workers.push({
      privateKey,
      publicKey,
      wallet: await generateKeyPair('ES256', { extractable: true }),
    });
  }
  const started = Date.now();
  let done = 0;
  let inFlight = 0;
  const queue = Array.from({ length: ITERATIONS }, (_, i) => i);
  await Promise.all(
    workers.map(async (worker, workerId) => {
      while (queue.length) {
        queue.shift();
        inFlight += 1;
        try {
          await oneLoop(worker, await integratorAssertion(worker.privateKey, worker.publicKey));
        } catch (e) {
          recordError(`exception:${e.message}`);
        }
        inFlight -= 1;
        done += 1;
        if (done % 20 === 0) {
          console.log(`  ${done}/${ITERATIONS} loops`);
        }
      }
    }),
  );
  const wall = Date.now() - started;
  console.log(`\n=== ${done} full loops, concurrency ${CONCURRENCY}, ${wall} ms`);
  for (const [step, values] of [...stats.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const sorted = values.sort((a, b) => a - b);
    console.log(
      `${step.padEnd(14)} n=${String(sorted.length).padStart(5)} p50=${percentile(sorted, 50).toFixed(0)}ms p99=${percentile(sorted, 99).toFixed(0)}ms max=${sorted[sorted.length - 1].toFixed(0)}ms`,
    );
  }
  if (errors.size) {
    console.log('--- error classes:');
    for (const [kind, count] of [...errors.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      console.log(`  ${kind.padEnd(40)} ${count}`);
    }
  } else {
    console.log('no errors');
  }
  console.log(`throughput: ${((done / wall) * 1000).toFixed(1)} loops/s`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
