#!/usr/bin/env node
// Generate the load-test target's key material: the issuer's signing
// JWK and the integrator's client-assertion JWK (the session API's
// bearer identity, service/src/auth.rs — the assertion carries the
// public JWK in its header, so only the private file lives here).
// LOCAL TEST ONLY — neither key is worth anything.
import { exportJWKpair, writeFile } from './lib.mjs';

const issuer = await exportJWKpair();
const integrator = await exportJWKpair();
await writeFile('target/issuer.jwk', JSON.stringify(issuer.private));
await writeFile('target/integrator.jwk', JSON.stringify(integrator.private));
console.log('wrote target/issuer.jwk, target/integrator.jwk');
