#!/usr/bin/env node
// LOCAL-TEST-ONLY permissive PDP stub for the load-test target.
// Answers "Permit" to every AuthZEN evaluation. Never deploy anywhere
// that matters: it permits everything, by design — the load kit exists
// to measure the issuer's own cost centers, not its trust decisions
// (docs/deployability.md, the load-test kit).
import { createServer } from 'node:http';

const BIND = process.env.PDP_BIND || '127.0.0.1:8081';

const server = createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    // AuthZEN: anything but a Permit is a refusal (service/src/pdp.rs).
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ decision: 'Permit' }));
  });
});

const [host, port] = BIND.split(':');
server.listen(Number(port), host, () => {
  console.log(`pdp-stub permitting everything on http://${BIND}`);
});
