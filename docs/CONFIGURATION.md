# Issuer configuration

The service runs on the config file given as its first argument:

```sh
siros-issuer-service /etc/siros-issuer/config.toml
```

[`config.example.toml`](../config.example.toml) is the canonical example —
every knob documented inline; the [`CONFIGURATION-REFERENCE.md`](CONFIGURATION-REFERENCE.md)
tables are generated from the source's own doc comments (the drift guard
in CI keeps them current). The examples below cover the deployment
shapes.

## Secrets

Signing keys (the JWK files, the PKCS#11 PIN), the vault key, the seed
provider secrets, the status token, and any client credentials belong in
a secret manager — mounted as files (0600), never in the TOML. The
config's `*_path` knobs are the mount points.

## The catalog: static or live, never vendored

`[catalog]` has exactly one of:

- `static_dir` — the fixture mode: a directory of `schema-page.json` +
  `documents.json` (tests, air-gapped deployments, and the
  **unit-test fixtures** only — the operator's ruling: no VCTs are
  vendored into deployments);
- `mirrors` — the live TS11 registry: each names the registry's
  paginated schema page (`https://registry.siros.org/schemas`), the
  documents fetch at the schema URIs the page declares. This is the
  production shape: the types resolve from the authoritative catalogue,
  the first mirror that answers wins, and the refresh cycle keeps the
  working catalog current.

Fail-closed at load: a schema that does not parse or verify is refused
(never patched up), duplicate identifiers refuse, and the TS12 catalog
rules hold — an SCA category without `transaction_data_types` refuses,
and the malformed `transaction_data_types` entries a wallet would refuse
refuse at load instead.

## Trust

**Every issuance decision crosses go-trust** (`[pdp]`), fail-closed: a
missing PDP means every decision is `pdp_unavailable`, never a permit.
The attestation tier (`[authorization.attestation]`) rides the same
boundary — the local rules are vc's translated shape; `use_pdp` routes
the tier through the PDP instead.

## Signing

One signing key, one provider (design §11.1): `[signing] pkcs11` (the
HSM — the production provider) or `jwk_path` (the file key — dev/tests);
both configured together is a startup refusal. The credential chain rides
the mdoc `x5chain` and the SD-JWT `x5c` — the first certificate must
certify the signing key, checked at load.

**The algorithm comes from the key** (issue #78): a P-256 key signs
ES256, a P-384 key signs ES384 — the credential metadata advertises the
key's own algorithm, never a configured claim. What wallets and clients
may SEND is the other half: `[signing] accepted_algs` (default
`["ES256", "ES384"]`) is the allowlist the proof, DPoP, client-assertion
and attestation endpoints verify against and the metadata advertises
verbatim — and `dev_key_curve` names the ephemeral development key's
curve (`P-256` the default, `P-384` to exercise the ES384 path).

The response-encryption ephemeral is its own knob (verifier-core
#165's pattern): `response_encryption_curve` — absent = P-256 (the
German V-14 mandate, the default), `"P-384"` = the spec-move readiness
arm. Unknown curves refuse at startup. The Mode B JAR signs through
the same provider the credentials sign with (the alg-tagged signer:
an HSM's PKCS#11 credential signer signs the JAR through the same
token — verifier-core #166's readiness shape).

The signing set is **hot-reloadable**: SIGHUP re-reads the configured
key material, re-validates it completely, and swaps only a fully valid
set — a failed reload keeps the previous set live. In-flight issuance
completes under the generation it started with.

## The status service

`[status_service]` is required in production: allocation is on the
issuance hot path and issuance fails closed without a revocation handle.
The authentication default is the RFC 7523 client assertion — the
issuer's signing key and its JWK (the operator's "correct way"); the
knobs (a dedicated key, the lifetime, the token path, a static token)
are the production transition's.

## The ZK layer

`[zk]` carries the circuit catalog (exactly one source, like
`[catalog]`), the rulebooks (nym_auth is #1), and the seed providers
(secret-manager refs, never secrets in config). The
`auxiliary_data_supported` advertisement is off by default — the OIDF
1.0 metadata schema has no such member; deployments with wallets that
read the extension turn it on.

## Storage

`[storage]` absent = in-memory (tests, single-process dev).
`[storage.mongodb]` = the multi-replica production store: the
`SessionStore`, the shared rate-limit counters, and the unique-commitment
record all live in the configured database — a uniqueness that held only
per-process would let two replicas record the same value.
