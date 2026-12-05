# OIDF conformance — the release record

The CI pipeline runs the [OIDF conformance suite](https://gitlab.com/openid/conformance-suite)
against this issuer on every PR and every release tag, and each release's
verdict publishes to **conformance.siros.org** under
`releases/issuer-core/<tag>/`.

## The pipeline

[`.github/workflows/conformance.yml`](../.github/workflows/conformance.yml)
builds this ref's image, brings up the stack from the
[conformance repo](https://github.com/sirosfoundation/siros-conformance)
(pinned OIDF suite release in
[`conformance/suite-version`](../conformance/suite-version) — never
`latest`: a suite release is the reference the results are judged against),
and drives the suite's `oid4vci-1_0-issuer-test-plan` through the issuer
spec (`specs/conformance/oid4vci-issuer-core.spec.ts` in the conformance
repo) across the four profile variants:

- `sd_jwt_vc` — authorization code (wallet-initiated) and pre-authorized
  code (issuer-initiated)
- `mdoc` — the same two grant types
- DPoP-bound, plain-client-attestation posture for all four

The spec drives each module by grant type: the pre-authorized modules get
their credential offers minted and delivered, the authorization-code modules
walk the browser through the Mode A login handoff, and the metadata tests
finish on their own — a stray interaction with a FINISHED module is an
illegal suite state change, which is why the spec leaves them alone.

The verdict gate is in the spec itself: every module's result lands in the
run summary, and the run asserts `failed === 0`. A green pipeline means
the plan executed — the certification ZIPs (the submission's exact form)
and the per-variant run summaries are exported alongside it. The standing
certification shape is **13 of 14 modules passing with 1 legitimately
skipped** per variant (the skip is profile-scope, not a defect: unsigned
metadata is out of scope for the `-signed` test in this posture).

## When reports publish

- **Pull requests**: the results ride the run's artifacts (the Checks
  tab), never the site — a PR is a conversation, not a release.
- **Release tags (`v*`)**: the run uploads the report set — the
  certification ZIPs plus the per-variant run summaries — to the release
  itself with `github.token`, and the conformance repo's own
  [`publish-releases.yml`](https://github.com/sirosfoundation/siros-conformance/blob/main/.github/workflows/publish-releases.yml)
  **pulls** the public release assets on its daily check (or immediately,
  via its workflow_dispatch) and publishes the set to
  **conformance.siros.org** under `releases/issuer-core/<tag>/` — one
  report set per release, addressable from the release notes and diffable
  against the previous release. No cross-repo credential exists anywhere:
  the pull model reads public release assets with the conformance repo's
  own token, so there is no PAT to rotate and no quarterly silent
  breakage.
  The upload waits (bounded, ~90 minutes) for the release object to
  materialize — the conformance pipeline and the Release pipeline both
  fire on the tag push, and the release attach must not lose the race.
- **Manual**: `workflow_dispatch` runs the same path, optionally
  overriding the harness pin with its `conformance-ref` input (a branch or
  commit on the conformance repo — the override never persists into PR
  or tag runs). The `tag` input re-triggers against a named release tag:
  THAT tag's source, rebuilt verdict, uploaded to that tag's release —
  the recovery path when a release's set is missing or a release object
  materialized too late.

## Summary naming

The per-variant summaries end in `-summary.json` (the site's convention,
shared with the wallet and verifier exports); releases cut before the
convention carry `issuer-core-summary-<variant>.json`, and the site
accepts both. A summary carries each module's verdict plus its condition
counts and failure details — that is what the release pages render per
module; a summary without them publishes rows with empty data columns.

## Running locally

The conformance repo owns the stack; from its checkout:

```sh
docker build -t siros-issuer-core:local /path/to/siros-issuer-core
npm ci --ignore-scripts && node_modules/.bin/playwright install chromium --with-deps
echo '127.0.0.1 localhost.emobix.co.uk' | sudo tee -a /etc/hosts
CONFORMANCE_SUITE_TAG=release-v5.3.4 SIROS_ISSUER_CORE_IMAGE=siros-issuer-core:local \
  docker compose -f compose/siros-issuer-core.yml -f compose/go-trust.yml \
  -f compose/conformance-suite.yml up -d --remove-orphans
NODE_TLS_REJECT_UNAUTHORIZED=0 node_modules/.bin/playwright test specs/conformance/oid4vci-issuer-core.spec.ts
```
