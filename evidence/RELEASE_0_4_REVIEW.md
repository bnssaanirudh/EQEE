# EQEE 0.4.0 local release review

Date: 2026-09-16. Location: `C:\Users\aniru\Documents\EQEE`.

Publication update: the complete project is now on GitHub at
https://github.com/bnssaanirudh/EQEE. All 345 original snapshot blobs matched
local bytes. CI run 35126189768 passed on Python 3.11/3.12 and Windows/Linux,
including source/wheel builds and exact packaged UI asset checks. See
`github-publication.json`. The local Git and temporary-directory restrictions
reported below remain local environment limitations, not remote build failures.

## Working deliverable

The local console executes the existing synthetic evaluation protocol. It has
four scenarios, seven independently disabled mechanisms, 10–100-client controls,
seed and byte-budget inputs, decisions, coverage, recovery tables, per-session
history and JSON export. Run `Start-EQEE.ps1` or `python -m eqee.web`.

The service binds to 127.0.0.1. Static paths are allowlisted; Host/Origin checks,
8192-byte request limits, strict JSON/schema validation, one active trial,
eight connection workers, socket timeouts and security headers are enforced.
These controls do not turn it into a public authenticated service.

## Verified evidence

- `verification-ui-v3.txt`: **118 tests passed**, Python compilation and CLI
  configuration/quickstart checks succeeded. Both stdout and stderr were logged.
- `ui-http-matrix-v2.json`: **128 actual HTTP trials** spanning four scenarios,
  eight feature configurations, 10/100 clients, 1/1,000,000-byte budgets and the
  maximum permitted seed. All returned HTTP 200, valid decisions and consistent
  byte accounting within their budgets. Ablations intentionally can disagree
  with the synthetic oracle; this is not a claim that every variant is correct.
- Browser: healthy acceptance, A1 threshold refinement, A2 fault recovery,
  budget abstention, history selection and JSON export exercised. The downloaded
  runtime-fault JSON was inspected in Downloads. A download-event observer
  timed out, but the actual file existed and contained the expected result.
- Layout inspected at desktop and 390-pixel width; the narrow viewport had
  document width 390 with no horizontal overflow. Browser warning/error logs
  were empty during checked interactions. Full-page capture failed; viewport
  captures worked. No automated accessibility conformance claim is made.
- `protocol-study-v8`: 80 controls, 560 executed ablations, 160 scalar
  compression rows and 120 scalar aggregation rows. Archived-source replay
  matches all four CSVs byte for byte; see `reproduction-check.json`.

## Red-team corrections

Regression tests first reproduced, then verified corrections for non-ASCII
digests; mismatched state dimensions; aggregate float overflow; excess support;
invalid expected populations; SQLite round/sequence integer bounds and expiry
overflow; invalid direct quorum quality/votes; tiny confidence widths and huge
weight scores; deeply nested signed capsules; malformed decision-rule names.
A capsule field/type mutation matrix runs through the coordinator without
uncaught exceptions. This is bounded adversarial coverage, not proof of every
possible input or an independent security audit.

A second agent review reproduced two additional issues: finite certificates
overflowing the final weighted uncertainty sum, and replay validation exceptions
suppressing later valid reports. New tests failed before the fixes and passed
afterward. Bounds now use normalized weights and finite-result checks; failed
replay admission releases the identity. The reviewer independently reran both
regressions and confirmed resolution. This review was limited to the UI/server,
cache and coordinator paths.

Invalid aggregates return `abstain / incompatible_state` with no metric and
coverage zero (coverage is not asserted for incompatible populations). Replay
sequences admitted before a later aggregate failure remain consumed; clients
must submit a fresh sequence when correcting that round.

## Scaling correction

Profiling traced repeated refinement cost primarily to decoding unchanged
payloads. The coordinator now caches immutable decoded content, with an
8-MiB conservative retained-content accounting limit and 1024-entry ceiling.
The digest, identity, signature, freshness and replay gates still execute each
time. Controllers are single-owner objects, not shared concurrently.

| Logical clients | Before, ms | After, ms | Same bytes | Same A1 actions |
|---|---:|---:|---:|---:|
| 10 | 16.71 | 6.65 | 14,364 | 8 |
| 50 | 263.59 | 43.19 | 70,378 | 38 |
| 100 | 1,052.42 | 132.04 | 140,796 | 76 |
| 500 | 68,411.85 | 2,006.68 | 702,078 | 376 |

All eight trials accepted. Files: `ui-protocol-scale-smoke.json` and
`ui-protocol-scale-cached.json`. These are single wall-time observations, not
latency percentiles, matched-load statistics or multi-host results. Repeated
admission/aggregation remains quadratic in worst-case refinement count; the
cache removes decoding work, not that underlying complexity.

## Explicit unresolved items

- The Documents Git repository still rejects `.git/index.lock` writes after
  explicit project and metadata grants. No commit or linked worktree exists.
  No ACL change, repository deletion or alternate-metadata workaround was used.
- Wheel building failed on temporary-directory permissions both in the system
  temp directory and a project-local build-temp directory. Source execution
  works. Package assets are declared, but wheel installation is unverified.
- Full framework integration, real model/dataset workloads, full compression
  baselines, unified durable recovery and heterogeneous deployments remain in
  tasksheet.md. Patent novelty and TRL advancement have not been established.

Historical reproduction-check JSON files v4–v6 had a literal escaped newline
after their JSON object. That syntax was repaired without changing raw CSVs,
source snapshots, manifests or the recorded comparison values.
