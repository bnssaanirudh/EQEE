# Changelog

## 0.3.0 - 2026-09-16 (local development)

- Added sensitivity estimates, exhaustive small-state allocation and measured zlib frames.
- Connected numeric error bounds to coordinator decisions and bounded decompression.
- Added Ed25519 key-to-node/group binding, rotation checks and durable local replay.
- Added scalar Q0–Q5 strategies, recovery selector, TTL actions and checkpoints.
- Added executed protocol ablations, typed prediction adapter and witness fixtures.
- Added a restart-persistent SQLite Ed25519 registry, seeded network fault
  injection/sweep, and an internal measured-results paper draft.
- Fixed malformed admission crashes, replay ordering, tiny-budget accounting and adaptive-baseline oracle leakage.
- Hardened large-number validators so hostile numeric input fails with explicit
  `ValueError` instead of escaping as `OverflowError`; synchronized package
  version metadata at 0.3.0.
- Archived source/config/result hashes in new protocol bundles and retained corrected interpretations of older evidence.

## 0.2.0 - 2026-09-16

- Added validated evaluation-state schemas and additive population aggregation.
- Added failure-locality DAG and interval-aware decision rules.
- Added canonical payload serialization and digest verification.
- Added type-aware full-state precision allocation under a hard byte budget.
- Added end-to-end coordinator pipeline with coverage and quorum gating.
- Added transactional SQLite recovery ledger with restart and conflict tests.
- Added strict reference configuration, CLI, example, operations and security guides.

## 0.1.0 - 2026-09-15

- Established codecs, evidence admission, quorum, in-memory recovery and synthetic smoke harness.
- Preserved initial benchmark evidence and scalability review.
# 0.4.0 — Local console and adversarial validation

- Added a loopback-only research console, bounded HTTP API, responsive UI,
  scenario/ablation controls, history and JSON export.
- Fixed non-ASCII digest crashes, incompatible/overflowing aggregate crashes,
  replay integer/expiry bounds, deeply nested signature crashes and invalid
  direct quorum inputs. Stabilized extreme scalar aggregation weights.
- Added bounded immutable-state decode caching without caching admission.
- Added a Windows launcher and archived-bundle reproduction command.
