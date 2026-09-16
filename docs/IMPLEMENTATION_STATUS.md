# Implementation status

Updated: 2026-09-16.

## Implemented

- Typed numeric packets: binary64, binary32, binary16, affine uint8 and exact uint64 counts.
- Greedy per-field byte allocation with actual serialized size accounting.
- Evidence capsule admission for round/config/model/challenge binding, freshness, witness tolerance and replay.
- Evidence-weighted application quorum with minimum-node, coverage and normalized influence gates.
- Versioned in-memory reversible ledger with idempotency, inverse conflict rejection and hash-chain verification.
- Synthetic experiment harness with full, FP16 and interval-refinement modes.
- Strict evaluation-state schema for loss, counts, confusion matrix, class support, calibration bins and Brier sums.
- Additive global aggregation with admitted coverage and excluded support.
- Versioned acyclic failure-locality graph with forward impact and reverse recovery scope.
- Interval-aware lower-is-better and higher-is-better decision rules with abstention.
- Canonical bounded state payloads with strict schema and SHA-256 binding.
- Complete state encoding with exact counts and policy-weighted lossy fields under one byte budget.
- End-to-end round controller for integrity, evidence, coverage, aggregation and metric decisions.
- Transactional SQLite ledger with restart, idempotency and stale-inverse protection.
- Strict JSON reference config, command-line interface and deterministic quick-start round.

## Verified locally

- Historical 35-test suite has expanded; the latest full verification runs 118
  tests and is recorded in `HISTORY.md` and
  `evidence/verification-ui-v3.txt`. The local UI also passed a 128-trial HTTP
  matrix and browser workflow checks; see `evidence/RELEASE_0_4_REVIEW.md`.
- 10,000 randomized numeric vectors exercise four lossy numeric codecs.
- A 500-client local scalability regression guard passes.
- Preserved smoke evidence contains 90 method-runs across five seeds.
- A seeded network fault-injection harness records delay percentiles,
  application bytes, loss/dropout counts and a defined observable-missingness
  delay across 10/50/100/500 clients (`evidence/network-sweep-v3`).

## Next implementation slice

Sensitivity/exhaustive comparison, measured zlib framing, optional identity-bound signing, durable local replay, standalone capability negotiation, TTL/checkpoints/migration and scoped synthetic A1/A2 now exist. The numeric pipeline propagates codec bounds. A0–A6 protocol runs are executed independently. See `docs/LOCAL_COMPLETION_AUDIT.md` for the requirement-level gaps, including durable unified orchestration, real compression baselines, framework integration and broader experiments.

## Known limits

This is a reference simulator. It has persistent local recovery state and a
deterministic link model, but no authenticated transport deployment, real model
witness, distributed runtime, differential privacy or production deployment
evidence. Current smoke and network measurements do not establish a
communication advantage or patentability.
