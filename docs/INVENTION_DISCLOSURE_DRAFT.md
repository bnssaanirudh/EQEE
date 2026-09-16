# EQEE invention-disclosure draft

Status: technical draft for inventor and patent-counsel review, 2026-09-16.
This document is not a patent application, legal opinion or novelty finding.
Names, contribution dates, jurisdictions, ownership and filing decisions are
intentionally blank.

## 1. Identification record

| Field | Value to complete with humans/counsel |
|---|---|
| Working title | EvidenceQuorum-backed EntropyEncoder for bounded federated evaluation state |
| Proposed inventors | **Unfilled** — record actual human contributions |
| Employer/ownership | **Unfilled** |
| First conception date | **Unfilled** |
| First public disclosure | **Unfilled**; preserve source and repository timestamps |
| Target jurisdictions | **Unfilled** |
| Attorney/counsel | **Unfilled** |

## 2. Technical problem

Federated evaluation must combine client statistics while preserving exact
population counts, controlling transmission size and deciding whether a metric
passes a threshold. Uniform quantization can make an interval cross the gate;
an inconsistent private evaluation operator can look like legitimate non-IID
variation; and an all-or-nothing recovery request can waste traffic. The
prototype addresses these as separate estimands: metric population coverage,
runtime evidence validity and recovery state consistency.

## 3. Candidate technical combination

The candidate combination to discuss with counsel is:

1. A typed additive evaluation state that keeps counts, confusion/support and
   calibration counts exact while allowing only declared lossy fields to be
   encoded by legal numeric codecs.
2. A complete framed payload whose wire and expanded sizes are bounded, whose
   exact-field cardinalities are validated, and whose honest reconstruction
   error contributes to an interval threshold decision.
3. A challenge-bound evidence capsule with witness tolerance, support and
   group coverage, normalized influence limits, optional node/group-bound
   signatures and persistent monotonic replay rejection.
4. A versioned failure-locality graph that maps a changed statistic to the
   smallest declared recovery scope, selecting precision refinement or source
   recomputation under a byte/action budget.
5. A reversible action ledger with idempotency, stale-inverse rejection,
   time-limited compensation and checkpoint restore/inverse semantics.

The combination is a hypothesis for claim drafting. It is not asserted to be
novel or non-obvious. Prior-art pressure and selected claim comparisons are in
`docs/PRIOR_ART_CLAIM_CHART.md` and `docs/PATENT_RESEARCH.md`.

## 4. Feature-to-evidence map

| Element | Code | Tests/evidence | Boundary |
|---|---|---|---|
| Exact/lossy typed state | `eqee/state.py`, `eqee/precision.py` | state, codec and 10,000-vector tests | no privacy guarantee |
| Complete bounded frame | `eqee/transport.py` | round-trip, expansion and budget tests | zlib is not a zstd baseline |
| Interval decision | `eqee/pipeline.py`, `eqee/locality.py` | threshold abstention/refinement tests | honest certificates only |
| Evidence quorum | `eqee/evidence.py`, `eqee/aggregation.py` | group/influence/low-evidence tests | not Byzantine consensus |
| Witness and locality | `eqee/witnesses.py`, `eqee/actuation.py` | witness matrix and A2 protocol rows | synthetic operator fault |
| Persistent identity/replay | `eqee/signing.py`, `eqee/replay.py` | restart, retirement and replay tests | no distributed enrollment |
| Reversible persistence | `eqee/persistence.py` | migration, TTL, checkpoint and rollback tests | no crash/concurrency certification |
| Executed mechanisms | `eqee/protocol_study.py` | `evidence/protocol-study-v6` | synthetic, unequal actual spend |

## 5. Alternative embodiments to preserve

- Binary, multiclass and multilabel sufficient statistics; calibration and
  Brier fields can be replaced by other additive estimands.
- Raw, compressed or authenticated transport envelopes; codecs can include
  binary16, binary32, binary64, affine integer and future bounded formats.
- Witnesses can be public operator probes, deterministic test vectors,
  enclave attestations or independently sampled challenge computations.
- Recovery scope can be a DAG, a dependency table, a compiler graph or a
  service-level lineage graph.
- Reversibility can use SQLite, an append-only log, a transactional database,
  a replicated state machine or an external workflow engine.
- Evidence weighting can be used only for runtime admission while population
  metrics remain sample-weighted, avoiding a change in the estimand.

## 6. Required inventor record

For each proposed element, humans should record who contributed the technical
idea, who selected the implementation detail, dated notebooks or commits, and
which contribution was independently verified. Automated Codex edits identify
the project artifact but do not identify legal inventors. Preserve the supplied
PDF hash, this disclosure's revision history, source hashes and experiment
bundles without rewriting old evidence.

## 7. Counsel questions

1. Which claim elements, if any, have an enabling technical effect that is not
   anticipated by the cited adaptive compression, federated monitoring,
   verification, calibration or recovery references?
2. Does the proposed combination require a particular codec, witness,
   dependency graph, action ledger or deployment environment for enablement?
3. Which embodiments should be claimed, reserved as trade secrets or removed
   because they expose privacy or security-sensitive details?
4. What public-disclosure, ownership, inventorship and filing-date facts must
   be fixed before any external demo, manuscript or repository publication?
