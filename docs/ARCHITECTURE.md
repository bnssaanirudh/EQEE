# Architecture and feasibility specification

Status: initial engineering design, 2026-09-15. Source: supplied PDF, sections 3–10, 12–18. Added designs are labeled below. Jurisdiction and human inventorship are not assumed.

## Approach decision

1. **Selected: reference simulator, then framework adapter.** Makes codecs, decisions and replay independently testable on an ordinary CPU. Trades early deployment realism for precise ground truth.
2. Flower/PyTorch first: realistic integration sooner, but environment failures obscure control-loop defects. Scheduled after reference correctness.
3. Distributed service first: exposes network behavior but adds authentication, persistence and orchestration before scientific feasibility is established. Deferred to TRL 5.

## Components and data flow

```mermaid
flowchart LR
  S[Local sufficient statistics] --> E[Typed numeric encoder]
  W[Common runtime challenge] --> C[Evidence capsule]
  E --> C
  C --> V[Validation and replay gate]
  V --> Q[Evidence quorum and coverage]
  Q --> D[Decision interval and locality]
  D --> R[Scoped precision recovery]
  R --> E
  R --> L[Recovery ledger]
  D --> O[Accept, reject or abstain]
```

The coordinator does not vote on whether different local populations have identical accuracy. It aggregates sufficient statistics under an explicitly chosen population estimand. The initial quorum concerns a shared runtime-validity proposition. Its support cannot establish the truth of private metrics.

## State contract

Each round binds node ID, round ID, monotonically checked sequence, challenge ID, model digest, configuration digest and a typed payload. Counts, identifiers and digests are exact. Loss/confidence sums can be quantized. Future confusion matrices, per-class summaries, 15/50-bin calibration state, Brier sums and sketches have separate validation rules.

Initial codecs: IEEE binary64 reference, binary32, binary16 and affine uint8 with lossless binary64 scale/offset. Count transport uses unsigned 64-bit integers. Reject nonfinite inputs, malformed lengths, unsupported modes and out-of-range counts. Numeric arrays must be nonempty. Metadata/framing costs must be counted; empirical entropy is diagnostic, not a substitute for actual bytes.

## Precision and semantics

For field j, choose a legal representation b to minimize sum_j Omega_j D_j(b) subject to serialized cost <= budget. Omega combines bounded sensitivity, uncertainty, witness risk and configured criticality. Preserve exact fields. Begin with a deterministic greedy marginal distortion-reduction-per-byte allocator; do not claim a global optimum. If minimum legal encodings exceed budget, return infeasible rather than violate type integrity.

Sensitivity by finite differences is insufficient near discontinuous pass/fail thresholds. **Addition E1:** propagate conservative quantization intervals to the deployment threshold. For a mean loss with exact N and error bounds e_j on sums, use [sum(decoded_j)/N - sum(e_j)/N, sum(decoded_j)/N + sum(e_j)/N]. Accept only if the whole interval is below the threshold; reject only if the whole interval is above it; otherwise refine or abstain. This bounds codec error only, not sampling error or malicious reporting. Initial error bounds are computed by an honest simulator encoder; transport-level verification is future work.

## Evidence and quorum

Check digests, round/challenge binding, freshness and unique admitted identities before scoring. Initial evidence score is min(support/100, 1) times bounded confidence quality. Enforce the influence cap on normalized weights, not merely raw scores; a raw clip alone permits one remaining node to have influence 1. Enforce minimum admitted identities and a declared-group coverage gate. Coverage groups are simulator fixtures, not verified demographic claims.

**Addition E2:** abstention is a first-class output when coverage, mass, witness or semantic conditions fail. A quorum is an application decision gate, not a Byzantine consensus protocol. No Sybil resistance or asynchronous Byzantine fault tolerance is claimed. The initial witness is a deterministic synthetic operator probe checked against a trusted coordinator reference, a deliberate simplification of the PDF's compatible-witness center. Multi-runtime tolerance calibration is pending.

## Recovery and locality

Initial action A1 upgrades only implicated loss blocks. A2 must eventually re-execute their actual dependency subgraph; increasing bytes cannot fix a stale model or bad preprocessing. A3 applies time-limited influence changes, A4 restores compatible checkpoints, A5 quarantines unresolved reports. These action families are not all implemented in the first slice.

**Addition E3:** every mutation carries an expected state version and an idempotency key. Its inverse applies only to the post-state/version it created. A rollback must fail on concurrent changes rather than overwrite newer state. Ledger hashes detect accidental edits under a trusted stored head; they do not prevent a privileged attacker from rewriting the entire chain. Re-evaluation cannot undo CPU time or network traffic; only resulting state can be compensated.

**Addition E4:** allocate one total communication budget including initial messages, common probes, metadata, recovery requests and response payloads. Bound rounds/actions, then abstain. In the prototype, bytes are application serialization bytes; network framing and authenticated transport overhead are not measured.

## Fault assumptions and limits

Initial trusted coordinator, authenticated-identity assumption, synchronous local simulation, honest metadata except explicit fault injection. Private data remain local in the intended architecture but aggregate statistics may leak information. No differential privacy or cryptographic truth proof is provided. Witness agreement can miss faults on unexercised paths. Distribution heterogeneity alone must not reduce reliability. Population metrics must remain sample-weighted; evidence filtering changes the observed population and must be reported as selection bias.

## Engineering rollout

Reference library -> statistical fault harness -> Flower adapter -> persistent transactional controller -> heterogeneous deployment. Keep scientific estimands and wire protocol separate from runtime integration. Python >=3.11; initial runtime uses the standard library only. Later dependencies require pinned versions and recorded licenses. API service and UI are deferred until the evaluation loop is justified.
