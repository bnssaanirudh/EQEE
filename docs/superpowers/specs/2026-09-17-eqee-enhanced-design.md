# Enhanced EQEE design

Date: 2026-09-17. Status: proposed, not implemented.

## Goal and intended use

Make a reproducible accept/reject/abstain decision about a specified model and evaluation population under explicit byte, compute and deadline limits. Initial target is a research prototype; the later service supports enrolled organizations evaluating a frozen model. It is not an autonomous high-stakes release authority.

The default target follows the current project and available evidence; deployment partner, hardware, datasets and privacy policy remain inputs for later gates. None blocks the first research tasks.

## Alternatives

| Option | Advantages | Limitations | Decision |
|---|---|---|---|
| Full-precision compressed reporting | Simple, strong correctness oracle, fewer control messages | May spend unnecessary bytes on easy decisions | Mandatory baseline and fallback |
| Fixed quantization with one refinement round | Predictable and easy to analyze | Does not distinguish codec uncertainty from stale computations | Mandatory adaptive baseline |
| Uncertainty-attributed selective action | Can choose between precision, recomputation and abstention | More state, assumptions and overhead; benefit unproven | Research candidate |
| Immediate distributed microservices, learned scheduler and advanced cryptography | Could address future specialized needs | Expensive before the core hypothesis is established | Defer pending evidence |

## Decision contract

Create immutable `DecisionContract` with contract hash, tenant ID, round ID, coordinator epoch, model digest, dataset/partition manifest digest, preprocessing digest, schema digest, metric, comparator, threshold, population mode, expected support by enrolled client/group, missingness policy, trust policy, deadline and resource limits.

Population mode is either `admitted` or `registered`. Receipts always name it. Expected support must come from an authorized manifest; self-reported support is not an independent denominator. Changes require a new contract/epoch. No report can cross model, dataset, tenant or epoch boundaries.

For a bounded scalar metric in [a,b], with trustworthy registered support and admitted fraction m, admitted interval [L,U] yields a conservative registered-population interval:

`[m*L + (1-m)*a, m*U + (1-m)*b]`.

Example: m=.75, admitted accuracy=1 gives [.75,1]. An accuracy threshold .8 is unresolved. This formula applies to additive means such as accuracy; ECE and other nonlinear metrics need bounds propagated through their sufficient statistics. Unbounded loss cannot use [0,1]; predeclared clipping changes the metric and must be explicit, otherwise return `unbounded_missingness`.

Uncertainty has separate fields: codec, numerical rounding, sampling and missingness. They cannot all be called a confidence interval. For a fixed finite evaluation set, sampling error may be inapplicable. For a broader target population, supply a justified sampling design. Repeated adaptive checks require valid sequential coverage or an explicit error-spending rule. Unknown adversarial manipulation is a trust limitation, not a small additive error bar.

Accept a `ge` rule only when the entire supported interval is >= threshold; reject only when the entire interval is below threshold; otherwise refine or abstain. Mirror for `le`, with exact equality specified. Never trade a correctness guard for a deadline: expiry produces an explicit abstention.

## Proposed architecture

```mermaid
flowchart TD
    C[Enrolled client and frozen data manifest] --> I[Bounded envelope and authentication]
    I --> V[Decode and semantic validation]
    V --> S[Transactional round store and versioned contributions]
    S --> U[Population interval and decision evaluator]
    U --> R[Durable decision receipt]
    U --> P[Cost-aware deterministic action planner]
    P --> O[Budget reservation and durable outbox]
    O --> W[Bounded client or worker execution]
    W --> I
    S --> D[Read-only operations API and UI]
```

### Trust and ingestion

The coordinator and enrollment authority are trusted. First parse a size-limited envelope, verify known identity and signature over the digest/contract, then hash the bounded body, decode with limits, and validate semantics. Authentication does not remove the need for enrolled-client quotas, expanded-size limits, dimensions, numeric-range checks or runtime limits.

Bind identity to administrator-approved groups. Revocation updates carry a monotonically increasing registry epoch; stale workers stop accepting reports until refreshed. Optional randomized audits of committed evaluation data can increase evidence, but their detection rate and data access assumptions must be measured. Public predictable witnesses alone cannot demonstrate truthful private computation. TEE/cryptographic proofs are separate future designs with separate assumptions.

### Incremental aggregation and durability

Each contribution is keyed by `(tenant, contract_hash, node, version)` with an expected previous version. Replace rather than add a repeated node. A balanced reduction tree uses exact integer counts and controlled floating reductions; periodically compare with a complete rebuild. Numeric tolerance must include replacement history or the rebuilt interval, not an arbitrary epsilon.

Use one authoritative round transaction for report deduplication, version acceptance, budget reservation, event append and outgoing action intent. Deliver outbox messages at least once; receivers apply action IDs idempotently. Acknowledge only durable acceptance. Closed epochs reject late writes. A crash must yield the same recoverable state as a completed transaction or no transaction.

SQLite is the first single-owner backend. PostgreSQL is conditional on multi-writer deployment needs, not required for the hypothesis test. Maintain snapshots, retention watermarks, backups, restore tests and bounded audit storage. A hash chain shows tampering relative to a trusted anchor; it is not independently immutable storage.

### Action planning and resource accounting

Actions: `PRECISION_UPGRADE`, `REEVALUATE_FIELDS`, `ABSTAIN`. Each references exact source version and fields. Candidate estimates include request/response bytes, signature/framing overhead, expected retries, CPU time and completion latency. Rank feasible actions by estimated reduction in decision ambiguity per configured weighted cost; record estimates versus actuals. Initial estimates are deterministic conservative models, not a trained policy.

Never reevaluate to fix uncertainty caused only by insufficient registered-population coverage; request missing evidence only when authorized and feasible. Never expect precision to repair false source statistics. Reserve worst-case protocol-limited bytes before dispatch, reconcile actual use and bound retry counts. Network stack overhead is measured separately and must fit an explicit safety reserve if a wire-level budget is promised.

Use bounded process workers and a finite queue. Enforce per-tenant/client/round and global quotas. Cancellation and deadlines propagate to workers; socket timeout is insufficient. The research UI remains local until authenticated deployment is tested.

### Wire format and dimensions

Version the schema and record exact versus approximate fields. Compare raw and compressed full precision against the current quantized frame. For large class counts, evaluate sparse matrices or a reduced metric schema; document which metrics are no longer recoverable. Extend exhaustive codec search only with a bounded optimization algorithm and small-dimensional optimality tests. Delta actions send changed fields with source-version bindings, not ambiguous patches.

### Privacy and impact

Minimize per-client diagnostics and restrict access. Small subgroup reports may expose individuals even without raw examples. Secure aggregation hides information the current locality planner uses; a privacy-preserving variant must redesign that interface rather than simply enable a library. Any differential privacy variant requires clipping, accounting and decision-utility tests. Evaluate how disconnections and evidence filtering affect minority groups and low-bandwidth participants. Decisions remain reviewable by a responsible human.

## Research hypothesis and falsification

H1: at matched false-accept risk, abstention rate and registered-population coverage, attributed action selection reduces measured total evaluation cost against full-precision compression and simple refinement.

H2: selective field reevaluation reduces compute without changing the intended full reevaluation result when its dependency graph and frozen input assumptions hold.

H3: incremental durable processing lowers coordinator work across increasing client counts while preserving batch decisions through duplicates, reordering and crashes.

Falsify or narrow H1 if gains vanish after framing/retries, if more abstentions explain them, or if a simple baseline dominates. Falsify H2 on hidden preprocessing/model dependencies. Falsify H3 if floating drift, storage contention or recovery overhead erases the benefit. Existing adaptive quantization and distributed evaluation work preclude broad novelty claims about those components alone.

## Success evidence

Use frozen real prediction sets before expensive training integrations. Include genuinely acceptable and unacceptable models, non-IID partitions, correlated failures, fabricated reports and near-threshold cases. Compare at matched actual resources and report the risk/coverage/cost frontier, not one favorable byte total. Use independent run/partition units for uncertainty estimates.

Zero false accepts across roughly 299 independent unacceptable cases gives a one-sided 95% binomial upper bound near 1%; independence and representativeness are strong assumptions. Correlated messages or repeated evaluations of one dataset are not 299 independent cases. This is a study-design example, not a current guarantee.

Operational gates require explicit hardware/workload manifests, crash recovery, bounded queues/RSS, overload behavior and a multi-host pilot. No claim that the system works in all possible cases is supportable.

## Scope exclusions and references

Defer arbitrary Byzantine correctness, public anonymous enrollment, automatic high-stakes release, RL control, new consensus protocols and patentability conclusions. Supporting audit and primary-source links: [red-team assessment](../../RED_TEAM_ASSESSMENT_2026-09-17.md). Execution sequence: [implementation plan](../plans/2026-09-17-eqee-enhancement-plan.md).
