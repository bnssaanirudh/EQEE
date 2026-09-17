# EQEE red-team assessment — 17 September 2026

## Verdict and scope

EQEE is a useful local research reference implementation. It is not yet a demonstrated distributed evaluation service, a Byzantine-secure protocol, or a validated patentable invention. The strongest next step is to test its decision-making hypothesis before expanding deployment infrastructure.

Reviewed baseline: GitHub main `286ecc85513865d3da66fd6b758d5595bc7061ca`, plus the corresponding local source. Prior evidence: 118 tests and four successful Python/OS CI jobs. Those are valuable correctness checks, not evidence of production capacity. This review adds deterministic boundary probes, source inspection and an architectural plan; it does not implement the proposed service or run a load test.

Reproduce fresh probes from the repository root:

```powershell
python evidence/redteam-2026-09-17/probes.py
```

Requires the existing security extra. Results and SHA-256 hashes are in [results.json](../evidence/redteam-2026-09-17/results.json). No live service was attacked. Prior source snapshots remain unchanged.

## What exists at ground level

1. Clients are primarily synthetic logical participants in one process. Prediction-array adapters exist; integrated real federated training/evaluation workloads do not.
2. A semantic state contains counts, a dense confusion matrix, calibration bins and floating sums. Exact fields preserve counts; lossy fields have encoder-declared error certificates.
3. A capsule binds payload bytes to identity/round/model/configuration and witness metadata. Optional Ed25519 establishes provenance. It does not establish that the underlying data, predictions, claimed support or error certificate is truthful.
4. Admission gates and evidence quorum select reports. Metrics describe the admitted population. Evidence weights and diversity rules are not Byzantine consensus or a statistical guarantee about excluded clients.
5. Precision upgrades and selective reevaluation operate in a coupled synthetic study. Persistent replay, keys and an undo ledger exist as components; they are not one crash-safe distributed transaction protocol.
6. The UI is a bounded loopback experiment console. It is not an authenticated remote ingestion service or persistent operations dashboard.

## Fresh observations

| Probe | Observed result | Correct interpretation |
|---|---|---|
| Four enrolled clients sign fabricated but structurally valid statistics | Accept, reported mean loss 0.1 | Authentication cannot distinguish these from honest reports. A hypothetical true loss of 0.9 is deliberately withheld from the coordinator; this is a trust-boundary demonstration, not proof of a cryptographic flaw. |
| Four unsigned reports submitted with signatures required | Four payload decodes, four rejections | Expensive decoding happens before authentication. Remote exposure would create unnecessary unauthenticated work. |
| Three perfect clients admitted out of four equally sized expected clients | Accept at accuracy 1.0, coverage 0.75 with explicitly configured minimum 0.75 | Correct for the admitted population. If the missing client is entirely wrong, full-population accuracy is 0.75 and fails an 0.8 threshold. |
| Count v8 benchmark reference decisions | 80/80 controls and 560/560 ablations have reference `accept` | This corpus cannot measure false acceptance of genuinely unacceptable models. Wrong decisions and abstentions remain useful, but answer a narrower question. |

## Risk register and questions to challenge the design

Severity describes consequences under the stated deployment, not an assertion that the loopback demo is currently exposed.

| ID / priority | Red-team question | Evidence or unresolved assumption | Required response and acceptance evidence |
|---|---|---|---|
| RT01 / P0, scientific validity | Can a bad model pass? Are false rejection and abstention measured separately? | All 640 v8 references accept. | Add both sides of every threshold, exact-boundary cases and independently computed oracles; report false accept, false reject, abstain and coverage separately. |
| RT02 / P0, decision meaning | Does rejecting suspicious or slow clients hide the population we most need to evaluate? | Admission changes the measured population; demonstrated missing-client counterexample. | Explicit population contract and bounded missingness intervals. Stratified coverage and subgroup errors; never silently rename admitted metrics as global metrics. |
| RT03 / P0, insider security | What stops an enrolled client lying consistently about data, support, witness and codec error? | Valid signatures authenticate fabricated reports. Encoder certificates assume honesty. | State the trust model. Add source commitments and independent audits where feasible; quantify residual attacks. Do not promise arbitrary malicious-client correctness. |
| RT04 / P1, resource exhaustion | How much CPU/RAM can an unauthenticated report or a valid malicious client consume? | Decode before signature; library materializes the submissions iterable; only per-payload limits. | Authenticate bounded envelopes before decode, then enforce count, expanded-size, dimension, per-client, per-round and global budgets. Test both outsider and enrolled-client floods. |
| RT05 / P1, stability | What happens when the process dies after replay admission but before a durable decision? | Replay is committed separately; aggregate incompatibility can consume sequences. Study uses in-memory ledger. | One transaction for acceptance/version/budget/action intent, durable outbox and restart reconciliation; crash injection at each boundary. |
| RT06 / P1, scalability | Does each small correction rescan all clients? | Study calls full evaluation for each action. Cache avoids decoding but not repeated admission/aggregation; potentially quadratic work across O(N) actions. | Incremental versioned contributions, stable reductions and operation-count tests against batch reference. |
| RT07 / P1, server load | Are eight HTTP workers eight concurrent evaluation workers? | Console has eight connection workers but one trial lock; request timeout is not a CPU deadline. | Isolated bounded worker processes, finite queue, deadlines, cancellation, quotas and overload responses. Measure queue wait and execution separately. |
| RT08 / P1, bandwidth | Are savings still present after signatures, retries, model transfer and network headers? | Study counts application messages, not end-to-end wire traffic. Some compression comparisons are proxies. | Measure uplink/downlink at application and transport layers; include recovery, TLS setup/amortization and model distribution. Compare full precision plus compression first. |
| RT09 / P1, dimensionality | What if the task has 1,000 classes or many metrics? | Dense confusion matrix is O(C²); allocator explores 4^m codec choices for m lossy fields (currently three). | Limit schema dimensions; evaluate sparse/count-only alternatives with explicit lost capabilities; bounded allocator with small-case optimality oracle. |
| RT10 / P1, network failure | Are late, duplicate, reordered and partitioned messages harmless? | Current network model is synthetic independent events, not actual sockets or controller integration. | Transport emulator and real multi-host tests, closed-round epochs, idempotency, retry reserves and bounded late-message handling. |
| RT11 / P1, identity operations | Can revoked keys remain usable in another worker? Can one owner create many groups? | Local key registry caches; no cross-process invalidation or distributed enrollment. | Administrator-controlled identity/group enrollment, revocation epochs, rotation and fail-closed stale registry policy. |
| RT12 / P1, storage growth | Do replay rows, audit events and versions grow forever? What about concurrent writers? | Replay expiry does not itself provide pruning; SQLite single-writer design. | Retention tied to closed epochs, bounded compaction and backup/restore tests. Keep SQLite single-owner; migrate only for demonstrated multi-writer needs. |
| RT13 / P1, statistical validity | Does repeatedly checking and adaptively selecting evidence invalidate confidence claims? | Current codec uncertainty is not sampling or population uncertainty. | Keep uncertainty types separate; use justified sequential inference only when its sampling assumptions hold. Model-selection reuse needs separate holdout policy. |
| RT14 / P1, privacy and impact | Do per-client diagnostics leak sensitive small groups? Does filtering penalize weak networks? | No DP or secure aggregation guarantee. Group-based admission can exclude legitimate non-IID clients. | Data minimization, access/retention rules, consent and subgroup impact analysis. Treat privacy additions as separate threat models, not checkboxes. |
| RT15 / P1, innovation | Does the coupled mechanism outperform simple alternatives at equal error, coverage and cost? | Sensitivity ablation is not uniformly better; locality byte gains in the synthetic fault case are small. | Matched-budget real workloads, strong baselines and component-interaction ablations. Stop or simplify if advantage disappears. |
| RT16 / P2, operations/UI | Can an operator explain, reproduce, cancel and recover a decision? | UI runs local experiments; no durable job history or production observability. | Persistent decision receipts, source/version manifests, queue state, reasons for abstention, resource use and recovery view. |

## Capacity and bandwidth reasoning

These are analytical estimates, not measured service capacity.

- A dense uint64 confusion matrix alone requires `8*C*C` raw bytes: 80,000 bytes at 100 classes and 8,000,000 at 1,000 classes. Compression depends on sparsity; JSON/base64 framing and decoded-size limits also matter. The current default approximately 1 MB payload limit makes large dense schemas problematic.
- For N clients per round and round interval T seconds, average report arrival rate is `N/T`. Bursts can be much larger. A stable worker pool requires arrival rate below service capacity; queue limits must still handle bursts. Eight socket handlers do not imply eight CPU slots.
- With state dimension D and O(N) refinements, full rescans can approach O(N²D). A balanced reduction tree can replace one contribution in O(D log N), with O(ND) retained state and periodic reference rebuilds. Memory then becomes an explicit tradeoff.
- Account for `B_total = B_model + B_initial + B_challenge + B_actions + B_retries + B_security/framing`. Separate model distribution from evaluation traffic so a tiny evaluation saving is not presented as a large training saving.
- Existing 10/50/100/500-client timing records are single observations. The 500-client cached observation near 2 seconds does not establish p99 latency, saturation throughput or sustained memory use. The 128 HTTP trials are boundary tests, not a concurrent soak test.

## Innovation and evidence limits

Adaptive precision is established prior art: [DAdaQuant, ICML 2022](https://proceedings.mlr.press/v162/honig22a.html) adapts quantization across time and clients for federated training. Distributed evaluation/calibration also exists: [Cormode and Markov, 2023](https://arxiv.org/abs/2210.12526). These works are relevant neighbors, not interchangeable baselines for every EQEE decision task.

The defensible research hypothesis is narrower: **at a fixed decision-risk and coverage target, choosing precision upgrades versus selective reevaluation from attributed uncertainty and actual resource costs can reduce total cost relative to strong static and adaptive baselines.** Version-consistent durable replacement makes this hypothesis operationally meaningful. Neither novelty nor patentability follows from combining those ingredients; compare claims and empirical interactions explicitly.

Resource controls should address time, memory, concurrency and spend, consistent with [OWASP API4](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/). SQLite remains appropriate for a single coordinator, but [WAL documentation](https://www.sqlite.org/wal.html) explains the single-writer/shared-memory limits relevant to multi-host designs. Statistical sequential guarantees need their own assumptions; see [Howard et al., confidence sequences](https://arxiv.org/abs/1810.08240).

## Recommended next decision

Prioritize a rigorous research prototype with a path to cross-organization evaluation. First repair the experimental contract and negative controls; then prove a benefit on real prediction data. Only then build the larger service. Avoid adding RL scheduling, blockchain, secure aggregation or hardware attestation unless a measured need and compatible threat model justify them.

See the [enhanced design](superpowers/specs/2026-09-17-eqee-enhanced-design.md) and [implementation plan](superpowers/plans/2026-09-17-eqee-enhancement-plan.md). Planned work remains unimplemented.
