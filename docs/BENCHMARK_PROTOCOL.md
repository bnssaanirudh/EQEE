# Benchmark protocol

Status: proposed preregistration; final thresholds must be frozen before held-out runs.

## Research questions

H1: At a matched total byte budget, field-sensitive coding reduces semantic errors relative to legal uniform coding.
H2: Common runtime probes distinguish injected execution inconsistency from legitimate non-IID metric variation.
H3: Coupling quorum/witness signals to scoped precision recovery improves decision reliability or recovery cost beyond an uncoupled encoder plus quorum.
H4: Versioned compensation prevents destructive recovery conflicts without unacceptable latency.
None of these hypotheses is established by the smoke suite.

## Ground truth and estimands

Reference metrics derive from exact integer sufficient statistics and binary64 sums on identical model, data and client subsets. Also report the original population metric and excluded sample mass: filtering clients changes the estimand. Accuracy = sum(correct)/sum(count), not a mean of client percentages. Define calibration, per-class and deployment thresholds in config before final traces. Separate invalid runtime acceptance from whether a population metric passes a threshold.

Report error and coverage together. An always-abstaining controller must not win by having zero decision flips. Use (wrong decisions / all rounds), (wrong decisions / nonabstaining rounds), acceptance coverage, abstention rate, runtime false accept/reject and weighted excluded population mass.

## Experimental ladder

1. Unit/analytic state fixtures and seeded property tests: >=10,000 vectors, >=3 state classes, >=4 codecs.
2. Synthetic clients: N={10,20,50,100,500}; equal and skewed support; independent fault traces; coverage and quorum stress.
3. FEMNIST natural writer partitions, CIFAR-10 Dirichlet alpha={0.1,0.3,1}, Shakespeare natural partitions; add CIFAR-100 and optional StackOverflow only later. Record dataset license and content hashes. Train or load fixed models independently of evaluation splits.
4. Flower integration, then heterogeneous multi-host/network emulation.

## Baseline registry

| Family | Required variants | Current implementation |
|---|---|---|
| Compression | C0 full; C1 zstd-only; C2 legal FP16; C3 legal INT8; C4 entropy-only; C5 sensitivity-only; C6 adaptive quantization analogue; C7 full EQEE | Full and FP16 scalar-sum smoke modes. Four standalone numeric codecs. Coupled interval refinement is a partial prototype, not C7. |
| Aggregation | Q0 equal; Q1 sample count; Q2 inverse CI; Q3 robust median/trimmed; Q4 history; Q5 evidence quorum | Simplified bounded evidence quorum for runtime validity only. |
| Ablations | A0 no entropy; A1 no sensitivity; A2 no witness; A3 no evidence weighting; A4 no feedback; A5 no locality; A6 no reversible controller | Full/FP16/coupled demonstration; complete ablations pending. |

Do not force exact counts through FP16/INT8 in a baseline. Label training-update quantizers adapted to evaluation state as analogues rather than exact paper reproductions. Use the same entropy backend and serialization envelope across fair codec comparisons.

## Fault matrix

Inject stale model, stale graph/config, seed mismatch, FP16/FP32 mode mismatch, operator-order nondeterminism, altered preprocessing, corrupted payload, replay, duplicate identity, dropout, delay/loss, metric inflation, label noise, imbalance and low-evidence collusion. Include no-fault but highly heterogeneous controls. The smoke suite covers stale model, altered synthetic witness, replay and dropout, plus a deliberately chosen threshold case. No malicious-truth or real-runtime detection claim follows from it.

## Measurements and budget

Use actual serialized initial payload + metadata + challenge broadcasts + requests + responses + retries. Add authentication/network framing in network experiments. Report payload-only cost separately. Count CPU re-evaluation, encoder/decoder latency, p50/p95/p99 total round time, memory, decision flips, worst-class deviation, recovery scope, detection confusion matrices, rollback success and detection delay. Record overhead even when the method is worse.

Budget sweeps: 25%,50%,75%,100% of the full protocol reference, plus an explicitly separate recovery reserve policy. Report infeasible and abstained rounds rather than silently dropping them. Deterministic config controls action caps, minimum quorum, tolerance and precision floors.

## Statistics and leakage controls

At least five independent partition/run seeds; increase replication based on pilot variance before final evaluation. Tune only on development partitions and development fault traces. Freeze settings, then run paired methods on held-out traces. Bootstrap paired effects over independent runs/partitions, not correlated clients as if independent. Report mean, SD and 95% intervals; adjust or label exploratory multiple comparisons. Keep latency warmup and timed trials explicit. Five seeds are a minimum, not proof of adequate power.

Decision criterion proposal: coupling merits further development if its paired error reduction has a 95% interval excluding zero at matched bytes and comparable acceptance coverage, or it reduces recovery cost without worsening prespecified reliability. Specify meaningful effect thresholds from application requirements before final runs. If A4 performs equally well, weaken the coupling claim rather than tune the test set.

## Run bundle

Required: config, source/commit hashes, environment lock, dataset/model/partition hashes, raw per-round metrics, accepted/rejected evidence reasons, action ledger, reproduction scripts, plots and uncertainty tables. Smoke bundles currently supply config, source hashes, environment, CSV, summary and in-memory ledger trace; they do not contain dataset/model benchmarks or publication plots.
