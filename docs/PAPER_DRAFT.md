# EvidenceQuorum-backed EntropyEncoder: working paper draft

Status: internal engineering draft, 2026-09-16. This document reports the
current local reference implementation. It is not a publication, patent
application, novelty opinion or TRL certification.

## Abstract

Federated evaluation can make a wrong deployment decision when a client sends
low-precision sufficient statistics or when its evaluation operators disagree
with the coordinator. EQEE combines typed additive evaluation state, bounded
numeric transport, runtime witness checks, coverage-aware evidence quorum and
locality-scoped precision/re-evaluation actions. The reference implementation
is dependency-free and preserves exact count fields while attaching honest
encoder error bounds to threshold decisions. In a constructed 20-client
synthetic protocol, the full controller corrected the injected threshold and
runtime-loss cases without wrong decisions, while removing feedback abstained
and removing witness accepted the deliberately faulty runtime case. Removing
sensitivity did not improve the decision outcome and reduced bytes in this
fixture. These results are mechanism checks, not evidence of superiority: the
study has no trained models, real partitions, network hosts or matched-spend
held-out confirmation.

## 1. Problem and design

The system represents evaluation as mergeable sufficient statistics: loss and
Brier sums, exact sample/correct counts, confusion matrices, class support and
calibration bins. A canonical payload binds those statistics to a SHA-256
digest. A typed transport frame enforces wire and expanded-size limits; exact
count blocks use uint64 encoding and the three lossy numeric blocks use a
policy-selected codec. The coordinator propagates the honest reconstruction
bound into an interval decision and abstains when that interval crosses the
configured threshold.

Runtime evidence is a separate validity signal. A capsule binds node, round,
challenge, model, config, freshness and a public witness. A quorum applies
minimum-node, group-coverage and normalized-influence gates. The protocol
study then uses A1 full-precision refinement and A2 graph-scoped source
recomputation, with a local reversible action ledger.

## 2. Experimental protocol

`configs/benchmark.json` fixes 20 seeds, 20 clients and a 100,000-byte ceiling.
The executed protocol contains four scenarios: healthy, near-threshold
quantization, an injected runtime loss offset and a low-evidence negative-vote
majority. Each scenario has a full control and independently executed A0–A6
feature-removal runs. Source and fault traces are hashed per seed. The raw
bundle and archived source are in `evidence/protocol-study-v6/`.

The network supplement (`evidence/network-sweep-v3/`) uses a seeded synchronous
link model at 10, 50, 100 and 500 clients, eight rounds and five repetitions,
with fixed 512-byte application messages, 20 ms base delay, 5 ms jitter, 2%
message loss and 1% round dropout. It records application bytes, delivery rate,
delay percentiles and a transport-observable injected-dropout signal.

## 3. Results

### 3.1 Protocol mechanism checks

| Scenario / method | Wrong | Abstain | Mean bytes | Executed action |
|---|---:|---:|---:|---|
| Healthy / full | 0/20 | 0/20 | 16,208.2 | none |
| Healthy / no entropy | 0/20 | 0/20 | 24,591.0 | raw frames |
| Threshold / full | 0/20 | 0/20 | 28,656.5 | 320 A1 refinements |
| Threshold / no feedback | 0/20 | 20/20 | 16,302.0 | safe abstention |
| Runtime fault / full | 0/20 | 0/20 | 19,273.0 | 80 A2 recomputations |
| Runtime fault / no witness | 20/20 | 0/20 | 16,204.8 | fault unchecked |
| Runtime fault / no locality | 0/20 | 0/20 | 19,393.6 | broad-field recovery |
| Low-evidence majority / full | 0/20 | 0/20 | 16,232.2 | evidence-weighted vote |
| Low-evidence majority / equal votes | 0/20 | 20/20 | 16,232.2 | insufficient agreement |

The no-sensitivity ablation had zero wrong decisions and averaged 28,222.1
bytes in the threshold scenario. This is a negative result for a sensitivity
benefit in the constructed fixture. Removing reversibility left controller
state uncompensated in all 20 threshold and all 20 runtime-fault runs.

### 3.2 Network supplement

The sweep's mean delivery rates were 0.905, 0.909, 0.908 and 0.913 for 10,
50, 100 and 500 clients. Mean p50/p95/p99 delivered delays were approximately
19.95/24.31/24.64 ms, 19.99/24.52/24.91 ms, 20.00/24.49/24.88 ms and
20.04/24.50/24.89 ms respectively. These numbers describe the seeded link
model only; they do not measure EQEE controller latency or host-to-host
throughput.

## 4. Interpretation and statistical limits

The protocol rows demonstrate that the implementation executes the intended
control paths and preserves source/fault identity across ablations. They do
not demonstrate a communication advantage. All methods share a ceiling but
spend different bytes, the faults are constructed, and the stored losses are
synthetic. The older scalar C2/C7 paired result has a bootstrap error-reduction
interval containing zero. No result here establishes novelty, inventive step,
patentability, TRL maturity or production reliability.

## 5. Reproduction

From `C:\Users\aniru\Documents\EQEE`:

```powershell
python -m unittest discover -s tests -v
python -m eqee.benchmark --config configs/benchmark.json --out runs/protocol-new
python scripts/run_network_sweep.py --out runs/network-new
```

The protocol bundle contains config, source snapshots and SHA-256 hashes. Its
archived replay was checked byte-for-byte in
`evidence/protocol-study-v6/reproduction-check.json`. The network bundle has
the same source/artifact hash pattern in `evidence/network-sweep-v3/manifest.json`.

## 6. Required next experiments

Before making a scientific or patent claim, run a preregistered matched-spend
study on independent real partitions (for example FEMNIST, CIFAR-10/100 and
Shakespeare), separate model/evaluation data, at least five held-out seeds,
complete C0–C7 baselines, Flower integration and heterogeneous hosts. Report
coverage, excluded support, accuracy, calibration/Brier error, class-level
stress, delay/loss/retry cost, crash recovery and uncertainty intervals. Have
an IP professional assess the claim chart and record the actual human
inventors, jurisdictions and contribution dates.
