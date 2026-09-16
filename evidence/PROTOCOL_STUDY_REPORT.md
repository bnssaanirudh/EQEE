# Executed protocol study v3

Run date: 2026-09-16. Source/config snapshots and raw CSVs are in
`protocol-study-v3/`. Reproduce with:

```powershell
python -m eqee.benchmark --config configs/benchmark.json --out runs/protocol-reproduction
```

This bundle contains 160 scalar compression rows, 120 scalar aggregation rows,
80 full protocol runs, and 560 independently executed protocol ablation runs.
There are 20 seeds and 20 clients. The protocol scenarios are healthy,
near-threshold quantization, an injected runtime loss offset, and a majority
of low-evidence negative runtime votes. The protocol uses actual typed frames,
zlib compression, capsule envelopes, request/response byte accounting, an
in-memory action ledger and the main RoundController.

## Observed mechanism checks

Each row below covers 20 runs of the named scenario. Costs are average total
application bytes, including challenges, envelopes, requests and responses.

| Scenario / method | Wrong decisions | Abstentions | Average bytes | Observation |
|---|---:|---:|---:|---|
| Healthy / full | 0 | 0 | 16,208.2 | Baseline control. |
| Healthy / no entropy | 0 | 0 | 24,591.0 | Removing actual zlib raises bytes in this repetitive synthetic schema. |
| Threshold / full | 0 | 0 | 28,656.5 | 320 precision actions across 20 runs. |
| Threshold / no feedback | 0 | 20 | 16,302.0 | Safe abstention without refinement; zero wrong decisions alone would hide this availability difference. |
| Runtime fault / full | 0 | 0 | 19,273.0 | 80 actual local loss recomputations across 20 runs. |
| Runtime fault / no witness | 20 | 0 | 16,204.8 | Deliberately exercised fault path is unchecked. |
| Runtime fault / no feedback | 0 | 20 | 16,204.8 | Invalid runtime reports reduce coverage. |
| Runtime fault / no locality | 0 | 0 | 19,393.6 | Recomputes all three lossy fields, raising recovery work and bytes. |
| Low-evidence majority / full | 0 | 0 | 16,232.2 | Evidence weights affect runtime votes; metric statistics stay sample weighted. |
| Low-evidence majority / equal runtime votes | 0 | 20 | 16,232.2 | Insufficient agreeing evidence under equal weights. |

Disabling reversibility leaves changed controller state uncompensated in all
20 threshold and all 20 runtime-fault runs. Other decision metrics can remain
identical: reversibility is measured through restoration, not artificially
counted as an accuracy improvement. Disabling sensitivity does not worsen the
decision outcomes in this fixture; it lowers the average threshold bytes to
28,222.1. This is a negative result for a sensitivity-benefit claim.

## Limits and interpretation

These are constructed, locally executed mechanism tests. Stored example losses
are synthetic; no trained network or remote clients participate. The witness
fault is intentionally coupled to a known loss-operator fault. It does not show
detection of faults outside the probe path. Error certificates are trusted
honest-encoder bounds. The ledger test compensates local state, not spent CPU
time or transmitted bytes.

All methods have a 100,000-byte ceiling; they do not spend equal bytes. Seeds
from earlier scalar experiments were reused, so this is exploratory protocol
validation. It does not establish patentability, full C7 performance, a TRL
gate, or statistical superiority on independent real workloads.

The older scalar experiment remains visible: C2 had one wrong decision in 20
runs and C7 had none, with a bootstrap error-reduction interval including zero.
C7 used more bytes than binary64. Scalar C1/C4/C5/C6 remain proxy baselines and
are excluded from claims about complete baseline coverage.
