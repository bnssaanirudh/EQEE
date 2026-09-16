# Initial measured smoke results

Run: `python -m eqee.demo --config configs/smoke.json --out runs/initial-smoke`.
Source commit: `cab8e36f43cad80f14e1108808d61ab1e07f6110`, clean at execution.
Environment: Python 3.12.14, Windows 11. Runtime dependencies: Python standard library.
Configuration: 20 logical clients, seeds 7/11/19/23/31, six scenarios, three methods, 90 method-runs. Raw outputs are preserved in `evidence/initial-smoke/`.

| Method | Runs | Decision flips | Abstentions | Precision upgrades | Mean total application bytes |
|---|---:|---:|---:|---:|---:|
| Full binary64 | 30 | 0 | 0 | 0 | 15,193.77 |
| Uniform FP16 | 30 | 5 | 0 | 0 | 14,953.77 |
| Coupled interval refinement | 30 | 0 | 0 | 49 | 15,324.57 |

All five FP16 flips occur in the intentionally constructed threshold scenario. Coupled refinement changes only loss blocks, averaging 49% of admitted nodes in that scenario; count blocks remain untouched. This is a controlled numerical fixture, not a held-out demonstration of generalization. Full precision already has zero flips.

For threshold cases, mean total bytes are 15,194 (full), 14,954 (FP16) and 17,178.8 (coupled). Recovery therefore costs more than full precision here. Even over all scenarios, coupled mean bytes exceed full precision. Scalar payloads are tiny relative to metadata and challenge overhead; this result does not support a communication-efficiency claim. Larger block workloads and optimized transport must be evaluated without hiding overhead.

All 90 rows obey `total_bytes = initial_bytes + recovery_bytes <= 200000`; all recorded ledger chains verify. Unit tests separately cover a one-byte budget that abstains without sending messages. Stale model, altered witness, replay and dropout are synthetic fixtures with a trusted reference, not real adversarial validation.

Verification: 15 unit tests passed, including 10,000 generated numeric vectors across four numeric codec modes (40,000 encode/decode checks), exact large integer transport, malformed packets, evidence admission, normalized caps, low-evidence-majority fixture, ledger inverse/conflict and deterministic experiment outputs excluding timing. Numeric-vector tests do not satisfy the full three-semantic-state-type TRL gate.

## Limitations

Only scalar loss sums and exact sample counts participate in the demo; the general allocator is tested separately and is not wired into a full entropy/sensitivity/risk controller. Error bounds are honest-encoder measurements and are not verified against private data. Probe arithmetic is synthetic, not a PyTorch model. Timing is local sequential smoke runtime, not network or production latency. No confidence interval or statistical superiority is claimed for this constructed suite. A2–A5, durable persistence, real locality DAG, complete ablations and real datasets remain open.
