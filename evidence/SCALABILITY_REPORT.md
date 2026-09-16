# Scalability and issue review

Date: 2026-09-15. This report covers the dependency-free reference simulator, not a distributed deployment.

## Measured check

The 500-client healthy FP16 case completed in the test suite in under two seconds on the development machine, admitted all 500 reports, reached `accept`, and produced a verifiable ledger. The test is a regression guard against accidental super-linear behavior, not a production latency target. Existing 20-client smoke results remain the reproducibility reference.

## Complexity assessment

Per round, capsule admission, serialization and packet storage are O(N) in clients; quorum scoring is O(N); field allocation is O(F * K) for F fields and K legal representations. The current in-memory implementation retains O(N * payload) state and ledger entries. A future persistent coordinator must batch writes, bound replay windows, stream payloads, and avoid loading all historical entries into memory.

## Issues found and dispositions

1. Metadata dominates scalar payloads, so recovery can cost more than full precision. The smoke report records this negative result. Fix direction: larger typed blocks, compact canonical framing, and matched-budget comparisons.
2. The current demo's coupled mode refines scalar loss blocks; it does not yet execute a general dependency graph. T02/T10 remain open.
3. The in-memory ledger is not durable and is single-process. T11 requires SQLite transactions, crash-boundary tests and restart recovery.
4. Evidence scores are bounded application heuristics. They do not prove private-data truth, Sybil resistance or Byzantine agreement. This remains an explicit trust boundary.
5. Witness tolerance is synthetic and scalar. T08 must calibrate multi-runtime probes and held-out faults.
6. The current test threshold is a two-second local guard. It must not be cited as a network or production SLO.
7. A large client population can make JSON metadata and per-client packets expensive. T06/T16 should add canonical binary framing, streaming ingestion, admission backpressure and resource limits before multi-host trials.

## Next scalability gates

- 1,000 and 10,000 simulated clients with bounded memory measurements.
- Network emulation with delay/loss and application plus framing byte accounting.
- Persistent ledger throughput, restart correctness and compaction policy.
- Stress tests for malformed oversized packets and replay-window exhaustion.
- Comparison of batch, streaming and shard-local quorum aggregation with identical decisions.
