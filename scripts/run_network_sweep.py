"""Run a reproducible seeded delay/loss/dropout sweep for local profiling."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eqee.network import NetworkPolicy, simulate_network, summarize_network


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=8)
    args = parser.parse_args(argv)
    if args.repetitions < 3 or args.rounds < 2:
        parser.error("repetitions must be >= 3 and rounds must be >= 2")
    if args.out.exists():
        parser.error("output already exists")

    run_config = {
        "client_sizes": [10, 50, 100, 500],
        "rounds": args.rounds,
        "repetitions": args.repetitions,
        "payload_bytes": 512,
        "policy": {
            "base_delay_ms": 20,
            "jitter_ms": 5,
            "loss_probability": 0.02,
            "dropout_probability": 0.01,
        },
    }
    raw = []
    for clients in (10, 50, 100, 500):
        fault_count = max(1, clients // 10)
        fault_nodes = tuple(str(index) for index in range(fault_count))
        fault_round = args.rounds // 2
        for repetition in range(args.repetitions):
            seed = 7001 + clients * 31 + repetition
            policy = NetworkPolicy(base_delay_ms=20, jitter_ms=5,
                                   loss_probability=.02,
                                   dropout_probability=.01, seed=seed)
            events = simulate_network(
                client_count=clients, rounds=args.rounds,
                payload_bytes=512, policy=policy,
                fault_nodes=fault_nodes, fault_round=fault_round,
            )
            summary = summarize_network(
                events, client_count=clients, rounds=args.rounds,
                fault_nodes=fault_nodes, fault_round=fault_round,
            )
            raw.append({"clients": clients, "repetition": repetition,
                        "seed": seed, **summary})

    summaries = []
    for clients in (10, 50, 100, 500):
        selected = [row for row in raw if row["clients"] == clients]
        summaries.append({
            "clients": clients,
            "runs": len(selected),
            "delivery_rate_mean": statistics.mean(row["delivery_rate"] for row in selected),
            "delay_p50_mean_ms": statistics.mean(row["delay_p50_ms"] for row in selected),
            "delay_p95_mean_ms": statistics.mean(row["delay_p95_ms"] for row in selected),
            "delay_p99_mean_ms": statistics.mean(row["delay_p99_ms"] for row in selected),
            "missing_messages_mean": statistics.mean(row["missing_messages"] for row in selected),
            "fault_detection_delay_rounds": [row["fault_detection_delay_rounds"] for row in selected],
            "application_bytes_mean": statistics.mean(row["application_bytes"] for row in selected),
        })

    args.out.mkdir(parents=True)
    (args.out / "raw.json").write_text(
        json.dumps(raw, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    (args.out / "summary.json").write_text(
        json.dumps({
            "summary": summaries,
            "scope": "single-process seeded link model; fixed 512-byte application messages",
            "limitations": [
                "no wall-clock sleeps, queues, retries or process RSS",
                "dropout/delay signal is transport-observable and is not a controller detection claim",
                "fault nodes are synthetic and do not represent heterogeneous hosts",
            ],
        }, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    artifacts = ("raw.json", "summary.json")
    manifest = {
        "config": run_config,
        "source_sha256": {
            "network.py": hashlib.sha256(
                (PROJECT_ROOT / "eqee" / "network.py").read_bytes()
            ).hexdigest(),
            "run_network_sweep.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        },
        "artifact_sha256": {
            name: hashlib.sha256((args.out / name).read_bytes()).hexdigest()
            for name in artifacts
        },
        "scope": "local network fault-injection evidence; no end-to-end deployment claim",
    }
    (args.out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
