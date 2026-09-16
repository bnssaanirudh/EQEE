"""Measure local benchmark scaling; writes raw and summarized JSON."""

import argparse
import json
from pathlib import Path
import statistics
import sys
import time
import tracemalloc

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from eqee.benchmark import run_matrix


def percentile(values, probability):
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = probability * (len(ordered) - 1)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args(argv)
    if args.repetitions < 3:
        parser.error("repetitions must be at least 3")
    if args.out.exists():
        parser.error("output already exists")
    raw = []
    for clients in (10, 50, 100, 500):
        for repetition in range(args.repetitions):
            seed = 2003 + clients * 17 + repetition
            tracemalloc.start()
            cpu_start = time.process_time()
            wall_start = time.perf_counter()
            bundle = run_matrix(
                seeds=(seed,), clients=clients,
                budget_bytes=max(100_000, clients * 20_000),
            )
            wall_ms = (time.perf_counter() - wall_start) * 1000
            cpu_ms = (time.process_time() - cpu_start) * 1000
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            raw.append({
                "clients": clients,
                "repetition": repetition,
                "seed": seed,
                "wall_ms": wall_ms,
                "cpu_ms": cpu_ms,
                "peak_bytes": peak,
                "compression_application_bytes": sum(
                    row["total_bytes"] for row in bundle["compression"]
                ),
                "method_runs": len(bundle["compression"])
                    + len(bundle["aggregation"]) + len(bundle["ablations"]),
            })
    summary = []
    for clients in (10, 50, 100, 500):
        selected = [row for row in raw if row["clients"] == clients]
        walls = [row["wall_ms"] for row in selected]
        cpus = [row["cpu_ms"] for row in selected]
        summary.append({
            "clients": clients,
            "runs": len(selected),
            "wall_p50_ms": percentile(walls, 0.50),
            "wall_p95_ms": percentile(walls, 0.95),
            "wall_p99_ms": percentile(walls, 0.99),
            "cpu_mean_ms": statistics.mean(cpus),
            "peak_ram_max_bytes": max(row["peak_bytes"] for row in selected),
            "application_bytes_mean": statistics.mean(
                row["compression_application_bytes"] for row in selected
            ),
        })
    args.out.mkdir(parents=True)
    (args.out / "raw.json").write_text(
        json.dumps(raw, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    (args.out / "summary.json").write_text(
        json.dumps({
            "summary": summary,
            "scope": "single-process synthetic benchmark matrix",
            "limitations": [
                "tracemalloc measures Python allocations, not total process RSS",
                "no network, transport framing, trained model, or GPU",
                "detection delay is not defined for this synchronous fixture",
            ],
        }, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    raise SystemExit(main())
