"""Seeded confusion-matrix evaluation for operator witnesses."""

import argparse
from collections import Counter
import json
from pathlib import Path

from .witnesses import (
    calibrate_tolerance,
    classify_witness,
    localize_witness,
    operator_witness,
)


COMPONENTS = ("preprocessing", "numeric_mode", "operator_order", "reduction")


def run_witness_matrix(seeds):
    seeds = tuple(seeds)
    if not seeds or any(type(seed) is not int for seed in seeds):
        raise ValueError("integer seeds are required")
    confusion = Counter({"tp": 0, "tn": 0, "fp": 0, "fn": 0})
    detected = Counter()
    totals = Counter()
    localizations = Counter()
    for seed in seeds:
        reference = operator_witness(seed, mode="f64")
        tolerance = calibrate_tolerance(
            reference, (operator_witness(seed, mode="f64"),),
            absolute_floor=1e-10,
        )
        candidates = {
            "honest": operator_witness(seed, mode="f64"),
            "numeric_mode": operator_witness(seed, mode="f16"),
            "preprocessing": operator_witness(seed, preprocessing="scale"),
            "operator_order": operator_witness(seed, order="reverse"),
            "seed": operator_witness(seed + 10_000),
        }
        for fault, candidate in candidates.items():
            truth_fault = fault != "honest"
            predicted_fault = classify_witness(reference, candidate, tolerance) == "divergent"
            confusion[
                "tp" if truth_fault and predicted_fault
                else "fn" if truth_fault
                else "fp" if predicted_fault
                else "tn"
            ] += 1
            if truth_fault:
                totals[fault] += 1
                detected[fault] += int(predicted_fault)
            if predicted_fault:
                for component in localize_witness(
                    reference, candidate, tolerance, COMPONENTS
                ):
                    localizations[f"{fault}:{component}"] += 1
    by_fault = {
        fault: {
            "detected": detected[fault],
            "total": totals[fault],
            "rate": detected[fault] / totals[fault],
        }
        for fault in ("numeric_mode", "preprocessing", "operator_order", "seed")
    }
    true_positive_rate = confusion["tp"] / max(1, confusion["tp"] + confusion["fn"])
    false_positive_rate = confusion["fp"] / max(1, confusion["fp"] + confusion["tn"])
    return {
        "seeds": len(seeds),
        "confusion": dict(confusion),
        "true_positive_rate": true_positive_rate,
        "false_positive_rate": false_positive_rate,
        "by_fault": by_fault,
        "localization_counts": dict(sorted(localizations.items())),
        "scope": "deterministic synthetic arithmetic probes",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--seeds", type=int, default=100)
    args = parser.parse_args(argv)
    if args.seeds < 1 or args.out.exists():
        parser.error("positive seeds and a new output path are required")
    result = run_witness_matrix(range(args.seeds))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
