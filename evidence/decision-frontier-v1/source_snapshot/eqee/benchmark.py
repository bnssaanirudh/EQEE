"""Deterministic synthetic benchmark matrix for EQEE mechanisms.

The legacy scalar C1/C4/C5/C6 comparisons retain explicit proxy labels.
Protocol ablations execute independently using the typed state pipeline.
"""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import platform
import random
import zlib

from .aggregation import AggregateReport, aggregate_reports
from .codec import decode, encode
from .protocol_study import ABLATION_FLAGS, SCENARIOS, run_protocol_trial


COMPRESSION_VARIANTS = {
    "C0": "binary64_reference",
    "C1": "zlib_binary64_proxy_for_zstd",
    "C2": "legal_binary16",
    "C3": "affine_uint8",
    "C4": "entropy_only_proxy",
    "C5": "sensitivity_only_binary32",
    "C6": "adaptive_quantization_proxy",
    "C7": "coupled_interval_refinement",
}

ABLATIONS = {
    "A0": "no_entropy",
    "A1": "no_sensitivity",
    "A2": "no_witness",
    "A3": "no_evidence_weighting",
    "A4": "no_feedback",
    "A5": "no_locality",
    "A6": "no_reversible_controller",
}


def _canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _states(seed: int, clients: int):
    if type(seed) is not int or type(clients) is not int or clients < 3:
        raise ValueError("seed must be an integer and clients must be at least 3")
    rng = random.Random(seed)
    target = 0.49998
    rows = []
    for index in range(clients):
        support = 80 + 10 * (index % 5)
        local_mean = target + rng.uniform(-0.0015, 0.0015)
        weights = [0.5 + rng.random() for _ in range(16)]
        scale = local_mean * support / math.fsum(weights)
        chunks = tuple(weight * scale for weight in weights)
        rows.append({
            "node": str(index),
            "group": f"g{index % 3}",
            "support": support,
            "chunks": chunks,
            "history": 0.5 + 0.5 * rng.random(),
            "evidence": 0.05 if index < max(1, clients // 5) else 0.8 + 0.2 * rng.random(),
            "ci": 0.005 + 0.01 * rng.random(),
        })
    total_support = sum(row["support"] for row in rows)
    oracle = math.fsum(math.fsum(row["chunks"]) for row in rows) / total_support
    correction = target - oracle
    for row in rows:
        per_chunk = correction * row["support"] / len(row["chunks"])
        row["chunks"] = tuple(value + per_chunk for value in row["chunks"])
    state_hash = hashlib.sha256(_canonical(rows)).hexdigest()
    return tuple(rows), state_hash


def _choose_packet(values, variant, threshold_distance):
    packets = {mode: encode(values, mode) for mode in ("f16", "u8", "f32", "f64")}
    if variant == "C0" or variant == "C1":
        return packets["f64"]
    if variant == "C2" or variant == "C7":
        return packets["f16"]
    if variant == "C3":
        return packets["u8"]
    if variant == "C4":
        return min(packets.values(), key=lambda packet: (packet.entropy, packet.nbytes, packet.error))
    if variant == "C5":
        return packets["f32"]
    # Adaptive proxy: refine near the decision boundary.
    return packets["f32"] if threshold_distance < 0.002 else packets["f16"]


def _wire_size(node, packet, count_packet, *, compress=False):
    payload = zlib.compress(packet.wire, level=9) if compress else packet.wire
    return len(_canonical({
        "node": node,
        "codec": "zlib" if compress else "raw",
        "values": payload.hex(),
        "count": count_packet.wire.hex(),
    }))


def _compression_trial(seed, clients, budget_bytes, variant):
    states, state_hash = _states(seed, clients)
    threshold = 0.49999
    total_support = sum(row["support"] for row in states)
    oracle = math.fsum(math.fsum(row["chunks"]) for row in states) / total_support
    reference = "accept" if oracle <= threshold else "reject"
    challenge_bytes = len(_canonical({"challenge": seed, "threshold": threshold})) * clients
    used = challenge_bytes if challenge_bytes <= budget_bytes else 0
    packets = {}
    count_packets = {}
    exhausted = challenge_bytes > budget_bytes
    for row in states:
        if exhausted:
            break
        local_mean = math.fsum(row['chunks']) / row['support']
        packet = _choose_packet(row["chunks"], variant, abs(local_mean - threshold))
        count_packet = encode([row["support"]], "count")
        size = _wire_size(
            row["node"], packet, count_packet, compress=variant == "C1"
        )
        if used + size > budget_bytes:
            exhausted = True
            break
        used += size
        packets[row["node"]] = packet
        count_packets[row["node"]] = count_packet

    recovery_bytes = 0
    actions = 0

    if exhausted or len(packets) != clients:
        decision, value, bound = "abstain", None, None
    else:
        decoded_sums = {
            row["node"]: math.fsum(decode(packets[row["node"]]))
            for row in states
        }
        error_contributions = {
            row["node"]: len(row["chunks"]) * packets[row["node"]].error
            for row in states
        }
        numerator = math.fsum(decoded_sums.values())
        total_error = math.fsum(error_contributions.values())
        value = numerator / total_support
        arithmetic_bound = 8 * math.ulp(value) * clients
        bound = max(0.0, total_error) / total_support + arithmetic_bound
        if variant == "C7":
            ranked = sorted(
                states,
                key=lambda row: (-packets[row["node"]].error, row["node"]),
            )
            for row in ranked:
                if value + bound <= threshold or value - bound > threshold:
                    break
                replacement = encode(row["chunks"], "f64")
                request = _canonical({
                    "action": "A1", "node": row["node"], "scope": "loss_sum"
                })
                response_size = _wire_size(
                    row["node"], replacement, count_packets[row["node"]]
                )
                size = len(request) + response_size
                if used + size > budget_bytes:
                    exhausted = True
                    break
                old_sum = decoded_sums[row["node"]]
                old_error = error_contributions[row["node"]]
                packets[row["node"]] = replacement
                new_sum = math.fsum(decode(replacement))
                new_error = len(row["chunks"]) * replacement.error
                decoded_sums[row["node"]] = new_sum
                error_contributions[row["node"]] = new_error
                numerator += new_sum - old_sum
                total_error += new_error - old_error
                used += size
                recovery_bytes += size
                actions += 1
                value = numerator / total_support
                bound = max(0.0, total_error) / total_support + arithmetic_bound * (actions + 1)
            if exhausted or (value - bound <= threshold < value + bound):
                decision = "abstain"
            else:
                decision = "accept" if value + bound <= threshold else "reject"
        else:
            decision = "accept" if value <= threshold else "reject"
    wrong = int(decision != "abstain" and decision != reference)
    return {
        "seed": seed,
        "variant": variant,
        "label": COMPRESSION_VARIANTS[variant],
        "state_hash": state_hash,
        "decision": decision,
        "reference_decision": reference,
        "wrong": wrong,
        "abstained": int(decision == "abstain"),
        "metric_error": None if value is None else abs(value - oracle),
        "total_bytes": used,
        "recovery_bytes": recovery_bytes,
        "actions": actions,
    }


def _aggregation_trials(seed, clients):
    states, state_hash = _states(seed, clients)
    expected = sum(row["support"] for row in states)
    oracle = math.fsum(math.fsum(row["chunks"]) for row in states) / expected
    threshold = 0.49999
    reference = "accept" if oracle <= threshold else "reject"
    reports = tuple(AggregateReport(
        node=row["node"],
        value=math.fsum(row["chunks"]) / row["support"],
        support=row["support"],
        ci_width=row["ci"],
        history_score=row["history"],
        evidence_score=row["evidence"],
        group=row["group"],
    ) for row in states)
    rows = []
    for strategy in (f"Q{i}" for i in range(6)):
        result = aggregate_reports(
            reports,
            strategy=strategy,
            expected_support=expected,
            minimum_coverage=1.0,
            influence_cap=0.4,
        )
        decision = (
            "abstain" if result.value is None
            else "accept" if result.value <= threshold else "reject"
        )
        rows.append({
            "seed": seed,
            "strategy": strategy,
            "state_hash": state_hash,
            "decision": decision,
            "reference_decision": reference,
            "wrong": int(decision != "abstain" and decision != reference),
            "abstained": int(decision == "abstain"),
            "metric_error": None if result.value is None else abs(result.value - oracle),
            "coverage": result.coverage,
            "reason": result.reason,
        })
    return rows


def run_matrix(*, seeds, clients: int, budget_bytes: int):
    seeds = tuple(seeds)
    if not seeds or len(set(seeds)) != len(seeds):
        raise ValueError("seeds must be nonempty and unique")
    if type(budget_bytes) is not int or budget_bytes <= 0:
        raise ValueError("budget_bytes must be positive")
    compression = []
    aggregation = []
    state_hashes = {}
    for seed in seeds:
        for variant in COMPRESSION_VARIANTS:
            row = _compression_trial(seed, clients, budget_bytes, variant)
            compression.append(row)
            state_hashes[str(seed)] = row["state_hash"]
        aggregation.extend(_aggregation_trials(seed, clients))

    ablations, protocol = [], []
    for seed in seeds:
        for scenario in SCENARIOS:
            protocol.append(run_protocol_trial(seed=seed, clients=clients,
                            budget_bytes=budget_bytes, scenario=scenario))
            for ablation in ABLATION_FLAGS:
                ablations.append(run_protocol_trial(
                    seed=seed, clients=clients, budget_bytes=budget_bytes,
                    scenario=scenario, ablation=ablation,
                ))
    return {
        "state_hashes": state_hashes,
        "compression": compression,
        "aggregation": aggregation,
        "ablations": ablations,
        "protocol": protocol,
    }


def summarize_paired(rows, baseline: str, candidate: str):
    if not rows or baseline == candidate:
        raise ValueError('distinct methods and nonempty rows are required')
    indexed = {(row["seed"], row["variant"]): row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError('duplicate seed/method rows')
    seeds = sorted({row["seed"] for row in rows})
    if any((seed, method) not in indexed for seed in seeds for method in (baseline, candidate)):
        raise ValueError('paired comparison requires both methods at every seed')
    effects = [
        indexed[(seed, baseline)]["wrong"] - indexed[(seed, candidate)]["wrong"]
        for seed in seeds
    ]
    rng = random.Random(7727)
    bootstrap = sorted(
        math.fsum(rng.choice(effects) for _ in effects) / len(effects)
        for _ in range(2000)
    )
    return {
        "baseline": baseline,
        "candidate": candidate,
        "pairs": len(effects),
        "mean_error_reduction": math.fsum(effects) / len(effects),
        "ci95_low": bootstrap[49],
        "ci95_high": bootstrap[1949],
        "effects": effects,
    }


def write_bundle(config_path: Path, output: Path) -> None:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if output.exists():
        raise ValueError("output already exists")
    bundle = run_matrix(
        seeds=tuple(config["seeds"]),
        clients=config["clients"],
        budget_bytes=config["budget_bytes"],
    )
    output.mkdir(parents=True)
    for name in ("compression", "aggregation", "ablations", "protocol"):
        rows = bundle[name]
        with (output / f"{name}.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=tuple(rows[0]))
            writer.writeheader()
            writer.writerows({key: _canonical(value).decode() if isinstance(value, (dict, list, tuple))
                              else value for key, value in row.items()} for row in rows)
    paired = summarize_paired(bundle["compression"], "C2", "C7")
    manifest = {
        "config": config,
        "state_hashes": bundle["state_hashes"],
        "paired": paired,
        "python": platform.python_version(),
        "scope": "constructed synthetic numeric fixture; application bytes; common budget ceiling, unequal spend",
        "config_sha256": hashlib.sha256(config_path.read_bytes()).hexdigest(),
        "source_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in sorted(Path(__file__).parent.glob('*.py'))},
        "artifact_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                            for path in sorted(output.glob('*.csv'))},
        "limitations": [
            "C1 uses zlib as an explicit proxy because zstd is not installed",
            "scalar compression C1/C4/C5/C6 retain explicit proxy semantics; not complete C0-C7 validation",
            "protocol A0-A6 are executed toggles over four synthetic scenarios; no hardware generalization",
            "no trained model, dataset, network transport, or patent conclusion",
        ],
    }
    # Archive the actual executed source: a hash alone cannot reproduce code
    # when Git history is unavailable or the checkout later changes.
    source_output = output / 'source' / 'eqee'
    source_output.mkdir(parents=True)
    for path in sorted(Path(__file__).parent.glob('*.py')):
        (source_output / path.name).write_bytes(path.read_bytes())
    (output / 'config.json').write_bytes(config_path.read_bytes())
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, allow_nan=False) + "\n", encoding="utf-8"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    write_bundle(args.config, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
