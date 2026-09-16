"""Semantic sensitivity estimation and allocator optimality checks."""

from dataclasses import dataclass, replace
import itertools
import math
from typing import Mapping

from .codec import Packet, allocate, encode
from .precision import FieldPolicy, LOSSY_FIELDS
from .state import EvaluationState


FIELD_METRIC = {
    "loss_sum": "mean_loss",
    "calibration_confidence_sum": "expected_calibration_error",
    "brier_sum": "brier_score",
}


def estimate_sensitivity(
    state: EvaluationState, field: str, perturbation: float = 1e-3
) -> float:
    if type(state) is not EvaluationState or field not in FIELD_METRIC:
        raise ValueError("unsupported state or sensitivity field")
    if isinstance(perturbation, bool) or not isinstance(perturbation, (int, float)):
        raise ValueError("perturbation must be numeric")
    try:
        perturbation = float(perturbation)
    except (OverflowError, ValueError) as exc:
        raise ValueError("perturbation must be finite and positive") from exc
    if not math.isfinite(perturbation) or perturbation <= 0:
        raise ValueError("perturbation must be finite and positive")
    metric = FIELD_METRIC[field]
    baseline = float(getattr(state, metric))
    changes = []
    if field == "calibration_confidence_sum":
        for index, value in enumerate(state.calibration_confidence_sum):
            count = state.calibration_count[index]
            delta = perturbation if value + perturbation <= count else -perturbation
            if value + delta < 0:
                continue
            updated = list(state.calibration_confidence_sum)
            updated[index] += delta
            candidate = replace(state, calibration_confidence_sum=tuple(updated))
            changes.append(abs(float(getattr(candidate, metric)) - baseline) / abs(delta))
    else:
        value = float(getattr(state, field))
        upper = math.inf if field == "loss_sum" else 2 * state.sample_count
        delta = perturbation if value + perturbation <= upper else -perturbation
        if value + delta < 0:
            raise ValueError("state field cannot be perturbed within its legal range")
        candidate = replace(state, **{field: value + delta})
        changes.append(abs(float(getattr(candidate, metric)) - baseline) / abs(delta))
    if not changes:
        raise ValueError("no legal sensitivity perturbation")
    return max(changes)


def _complete_nonnegative(values: Mapping[str, float], name: str) -> dict[str, float]:
    if frozenset(values) != frozenset(LOSSY_FIELDS):
        raise ValueError(f"{name} must cover every lossy field")
    result = {}
    for field, value in values.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} values must be numeric")
        try:
            value = float(value)
        except (OverflowError, ValueError) as exc:
            raise ValueError(f"{name} values must be finite and nonnegative") from exc
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"{name} values must be finite and nonnegative")
        result[field] = value
    return result


def build_field_policies(
    state: EvaluationState,
    *,
    uncertainty: Mapping[str, float],
    witness_risk: Mapping[str, float],
    criticality: Mapping[str, float],
    perturbation: float = 1e-3,
) -> dict[str, FieldPolicy]:
    uncertainty = _complete_nonnegative(uncertainty, "uncertainty")
    witness_risk = _complete_nonnegative(witness_risk, "witness_risk")
    criticality = _complete_nonnegative(criticality, "criticality")
    return {
        field: FieldPolicy(
            estimate_sensitivity(state, field, perturbation),
            uncertainty[field],
            witness_risk[field],
            criticality[field],
        )
        for field in LOSSY_FIELDS
    }


@dataclass(frozen=True)
class AllocatorComparison:
    greedy_objective: float
    exhaustive_objective: float
    greedy_bytes: int
    exhaustive_bytes: int
    greedy_packets: Mapping[str, Packet]
    exhaustive_packets: Mapping[str, Packet]


def _objective(packets: Mapping[str, Packet], importance: Mapping[str, float]) -> float:
    return math.fsum(importance[name] * packet.error for name, packet in packets.items())


def compare_allocators(
    blocks: Mapping[str, list[float]],
    importance: Mapping[str, float],
    *,
    budget: int,
) -> AllocatorComparison:
    if not blocks or frozenset(blocks) != frozenset(importance):
        raise ValueError("blocks and importance must have identical nonempty keys")
    if len(blocks) > 8:
        raise ValueError("exhaustive comparison is limited to eight blocks")
    greedy = allocate(blocks, importance, budget)
    names = tuple(sorted(blocks))
    options = []
    for name in names:
        candidates = []
        for mode in ("f16", "u8", "f32", "f64"):
            try:
                candidates.append(encode(blocks[name], mode))
            except ValueError:
                continue
        options.append(tuple(candidates))
    best = None
    best_key = None
    for combination in itertools.product(*options):
        packets = dict(zip(names, combination))
        size = sum(packet.nbytes for packet in combination)
        if size > budget:
            continue
        objective = _objective(packets, importance)
        key = (objective, size, tuple(packet.wire for packet in combination))
        if best_key is None or key < best_key:
            best, best_key = packets, key
    if best is None:
        raise ValueError("budget is below every legal allocation")
    return AllocatorComparison(
        greedy_objective=_objective(greedy, importance),
        exhaustive_objective=_objective(best, importance),
        greedy_bytes=sum(packet.nbytes for packet in greedy.values()),
        exhaustive_bytes=sum(packet.nbytes for packet in best.values()),
        greedy_packets=greedy,
        exhaustive_packets=best,
    )
