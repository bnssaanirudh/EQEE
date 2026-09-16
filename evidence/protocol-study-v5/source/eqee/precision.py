"""Type-aware encoding of complete evaluation state under a hard byte budget."""

from dataclasses import dataclass
import math
from typing import Mapping

from .codec import MODES, Packet, allocate, decode, encode
from .state import EvaluationState


LOSSY_FIELDS = (
    "loss_sum",
    "calibration_confidence_sum",
    "brier_sum",
)
EXACT_FIELDS = (
    "sample_count",
    "correct_count",
    "confusion_matrix",
    "class_support",
    "calibration_count",
    "calibration_correct_count",
)


@dataclass(frozen=True)
class FieldPolicy:
    sensitivity: float
    uncertainty: float
    witness_risk: float
    criticality: float

    def __post_init__(self) -> None:
        normalized = []
        for value in (
            self.sensitivity,
            self.uncertainty,
            self.witness_risk,
            self.criticality,
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError("field policy values must be numeric")
            try:
                value = float(value)
            except (OverflowError, ValueError) as exc:
                raise ValueError("field policy values must be finite and nonnegative") from exc
            if not math.isfinite(value) or value < 0:
                raise ValueError("field policy values must be finite and nonnegative")
            normalized.append(value)
        object.__setattr__(self, "sensitivity", normalized[0])
        object.__setattr__(self, "uncertainty", normalized[1])
        object.__setattr__(self, "witness_risk", normalized[2])
        object.__setattr__(self, "criticality", normalized[3])

    @property
    def importance(self) -> float:
        return (
            self.sensitivity
            + self.uncertainty
            + self.witness_risk
            + self.criticality
        )


@dataclass(frozen=True)
class EncodedEvaluationState:
    packets: Mapping[str, Packet]
    modes: Mapping[str, str]
    class_count: int
    calibration_bins: int

    @property
    def total_bytes(self) -> int:
        return sum(packet.nbytes for packet in self.packets.values())

    @property
    def error_bounds(self) -> dict[str, float]:
        return {name: self.packets[name].error for name in LOSSY_FIELDS}


def _mode(packet: Packet) -> str:
    tag = packet.wire[0]
    names = tuple(MODES)
    if tag >= len(names):
        raise ValueError("unknown packet mode")
    return names[tag]


def _blocks(state: EvaluationState) -> tuple[dict[str, list[float]], dict[str, list[int]]]:
    lossy = {
        "loss_sum": [state.loss_sum],
        "calibration_confidence_sum": list(state.calibration_confidence_sum),
        "brier_sum": [state.brier_sum],
    }
    exact = {
        "sample_count": [state.sample_count],
        "correct_count": [state.correct_count],
        "confusion_matrix": [value for row in state.confusion_matrix for value in row],
        "class_support": list(state.class_support),
        "calibration_count": list(state.calibration_count),
        "calibration_correct_count": list(state.calibration_correct_count),
    }
    return lossy, exact


def encode_state(
    state: EvaluationState,
    policies: Mapping[str, FieldPolicy],
    *,
    budget: int,
) -> EncodedEvaluationState:
    if type(state) is not EvaluationState:
        raise ValueError("state must be an EvaluationState")
    if frozenset(policies) != frozenset(LOSSY_FIELDS):
        raise ValueError("policies must cover every lossy state field exactly")
    if any(type(policy) is not FieldPolicy for policy in policies.values()):
        raise ValueError("invalid field policy")
    if type(budget) is not int or budget < 0:
        raise ValueError("budget must be a nonnegative integer")

    lossy, exact = _blocks(state)
    packets = {name: encode(values, "count") for name, values in exact.items()}
    exact_bytes = sum(packet.nbytes for packet in packets.values())
    if exact_bytes > budget:
        raise ValueError("budget is below exact-field transport cost")
    allocated = allocate(
        lossy,
        {name: policies[name].importance for name in LOSSY_FIELDS},
        budget - exact_bytes,
    )
    packets.update(allocated)
    modes = {name: _mode(packet) for name, packet in packets.items()}
    encoded = EncodedEvaluationState(
        packets=packets,
        modes=modes,
        class_count=len(state.class_support),
        calibration_bins=len(state.calibration_count),
    )
    if encoded.total_bytes > budget:
        raise AssertionError("allocator exceeded the hard byte budget")
    return encoded


def decode_state(encoded: EncodedEvaluationState) -> EvaluationState:
    if type(encoded) is not EncodedEvaluationState:
        raise ValueError("encoded state has the wrong type")
    if frozenset(encoded.packets) != frozenset(LOSSY_FIELDS + EXACT_FIELDS):
        raise ValueError("encoded state has missing or extra fields")
    actual_modes = {name: _mode(packet) for name, packet in encoded.packets.items()}
    if dict(encoded.modes) != actual_modes:
        raise ValueError("declared codecs do not match packets")
    if any(actual_modes[name] != 'count' for name in EXACT_FIELDS):
        raise ValueError("exact fields require the uint64 count codec")
    if any(actual_modes[name] == 'count' for name in LOSSY_FIELDS):
        raise ValueError("numeric fields require a numeric codec")
    values = {name: decode(packet) for name, packet in encoded.packets.items()}
    for name in ('sample_count', 'correct_count', 'loss_sum', 'brier_sum'):
        if len(values[name]) != 1:
            raise ValueError("scalar packet must contain exactly one value")
    classes = encoded.class_count
    if type(classes) is not int or classes <= 0:
        raise ValueError("invalid class count")
    flattened = values["confusion_matrix"]
    if len(flattened) != classes * classes:
        raise ValueError("confusion-matrix packet length mismatch")
    matrix = tuple(
        tuple(flattened[row * classes:(row + 1) * classes])
        for row in range(classes)
    )
    if type(encoded.calibration_bins) is not int or encoded.calibration_bins < 1:
        raise ValueError("invalid calibration bin count")
    if len(values["calibration_count"]) != encoded.calibration_bins:
        raise ValueError("calibration packet length mismatch")
    return EvaluationState(
        schema_version=1,
        loss_sum=values["loss_sum"][0],
        sample_count=values["sample_count"][0],
        correct_count=values["correct_count"][0],
        confusion_matrix=matrix,
        class_support=tuple(values["class_support"]),
        calibration_count=tuple(values["calibration_count"]),
        calibration_confidence_sum=tuple(values["calibration_confidence_sum"]),
        calibration_correct_count=tuple(values["calibration_correct_count"]),
        brier_sum=values["brier_sum"][0],
    )
