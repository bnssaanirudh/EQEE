"""Calibrated data-independent runtime operator witnesses."""

import math
import random
import struct
from typing import Iterable


MODES = {"f64": "d", "f32": "f", "f16": "e"}


def _quantize(value: float, mode: str) -> float:
    try:
        return struct.unpack("!" + MODES[mode], struct.pack("!" + MODES[mode], value))[0]
    except (KeyError, OverflowError, struct.error) as exc:
        raise ValueError("unsupported numeric mode or overflow") from exc


def operator_witness(
    seed: int,
    *,
    mode: str = "f64",
    preprocessing: str = "identity",
    order: str = "forward",
) -> tuple[float, float, float, float]:
    if type(seed) is not int or mode not in MODES:
        raise ValueError("invalid witness seed or mode")
    if preprocessing not in {"identity", "scale", "offset"}:
        raise ValueError("unsupported preprocessing")
    if order not in {"forward", "reverse"}:
        raise ValueError("unsupported operator order")
    rng = random.Random(seed)
    values = [rng.uniform(-2, 2) for _ in range(32)]
    if preprocessing == "scale":
        values = [value * 1.01 for value in values]
    elif preprocessing == "offset":
        values = [value + 0.01 for value in values]
    values = [_quantize(value, mode) for value in values]
    ordered = values if order == "forward" else list(reversed(values))
    preprocessing_probe = _quantize(sum(values[:4]), mode)
    numeric_probe = _quantize(sum(_quantize(value * value, mode) for value in values), mode)
    order_probe = _quantize(
        sum(_quantize((index + 1) * value, mode) for index, value in enumerate(ordered)),
        mode,
    )
    accumulator = _quantize(0.0, mode)
    for value in ordered:
        accumulator = _quantize(accumulator + value, mode)
    return preprocessing_probe, numeric_probe, order_probe, accumulator


def calibrate_tolerance(
    reference: tuple[float, ...],
    honest_witnesses: Iterable[tuple[float, ...]],
    *,
    absolute_floor: float = 1e-9,
    safety_factor: float = 2.0,
) -> tuple[float, ...]:
    honest = tuple(honest_witnesses)
    if not reference or not honest or any(len(item) != len(reference) for item in honest):
        raise ValueError("witness dimensions must match and be nonempty")
    if absolute_floor < 0 or safety_factor < 1:
        raise ValueError("invalid tolerance policy")
    return tuple(
        max(
            absolute_floor,
            safety_factor * max(abs(item[index] - reference[index]) for item in honest),
        )
        for index in range(len(reference))
    )


def classify_witness(
    reference: tuple[float, ...],
    candidate: tuple[float, ...],
    tolerance: tuple[float, ...],
) -> str:
    if not reference or len(reference) != len(candidate) or len(reference) != len(tolerance):
        raise ValueError("witness and tolerance dimensions must match")
    if any(not math.isfinite(value) for value in reference + candidate + tolerance):
        raise ValueError("witness values must be finite")
    return "consistent" if all(
        abs(actual - expected) <= allowed
        for expected, actual, allowed in zip(reference, candidate, tolerance)
    ) else "divergent"


def localize_witness(
    reference: tuple[float, ...],
    candidate: tuple[float, ...],
    tolerance: tuple[float, ...],
    component_names: tuple[str, ...],
) -> frozenset[str]:
    if len(component_names) != len(reference):
        raise ValueError("component names must match witness dimensions")
    classify_witness(reference, candidate, tolerance)
    return frozenset(
        name
        for name, expected, actual, allowed in zip(
            component_names, reference, candidate, tolerance
        )
        if abs(actual - expected) > allowed
    )
