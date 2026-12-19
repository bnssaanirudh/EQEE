"""EQEE-X Aegis proof-cost action planner and feasibility budgets (CERT C35-C37).

Projections are NEVER treated as evidence. The planner never inspects hidden
true bits: gain scores use worst-case child interval width reduction only,
and all byte estimates include framing headers, salts, and chain digests.
"""
from dataclasses import dataclass
from fractions import Fraction
import math
from typing import Sequence

from .aegis_commitment import DIGEST_BYTES, SALT_BYTES, plane_bit_bytes
from .aegis_types import validate_id

VALID_PLANNER_KINDS = frozenset({'OPEN_PLANE', 'EXACT_FALLBACK', 'AUDIT_SAMPLE', 'REEVALUATE'})
DEFAULT_HEADER_OVERHEAD_BYTES = 260


def plane_body_bytes(field_count: int) -> int:
    """One bit-plane chunk body: packed bits + 16B salt + 32B next digest."""
    return plane_bit_bytes(field_count) + SALT_BYTES + DIGEST_BYTES


def plane_opening_cost_bytes(
    field_count: int,
    planes: int = 1,
    *,
    req_header_bytes: int = DEFAULT_HEADER_OVERHEAD_BYTES,
    resp_header_bytes: int = DEFAULT_HEADER_OVERHEAD_BYTES,
    req_meta_bytes: int = 0,
    resp_meta_bytes: int = 0,
) -> int:
    """Total round-trip application byte cost including headers and proof bodies."""
    if type(planes) is not int or planes <= 0:
        raise ValueError('planes must be a positive strict int')
    for val in (req_header_bytes, resp_header_bytes, req_meta_bytes, resp_meta_bytes):
        if type(val) is not int or val < 0:
            raise ValueError('overhead byte counts must be nonnegative strict ints')
    return (
        req_header_bytes + req_meta_bytes
        + resp_header_bytes + resp_meta_bytes
        + planes * plane_body_bytes(field_count)
    )


def exact_fallback_cost_bytes(
    field_count: int,
    raw_value_bytes: int = 8,
    *,
    req_header_bytes: int = DEFAULT_HEADER_OVERHEAD_BYTES,
    resp_header_bytes: int = DEFAULT_HEADER_OVERHEAD_BYTES,
) -> int:
    if type(field_count) is not int or field_count <= 0:
        raise ValueError('field_count must be positive')
    if type(raw_value_bytes) is not int or raw_value_bytes <= 0:
        raise ValueError('raw_value_bytes must be positive')
    return req_header_bytes + resp_header_bytes + field_count * raw_value_bytes


def prefer_exact_fallback(
    *,
    remaining_planes: int,
    field_count: int,
    raw_value_bytes: int = 8,
) -> bool:
    return exact_fallback_cost_bytes(field_count, raw_value_bytes) <= plane_opening_cost_bytes(field_count, remaining_planes)


def worst_case_child_width_gain(current_width: int, *, planes: int = 1) -> int:
    """Guaranteed minimum interval width reduction after revealing k MSB planes.

    Does NOT look at hidden true bits. For a power-of-2 aligned interval of
    width W = hi - lo (containing W+1 integer values), revealing `planes` bits
    shrinks the worst-case child span to ceil((W+1) / 2^planes) - 1.
    """
    if type(current_width) is not int or current_width < 0:
        raise ValueError('current_width must be a nonnegative strict int')
    if type(planes) is not int or planes < 0:
        raise ValueError('planes must be a nonnegative strict int')
    if current_width == 0 or planes == 0:
        return 0
    values = current_width + 1
    divisor = 1 << min(planes, 64)
    child_values = (values + divisor - 1) // divisor
    child_width = max(0, child_values - 1)
    return current_width - child_width


@dataclass(frozen=True)
class CandidateAction:
    action_id: str
    kind: str
    shard_id: str
    source_version: int
    path_deps: tuple[str, ...]
    estimated_cost: int
    projected_gain: int
    required_risk: Fraction = Fraction(0)
    cpu_seconds: float = 0.0
    latency_seconds: float = 0.0

    def __post_init__(self) -> None:
        validate_id(self.action_id, name='action_id')
        if type(self.kind) is not str or self.kind not in VALID_PLANNER_KINDS:
            raise ValueError(f'unknown planner action kind: {self.kind}')
        validate_id(self.shard_id, name='shard_id')
        if type(self.source_version) is not int or self.source_version < 0:
            raise ValueError('source_version must be nonnegative strict int')
        if not isinstance(self.path_deps, (tuple, list)) or not self.path_deps:
            raise ValueError('path_deps must be nonempty')
        for dep in self.path_deps:
            validate_id(dep, name='path_dep')
        if type(self.estimated_cost) is not int or self.estimated_cost < 0:
            raise ValueError('estimated_cost must be nonnegative strict int')
        if type(self.projected_gain) is not int or self.projected_gain < 0:
            raise ValueError('projected_gain must be nonnegative strict int')
        if type(self.required_risk) is not Fraction or not (Fraction(0) <= self.required_risk < Fraction(1)):
            raise ValueError('required_risk must be a Fraction in [0, 1)')
        for name in ('cpu_seconds', 'latency_seconds'):
            val = getattr(self, name)
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0:
                raise ValueError(f'{name} must be finite and nonnegative')


@dataclass(frozen=True)
class CostRecord:
    """Measured vs estimated verification resource consumption."""

    estimated_bytes: int
    measured_bytes: int
    estimated_cpu: float
    measured_cpu: float

    @property
    def byte_error(self) -> int:
        return self.measured_bytes - self.estimated_bytes

    @property
    def cpu_error(self) -> float:
        return self.measured_cpu - self.estimated_cpu


def choose_action(
    candidates: Sequence[CandidateAction],
    *,
    byte_budget: int,
    cpu_budget: float,
    seconds_left: float,
    iterations_left: int,
    risk_budget: Fraction = Fraction(0),
) -> CandidateAction | None:
    """Select the highest conservative gain/cost feasible action, or None (ABSTAIN)."""
    if type(byte_budget) is not int or byte_budget < 0:
        raise ValueError('byte_budget must be nonnegative strict int')
    if type(iterations_left) is not int or iterations_left < 0:
        raise ValueError('iterations_left must be nonnegative strict int')
    if type(risk_budget) is not Fraction or not (Fraction(0) <= risk_budget < Fraction(1)):
        raise ValueError('risk_budget must be a Fraction in [0, 1)')
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0
           for v in (cpu_budget, seconds_left)):
        raise ValueError('cpu_budget and seconds_left must be finite and nonnegative')
    if iterations_left == 0 or byte_budget == 0 or cpu_budget == 0 or seconds_left == 0:
        return None
    seen: set[str] = set()
    feasible = []
    for index, action in enumerate(candidates):
        if index >= 4096:
            raise ValueError('candidate limit exceeded')
        if type(action) is not CandidateAction:
            raise ValueError('CandidateAction required')
        if action.action_id in seen:
            raise ValueError(f'duplicate candidate action_id: {action.action_id}')
        seen.add(action.action_id)
        if action.projected_gain <= 0:
            continue
        if (
            action.estimated_cost > byte_budget
            or action.cpu_seconds > cpu_budget
            or action.latency_seconds > seconds_left
            or action.required_risk > risk_budget
        ):
            continue
        ratio = Fraction(action.projected_gain, max(action.estimated_cost, 1))
        feasible.append((-ratio, action.action_id, action))
    return min(feasible)[2] if feasible else None
