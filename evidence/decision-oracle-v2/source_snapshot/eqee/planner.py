"""Deterministic feasibility-first planning; estimates are not guarantees.

Reservations must include retries/framing before calling this planner. Runtime
execution and durable budget enforcement belong to the round store.
"""
from dataclasses import dataclass
import math


def _nonnegative(value, name):
    if type(value) not in (int, float):
        raise ValueError(f'{name} must be finite and nonnegative')
    try:
        valid = math.isfinite(value) and value >= 0
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError(f'{name} must be finite and nonnegative')


@dataclass(frozen=True)
class Candidate:
    action_id: str
    kind: str
    source_version: int
    fields: tuple[str, ...]
    cause: str
    ambiguity_reduction: float
    reserved_bytes: int
    cpu_seconds: float
    latency_seconds: float

    def __post_init__(self):
        if type(self.action_id) is not str or not self.action_id or len(self.action_id) > 256:
            raise ValueError('invalid action ID')
        if (self.kind, self.cause) not in {('PRECISION_UPGRADE', 'codec'), ('REEVALUATE_FIELDS', 'runtime')}:
            raise ValueError('action cannot address this uncertainty cause')
        if type(self.source_version) is not int or self.source_version < 0:
            raise ValueError('invalid source version')
        if type(self.fields) is not tuple or not self.fields or any(type(f) is not str or not f for f in self.fields):
            raise ValueError('fields must be a nonempty tuple of names')
        if len(set(self.fields)) != len(self.fields):
            raise ValueError('duplicate fields')
        if type(self.reserved_bytes) is not int or self.reserved_bytes < 0:
            raise ValueError('invalid byte reservation')
        for name in ('ambiguity_reduction', 'cpu_seconds', 'latency_seconds'):
            _nonnegative(getattr(self, name), name)


def choose(candidates, *, cause, source_version, byte_budget, cpu_budget, seconds_left):
    """Return a feasible action or None (abstain); deterministic ID tie-break.

    Score uses fractions of available resources, avoiding unit-dependent
    addition of raw bytes and seconds. No learned utility claim is made.
    """
    if type(source_version) is not int or source_version < 0:
        raise ValueError('invalid source version')
    if type(byte_budget) is not int or byte_budget < 0:
        raise ValueError('invalid byte budget')
    _nonnegative(cpu_budget, 'cpu budget')
    _nonnegative(seconds_left, 'deadline')
    if byte_budget == 0 or cpu_budget == 0 or seconds_left == 0:
        return None
    feasible = []
    seen = set()
    for index, action in enumerate(candidates):
        if index >= 1024:
            raise ValueError('candidate limit exceeded')
        if type(action) is not Candidate or action.action_id in seen:
            raise ValueError('invalid or duplicate candidate')
        seen.add(action.action_id)
        if (action.source_version != source_version or action.cause != cause
                or action.reserved_bytes > byte_budget or action.cpu_seconds > cpu_budget
                or action.latency_seconds > seconds_left or action.ambiguity_reduction == 0):
            continue
        cost = (action.reserved_bytes / max(byte_budget, 1)
                + action.cpu_seconds / max(cpu_budget, 1e-300)
                + action.latency_seconds / max(seconds_left, 1e-300))
        score = action.ambiguity_reduction / max(cost, 1e-300)
        feasible.append((-score, action.action_id, action))
    return min(feasible)[2] if feasible else None
