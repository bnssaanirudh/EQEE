"""EQEE-X Aegis exact integer intervals, validated global limits, and ID guards.

Standard-library only. Strict integer typing rejects bool/float/Fraction inputs;
all arithmetic checks declared endpoint caps so unbounded growth fails closed.
"""
from dataclasses import dataclass
from enum import Enum

DEFAULT_MAX_ABS_ENDPOINT = 2**128


class DecisionStatus(str, Enum):
    PASS = 'PASS'
    FAIL = 'FAIL'
    ABSTAIN = 'ABSTAIN'


def _pos_int(value: object, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f'{name} must be a positive strict int')
    return value


@dataclass(frozen=True)
class Limits:
    """Validated Phase-01 safety bounds applied before expensive decoding."""

    max_id_bytes: int = 128
    max_shards: int = 10_000
    max_paths: int = 10_000
    max_fields_per_block: int = 128
    min_bit_width: int = 1
    max_bit_width: int = 64
    max_wire_bytes: int = 1_048_576
    max_scenarios: int = 4096
    max_abs_endpoint: int = DEFAULT_MAX_ABS_ENDPOINT

    def __post_init__(self) -> None:
        for name in (
            'max_id_bytes', 'max_shards', 'max_paths', 'max_fields_per_block',
            'min_bit_width', 'max_bit_width', 'max_wire_bytes', 'max_scenarios',
            'max_abs_endpoint',
        ):
            _pos_int(getattr(self, name), name)
        if self.min_bit_width > self.max_bit_width or self.max_bit_width > 64:
            raise ValueError('bit width bounds must satisfy 1 <= min <= max <= 64')

    def to_dict(self) -> dict[str, int]:
        return {
            'max_abs_endpoint': self.max_abs_endpoint,
            'max_fields_per_block': self.max_fields_per_block,
            'max_id_bytes': self.max_id_bytes,
            'max_paths': self.max_paths,
            'max_scenarios': self.max_scenarios,
            'max_shards': self.max_shards,
            'max_wire_bytes': self.max_wire_bytes,
            'min_bit_width': self.min_bit_width,
            'max_bit_width': self.max_bit_width,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'Limits':
        if type(value) is not dict:
            raise ValueError('limits must be an object')
        return cls(**value)


def validate_id(value: object, limits: Limits | None = None, *, name: str = 'id') -> str:
    """Validate a nonempty control-free UTF-8 identifier within limits.max_id_bytes."""
    cap = (limits or Limits()).max_id_bytes
    if type(value) is not str or not value or not value.strip() or value != value.strip():
        raise ValueError(f'invalid {name}: must be a nonempty trimmed string')
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f'invalid {name}: control characters rejected')
    if len(value.encode('utf-8')) > cap:
        raise ValueError(f'invalid {name}: exceeds {cap} UTF-8 bytes')
    return value


def _check_endpoint(value: int, max_abs: int) -> int:
    if type(value) is not int or abs(value) > max_abs:
        raise ValueError('interval endpoint violates integer type or cap')
    return value


@dataclass(frozen=True)
class Interval:
    """Frozen exact integer closed interval [lo, hi]."""

    lo: int
    hi: int

    def __post_init__(self) -> None:
        _check_endpoint(self.lo, DEFAULT_MAX_ABS_ENDPOINT)
        _check_endpoint(self.hi, DEFAULT_MAX_ABS_ENDPOINT)
        if self.lo > self.hi:
            raise ValueError('interval lower bound exceeds upper bound')

    def to_list(self) -> list[int]:
        return [self.lo, self.hi]


def validate_interval(interval: object, limits: Limits | None = None) -> Interval:
    if type(interval) is not Interval:
        raise ValueError('Interval required')
    cap = (limits or Limits()).max_abs_endpoint
    _check_endpoint(interval.lo, cap)
    _check_endpoint(interval.hi, cap)
    return interval


def intersect(a: Interval, b: Interval) -> Interval:
    if type(a) is not Interval or type(b) is not Interval:
        raise ValueError('Interval operands required')
    lo = max(a.lo, b.lo)
    hi = min(a.hi, b.hi)
    if lo > hi:
        raise ValueError('empty interval intersection')
    return Interval(lo, hi)


def scale_interval(coeff: int, interval: Interval, *, max_abs: int = DEFAULT_MAX_ABS_ENDPOINT) -> Interval:
    """Sign-aware exact integer multiplication of an Interval by a strict int."""
    if type(coeff) is not int:
        raise ValueError('coefficient must be a strict int')
    if type(interval) is not Interval:
        raise ValueError('Interval operand required')
    _pos_int(max_abs, 'max_abs')
    p1 = coeff * interval.lo
    p2 = coeff * interval.hi
    lo, hi = (p1, p2) if p1 <= p2 else (p2, p1)
    _check_endpoint(lo, max_abs)
    _check_endpoint(hi, max_abs)
    return Interval(lo, hi)


def add_intervals(a: Interval, b: Interval, *, max_abs: int = DEFAULT_MAX_ABS_ENDPOINT) -> Interval:
    if type(a) is not Interval or type(b) is not Interval:
        raise ValueError('Interval operands required')
    _pos_int(max_abs, 'max_abs')
    lo = a.lo + b.lo
    hi = a.hi + b.hi
    _check_endpoint(lo, max_abs)
    _check_endpoint(hi, max_abs)
    return Interval(lo, hi)
