"""EQEE-X Aegis paired model comparison and linear transfer margin bound (C86-C90).

Computes exact integer joint extrema for paired delta = new - old = n01 - n10
subject to marginal counts, keeps absolute/delta/group gates strictly separate,
and provides a sound margin > 2*epsilon argmax-invariance guard (never loss/ECE).
"""
from dataclasses import dataclass
from fractions import Fraction

from .aegis_types import DecisionStatus, Interval


@dataclass(frozen=True)
class PairedCounts:
    """Exact paired outcome contingency table over identical registered samples."""

    n00: int  # both wrong
    n01: int  # old wrong, new right (improved)
    n10: int  # old right, new wrong (regressed)
    n11: int  # both right

    def __post_init__(self) -> None:
        for nm in ('n00', 'n01', 'n10', 'n11'):
            v = getattr(self, nm)
            if type(v) is not int or v < 0:
                raise ValueError(f'{nm} must be a nonnegative strict int')

    @property
    def total(self) -> int:
        return self.n00 + self.n01 + self.n10 + self.n11

    @property
    def old_correct(self) -> int:
        return self.n10 + self.n11

    @property
    def new_correct(self) -> int:
        return self.n01 + self.n11

    @property
    def delta(self) -> int:
        return self.n01 - self.n10


def validate_paired_total(counts: PairedCounts, expected_n: int) -> None:
    if type(counts) is not PairedCounts or type(expected_n) is not int or expected_n <= 0:
        raise ValueError('valid PairedCounts and positive expected_n required')
    if counts.total != expected_n:
        raise ValueError(f'paired table sum {counts.total} != registered N {expected_n}')


def _feasible_n11_range(
    n_total: int, old_iv: Interval, new_iv: Interval, n01: int, n10: int
) -> tuple[int, int]:
    lo = max(0, old_iv.lo - n10, new_iv.lo - n01)
    hi = min(n_total - n01 - n10, old_iv.hi - n10, new_iv.hi - n01)
    return lo, hi


def joint_paired_delta_bounds(
    n_total: int,
    old_iv: Interval,
    new_iv: Interval,
    improved_iv: Interval,
    regressed_iv: Interval,
) -> Interval | None:
    """Exact integer extrema of delta = n01 - n10 over feasible (n00,n01,n10,n11).

    Returns None when the marginal and transition constraints are jointly infeasible.
    """
    if type(n_total) is not int or n_total <= 0:
        raise ValueError('n_total must be a positive strict int')
    for iv in (old_iv, new_iv, improved_iv, regressed_iv):
        if type(iv) is not Interval or iv.lo < 0 or iv.hi > n_total:
            raise ValueError('marginal intervals must lie within [0, n_total]')

    # Exact closed-form feasible delta = n01 - n10:
    # For fixed d = n01 - n10, n01 = n10 + d must satisfy:
    #   improved_iv.lo - d <= n10 <= improved_iv.hi - d
    #   regressed_iv.lo <= n10 <= regressed_iv.hi
    #   max(0, old_iv.lo - n10, new_iv.lo - n10 - d) <= min(n_total - 2*n10 - d, old_iv.hi - n10, new_iv.hi - n10 - d)
    # Every inequality on n10 is linear with integer coefficients in {-2, -1, 0, +1, +2}:
    #   0 <= n_total - 2*n10 - d           => 2*n10 <= n_total - d
    #   old_iv.lo - n10 <= n_total - 2*n10 - d  => n10 <= n_total - old_iv.lo - d
    #   new_iv.lo - n10 - d <= n_total - 2*n10 - d => n10 <= n_total - new_iv.lo
    #   0 <= old_iv.hi - n10               => n10 <= old_iv.hi
    #   0 <= new_iv.hi - n10 - d           => n10 <= new_iv.hi - d
    #   old_iv.lo - n10 <= new_iv.hi - n10 - d  => d <= new_iv.hi - old_iv.lo
    #   new_iv.lo - n10 - d <= old_iv.hi - n10  => d >= new_iv.lo - old_iv.hi
    d_lo = max(improved_iv.lo - regressed_iv.hi, new_iv.lo - old_iv.hi)
    d_hi = min(improved_iv.hi - regressed_iv.lo, new_iv.hi - old_iv.lo)
    if d_lo > d_hi:
        return None

    def is_feasible(d: int) -> bool:
        lo = max(regressed_iv.lo, improved_iv.lo - d)
        hi = min(
            regressed_iv.hi,
            improved_iv.hi - d,
            old_iv.hi,
            new_iv.hi - d,
            n_total - new_iv.lo,
            n_total - old_iv.lo - d,
            (n_total - d) // 2,
        )
        return lo <= hi

    # Convex integer interval on d: scan endpoints inward only while infeasible.
    # For extreme large N, binary-style / direct check handles tight intervals cleanly.
    min_d = None
    max_d = None
    if d_hi - d_lo <= 10_000:
        for d in range(d_lo, d_hi + 1):
            if is_feasible(d):
                min_d = d
                break
        if min_d is None:
            return None
        for d in range(d_hi, min_d - 1, -1):
            if is_feasible(d):
                max_d = d
                break
        return Interval(min_d, max_d)
    # Large interval fallback: conservative check on exact endpoints (all bounds monotone on both sides).
    # Solve continuous upper/lower feasibility first.
    if is_feasible(d_lo) and is_feasible(d_hi):
        return Interval(d_lo, d_hi)
    # Search feasible interior via midpoint scan bounds.
    # Find feasible witness via constrained linear intersection.
    candidates = [
        d_lo, d_hi,
        (n_total - 2 * regressed_iv.lo),
        (n_total - old_iv.lo - regressed_iv.lo),
        (new_iv.hi - regressed_iv.lo),
        (improved_iv.lo - regressed_iv.hi),
    ]
    feas = [d for d in candidates if d_lo <= d <= d_hi and is_feasible(d)]
    if not feas:
        return None
    # Expand outward to exact integer boundary via binary search on each side of a witness.
    w = feas[0]
    lo_a, lo_b = d_lo, w
    while lo_a < lo_b:
        mid = (lo_a + lo_b) // 2
        if is_feasible(mid):
            lo_b = mid
        else:
            lo_a = mid + 1
    hi_a, hi_b = w, d_hi
    while hi_a < hi_b:
        mid = (hi_a + hi_b + 1) // 2
        if is_feasible(mid):
            hi_a = mid
        else:
            hi_b = mid - 1
    return Interval(lo_a, hi_a)


def evaluate_paired_release_gate(
    *,
    absolute_status: DecisionStatus,
    delta_status: DecisionStatus,
    group_status: DecisionStatus,
) -> DecisionStatus:
    """Keep absolute, delta, and group gates separate: delta PASS alone never suffices."""
    statuses = (absolute_status, delta_status, group_status)
    if any(not isinstance(s, DecisionStatus) for s in statuses):
        raise ValueError('DecisionStatus instances required')
    if any(s == DecisionStatus.FAIL for s in statuses):
        return DecisionStatus.FAIL
    if all(s == DecisionStatus.PASS for s in statuses):
        return DecisionStatus.PASS
    return DecisionStatus.ABSTAIN


def transfer_margin_same_argmax(
    margin: Fraction | None, epsilon: Fraction | None
) -> bool:
    """Sound argmax-invariance guard: margin > 2 * epsilon (does NOT bound loss/ECE)."""
    if margin is None or epsilon is None:
        return False
    if type(margin) is not Fraction or type(epsilon) is not Fraction:
        raise ValueError('margin and epsilon must be Fraction or None')
    if margin < 0 or epsilon < 0:
        raise ValueError('margin and epsilon must be nonnegative')
    return margin > 2 * epsilon
