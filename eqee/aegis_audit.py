"""EQEE-X Aegis exact hypergeometric statistical audit engine (C106-C110).

Uses exact rational / arbitrary-precision integer arithmetic over math.comb
with zero floating-point approximation and conservative abstention (None /
COMPUTE_LIMIT_ABSTAIN) when computation exceeds max_work.

Scope notice: bounds hold ONLY under uniform sampling without replacement,
an authenticated binary score commitment whose R equals sum(r), and a truthful
reference evaluator, conditioned on the non-rejected event of size >= 1-alpha.
"""
from dataclasses import dataclass
from fractions import Fraction
from math import comb
from typing import Sequence

from .aegis_types import Interval


def _check_strict_int(value: object, name: str) -> int:
    if type(value) is not int:
        raise ValueError(f'{name} must be strict int')
    return value


def _check_alpha(alpha: object) -> Fraction:
    if type(alpha) is not Fraction or not (Fraction(0) < alpha < Fraction(1)):
        raise ValueError('alpha must be an exact Fraction strictly in (0, 1)')
    return alpha


def _hypergeom_cdf_counted(
    n: int, d: int, m: int, x: int, *, budget: list[int]
) -> tuple[int, int] | None:
    """Return (numerator, denominator) for P(X <= x), or None if work budget exhausted."""
    lo = max(0, m - (n - d))
    hi = min(x, m, d)
    if lo > hi:
        return 0, 1
    terms = hi - lo + 1
    if budget[0] < terms:
        return None
    budget[0] -= terms
    total = comb(n, m)
    num = 0
    for t in range(lo, hi + 1):
        num += comb(d, t) * comb(n - d, m - t)
    return num, total


def hypergeom_cdf(
    n: int, d: int, m: int, x: int, *, max_work: int = 50_000
) -> Fraction | None:
    """Exact P(X <= x) for m draws without replacement from N items with D disagreements."""
    _check_strict_int(n, 'n')
    _check_strict_int(d, 'd')
    _check_strict_int(m, 'm')
    _check_strict_int(x, 'x')
    _check_strict_int(max_work, 'max_work')
    if n < 0 or not (0 <= d <= n) or not (0 <= m <= n):
        raise ValueError('invalid population/disagreement/sample parameters')
    if max_work <= 0:
        raise ValueError('max_work must be positive strict int')
    if x < 0:
        return Fraction(0)
    if x >= min(m, d):
        return Fraction(1)
    budget = [max_work]
    pair = _hypergeom_cdf_counted(n, d, m, x, budget=budget)
    if pair is None:
        return None
    return Fraction(pair[0], pair[1])


def upper_disagreements(
    n: int, m: int, x: int, alpha: Fraction, *, max_work: int = 50_000
) -> int | None:
    """Largest D in [x, N-m+x] with exact P_D(X <= x) >= alpha; None on compute cap."""
    _check_strict_int(n, 'n')
    _check_strict_int(m, 'm')
    _check_strict_int(x, 'x')
    _check_strict_int(max_work, 'max_work')
    alpha_f = _check_alpha(alpha)
    if not (n > 0 and 0 <= x <= m <= n):
        raise ValueError('invalid audit parameters')
    if max_work <= 0:
        raise ValueError('max_work must be positive strict int')
    if m == 0:
        return n
    if m == n:
        return x
    low = x
    high = n - m + x
    budget = [max_work]
    a_num = alpha_f.numerator
    a_den = alpha_f.denominator
    while low < high:
        mid = (low + high + 1) // 2
        pair = _hypergeom_cdf_counted(n, mid, m, x, budget=budget)
        if pair is None:
            return None
        num, denom = pair
        # Exact cross-multiplication: num/denom >= a_num/a_den iff num*a_den >= a_num*denom.
        if num * a_den >= a_num * denom:
            low = mid
        else:
            high = mid - 1
    return low


@dataclass(frozen=True)
class AuditOutcome:
    """Structured result of exact direction-sensitive discrepancy correction."""

    status: str  # 'OK' or 'COMPUTE_LIMIT_ABSTAIN'
    interval: Interval | None
    upper_disagreements: int | None
    observed_disagreements: int
    sample_size: int
    population_size: int
    claimed_correct: int
    corrected_point: int
    alpha: Fraction
    reason: str


def _validate_sample(
    n: int, r_total: int, sample: Sequence[tuple[int, int, int]]
) -> tuple[int, int, int, int]:
    _check_strict_int(n, 'n')
    _check_strict_int(r_total, 'r_total')
    if n <= 0 or not (0 <= r_total <= n):
        raise ValueError('invalid population or aggregate count')
    if not isinstance(sample, (list, tuple)):
        raise ValueError('sample must be a sequence of (index, reported_bit, reference_bit)')
    seen: set[int] = set()
    a_sum = 0
    x_obs = 0
    delta_sum = 0
    for item in sample:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            raise ValueError('sample entry must be a 3-tuple (index, r, t)')
        idx, r_bit, t_bit = item
        if type(idx) is not int or not (0 <= idx < n):
            raise ValueError('sample index out of bounds or not strict int')
        if idx in seen:
            raise ValueError(f'duplicate sample index: {idx}')
        if type(r_bit) is not int or r_bit not in (0, 1):
            raise ValueError('reported bit must be strict int 0 or 1')
        if type(t_bit) is not int or t_bit not in (0, 1):
            raise ValueError('reference bit must be strict int 0 or 1')
        seen.add(idx)
        a_sum += r_bit
        if r_bit != t_bit:
            x_obs += 1
        delta_sum += t_bit - r_bit
    m = len(seen)
    if not (0 <= r_total - a_sum <= n - m):
        raise ValueError('inconsistent committed count against observed sample')
    return m, a_sum, x_obs, delta_sum


def evaluate_audit_outcome(
    n: int,
    r_total: int,
    sample: Sequence[tuple[int, int, int]],
    alpha: Fraction,
    *,
    max_work: int = 50_000,
) -> AuditOutcome:
    """Compute exact audit interval with direction-sensitive discrepancy correction."""
    alpha_f = _check_alpha(alpha)
    m, a_sum, x_obs, delta_sum = _validate_sample(n, r_total, sample)
    corrected = r_total + delta_sum
    u_bound = upper_disagreements(n, m, x_obs, alpha_f, max_work=max_work)
    if u_bound is None:
        return AuditOutcome(
            status='COMPUTE_LIMIT_ABSTAIN',
            interval=None,
            upper_disagreements=None,
            observed_disagreements=x_obs,
            sample_size=m,
            population_size=n,
            claimed_correct=r_total,
            corrected_point=corrected,
            alpha=alpha_f,
            reason='max_work_exceeded',
        )
    remaining = u_bound - x_obs
    unobserved_ones = r_total - a_sum
    unobserved_zeros = (n - m) - unobserved_ones
    lo = corrected - min(remaining, unobserved_ones)
    hi = corrected + min(remaining, unobserved_zeros)
    return AuditOutcome(
        status='OK',
        interval=Interval(lo, hi),
        upper_disagreements=u_bound,
        observed_disagreements=x_obs,
        sample_size=m,
        population_size=n,
        claimed_correct=r_total,
        corrected_point=corrected,
        alpha=alpha_f,
        reason='exact_hypergeometric_bound',
    )


def audit_interval(
    n: int,
    r_total: int,
    sample: Sequence[tuple[int, int, int]],
    alpha: Fraction,
    *,
    max_work: int = 50_000,
) -> Interval | None:
    """Return exact Interval(lo, hi) or None when compute cap max_work is exceeded."""
    outcome = evaluate_audit_outcome(n, r_total, sample, alpha, max_work=max_work)
    return outcome.interval
