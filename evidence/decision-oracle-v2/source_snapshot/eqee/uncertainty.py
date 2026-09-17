"""Deterministic bounds for a frozen finite population, not confidence intervals.

Input intervals must already contain the admitted statistic's codec uncertainty.
Rounding allowance is caller supplied from its arithmetic error analysis. Sampling
generalization and adaptive sampling claims are deliberately not implemented.
"""
from dataclasses import asdict, dataclass
from fractions import Fraction
import math
import time
from .contracts import DecisionContract, digest, finite, integer


@dataclass(frozen=True)
class Interval:
    lower: float
    upper: float
    kind: str

    def __post_init__(self):
        object.__setattr__(self, 'lower', finite(self.lower, 'lower'))
        object.__setattr__(self, 'upper', finite(self.upper, 'upper'))
        if self.lower > self.upper or self.kind not in ('codec', 'rounding', 'missingness', 'combined', 'deterministic'):
            raise ValueError('invalid interval or interval kind')


def _outward(value, lower):
    """Round exact rational arithmetic outward, retaining exact equalities."""
    result = float(value)
    if (lower and Fraction(result) > value) or (not lower and Fraction(result) < value):
        result = math.nextafter(result, -math.inf if lower else math.inf)
    return result


def registered_mean_interval(interval, *, admitted, expected, value_range):
    integer(admitted, 'admitted')
    integer(expected, 'expected', 1)
    if admitted > expected:
        raise ValueError('admitted support exceeds expected support')
    a, b = (finite(v, 'value_range') for v in value_range)
    if a >= b:
        raise ValueError('invalid value range')
    if not admitted:
        return Interval(a, b, 'missingness')
    if not isinstance(interval, Interval) or interval.lower < a or interval.upper > b:
        raise ValueError('admitted interval must lie within declared range')
    m = Fraction(admitted, expected)
    lower = m * Fraction(interval.lower) + (1-m) * Fraction(a)
    upper = m * Fraction(interval.upper) + (1-m) * Fraction(b)
    return Interval(_outward(lower, True), _outward(upper, False), 'combined')


def decide(interval, *, comparator, threshold):
    threshold = finite(threshold, 'threshold')
    if comparator not in ('ge', 'le'):
        raise ValueError('invalid comparator')
    if comparator == 'ge':
        return 'accept' if interval.lower >= threshold else 'reject' if interval.upper < threshold else 'abstain'
    return 'accept' if interval.upper <= threshold else 'reject' if interval.lower > threshold else 'abstain'


@dataclass(frozen=True)
class DecisionEvidence:
    contract_hash: str
    decision: str
    reason: str
    population: str
    admitted_support: int
    expected_support: int
    interval: Interval | None
    codec: Interval | None
    rounding: Interval | None
    missingness: Interval | None
    sampling: None = None

    def __post_init__(self):
        digest(self.contract_hash, 'contract_hash')
        integer(self.admitted_support,'admitted_support')
        integer(self.expected_support,'expected_support',1)
        if self.admitted_support > self.expected_support:
            raise ValueError('admitted support exceeds expected support')
        if self.decision not in ('accept','reject','abstain') or self.population not in ('admitted','registered'):
            raise ValueError('invalid decision evidence')
        if type(self.reason) is not str or not self.reason:
            raise ValueError('reason is required')
        for name in ('interval','codec','rounding','missingness'):
            value=getattr(self,name)
            if value is not None and type(value) is not Interval:
                raise ValueError('invalid interval component')
        if self.decision != 'abstain' and (self.interval is None or not self.admitted_support):
            raise ValueError('decision requires nonempty supported interval')
        if self.sampling is not None:
            raise ValueError('sampling policy is not implemented')

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, value):
        data = dict(value)
        for key in ('interval', 'codec', 'rounding', 'missingness'):
            if data[key] is not None:
                data[key] = Interval(**data[key])
        if data.get('sampling') is not None:
            raise ValueError('sampling policy is not implemented')
        return cls(**data)


def evaluate_evidence(contract: DecisionContract, admitted_interval: Interval | None, *, admitted_support, rounding_error=0., now=None):
    """Validate trusted-manifest coverage and decide with explicit missingness.

    The mapping counts admitted examples per enrolled node, not report count.
    The caller is responsible for verifying those counts against frozen data.
    For nonlinear statistics with missing data this implementation abstains.
    """
    registered = {c.node_id: c.support for c in contract.expected_support}
    if not hasattr(admitted_support, 'items'):
        raise ValueError('admitted_support must map node IDs to support')
    for node, count in admitted_support.items():
        integer(count, 'admitted support')
        if node not in registered or count > registered[node]:
            raise ValueError('unregistered or excessive support')
    n, total = sum(admitted_support.values()), contract.expected_total
    rounding_error = finite(rounding_error, 'rounding_error')
    if rounding_error < 0:
        raise ValueError('rounding_error must be nonnegative')
    now = finite(time.time() if now is None else now, 'now')
    rounding = Interval(-rounding_error, rounding_error, 'rounding')
    def result(reason, interval=None, missingness=None):
        decision = decide(interval, comparator=contract.comparator, threshold=contract.threshold) if reason == 'evaluated' else 'abstain'
        if reason == 'evaluated':
            reason = 'threshold_overlap' if decision == 'abstain' else 'interval_supports_decision'
        return DecisionEvidence(contract.contract_hash, decision, reason, contract.population, n, total, interval, admitted_interval, rounding, missingness)
    if now >= contract.deadline:
        return result('deadline_expired')
    if n == 0:
        return result('zero_support')
    if not isinstance(admitted_interval, Interval):
        raise ValueError('nonzero support requires an admitted interval')
    lo = _outward(Fraction(admitted_interval.lower)-Fraction(rounding_error), True)
    hi = _outward(Fraction(admitted_interval.upper)+Fraction(rounding_error), False)
    if contract.value_range is not None:
        a, b = contract.value_range
        lo, hi = max(a, lo), min(b, hi)
        if lo > hi:
            raise ValueError('admitted interval contradicts metric range')
    interval = Interval(lo, hi, 'combined')
    missing = contract.population == 'registered' and n < total
    if missing:
        if contract.missingness_policy == 'abstain':
            return result('missing_support')
        if contract.value_range is None:
            return result('unbounded_missingness')
        if contract.metric not in ('accuracy', 'mean_loss', 'brier_score'):
            return result('unsupported_nonlinear_missingness')
        combined = registered_mean_interval(interval, admitted=n, expected=total, value_range=contract.value_range)
        # This is the final missingness-expanded bound, not an additive radius.
        return result('evaluated', combined, Interval(combined.lower, combined.upper, 'missingness'))
    return result('evaluated', interval)
