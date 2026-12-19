"""EQEE-X Aegis linear constraints (g <= 0), exact bounds, and three-way decisions.

Standard-library only. Operates strictly on exact ints and reduced Fractions.
Missing shards retain their declared hard domains under the fixed registered
population denominator — never renormalized to admitted-only support.
"""
from dataclasses import dataclass
from fractions import Fraction
import math
from typing import Mapping, Sequence

from .aegis_types import (
    DEFAULT_MAX_ABS_ENDPOINT,
    DecisionStatus,
    Interval,
    Limits,
    add_intervals,
    scale_interval,
    validate_id,
    validate_interval,
)


@dataclass(frozen=True)
class Term:
    """One normalized integer term coefficient * x_(shard_id, field)."""

    shard_id: str
    field: str
    coefficient: int

    def __post_init__(self) -> None:
        validate_id(self.shard_id, name='shard_id')
        validate_id(self.field, name='field')
        if type(self.coefficient) is not int or self.coefficient == 0:
            raise ValueError('term coefficient must be a nonzero strict int')
        if abs(self.coefficient) > DEFAULT_MAX_ABS_ENDPOINT:
            raise ValueError('term coefficient exceeds endpoint cap')

    def to_dict(self) -> dict[str, object]:
        return {
            'coefficient': self.coefficient,
            'field': self.field,
            'shard_id': self.shard_id,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'Term':
        if type(value) is not dict or set(value) != {'shard_id', 'field', 'coefficient'}:
            raise ValueError('invalid term object')
        return cls(value['shard_id'], value['field'], value['coefficient'])


@dataclass(frozen=True)
class Constraint:
    """Linear inequality sum_i c_i * x_i + offset <= 0 in normalized integer units."""

    constraint_id: str
    terms: tuple[Term, ...]
    offset: int

    def __post_init__(self) -> None:
        validate_id(self.constraint_id, name='constraint_id')
        if type(self.offset) is not int or abs(self.offset) > DEFAULT_MAX_ABS_ENDPOINT:
            raise ValueError('constraint offset must be a bounded strict int')
        if not isinstance(self.terms, (tuple, list)) or not self.terms:
            raise ValueError('constraint terms must be nonempty')
        if any(type(t) is not Term for t in self.terms):
            raise ValueError('all constraint terms must be Term instances')
        sorted_terms = tuple(sorted(self.terms, key=lambda t: (t.shard_id, t.field)))
        keys = [(t.shard_id, t.field) for t in sorted_terms]
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate (shard_id, field) term in constraint')
        object.__setattr__(self, 'terms', sorted_terms)

    def to_dict(self) -> dict[str, object]:
        return {
            'constraint_id': self.constraint_id,
            'offset': self.offset,
            'terms': [t.to_dict() for t in self.terms],
        }

    @classmethod
    def from_dict(cls, value: object) -> 'Constraint':
        if type(value) is not dict or set(value) != {'constraint_id', 'terms', 'offset'}:
            raise ValueError('invalid constraint object')
        if type(value['terms']) is not list:
            raise ValueError('constraint terms must be a list')
        return cls(
            value['constraint_id'],
            tuple(Term.from_dict(t) for t in value['terms']),
            value['offset'],
        )


def _field_map(shards: Sequence[object]) -> dict[tuple[str, str], object]:
    registry: dict[tuple[str, str], object] = {}
    for shard in shards:
        for spec in shard.fields:
            registry[(shard.shard_id, spec.name)] = spec
    return registry


def compile_constraints(
    constraints: Sequence[Constraint],
    shards: Sequence[object],
    *,
    limits: Limits | None = None,
) -> tuple[Constraint, ...]:
    """Validate field references, scale compatibility, and uniqueness; sort canonically."""
    lim = limits or Limits()
    if not isinstance(constraints, (tuple, list)) or not constraints:
        raise ValueError('at least one constraint is required')
    if any(type(c) is not Constraint for c in constraints):
        raise ValueError('all constraints must be Constraint instances')
    fields = _field_map(shards)
    if not fields:
        raise ValueError('shards must define fields')
    seen_ids: set[str] = set()
    for constraint in constraints:
        validate_id(constraint.constraint_id, lim, name='constraint_id')
        if constraint.constraint_id in seen_ids:
            raise ValueError(f'duplicate constraint_id: {constraint.constraint_id}')
        seen_ids.add(constraint.constraint_id)
        if abs(constraint.offset) > lim.max_abs_endpoint:
            raise ValueError('constraint offset exceeds configured limit')
        scales: set[Fraction] = set()
        for term in constraint.terms:
            validate_id(term.shard_id, lim, name='shard_id')
            validate_id(term.field, lim, name='field')
            if abs(term.coefficient) > lim.max_abs_endpoint:
                raise ValueError('term coefficient exceeds configured limit')
            key = (term.shard_id, term.field)
            if key not in fields:
                raise ValueError(f'constraint references unknown field {key}')
            scales.add(fields[key].scale)
        if len(scales) != 1:
            raise ValueError(f'incompatible term scales in constraint {constraint.constraint_id}')
    return tuple(sorted(constraints, key=lambda c: c.constraint_id))


def constraint_bounds(
    constraint: Constraint,
    cells: Mapping[tuple[str, str], Interval],
    *,
    field_scales: Mapping[tuple[str, str], Fraction] | None = None,
    limits: Limits | None = None,
) -> Interval:
    """Exact sign-aware integer interval for g = offset + sum c_i * x_i."""
    if type(constraint) is not Constraint:
        raise ValueError('Constraint instance required')
    lim = limits or Limits()
    max_abs = lim.max_abs_endpoint
    if field_scales is not None:
        scales: set[Fraction] = set()
        for term in constraint.terms:
            key = (term.shard_id, term.field)
            if key not in field_scales:
                raise ValueError(f'missing scale for field {key}')
            scale = field_scales[key]
            if type(scale) is not Fraction or scale <= 0:
                raise ValueError(f'invalid scale for field {key}')
            scales.add(scale)
        if len(scales) != 1:
            raise ValueError(f'incompatible term scales in constraint {constraint.constraint_id}')
    acc = Interval(constraint.offset, constraint.offset)
    validate_interval(acc, lim)
    for term in constraint.terms:
        key = (term.shard_id, term.field)
        if key not in cells:
            raise ValueError(f'missing cell interval for {key}')
        iv = validate_interval(cells[key], lim)
        scaled = scale_interval(term.coefficient, iv, max_abs=max_abs)
        acc = add_intervals(acc, scaled, max_abs=max_abs)
    return acc


def classify(bounds: Mapping[str, Interval] | Sequence[Interval]) -> DecisionStatus:
    """Three-way conjunction decision for constraints g_i <= 0.

    PASS iff all hi <= 0; FAIL iff any lo > 0; otherwise ABSTAIN.
    """
    if isinstance(bounds, Mapping):
        items = tuple(bounds.values())
    elif isinstance(bounds, (tuple, list)):
        items = tuple(bounds)
    else:
        raise ValueError('bounds must be a mapping or sequence of Intervals')
    if not items:
        raise ValueError('empty constraints cannot be classified')
    if any(type(iv) is not Interval for iv in items):
        raise ValueError('all bounds must be Interval instances')
    if any(iv.lo > 0 for iv in items):
        return DecisionStatus.FAIL
    if all(iv.hi <= 0 for iv in items):
        return DecisionStatus.PASS
    return DecisionStatus.ABSTAIN


def cells_with_missing(
    contract: object,
    admitted_cells: Mapping[tuple[str, str], Interval],
) -> dict[tuple[str, str], Interval]:
    """Return a complete cell map filling missing entries with declared hard domains.

    Does not renormalize or drop missing shards from the registered denominator.
    """
    if not isinstance(admitted_cells, Mapping):
        raise ValueError('admitted_cells must be a mapping')
    valid_fields = _field_map(contract.shards)
    for key, iv in admitted_cells.items():
        if key not in valid_fields:
            raise ValueError(f'unknown or unregistered cell key: {key}')
        validate_interval(iv, contract.limits)
        domain = valid_fields[key].domain
        if iv.lo < domain.lo or iv.hi > domain.hi:
            raise ValueError(f'cell interval {iv} outside hard domain {domain} for {key}')
    result: dict[tuple[str, str], Interval] = {}
    for key, spec in valid_fields.items():
        result[key] = admitted_cells[key] if key in admitted_cells else spec.domain
    return result


def compile_accuracy_constraint(
    constraint_id: str,
    shards: Sequence[object],
    threshold: Fraction,
    *,
    field_name: str = 'correct_count',
) -> Constraint:
    """Compile sum(correct_count) / N >= threshold into exact integer g <= 0."""
    if not shards:
        raise ValueError('cannot compile accuracy constraint with zero shards')
    if type(threshold) is not Fraction or not (Fraction(0) <= threshold <= Fraction(1)):
        raise ValueError('accuracy threshold must be a Fraction in [0, 1]')
    total_n = sum(shard.support for shard in shards)
    if total_n <= 0:
        raise ValueError('registered denominator must be positive')
    fields = _field_map(shards)
    terms = []
    for shard in shards:
        key = (shard.shard_id, field_name)
        if key not in fields:
            raise ValueError(f'shard {shard.shard_id} missing field {field_name}')
        spec = fields[key]
        if spec.scale != Fraction(1) or spec.domain.lo < 0 or spec.domain.hi > shard.support:
            raise ValueError(f'invalid count field spec for {key}')
        terms.append(Term(shard.shard_id, field_name, -threshold.denominator))
    offset = threshold.numerator * total_n
    return Constraint(constraint_id, tuple(terms), offset)


def compile_bounded_loss_constraint(
    constraint_id: str,
    shards: Sequence[object],
    threshold: Fraction,
    max_loss: Fraction,
    *,
    field_name: str = 'loss_sum',
    field_scale: Fraction,
) -> Constraint:
    """Compile (sum(loss_int) * field_scale) / N <= threshold with enforced clipping.

    Rejects any shard lacking an exact matching scale or hard upper bound
    domain.hi * field_scale <= support * max_loss.
    """
    if not shards:
        raise ValueError('cannot compile loss constraint with zero shards')
    if type(max_loss) is not Fraction or max_loss <= 0:
        raise ValueError('max_loss must be a positive Fraction')
    if type(threshold) is not Fraction or not (Fraction(0) <= threshold <= max_loss):
        raise ValueError('loss threshold must be a Fraction in [0, max_loss]')
    if type(field_scale) is not Fraction or field_scale <= 0:
        raise ValueError('field_scale must be a positive Fraction')
    total_n = sum(shard.support for shard in shards)
    if total_n <= 0:
        raise ValueError('registered denominator must be positive')
    fields = _field_map(shards)
    for shard in shards:
        key = (shard.shard_id, field_name)
        if key not in fields:
            raise ValueError(f'shard {shard.shard_id} missing field {field_name}')
        spec = fields[key]
        if spec.scale != field_scale:
            raise ValueError(f'field {key} scale {spec.scale} does not match {field_scale}')
        if spec.domain.lo < 0 or spec.domain.hi * field_scale > shard.support * max_loss:
            raise ValueError(f'field {key} hard domain exceeds clipped loss bound')
    raw_coeff = field_scale.numerator * threshold.denominator
    raw_offset = -threshold.numerator * field_scale.denominator * total_n
    divisor = math.gcd(raw_coeff, abs(raw_offset))
    coeff = raw_coeff // divisor
    offset = raw_offset // divisor
    terms = tuple(Term(shard.shard_id, field_name, coeff) for shard in shards)
    return Constraint(constraint_id, terms, offset)


def project_bounds(
    constraint: Constraint,
    cells: Mapping[tuple[str, str], Interval],
    *,
    fixed: Mapping[tuple[str, str], int],
    field_scales: Mapping[tuple[str, str], Fraction] | None = None,
    limits: Limits | None = None,
) -> Interval:
    """Compute exact linear extrema with selected coordinates pinned inside their cells."""
    if not isinstance(fixed, Mapping):
        raise ValueError('fixed must be a mapping')
    projected = dict(cells)
    for key, val in fixed.items():
        if key not in projected:
            raise ValueError(f'fixed coordinate missing from cells: {key}')
        if type(val) is not int:
            raise ValueError('fixed coordinate value must be a strict int')
        dom = projected[key]
        if not (dom.lo <= val <= dom.hi):
            raise ValueError(f'fixed value {val} outside cell interval {dom} for {key}')
        projected[key] = Interval(val, val)
    return constraint_bounds(constraint, projected, field_scales=field_scales, limits=limits)


def compile_group_recall_constraint(
    constraint_id: str,
    shard_ids: Sequence[str],
    threshold: Fraction,
    *,
    tp_field: str = 'tp',
    fn_field: str = 'fn',
) -> Constraint:
    """Compile sum(TP) / sum(TP + FN) >= threshold into exact integer g <= 0."""
    if not shard_ids or len(set(shard_ids)) != len(shard_ids):
        raise ValueError('nonempty unique shard_ids required')
    if type(threshold) is not Fraction or not (Fraction(0) <= threshold <= Fraction(1)):
        raise ValueError('recall threshold must be a Fraction in [0, 1]')
    p, q = threshold.numerator, threshold.denominator
    tp_coeff = p - q
    fn_coeff = p
    terms = []
    for sid in shard_ids:
        if tp_coeff:
            terms.append(Term(sid, tp_field, tp_coeff))
        if fn_coeff:
            terms.append(Term(sid, fn_field, fn_coeff))
    return Constraint(constraint_id, tuple(terms), 0)


def compile_f1_constraint(
    constraint_id: str,
    shard_ids: Sequence[str],
    threshold: Fraction,
    *,
    tp_field: str = 'tp',
    fp_field: str = 'fp',
    fn_field: str = 'fn',
) -> Constraint:
    """Compile 2*TP / (2*TP + FP + FN) >= threshold into exact integer g <= 0."""
    if not shard_ids or len(set(shard_ids)) != len(shard_ids):
        raise ValueError('nonempty unique shard_ids required')
    if type(threshold) is not Fraction or not (Fraction(0) <= threshold <= Fraction(1)):
        raise ValueError('F1 threshold must be a Fraction in [0, 1]')
    p, q = threshold.numerator, threshold.denominator
    raw_tp = 2 * (p - q)
    raw_err = p
    divisor = math.gcd(abs(raw_tp), abs(raw_err))
    tp_coeff = raw_tp // divisor
    err_coeff = raw_err // divisor
    terms = []
    for sid in shard_ids:
        if tp_coeff:
            terms.append(Term(sid, tp_field, tp_coeff))
        if err_coeff:
            terms.append(Term(sid, fp_field, err_coeff))
            terms.append(Term(sid, fn_field, err_coeff))
    return Constraint(constraint_id, tuple(terms), 0)


def group_recall_interval_bound(
    tp_iv: Interval, fn_iv: Interval
) -> tuple[Fraction, Fraction] | None:
    """Exact rational interval for TP/(TP+FN), or None when denominator can be zero."""
    if type(tp_iv) is not Interval or type(fn_iv) is not Interval:
        raise ValueError('Interval operands required')
    if tp_iv.lo < 0 or fn_iv.lo < 0:
        raise ValueError('counts must be nonnegative')
    if tp_iv.lo + fn_iv.lo == 0:
        return None
    lo = Fraction(tp_iv.lo, tp_iv.lo + fn_iv.hi)
    hi = Fraction(tp_iv.hi, tp_iv.hi + fn_iv.lo)
    return (lo, hi)


def f1_interval_bound(
    tp_iv: Interval, fp_iv: Interval, fn_iv: Interval
) -> tuple[Fraction, Fraction] | None:
    """Exact rational interval for 2*TP/(2*TP+FP+FN), or None when denominator can be zero."""
    if any(type(v) is not Interval for v in (tp_iv, fp_iv, fn_iv)):
        raise ValueError('Interval operands required')
    if tp_iv.lo < 0 or fp_iv.lo < 0 or fn_iv.lo < 0:
        raise ValueError('counts must be nonnegative')
    if 2 * tp_iv.lo + fp_iv.lo + fn_iv.lo == 0:
        return None
    lo = Fraction(2 * tp_iv.lo, 2 * tp_iv.lo + fp_iv.hi + fn_iv.hi)
    hi = Fraction(2 * tp_iv.hi, 2 * tp_iv.hi + fp_iv.lo + fn_iv.lo)
    return (lo, hi)


def validate_calibration_conservation(
    *,
    sample_count: int,
    correct_count: int,
    bin_counts: Sequence[int],
    bin_correct: Sequence[int],
) -> None:
    """Verify exact count conservation across calibration bins."""
    if type(sample_count) is not int or sample_count <= 0:
        raise ValueError('sample_count must be a positive strict int')
    if type(correct_count) is not int or not (0 <= correct_count <= sample_count):
        raise ValueError('correct_count out of range')
    if not bin_counts or len(bin_counts) != len(bin_correct):
        raise ValueError('bin_counts and bin_correct must have equal nonempty length')
    for n, c in zip(bin_counts, bin_correct):
        if type(n) is not int or n < 0 or type(c) is not int or not (0 <= c <= n):
            raise ValueError('invalid calibration bin count or correct count')
    if sum(bin_counts) != sample_count:
        raise ValueError('calibration bin counts do not sum to sample_count')
    if sum(bin_correct) != correct_count:
        raise ValueError('calibration bin correct counts do not sum to correct_count')


def ece_interval_bound(
    *,
    bin_counts: Sequence[int],
    bin_correct: Sequence[int],
    bin_conf_intervals: Sequence[Interval],
    scale: Fraction,
) -> tuple[Fraction, Fraction]:
    """Exact conservative rational interval for Expected Calibration Error (ECE)."""
    if type(scale) is not Fraction or scale <= 0:
        raise ValueError('scale must be a positive Fraction')
    if not bin_counts or not (len(bin_counts) == len(bin_correct) == len(bin_conf_intervals)):
        raise ValueError('calibration arrays must have equal nonempty length')
    total_n = sum(bin_counts)
    if total_n <= 0:
        raise ValueError('total sample count must be positive')
    validate_calibration_conservation(
        sample_count=total_n,
        correct_count=sum(bin_correct),
        bin_counts=bin_counts,
        bin_correct=bin_correct,
    )
    sum_lo = Fraction(0)
    sum_hi = Fraction(0)
    for count, correct, conf_iv in zip(bin_counts, bin_correct, bin_conf_intervals):
        if type(conf_iv) is not Interval:
            raise ValueError('bin confidence intervals must be Interval instances')
        c_lo = conf_iv.lo * scale
        c_hi = conf_iv.hi * scale
        if c_lo < 0 or c_hi > count:
            raise ValueError('bin confidence sum interval outside [0, count]')
        if count == 0:
            continue
        if c_lo <= correct <= c_hi:
            min_diff = Fraction(0)
        else:
            min_diff = min(abs(correct - c_lo), abs(correct - c_hi))
        max_diff = max(abs(correct - c_lo), abs(correct - c_hi))
        sum_lo += min_diff
        sum_hi += max_diff
    return (sum_lo / total_n, sum_hi / total_n)
