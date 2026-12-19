"""EQEE-X Aegis independent failure-unit withdrawal reserve (CERT C31-C34).

Groups all fields belonging to each independent failure unit BEFORE computing
top-k exposure so correlated fields inside one unit are withdrawn once and
already-missing units contribute zero additional exposure (never double-counted).
"""
from dataclasses import dataclass
from typing import Mapping, Sequence

from .aegis_constraints import Constraint, classify, constraint_bounds
from .aegis_types import DecisionStatus, Interval, Limits, add_intervals, scale_interval, validate_id, validate_interval


@dataclass(frozen=True)
class FailureUnit:
    """One independent failure unit owning one or more unique shard IDs."""

    unit_id: str
    shard_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        validate_id(self.unit_id, name='unit_id')
        if not isinstance(self.shard_ids, (tuple, list)) or not self.shard_ids:
            raise ValueError('shard_ids must be nonempty')
        for sid in self.shard_ids:
            validate_id(sid, name='shard_id')
        if len(set(self.shard_ids)) != len(self.shard_ids):
            raise ValueError('duplicate shard_id inside FailureUnit')
        object.__setattr__(self, 'shard_ids', tuple(sorted(self.shard_ids)))


@dataclass(frozen=True)
class ReserveBoundResult:
    constraint_id: str
    nominal: Interval
    robust: Interval
    lower_exposures: tuple[tuple[str, int], ...]
    upper_exposures: tuple[tuple[str, int], ...]
    k: int


@dataclass(frozen=True)
class MultiConstraintReserveResult:
    nominal_bounds: dict[str, Interval]
    robust_bounds: dict[str, Interval]
    nominal_status: DecisionStatus
    robust_status: DecisionStatus
    details: dict[str, ReserveBoundResult]
    k: int


def _validate_units(
    units: Sequence[FailureUnit], constraint_shards: set[str], k: int
) -> dict[str, str]:
    if type(k) is not int or k < 0:
        raise ValueError('withdrawal count k must be a nonnegative strict int')
    if not isinstance(units, (tuple, list)) or not units:
        raise ValueError('at least one FailureUnit is required')
    seen_units: set[str] = set()
    shard_to_unit: dict[str, str] = {}
    for unit in units:
        if type(unit) is not FailureUnit:
            raise ValueError('all units must be FailureUnit instances')
        if unit.unit_id in seen_units:
            raise ValueError(f'duplicate unit_id: {unit.unit_id}')
        seen_units.add(unit.unit_id)
        for sid in unit.shard_ids:
            if sid in shard_to_unit:
                raise ValueError(f'shard {sid} belongs to multiple FailureUnits')
            shard_to_unit[sid] = unit.unit_id
    unassigned = constraint_shards - set(shard_to_unit)
    if unassigned:
        raise ValueError(f'constraint shards unassigned to any FailureUnit: {sorted(unassigned)}')
    return shard_to_unit


def robust_constraint_bound(
    constraint: Constraint,
    cells: Mapping[tuple[str, str], Interval],
    hard_domains: Mapping[tuple[str, str], Interval],
    units: Sequence[FailureUnit],
    *,
    k: int,
    limits: Limits | None = None,
) -> ReserveBoundResult:
    """Compute exact nominal and top-k independent-unit withdrawal bounds."""
    if type(constraint) is not Constraint:
        raise ValueError('Constraint required')
    lim = limits or Limits()
    max_abs = lim.max_abs_endpoint
    c_shards = {t.shard_id for t in constraint.terms}
    shard_to_unit = _validate_units(units, c_shards, k)
    nominal = constraint_bounds(constraint, cells, limits=lim)
    unit_nom: dict[str, Interval] = {}
    unit_hard: dict[str, Interval] = {}
    for term in constraint.terms:
        key = (term.shard_id, term.field)
        if key not in hard_domains:
            raise ValueError(f'missing hard domain for {key}')
        cell_iv = validate_interval(cells[key], lim)
        dom_iv = validate_interval(hard_domains[key], lim)
        if cell_iv.lo < dom_iv.lo or cell_iv.hi > dom_iv.hi:
            raise ValueError(f'cell {cell_iv} exceeds hard domain {dom_iv} for {key}')
        u_id = shard_to_unit[term.shard_id]
        n_part = scale_interval(term.coefficient, cell_iv, max_abs=max_abs)
        d_part = scale_interval(term.coefficient, dom_iv, max_abs=max_abs)
        unit_nom[u_id] = n_part if u_id not in unit_nom else add_intervals(unit_nom[u_id], n_part, max_abs=max_abs)
        unit_hard[u_id] = d_part if u_id not in unit_hard else add_intervals(unit_hard[u_id], d_part, max_abs=max_abs)

    low_exp = []
    high_exp = []
    for unit in units:
        if unit.unit_id not in unit_nom:
            low_exp.append((unit.unit_id, 0))
            high_exp.append((unit.unit_id, 0))
            continue
        n_iv = unit_nom[unit.unit_id]
        d_iv = unit_hard[unit.unit_id]
        d_minus = max(0, n_iv.lo - d_iv.lo)
        d_plus = max(0, d_iv.hi - n_iv.hi)
        low_exp.append((unit.unit_id, d_minus))
        high_exp.append((unit.unit_id, d_plus))
    # Sort descending by exposure, deterministic tie-break by unit_id.
    low_sorted = tuple(sorted(low_exp, key=lambda x: (-x[1], x[0])))
    high_sorted = tuple(sorted(high_exp, key=lambda x: (-x[1], x[0])))
    drop_lo = sum(val for _, val in low_sorted[:k])
    drop_hi = sum(val for _, val in high_sorted[:k])
    robust = add_intervals(nominal, Interval(-drop_lo, drop_hi), max_abs=max_abs)
    return ReserveBoundResult(
        constraint_id=constraint.constraint_id,
        nominal=nominal,
        robust=robust,
        lower_exposures=low_sorted,
        upper_exposures=high_sorted,
        k=k,
    )


def robust_evaluate(
    constraints: Sequence[Constraint],
    cells: Mapping[tuple[str, str], Interval],
    hard_domains: Mapping[tuple[str, str], Interval],
    units: Sequence[FailureUnit],
    *,
    k: int,
    limits: Limits | None = None,
) -> MultiConstraintReserveResult:
    """Evaluate all constraints under k independent unit withdrawals (three-way)."""
    if not constraints:
        raise ValueError('at least one constraint is required')
    nominal_bounds: dict[str, Interval] = {}
    robust_bounds: dict[str, Interval] = {}
    details: dict[str, ReserveBoundResult] = {}
    for constraint in constraints:
        res = robust_constraint_bound(constraint, cells, hard_domains, units, k=k, limits=limits)
        if res.constraint_id in details:
            raise ValueError(f'duplicate constraint_id: {res.constraint_id}')
        details[res.constraint_id] = res
        nominal_bounds[res.constraint_id] = res.nominal
        robust_bounds[res.constraint_id] = res.robust
    return MultiConstraintReserveResult(
        nominal_bounds=nominal_bounds,
        robust_bounds=robust_bounds,
        nominal_status=classify(nominal_bounds),
        robust_status=classify(robust_bounds),
        details=details,
        k=k,
    )
