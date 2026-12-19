"""EQEE-X Aegis bounded failure-domain scenario engine and cover planner (C66-C75, C79).

Never truncates a scenario family silently: cap overflow returns ABSTAIN.
Maximal-scenario pruning is allowed ONLY for monotone removal policies.
Projected gains can never authorize deployment or replace verified admission.
"""
from dataclasses import dataclass
from fractions import Fraction
from itertools import combinations
from math import comb
from typing import Mapping, Sequence

from .aegis_constraints import Constraint, classify, constraint_bounds
from .aegis_paths import EvidencePath, detect_equivocation, intersect_surviving_paths
from .aegis_types import DecisionStatus, Interval, Limits, validate_id


@dataclass(frozen=True)
class ScenarioFamily:
    domains: frozenset[str]
    max_failures: int
    explicit: tuple[frozenset[str], ...] | None = None
    monotone: bool = True

    def __post_init__(self) -> None:
        doms = frozenset(self.domains)
        if not doms:
            raise ValueError('domains must be nonempty')
        for d in doms:
            validate_id(d, name='domain_id')
        if type(self.max_failures) is not int or not (0 <= self.max_failures <= len(doms)):
            raise ValueError('max_failures must be in [0, len(domains)]')
        if type(self.monotone) is not bool:
            raise ValueError('monotone must be bool')
        object.__setattr__(self, 'domains', doms)
        if self.explicit is not None:
            norm = []
            for scen in self.explicit:
                fs = frozenset(scen)
                if not fs <= doms:
                    raise ValueError('explicit scenario references unknown domain')
                norm.append(fs)
            object.__setattr__(self, 'explicit', tuple(sorted(set(norm), key=lambda s: (len(s), sorted(s)))))

    def cardinality(self) -> int:
        if self.explicit is not None:
            return len(self.explicit)
        n = len(self.domains)
        return sum(comb(n, r) for r in range(self.max_failures + 1))

    def enumerate(self, limits: Limits | None = None) -> tuple[frozenset[str], ...] | None:
        """Return all scenarios or None if cardinality exceeds limits.max_scenarios."""
        lim = limits or Limits()
        if self.cardinality() > lim.max_scenarios:
            return None
        if self.explicit is not None:
            return self.explicit
        ordered = sorted(self.domains)
        result = []
        for r in range(self.max_failures + 1):
            for combo in combinations(ordered, r):
                result.append(frozenset(combo))
        return tuple(result)


def prune_maximal_monotone(
    scenarios: Sequence[frozenset[str]], *, monotone: bool
) -> tuple[frozenset[str], ...]:
    """Prune strictly dominated subsets ONLY when failure removal is monotone."""
    unique = tuple(sorted(set(scenarios), key=lambda s: (-len(s), sorted(s))))
    if not monotone:
        return unique
    maximal = []
    for s in unique:
        if not any(s < m for m in maximal):
            maximal.append(s)
    return tuple(sorted(maximal, key=lambda s: (len(s), sorted(s))))


@dataclass(frozen=True)
class ScenarioResult:
    failed: frozenset[str]
    bounds_by_constraint: dict[str, Interval]
    status: DecisionStatus
    contradiction: bool = False


@dataclass(frozen=True)
class RobustResult:
    nominal: dict[str, Interval]
    robust: dict[str, Interval]
    critical_scenarios: tuple[frozenset[str], ...]
    status: DecisionStatus
    risk_spent: Fraction
    scope: str
    reason: str
    by_scenario: tuple[ScenarioResult, ...] = ()


def evaluate_scenarios(
    constraints: Sequence[Constraint],
    paths_by_shard: Mapping[str, Sequence[EvidencePath]],
    hard_domains: Mapping[tuple[str, str], Interval],
    family: ScenarioFamily,
    *,
    limits: Limits | None = None,
    use_monotone_pruning: bool = False,
    risk_spent: Fraction = Fraction(0),
    scope: str = 'registered_unique_shards',
    now: int | None = None,
) -> RobustResult:
    """Evaluate exact worst-case bounds over all scenarios in family."""
    lim = limits or Limits()
    if not constraints:
        raise ValueError('at least one constraint required')
    all_paths = [p for plist in paths_by_shard.values() for p in plist]
    conflicts = detect_equivocation(all_paths)
    if conflicts:
        return RobustResult({}, {}, (), DecisionStatus.ABSTAIN, risk_spent, scope, f'equivocation:{",".join(conflicts)}')
    scenarios = family.enumerate(lim)
    if scenarios is None:
        return RobustResult({}, {}, (), DecisionStatus.ABSTAIN, risk_spent, scope, 'scenario_cap_exceeded')
    if use_monotone_pruning and family.monotone:
        scenarios = prune_maximal_monotone(scenarios, monotone=True)
    shard_keys = sorted(hard_domains)
    results: list[ScenarioResult] = []
    nominal: dict[str, Interval] = {}
    robust_lo: dict[str, int] = {}
    robust_hi: dict[str, int] = {}
    critical: list[frozenset[str]] = []

    for failed in scenarios:
        cells: dict[tuple[str, str], Interval] = {}
        contradiction = False
        for sid, fname in shard_keys:
            iv, state = intersect_surviving_paths(
                paths_by_shard.get(sid, ()),
                field_name=fname,
                hard_domain=hard_domains[(sid, fname)],
                failed_domains=failed,
                now=now,
            )
            if state == 'contradiction' or iv is None:
                contradiction = True
                break
            cells[(sid, fname)] = iv
        if contradiction:
            sr = ScenarioResult(failed, {}, DecisionStatus.ABSTAIN, contradiction=True)
            results.append(sr)
            critical.append(failed)
            return RobustResult({}, {}, tuple(critical), DecisionStatus.ABSTAIN, risk_spent, scope, 'path_contradiction', tuple(results))
        bmap = {c.constraint_id: constraint_bounds(c, cells, limits=lim) for c in constraints}
        st = classify(bmap)
        sr = ScenarioResult(failed, bmap, st, contradiction=False)
        results.append(sr)
        if not failed:
            nominal = dict(bmap)
        for cid, iv in bmap.items():
            robust_lo[cid] = iv.lo if cid not in robust_lo else min(robust_lo[cid], iv.lo)
            robust_hi[cid] = iv.hi if cid not in robust_hi else max(robust_hi[cid], iv.hi)
        if st != DecisionStatus.PASS:
            critical.append(failed)

    robust = {cid: Interval(robust_lo[cid], robust_hi[cid]) for cid in robust_lo}
    # If empty scenario wasn't evaluated (e.g. after pruning), evaluate empty separately for nominal.
    if not nominal:
        nom_cells = {}
        for sid, fname in shard_keys:
            iv, state = intersect_surviving_paths(
                paths_by_shard.get(sid, ()), field_name=fname,
                hard_domain=hard_domains[(sid, fname)], failed_domains=frozenset(), now=now,
            )
            if iv is not None and state != 'contradiction':
                nom_cells[(sid, fname)] = iv
        if len(nom_cells) == len(shard_keys):
            nominal = {c.constraint_id: constraint_bounds(c, nom_cells, limits=lim) for c in constraints}
    overall = classify(robust)
    reason = 'all_scenarios_pass' if overall == DecisionStatus.PASS else (
        'all_scenarios_violated' if overall == DecisionStatus.FAIL else 'uncertain_scenarios'
    )
    return RobustResult(
        nominal=nominal,
        robust=robust,
        critical_scenarios=tuple(sorted(critical, key=lambda s: (len(s), sorted(s)))),
        status=overall,
        risk_spent=risk_spent,
        scope=scope,
        reason=reason,
        by_scenario=tuple(results),
    )


def safe_solver_lower_bound(
    incumbent_lo: int | None, *, solver_status: str
) -> tuple[int | None, str]:
    """Direction-safe solver guard: only OPTIMAL/PROVEN may certify a lower bound."""
    if solver_status in ('OPTIMAL', 'PROVEN_BOUND') and type(incumbent_lo) is int:
        return incumbent_lo, 'certified'
    return None, 'unproven_bound_abstain'


def critical_deficit_map(
    result: RobustResult, paths_by_shard: Mapping[str, Sequence[EvidencePath]]
) -> dict[tuple[str, ...], list[str]]:
    """Map each critical scenario to the shards whose paths depend on its failed domains."""
    mapping: dict[tuple[str, ...], list[str]] = {}
    for failed in result.critical_scenarios:
        affected = []
        for sid in sorted(paths_by_shard):
            if any(p.requires & failed for p in paths_by_shard[sid]):
                affected.append(sid)
        mapping[tuple(sorted(failed))] = affected
    return mapping


def dependency_aware_gain(
    candidate_deps: frozenset[str], failed_domains: frozenset[str], base_gain: int
) -> int:
    """Candidate sharing an invalidated domain yields zero direct gain in that scenario."""
    if type(base_gain) is not int or base_gain < 0:
        raise ValueError('base_gain must be nonnegative strict int')
    return 0 if (candidate_deps & failed_domains) else base_gain


@dataclass(frozen=True)
class CoverCandidate:
    candidate_id: str
    cost: int
    covers: frozenset[tuple[str, ...]]

    def __post_init__(self) -> None:
        validate_id(self.candidate_id, name='candidate_id')
        if type(self.cost) is not int or self.cost < 0:
            raise ValueError('cost must be nonnegative strict int')


def exact_min_cost_cover(
    required: frozenset[tuple[str, ...]],
    candidates: Sequence[CoverCandidate],
    *,
    budget: int,
) -> tuple[CoverCandidate, ...] | None:
    """Exhaustive minimum-cost cover for tiny candidate sets (<=16)."""
    if len(candidates) > 16:
        raise ValueError('exact_min_cost_cover restricted to <= 16 candidates')
    if not required:
        return ()
    best: tuple[int, tuple[str, ...], tuple[CoverCandidate, ...]] | None = None
    for r in range(1, len(candidates) + 1):
        for combo in combinations(candidates, r):
            cost = sum(c.cost for c in combo)
            if cost > budget:
                continue
            covered = frozenset().union(*(c.covers for c in combo))
            if required <= covered:
                key = (cost, tuple(sorted(c.candidate_id for c in combo)), combo)
                if best is None or key < best:
                    best = key
    return None if best is None else best[2]


def greedy_scenario_cover(
    required: frozenset[tuple[str, ...]],
    candidates: Sequence[CoverCandidate],
    *,
    budget: int,
) -> tuple[CoverCandidate, ...] | None:
    """Greedy cover across all tied critical scenarios; returns None if incomplete."""
    remaining = set(required)
    chosen: list[CoverCandidate] = []
    spent = 0
    pool = list(candidates)
    while remaining:
        scored = []
        for cand in pool:
            gain = len(remaining & cand.covers)
            if gain == 0 or spent + cand.cost > budget:
                continue
            scored.append((-Fraction(gain, max(cand.cost, 1)), cand.candidate_id, cand))
        if not scored:
            return None
        pick = min(scored)[2]
        chosen.append(pick)
        spent += pick.cost
        remaining -= pick.covers
        pool.remove(pick)
    return tuple(chosen)


def admit_verified_only(*, verified: bool) -> bool:
    """Projected gains or unverified paths can never authorize admission."""
    return verified is True
