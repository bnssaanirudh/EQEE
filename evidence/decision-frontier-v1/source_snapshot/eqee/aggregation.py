"""Comparable scalar aggregation baselines with common safety gates."""

from dataclasses import dataclass
import math
from typing import Iterable


STRATEGIES = frozenset({"Q0", "Q1", "Q2", "Q3", "Q4", "Q5"})


@dataclass(frozen=True)
class AggregateReport:
    node: str
    value: float
    support: int
    ci_width: float
    history_score: float
    evidence_score: float
    group: str

    def __post_init__(self) -> None:
        if type(self.node) is not str or type(self.group) is not str or not self.node or not self.group:
            raise ValueError("node and group are required")
        if type(self.support) is not int or self.support <= 0:
            raise ValueError("support must be a positive integer")
        numeric = (self.value, self.ci_width, self.history_score, self.evidence_score)
        if any(isinstance(item, bool) or not isinstance(item, (int, float)) for item in numeric):
            raise ValueError("aggregation fields must be numeric")
        try:
            normalized = tuple(float(item) for item in numeric)
        except (OverflowError, ValueError) as exc:
            raise ValueError("aggregation fields must be finite") from exc
        if not all(math.isfinite(item) for item in normalized):
            raise ValueError("aggregation fields must be finite")
        if self.ci_width <= 0:
            raise ValueError("ci_width must be positive")
        if self.history_score < 0 or self.evidence_score < 0:
            raise ValueError("scores must be nonnegative")


@dataclass(frozen=True)
class AggregationResult:
    strategy: str
    status: str
    reason: str
    value: float | None
    coverage: float
    weights: dict[str, float]


def aggregate_reports(
    reports: Iterable[AggregateReport],
    *,
    strategy: str,
    expected_support: int,
    minimum_coverage: float = 0.8,
    influence_cap: float = 0.4,
    minimum_groups: int = 2,
    trim_fraction: float = 0.1,
) -> AggregationResult:
    """Aggregate one scalar with a shared admission policy.

    Q0 equal node weight; Q1 sample weight; Q2 inverse confidence-interval
    width; Q3 symmetric trimmed mean; Q4 historical reliability; Q5 current
    evidence. Influence is checked after normalization for every strategy.
    """
    if type(strategy) is not str or strategy not in STRATEGIES:
        raise ValueError("unknown aggregation strategy")
    if type(expected_support) is not int or expected_support <= 0:
        raise ValueError("expected_support must be positive")
    try:
        minimum_coverage_value = float(minimum_coverage)
        influence_cap_value = float(influence_cap)
        trim_fraction_value = float(trim_fraction)
    except (OverflowError, ValueError, TypeError) as exc:
        raise ValueError("aggregation thresholds must be finite numbers") from exc
    if isinstance(minimum_coverage, bool) or not 0 < minimum_coverage_value <= 1:
        raise ValueError("minimum_coverage must be in (0, 1]")
    if isinstance(influence_cap, bool) or not 0 < influence_cap_value <= 1:
        raise ValueError("influence_cap must be in (0, 1]")
    if type(minimum_groups) is not int or minimum_groups < 1:
        raise ValueError("minimum_groups must be positive")
    if isinstance(trim_fraction, bool) or not 0 <= trim_fraction_value < 0.5:
        raise ValueError("trim_fraction must be in [0, 0.5)")

    items = tuple(reports)
    if not items or any(type(item) is not AggregateReport for item in items):
        raise ValueError("at least one AggregateReport is required")
    if len({item.node for item in items}) != len(items):
        raise ValueError("duplicate node")
    admitted_support = sum(item.support for item in items)
    if admitted_support > expected_support:
        raise ValueError("admitted support exceeds expected population")
    coverage = admitted_support / expected_support

    def abstain(reason: str, weights=None) -> AggregationResult:
        return AggregationResult(
            strategy, "abstain", reason, None, coverage, weights or {}
        )

    if coverage < minimum_coverage_value:
        return abstain("coverage")

    active = list(items)
    if strategy == "Q3":
        trim = math.floor(len(items) * trim_fraction_value)
        ordered = sorted(items, key=lambda item: (item.value, item.node))
        active = ordered[trim:len(ordered) - trim if trim else None]
        raw = {item.node: 1.0 for item in active}
    elif strategy == "Q0":
        raw = {item.node: 1.0 for item in active}
    elif strategy == "Q1":
        largest = max(item.support for item in active)
        raw = {item.node: item.support / largest for item in active}
    elif strategy == "Q2":
        smallest = min(item.ci_width for item in active)
        raw = {item.node: smallest / item.ci_width for item in active}
    elif strategy == "Q4":
        raw = {item.node: float(item.history_score) for item in active}
    else:
        raw = {item.node: float(item.evidence_score) for item in active}

    scale = max(raw.values())
    if scale <= 0:
        return abstain("zero_weight")
    raw = {node: score / scale for node, score in raw.items()}
    total = math.fsum(raw.values())
    weights = {item.node: raw.get(item.node, 0.0) / total for item in items}
    if max(weights.values()) > influence_cap_value + 1e-15:
        return abstain("influence_cap", weights)
    represented_groups = {
        item.group for item in items if weights[item.node] > 0
    }
    if len(represented_groups) < minimum_groups:
        return abstain("group_coverage", weights)
    value = math.fsum(item.value * weights[item.node] for item in items)
    return AggregationResult(strategy, "ok", "aggregated", value, coverage, weights)
