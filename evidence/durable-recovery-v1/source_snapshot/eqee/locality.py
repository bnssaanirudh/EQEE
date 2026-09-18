"""Failure-locality graph and interval-aware deployment decisions."""

from collections import deque
from dataclasses import dataclass
import math
from typing import Iterable, Mapping


class FailureLocalityGraph:
    def __init__(
        self,
        version: int,
        state_fields: Iterable[str],
        edges: Mapping[str, Iterable[str]],
    ) -> None:
        if type(version) is not int or version != 1:
            raise ValueError("unsupported failure-locality graph version")
        self.version = version
        self.state_fields = frozenset(state_fields)
        if not self.state_fields or any(not value for value in self.state_fields):
            raise ValueError("state_fields must be nonempty names")

        adjacency: dict[str, frozenset[str]] = {}
        nodes = set(self.state_fields)
        for source, targets in edges.items():
            if not source:
                raise ValueError("edge sources must be named")
            normalized_targets = frozenset(targets)
            if not normalized_targets or any(not target for target in normalized_targets):
                raise ValueError("edge targets must be nonempty names")
            adjacency[source] = normalized_targets
            nodes.add(source)
            nodes.update(normalized_targets)
        if not self.state_fields.issubset(adjacency):
            raise ValueError("each state field must have an outgoing dependency")

        self._adjacency = {node: adjacency.get(node, frozenset()) for node in nodes}
        reverse: dict[str, set[str]] = {node: set() for node in nodes}
        for source, targets in self._adjacency.items():
            for target in targets:
                reverse[target].add(source)
        self._reverse = {node: frozenset(sources) for node, sources in reverse.items()}
        self._check_acyclic()

    @property
    def nodes(self) -> frozenset[str]:
        return frozenset(self._adjacency)

    def _check_acyclic(self) -> None:
        indegree = {node: len(self._reverse[node]) for node in self._adjacency}
        ready = deque(node for node, degree in indegree.items() if degree == 0)
        visited = 0
        while ready:
            node = ready.popleft()
            visited += 1
            for target in self._adjacency[node]:
                indegree[target] -= 1
                if indegree[target] == 0:
                    ready.append(target)
        if visited != len(indegree):
            raise ValueError("failure-locality graph contains a cycle")

    def _closure(self, seeds: Iterable[str], adjacency: Mapping[str, frozenset[str]]) -> set[str]:
        pending = list(seeds)
        if not pending or any(seed not in adjacency for seed in pending):
            raise ValueError("unknown or empty locality seed")
        visited = set(pending)
        while pending:
            node = pending.pop()
            for neighbour in adjacency[node]:
                if neighbour not in visited:
                    visited.add(neighbour)
                    pending.append(neighbour)
        return visited

    def affected_outputs(self, changed_fields: Iterable[str]) -> set[str]:
        changed = set(changed_fields)
        if not changed.issubset(self.state_fields):
            raise ValueError("changed fields must be declared state fields")
        return self._closure(changed, self._adjacency) - changed

    def recovery_scope(self, affected_outputs: Iterable[str]) -> set[str]:
        outputs = set(affected_outputs)
        if outputs & self.state_fields:
            raise ValueError("affected outputs cannot be raw state fields")
        return self._closure(outputs, self._reverse) & set(self.state_fields)


@dataclass(frozen=True)
class DecisionRule:
    metric: str
    comparator: str
    threshold: float

    def __post_init__(self) -> None:
        if type(self.metric) is not str or not self.metric or type(self.comparator) is not str or self.comparator not in {"le", "ge"}:
            raise ValueError("invalid decision rule")
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, (int, float)):
            raise ValueError("threshold must be numeric")
        try:
            threshold = float(self.threshold)
        except (OverflowError, ValueError) as exc:
            raise ValueError("threshold must be finite") from exc
        if not math.isfinite(threshold):
            raise ValueError("threshold must be finite")
        object.__setattr__(self, "threshold", threshold)

    def evaluate(self, value: float, *, error: float = 0.0) -> str:
        if any(isinstance(item, bool) or not isinstance(item, (int, float))
               for item in (value, error)):
            raise ValueError("value and error must be numeric")
        try:
            value, error = float(value), float(error)
        except (OverflowError, ValueError) as exc:
            raise ValueError("value and error must be finite numbers") from exc
        if not math.isfinite(value) or not math.isfinite(error) or error < 0:
            raise ValueError("value must be finite and error nonnegative")
        lower, upper = value - error, value + error
        if self.comparator == "le":
            if upper <= self.threshold:
                return "accept"
            if lower > self.threshold:
                return "reject"
        else:
            if lower >= self.threshold:
                return "accept"
            if upper < self.threshold:
                return "reject"
        return "abstain"
