"""Bounded, locality-aware recovery selection and targeted re-evaluation."""

from dataclasses import dataclass
import math
from typing import Callable, Iterable

from .locality import DecisionRule, FailureLocalityGraph


@dataclass(frozen=True)
class RecoverySignal:
    node: str
    affected_outputs: tuple[str, ...]
    numeric_risk: float
    evidence_risk: float
    now: float
    systemic_fault: bool = False
    checkpoint_available: bool = False
    unresolved: bool = False

    def __post_init__(self) -> None:
        if not self.node or not self.affected_outputs:
            raise ValueError("node and affected_outputs are required")
        for value in (self.numeric_risk, self.evidence_risk):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError("risk values must be numeric")
            try:
                normalized = float(value)
            except (OverflowError, ValueError) as exc:
                raise ValueError("risk values must be finite") from exc
            if not math.isfinite(normalized) or not 0 <= normalized <= 1:
                raise ValueError("risk values must be in [0, 1]")
        if isinstance(self.now, bool) or not isinstance(self.now, (int, float)):
            raise ValueError("now must be numeric")
        try:
            now = float(self.now)
        except (OverflowError, ValueError) as exc:
            raise ValueError("now must be finite") from exc
        if not math.isfinite(now):
            raise ValueError("now must be finite")
        for value in (self.systemic_fault, self.checkpoint_available, self.unresolved):
            if type(value) is not bool:
                raise ValueError("fault flags must be boolean")


@dataclass(frozen=True)
class RecoveryAction:
    kind: str
    action_id: str
    node: str
    scope: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class ReevaluationResult:
    scope: tuple[str, ...]
    metric_value: float
    decision: str


class RecoveryController:
    """Select A0-A6 with escalation, hysteresis, and a hard action budget.

    A0 no mutation, A1 precision refinement, A2 targeted re-execution,
    A3 temporary downweight, A4 checkpoint restore, A5 quarantine, and A6
    safe abstention when the configured action budget is exhausted.
    """

    def __init__(
        self,
        graph: FailureLocalityGraph,
        *,
        action_budget: int = 5,
        hysteresis_seconds: float = 0.0,
        numeric_risk_threshold: float = 0.5,
        evidence_risk_threshold: float = 0.5,
    ) -> None:
        if type(graph) is not FailureLocalityGraph:
            raise ValueError("graph must be a FailureLocalityGraph")
        if type(action_budget) is not int or action_budget < 1:
            raise ValueError("action_budget must be positive")
        values = (hysteresis_seconds, numeric_risk_threshold, evidence_risk_threshold)
        try:
            finite_values = tuple(float(value) for value in values)
        except (OverflowError, ValueError, TypeError) as exc:
            raise ValueError("controller thresholds must be finite numbers") from exc
        if any(isinstance(value, bool) or not isinstance(value, (int, float))
               or not math.isfinite(normalized)
               for value, normalized in zip(values, finite_values)):
            raise ValueError("controller thresholds must be finite numbers")
        if finite_values[0] < 0:
            raise ValueError("hysteresis_seconds must be nonnegative")
        if any(not 0 <= normalized <= 1 for normalized in finite_values[1:]):
            raise ValueError("risk thresholds must be in [0, 1]")
        self.graph = graph
        self.action_budget = action_budget
        self.hysteresis_seconds, self.numeric_risk_threshold, self.evidence_risk_threshold = finite_values
        self._actions = 0
        self._attempts: dict[tuple[str, tuple[str, ...]], int] = {}
        self._last_action: dict[tuple[str, tuple[str, ...]], float] = {}

    @property
    def action_count(self) -> int:
        return self._actions

    def _action(
        self, kind: str, signal: RecoverySignal, scope: tuple[str, ...], reason: str
    ) -> RecoveryAction:
        if kind not in {"A0", "A6"}:
            self._actions += 1
        identifier = f"{kind}-{signal.node}-{self._actions}"
        return RecoveryAction(kind, identifier, signal.node, scope, reason)

    def decide(self, signal: RecoverySignal) -> RecoveryAction:
        if type(signal) is not RecoverySignal:
            raise ValueError("signal must be a RecoverySignal")
        scope = tuple(sorted(self.graph.recovery_scope(signal.affected_outputs)))
        key = (signal.node, scope)
        if self._actions >= self.action_budget:
            return self._action("A6", signal, scope, "action_budget")
        last = self._last_action.get(key)
        if last is not None and signal.now - last < self.hysteresis_seconds:
            return self._action("A0", signal, scope, "hysteresis")

        if signal.unresolved:
            kind, reason = "A5", "unresolved_fault"
        elif signal.systemic_fault and signal.checkpoint_available:
            kind, reason = "A4", "systemic_fault"
        elif signal.evidence_risk >= self.evidence_risk_threshold:
            kind, reason = "A3", "evidence_risk"
        elif signal.numeric_risk >= self.numeric_risk_threshold:
            attempts = self._attempts.get(key, 0)
            kind = "A1" if attempts == 0 else "A2"
            reason = "numeric_refinement" if kind == "A1" else "targeted_reevaluation"
            self._attempts[key] = attempts + 1
        else:
            return self._action("A0", signal, scope, "below_threshold")

        self._last_action[key] = float(signal.now)
        return self._action(kind, signal, scope, reason)


def targeted_reevaluate(
    graph: FailureLocalityGraph,
    affected_outputs: Iterable[str],
    evaluator: Callable[[tuple[str, ...]], float],
    decision_rule: DecisionRule,
) -> ReevaluationResult:
    """Recompute only graph ancestors of the named affected outputs."""
    if type(graph) is not FailureLocalityGraph or type(decision_rule) is not DecisionRule:
        raise ValueError("invalid graph or decision rule")
    scope = tuple(sorted(graph.recovery_scope(affected_outputs)))
    value = evaluator(scope)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("evaluator must return a numeric metric")
    try:
        value = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError("evaluator returned a nonfinite metric") from exc
    if not math.isfinite(value):
        raise ValueError("evaluator returned a nonfinite metric")
    return ReevaluationResult(scope, value, decision_rule.evaluate(value))
