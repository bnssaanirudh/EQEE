"""EQEE-X Aegis in-memory CERT controller fixture (C38).

Coordinates root registration, progressive bit-plane verification, independent
failure-unit reserve evaluation, and conservative proof-cost action planning.
Strictly unsigned/fixture-only: deploy_authorized is ALWAYS False.
"""
from dataclasses import dataclass
from fractions import Fraction
from typing import Sequence

from .aegis_commitment import BlockDescriptor, PlaneChunk
from .aegis_constraints import cells_with_missing, classify, constraint_bounds
from .aegis_contract import EvaluationContractV1
from .aegis_frontier import FrontierRegistry
from .aegis_planner import (
    CandidateAction,
    choose_action,
    plane_opening_cost_bytes,
    worst_case_child_width_gain,
)
from .aegis_reserve import FailureUnit, robust_evaluate
from .aegis_types import DecisionStatus, Interval


@dataclass(frozen=True)
class CertEvaluation:
    contract_id: str
    nominal_bounds: dict[str, Interval]
    robust_bounds: dict[str, Interval]
    nominal_status: DecisionStatus
    robust_status: DecisionStatus
    trust_mode: str = 'research_fixture'
    deploy_authorized: bool = False


class CertController:
    """In-memory trusted-fixture loop; tamper failures leave state unchanged."""

    def __init__(
        self,
        contract: EvaluationContractV1,
        units: Sequence[FailureUnit],
        *,
        k: int,
        field_names: Sequence[str],
    ) -> None:
        if type(contract) is not EvaluationContractV1:
            raise ValueError('EvaluationContractV1 required')
        if type(k) is not int or k < 0:
            raise ValueError('k must be nonnegative strict int')
        names = tuple(field_names)
        if not names or len(set(names)) != len(names):
            raise ValueError('nonempty unique field_names required')
        self.contract = contract
        self.units = tuple(units)
        self.k = k
        self.field_names = names
        self.registry = FrontierRegistry()
        self._shards = {s.shard_id: s for s in contract.shards}
        self._hard_domains: dict[tuple[str, str], Interval] = {
            (s.shard_id, f.name): f.domain for s in contract.shards for f in s.fields
        }
        self._registered: set[str] = set()

    def register_root(
        self,
        shard_id: str,
        *,
        version: int,
        descriptor: BlockDescriptor,
        root: str,
        trust_eligible: bool = True,
    ) -> None:
        if shard_id not in self._shards:
            raise ValueError(f'unregistered shard_id: {shard_id}')
        shard = self._shards[shard_id]
        field_map = {f.name: f for f in shard.fields}
        hard = tuple(field_map[name].domain for name in self.field_names)
        self.registry.register_root(
            shard_id,
            version=version,
            descriptor=descriptor,
            root=root,
            hard_domains=hard,
            trust_eligible=trust_eligible,
        )
        self._registered.add(shard_id)

    def apply_opening(
        self, shard_id: str, *, expected_version: int, chunks: Sequence[PlaneChunk]
    ) -> None:
        self.registry.apply_opening(shard_id, expected_version=expected_version, chunks=chunks)

    def quarantine(self, shard_id: str, *, reason: str) -> None:
        self.registry.quarantine(shard_id, reason=reason)

    def cells(self) -> dict[tuple[str, str], Interval]:
        admitted: dict[tuple[str, str], Interval] = {}
        for sid in sorted(self._registered):
            ivs = self.registry.effective_intervals(sid)
            for name, iv in zip(self.field_names, ivs):
                admitted[(sid, name)] = iv
        return cells_with_missing(self.contract, admitted)

    def evaluate(self) -> CertEvaluation:
        result = robust_evaluate(
            self.contract.constraints,
            self.cells(),
            self._hard_domains,
            self.units,
            k=self.k,
            limits=self.contract.limits,
        )
        return CertEvaluation(
            contract_id=self.contract.contract_id,
            nominal_bounds=result.nominal_bounds,
            robust_bounds=result.robust_bounds,
            nominal_status=result.nominal_status,
            robust_status=result.robust_status,
            trust_mode='research_fixture',
            deploy_authorized=False,
        )

    def plan_next(
        self,
        *,
        byte_budget: int,
        cpu_budget: float,
        seconds_left: float,
        iterations_left: int,
        risk_budget: Fraction = Fraction(0),
    ) -> CandidateAction | None:
        ev = self.evaluate()
        if ev.robust_status != DecisionStatus.ABSTAIN:
            return None
        candidates = []
        for sid in sorted(self._registered):
            frontier = self.registry.frontier(sid)
            if frontier.complete:
                continue
            ver = self.registry.version(sid)
            eff = self.registry.effective_intervals(sid)
            gain = sum(worst_case_child_width_gain(iv.hi - iv.lo, planes=1) for iv in eff)
            if gain <= 0:
                continue
            cost = plane_opening_cost_bytes(len(self.field_names), planes=1)
            candidates.append(CandidateAction(
                action_id=f'open-{sid}-v{ver}-p{frontier.opened_planes}',
                kind='OPEN_PLANE',
                shard_id=sid,
                source_version=ver,
                path_deps=(sid,),
                estimated_cost=cost,
                projected_gain=gain,
                required_risk=Fraction(0),
                cpu_seconds=0.001,
                latency_seconds=0.01,
            ))
        return choose_action(
            candidates,
            byte_budget=byte_budget,
            cpu_budget=cpu_budget,
            seconds_left=seconds_left,
            iterations_left=iterations_left,
            risk_budget=risk_budget,
        )
