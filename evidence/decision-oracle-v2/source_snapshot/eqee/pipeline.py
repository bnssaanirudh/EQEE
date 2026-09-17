"""End-to-end validation, admission, aggregation and decision pipeline."""

from dataclasses import dataclass
from collections import OrderedDict
import math
import sys
import json
from dataclasses import asdict
from typing import Iterable

from .evidence import Capsule, Gate, quorum
from .locality import DecisionRule
from .replay import SQLiteReplayWindow
from .schema import DEFAULT_MAX_PAYLOAD_BYTES, state_from_payload, verify_payload
from .signing import KeyRegistry
from .state import aggregate_states
from .precision import decode_state
from .transport import MAGIC, metric_error_bound, unpack_transport


METRICS = frozenset({"mean_loss", "accuracy", "brier_score", "expected_calibration_error"})


@dataclass(frozen=True)
class Submission:
    capsule: Capsule
    payload: bytes

    def __post_init__(self) -> None:
        if type(self.capsule) is not Capsule or type(self.payload) is not bytes:
            raise ValueError("submission requires a Capsule and byte payload")


@dataclass(frozen=True)
class RoundResult:
    decision: str
    reason: str
    metric_name: str
    metric_value: float | None
    coverage: float
    admitted_nodes: tuple[str, ...]
    rejected_nodes: tuple[str, ...]
    metric_error_bound: float | None = None


class RoundController:
    def __init__(
        self,
        *,
        round_id: int,
        challenge: str,
        model: str,
        config: str,
        reference_witness: tuple[float, ...],
        decision_rule: DecisionRule,
        minimum_coverage: float = 0.8,
        max_payload_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
        replay_window: SQLiteReplayWindow | None = None,
        key_registry: KeyRegistry | None = None,
        require_signature: bool = False,
        max_reports: int = 10000,
        max_round_bytes: int = 64 * 1024 * 1024,
    ) -> None:
        if type(decision_rule) is not DecisionRule or decision_rule.metric not in METRICS:
            raise ValueError("decision rule uses an unsupported metric")
        if isinstance(minimum_coverage, bool) or not isinstance(minimum_coverage, (int, float)):
            raise ValueError("minimum_coverage must be numeric")
        try:
            minimum_coverage = float(minimum_coverage)
        except (OverflowError, ValueError) as exc:
            raise ValueError("minimum_coverage must be finite") from exc
        if not 0 < minimum_coverage <= 1:
            raise ValueError("minimum_coverage must be in (0, 1]")
        if type(max_payload_bytes) is not int or max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be positive")
        if replay_window is not None and not isinstance(replay_window, SQLiteReplayWindow):
            raise ValueError("replay_window must be a SQLiteReplayWindow")
        if key_registry is not None and not isinstance(key_registry, KeyRegistry):
            raise ValueError("key_registry must be a KeyRegistry")
        if type(require_signature) is not bool:
            raise ValueError("require_signature must be boolean")
        for name, value in (("max_reports", max_reports), ("max_round_bytes", max_round_bytes)):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if require_signature and key_registry is None:
            raise ValueError("required signatures need a key registry")
        self.round_id = round_id
        self.challenge = challenge
        self.model = model
        self.config = config
        self.reference_witness = tuple(reference_witness)
        self.decision_rule = decision_rule
        self.minimum_coverage = minimum_coverage
        self.max_payload_bytes = max_payload_bytes
        self.replay_window = replay_window
        self.key_registry = key_registry
        self.require_signature = require_signature
        self.max_reports = max_reports
        self.max_round_bytes = max_round_bytes
        # Cache immutable decoded content only, never admission decisions.
        # Identity, signatures, freshness and replay are checked on every use.
        self._decode_cache = OrderedDict()
        self._decode_cache_bytes = 0

    def _decode_payload(self, payload):
        key = (payload, self.max_payload_bytes, self.decision_rule.metric)
        if key in self._decode_cache:
            self._decode_cache.move_to_end(key)
            return self._decode_cache[key][0]
        if payload.startswith(MAGIC):
            encoded = unpack_transport(payload, max_bytes=self.max_payload_bytes,
                                       max_decoded_bytes=self.max_payload_bytes)
            state = decode_state(encoded)
            error = metric_error_bound(encoded, self.decision_rule.metric)
        else:
            state, error = state_from_payload(payload, max_bytes=self.max_payload_bytes), 0.0
        if not math.isfinite(error):
            raise ValueError("derived codec bound must be finite")
        def size(value):
            return sys.getsizeof(value) + (sum(size(v) for v in value) if isinstance(value, tuple) else 0)
        # Count tuple entries separately even when Python interns/reuses them;
        # this intentionally overestimates retained numeric storage.
        charge = (size(key) + size(tuple(vars(state).values()))
                  + sys.getsizeof(state) + sys.getsizeof(vars(state)) + 512)
        ceiling = 8 * 1024 * 1024
        if charge <= ceiling:
            while self._decode_cache and (self._decode_cache_bytes + charge > ceiling or len(self._decode_cache) >= 1024):
                _, (_, removed) = self._decode_cache.popitem(last=False)
                self._decode_cache_bytes -= removed
            self._decode_cache[key] = ((state, error), charge)
            self._decode_cache_bytes += charge
        return state, error

    def evaluate(
        self,
        submissions: Iterable[Submission],
        *,
        now: float,
        expected_total_support: int,
    ) -> RoundResult:
        if type(expected_total_support) is not int or expected_total_support <= 0:
            raise ValueError("expected_total_support must be a positive integer")
        reports = []
        metadata_valid = []
        round_bytes = 0
        for report in submissions:
            if len(reports) >= self.max_reports:
                raise ValueError("report limit exceeded")
            if type(report) is not Submission:
                raise ValueError("all reports must be Submission instances")
            capsule = report.capsule
            for field in ('node', 'group', 'challenge', 'model', 'config', 'payload_digest', 'key_id', 'signature'):
                value = getattr(capsule, field)
                if type(value) is str and len(value) > 256:
                    raise ValueError('capsule string limit exceeded')
            if isinstance(capsule.witness, (tuple, list)) and len(capsule.witness) > 1024:
                raise ValueError('capsule witness limit exceeded')
            # Only flat, bounded metadata is serialized for accounting. Invalid
            # types are rejected by admission below, without canonicalizing them.
            flat = (all(type(getattr(capsule, f)) is str for f in
                    ('node','group','challenge','model','config','payload_digest','key_id','signature'))
                    and type(capsule.valid) is bool
                    and all(type(getattr(capsule, f)) is int and abs(getattr(capsule, f)) < 2**64
                            for f in ('round_id','seq','support'))
                    and all(type(getattr(capsule,f)) in (int,float) and abs(getattr(capsule,f)) <= sys.float_info.max
                            for f in ('timestamp','quality'))
                    and isinstance(capsule.witness,(tuple,list))
                    and all(type(v) in (int,float) and abs(v) <= sys.float_info.max for v in capsule.witness))
            metadata_bytes = len(json.dumps(asdict(capsule), allow_nan=False).encode()) if flat else 0
            round_bytes += len(report.payload) + metadata_bytes
            if round_bytes > self.max_round_bytes:
                raise ValueError("round byte limit exceeded")
            reports.append(report)
            metadata_valid.append(flat)
        self.last_round_bytes = round_bytes
        gate = Gate(
            self.round_id,
            self.challenge,
            self.model,
            self.config,
            self.reference_witness,
        )
        capsules = []
        states = []
        errors = []
        admitted_nodes = []
        rejected_nodes = []
        for report, flat in zip(reports, metadata_valid):
            if type(report) is not Submission:
                raise ValueError("all reports must be Submission instances")
            capsule = report.capsule
            if not flat:
                rejected_nodes.append(capsule.node)
                continue
            gate_admitted = False
            try:
                state, error = None, 0.0
                if capsule.signature:
                    signature_ok = (
                        self.key_registry is not None
                        and self.key_registry.verify(capsule)
                    )
                else:
                    signature_ok = not self.require_signature
                integrity_ok = signature_ok and len(report.payload) <= self.max_payload_bytes and bool(capsule.payload_digest) and verify_payload(
                    report.payload, capsule.payload_digest
                )
                if integrity_ok and signature_ok:
                    state, error = self._decode_payload(report.payload)
                admissible = (
                    state is not None
                    and state.sample_count == capsule.support
                    and signature_ok
                    and gate.admit(capsule, now)
                )
                gate_admitted = admissible
                if admissible and self.replay_window is not None:
                    admissible = self.replay_window.admit(
                        capsule.node,
                        round_id=capsule.round_id,
                        sequence=capsule.seq,
                        now=now,
                    )
                    if not admissible:
                        # A rejected old sequence must not suppress a later
                        # fresh submission from this identity in the batch.
                        gate.seen.discard(capsule.node)
            except ValueError:
                if gate_admitted:
                    gate.seen.discard(capsule.node)
                admissible = False
                state = None
            if admissible:
                capsules.append(capsule)
                states.append(state)
                errors.append(error)
                admitted_nodes.append(capsule.node)
            else:
                rejected_nodes.append(capsule.node)

        def result(decision: str, reason: str, metric: float | None, coverage: float,
                   error: float | None = None) -> RoundResult:
            return RoundResult(
                decision=decision,
                reason=reason,
                metric_name=self.decision_rule.metric,
                metric_value=metric,
                coverage=coverage,
                admitted_nodes=tuple(admitted_nodes),
                rejected_nodes=tuple(rejected_nodes),
                metric_error_bound=error,
            )

        if not states:
            return result("abstain", "no_admissible_state", None, 0.0)
        try:
            aggregate = aggregate_states(states, expected_total_support=expected_total_support)
        except (ValueError, OverflowError):
            # Individually valid states need not form a compatible population.
            # No metric or coverage is asserted for this invalid aggregate.
            return result("abstain", "incompatible_state", None, 0.0)
        if aggregate.coverage < self.minimum_coverage:
            return result("abstain", "coverage", None, aggregate.coverage)
        quorum_result = quorum(capsules)
        if quorum_result["decision"] != "accept":
            reason = (
                quorum_result["reason"]
                if quorum_result["decision"] == "abstain"
                else "evidence_reject"
            )
            return result("abstain", reason, None, aggregate.coverage)
        metric_value = float(getattr(aggregate.state, self.decision_rule.metric))
        try:
            # Normalize first: multiplying a finite certificate by support
            # can overflow even when the weighted mean is representable.
            error = math.fsum(bound * (state.sample_count / aggregate.state.sample_count)
                              for bound, state in zip(errors, states))
            error += 8 * math.ulp(error) * (len(states) + 1)
        except OverflowError:
            return result("abstain", "metric_uncertainty", None, aggregate.coverage)
        # Include an explicit floating-point arithmetic allowance. This covers
        # neither sampling uncertainty nor dishonest client certificates.
        error += 8 * math.ulp(metric_value) * (len(states) + len(aggregate.state.calibration_count))
        if not math.isfinite(error):
            return result("abstain", "metric_uncertainty", None, aggregate.coverage)
        decision = self.decision_rule.evaluate(metric_value, error=error)
        reason = "bounded_metric" if decision != "abstain" else "metric_uncertainty"
        return result(decision, reason, metric_value, aggregate.coverage, error)
