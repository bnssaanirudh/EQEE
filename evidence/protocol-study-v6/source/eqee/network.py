"""Deterministic network fault-injection primitives for local experiments.

The simulator models one coordinator-to-client message per client and round.
It is intentionally synchronous: delays are sampled as measurements instead of
blocking the process, and loss/dropout outcomes are recorded as events. This
keeps experiments reproducible while making the boundary to a real network
emulator explicit.
"""

from dataclasses import asdict, dataclass
import hashlib
import json
import math
import random
from typing import Iterable


@dataclass(frozen=True)
class NetworkPolicy:
    """Validated link model used by simulate_network.

    loss_probability is an independent per-message loss. A regular
    dropout_probability marks a client unavailable for that round. An
    injected fault node (when supplied to simulate_network) is unavailable
    from fault_round onward and is labelled separately in the trace.
    """

    base_delay_ms: float = 20.0
    jitter_ms: float = 5.0
    loss_probability: float = 0.0
    dropout_probability: float = 0.0
    seed: int = 0

    def __post_init__(self) -> None:
        for name in ("base_delay_ms", "jitter_ms", "loss_probability", "dropout_probability"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError("{} must be numeric".format(name))
            try:
                value = float(value)
            except (OverflowError, ValueError) as exc:
                raise ValueError("{} must be finite and nonnegative".format(name)) from exc
            if not math.isfinite(value) or value < 0:
                raise ValueError("{} must be finite and nonnegative".format(name))
            if name.endswith("probability") and value > 1:
                raise ValueError("{} must be in [0, 1]".format(name))
            object.__setattr__(self, name, value)
        if type(self.seed) is not int:
            raise ValueError("seed must be an integer")


@dataclass(frozen=True)
class NetworkEvent:
    round_id: int
    node: str
    bytes: int
    delivered: bool
    delay_ms: float
    reason: str

    def __post_init__(self) -> None:
        if type(self.round_id) is not int or self.round_id < 1:
            raise ValueError("round_id must be a positive integer")
        if type(self.node) is not str or not self.node:
            raise ValueError("node must be a nonempty string")
        if type(self.bytes) is not int or self.bytes < 0:
            raise ValueError("bytes must be a nonnegative integer")
        if type(self.delivered) is not bool:
            raise ValueError("delivered must be boolean")
        if isinstance(self.delay_ms, bool) or not isinstance(self.delay_ms, (int, float)):
            raise ValueError("delay_ms must be numeric")
        try:
            delay = float(self.delay_ms)
        except (OverflowError, ValueError) as exc:
            raise ValueError("delay_ms must be finite and nonnegative") from exc
        if not math.isfinite(delay) or self.delay_ms < 0:
            raise ValueError("delay_ms must be finite and nonnegative")
        if type(self.reason) is not str or self.reason not in {
            "delivered", "loss", "dropout", "injected_dropout"
        }:
            raise ValueError("unknown network event reason")
        if self.delivered != (self.reason == "delivered"):
            raise ValueError("event delivery and reason disagree")
        if not self.delivered and self.delay_ms != 0:
            raise ValueError("undelivered events cannot have a delay")


def _percentile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = probability * (len(ordered) - 1)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def simulate_network(
    *,
    client_count: int,
    rounds: int,
    payload_bytes: int,
    policy: NetworkPolicy,
    fault_nodes: Iterable[str] = (),
    fault_round: int | None = None,
) -> tuple[NetworkEvent, ...]:
    """Generate one deterministic message outcome for every client/round.

    The function does not sleep and never retries. Every attempted message
    appears exactly once in the returned trace, which makes byte accounting
    auditable. fault_nodes models a persistent injected dropout beginning at
    fault_round; it is useful for measuring a transport-level detection delay,
    not for proving end-to-end fault diagnosis.
    """

    if type(client_count) is not int or client_count < 1:
        raise ValueError("client_count must be a positive integer")
    if type(rounds) is not int or rounds < 1:
        raise ValueError("rounds must be a positive integer")
    if type(payload_bytes) is not int or payload_bytes < 0:
        raise ValueError("payload_bytes must be a nonnegative integer")
    if not isinstance(policy, NetworkPolicy):
        raise ValueError("policy must be a NetworkPolicy")
    nodes = tuple(str(index) for index in range(client_count))
    faults = tuple(fault_nodes)
    if (any(type(node) is not str or not node for node in faults)
            or len(set(faults)) != len(faults)
            or any(node not in nodes for node in faults)):
        raise ValueError("fault_nodes must contain unique known node IDs")
    if faults and (type(fault_round) is not int or not 1 <= fault_round <= rounds):
        raise ValueError("fault_round must be within the simulated rounds")
    if not faults and fault_round is not None:
        raise ValueError("fault_round requires fault_nodes")

    rng = random.Random(policy.seed)
    events: list[NetworkEvent] = []
    fault_set = set(faults)
    for round_id in range(1, rounds + 1):
        for node in nodes:
            if fault_round is not None and round_id >= fault_round and node in fault_set:
                events.append(NetworkEvent(round_id, node, payload_bytes, False, 0.0,
                                           "injected_dropout"))
                continue
            if rng.random() < policy.dropout_probability:
                events.append(NetworkEvent(round_id, node, payload_bytes, False, 0.0,
                                           "dropout"))
                continue
            if rng.random() < policy.loss_probability:
                events.append(NetworkEvent(round_id, node, payload_bytes, False, 0.0,
                                           "loss"))
                continue
            delay = max(0.0, policy.base_delay_ms + rng.uniform(-policy.jitter_ms,
                                                                  policy.jitter_ms))
            # Six decimals is enough for a local trace and avoids platform
            # dependent JSON representations of binary floating-point noise.
            events.append(NetworkEvent(round_id, node, payload_bytes, True,
                                       round(delay, 6), "delivered"))
    return tuple(events)


def summarize_network(
    events: Iterable[NetworkEvent],
    *,
    client_count: int,
    rounds: int,
    fault_nodes: Iterable[str] = (),
    fault_round: int | None = None,
) -> dict[str, object]:
    """Return auditable traffic, latency and observable-missingness metrics."""

    if type(client_count) is not int or client_count < 1 or type(rounds) is not int or rounds < 1:
        raise ValueError("client_count and rounds must be positive integers")
    rows = tuple(events)
    expected_keys = {(round_id, str(index)) for round_id in range(1, rounds + 1)
                     for index in range(client_count)}
    seen = set()
    for event in rows:
        if not isinstance(event, NetworkEvent):
            raise ValueError("events must contain NetworkEvent values")
        key = (event.round_id, event.node)
        if key not in expected_keys or key in seen:
            raise ValueError("events must contain one entry per client and round")
        seen.add(key)
    if seen != expected_keys:
        raise ValueError("network trace is incomplete")
    faults = tuple(fault_nodes)
    nodes = {str(index) for index in range(client_count)}
    if (any(type(node) is not str or not node for node in faults)
            or len(set(faults)) != len(faults)
            or any(node not in nodes for node in faults)):
        raise ValueError("fault_nodes must be unique")
    if faults and (type(fault_round) is not int or not 1 <= fault_round <= rounds):
        raise ValueError("fault_round must be within the simulated rounds")
    if not faults and fault_round is not None:
        raise ValueError("fault_round requires fault_nodes")

    delivered = tuple(event for event in rows if event.delivered)
    missing = tuple(event for event in rows if not event.delivered)
    delays = [event.delay_ms for event in delivered]
    by_round = {
        str(round_id): sum(event.delivered for event in rows if event.round_id == round_id)
        for round_id in range(1, rounds + 1)
    }
    detection_round = None
    detection_delay = None
    if faults and fault_round is not None:
        threshold = len(faults)
        for round_id in range(fault_round, rounds + 1):
            absent = sum(
                not event.delivered
                for event in rows
                if event.round_id == round_id and event.node in faults
            )
            if absent >= threshold:
                detection_round = round_id
                detection_delay = round_id - fault_round + 1
                break
    digest_rows = [asdict(event) for event in rows]
    encoded = json.dumps(digest_rows, sort_keys=True, separators=(",", ":"),
                         allow_nan=False).encode("utf-8")
    return {
        "events": len(rows),
        "client_count": client_count,
        "rounds": rounds,
        "sent_messages": len(rows),
        "delivered_messages": len(delivered),
        "missing_messages": len(missing),
        "loss_messages": sum(event.reason == "loss" for event in rows),
        "dropout_messages": sum(event.reason in {"dropout", "injected_dropout"}
                                 for event in rows),
        "application_bytes": sum(event.bytes for event in rows),
        "delivered_application_bytes": sum(event.bytes for event in delivered),
        "delivery_rate": len(delivered) / len(rows),
        "round_delivery_counts": by_round,
        "full_coverage_rounds": sum(value == client_count for value in by_round.values()),
        "delay_p50_ms": _percentile(delays, 0.50),
        "delay_p95_ms": _percentile(delays, 0.95),
        "delay_p99_ms": _percentile(delays, 0.99),
        "first_fault_signal_round": detection_round,
        "fault_detection_delay_rounds": detection_delay,
        "trace_sha256": hashlib.sha256(encoded).hexdigest(),
        "scope": "synchronous seeded link model; missingness signal is transport-observable",
    }
