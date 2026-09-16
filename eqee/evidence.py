"""Admission and application quorum; not a Byzantine consensus protocol."""
import math
import random
from dataclasses import dataclass


def witness(seed):
    """Public synthetic operator probe, separate from private client metrics."""
    rng = random.Random(seed)
    xs = [rng.uniform(-1, 1) for _ in range(16)]
    return (sum(xs), sum(x*x for x in xs), sum(x*y for x,y in zip(xs, reversed(xs))))


@dataclass(frozen=True)
class Capsule:
    node: str
    round_id: int
    seq: int
    challenge: str
    model: str
    config: str
    timestamp: float
    support: int
    quality: float
    group: str
    witness: tuple
    valid: bool
    payload_digest: str = ''
    key_id: str = ''
    signature: str = ''


class Gate:
    def __init__(self, round_id, challenge, model, config, reference, max_age=30.0, tolerance=1e-9):
        if type(round_id) is not int or round_id < 1:
            raise ValueError('round_id must be a positive integer')
        if any(type(value) is not str or not value for value in (challenge, model, config)):
            raise ValueError('challenge, model and config must be nonempty strings')
        if not isinstance(reference, (tuple, list)) or not reference or not all(
            _finite_number(value) for value in reference
        ):
            raise ValueError('reference witness must contain finite numbers')
        if not _finite_number(max_age) or max_age < 0 or not _finite_number(tolerance) or tolerance < 0:
            raise ValueError('age and tolerance must be finite and nonnegative')
        self.binding = (round_id, challenge, model, config)
        self.reference = tuple(reference)
        self.max_age, self.tolerance = max_age, tolerance
        self.seen = set()

    def admit(self, c, now):
        if type(c) is not Capsule:
            return False
        if any(type(value) is not str or not value for value in (
            c.node, c.group, c.challenge, c.model, c.config
        )) or type(c.round_id) is not int:
            return False
        if (c.round_id, c.challenge, c.model, c.config) != self.binding:
            return False
        if c.node in self.seen or not c.node or type(c.seq) is not int or c.seq < 1:
            return False
        if type(c.support) is not int or c.support <= 0 or not c.group or type(c.valid) is not bool:
            return False
        if not all(_finite_number(x) for x in (now, c.timestamp, c.quality)):
            return False
        if not 0 <= now-c.timestamp <= self.max_age or not 0 <= c.quality <= 1:
            return False
        if not isinstance(c.witness, (tuple, list)) or len(c.witness) != len(self.reference):
            return False
        if any(not _finite_number(a) or abs(a-b) > self.tolerance for a,b in zip(c.witness, self.reference)):
            return False
        self.seen.add(c.node)
        return True


def _finite_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def quorum(capsules, min_nodes=3, cap=0.4, tau=2/3):
    if (type(min_nodes) is not int or min_nodes < 1
            or isinstance(cap, bool) or not isinstance(cap, (int, float))
            or isinstance(tau, bool) or not isinstance(tau, (int, float))):
        raise ValueError('invalid quorum policy')
    try:
        cap_value, tau_value = float(cap), float(tau)
    except (OverflowError, ValueError) as exc:
        raise ValueError('invalid quorum policy') from exc
    if not 0 < cap_value <= 1 or not 0.5 < tau_value <= 1:
        raise ValueError('invalid quorum policy')
    def abstain(reason):
        return {'decision':'abstain', 'reason':reason, 'weights':{}}
    capsules = tuple(capsules)
    if any(type(c) is not Capsule or type(c.node) is not str or not c.node
           or type(c.group) is not str or not c.group
           or type(c.support) is not int or c.support <= 0
           or type(c.quality) not in (int, float)
           or not _finite_number(c.quality)
           or not 0 <= c.quality <= 1 or type(c.valid) is not bool
           for c in capsules):
        return abstain('invalid_evidence')
    if len({c.node for c in capsules}) != len(capsules):
        return abstain('duplicate_identity')
    scores = {}
    for capsule in capsules:
        try:
            support_factor = min(capsule.support / 100, 1.0)
            score = support_factor * float(capsule.quality)
        except (OverflowError, ValueError) as exc:
            return abstain('invalid_evidence')
        scores[capsule.node] = score
    if any(not math.isfinite(v) or v < 0 for v in scores.values()):
        return abstain('invalid_evidence')
    total = sum(scores.values())
    if total <= 0:
        return abstain('zero_evidence')
    active = [c for c in capsules if scores[c.node] > 0]
    if len(active) < min_nodes:
        return abstain('minimum_nodes')
    weights = {k:v/total for k,v in scores.items()}
    if max(weights.values()) > cap_value:
        return abstain('influence_cap')
    for candidate in (True, False):
        supporters = [c for c in active if c.valid == candidate]
        if sum(weights[c.node] for c in supporters) >= tau_value:
            if len({c.group for c in supporters}) < 2:
                return abstain('coverage')
            return {'decision':'accept' if candidate else 'reject', 'reason':'quorum', 'weights':weights}
    return abstain('insufficient_agreement')
