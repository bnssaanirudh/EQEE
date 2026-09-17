"""Executed mechanism ablations on a transparent local evaluation protocol.

Synthetic clients own per-example loss arrays and typed sufficient statistics.
The coordinator observes framed statistics, runtime probes, and error bounds;
it does not receive the oracle used to score its final decision. A2 recomputes
requested statistics from each client's stored data. This is not model training.
"""

import base64
from dataclasses import asdict, replace
import math
import random

from .codec import encode
from .evidence import Capsule, witness
from .locality import DecisionRule, FailureLocalityGraph
from .pipeline import RoundController, Submission
from .precision import LOSSY_FIELDS, _mode, encode_state
from .recovery import Ledger, digest
from .schema import payload_digest
from .sensitivity import build_field_policies
from .state import EvaluationState
from .transport import pack_transport, metric_error_bound


SCENARIOS = ('healthy', 'threshold', 'runtime_fault', 'low_evidence_majority',
             'unacceptable', 'threshold_reject')
ABLATION_FLAGS = {
    'A0': 'entropy', 'A1': 'sensitivity', 'A2': 'witness', 'A3': 'evidence',
    'A4': 'feedback', 'A5': 'locality', 'A6': 'reversible',
}


def _bytes(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


class _Client:
    def __init__(self, index, losses, runtime_fault, reference):
        self.node = str(index)
        self.losses = tuple(losses)
        self.runtime_fault = runtime_fault
        self.reference = reference
        self.source = EvaluationState(
            1, math.fsum(losses), 100, 70, ((40, 10), (20, 30)), (50, 50),
            (40, 60), (28.003, 42.003), (28, 42), 18.003,
        )
        self.initial = replace(self.source, loss_sum=self.source.loss_sum + (25 if runtime_fault else 0))
        self.probe = tuple(value+0.1 for value in reference) if runtime_fault else reference
        self.recomputed = []

    def reevaluate(self, fields):
        # Execute source operators only for requested fields. In this declared
        # synthetic computation graph, preprocessing affects the loss operator.
        values = {}
        for field in fields:
            self.recomputed.append(field)
            if field == 'loss_sum':
                values[field] = math.fsum(self.losses)
            elif field == 'brier_sum':
                values[field] = self.source.brier_sum
            else:
                values[field] = self.source.calibration_confidence_sum
        return values


def run_protocol_trial(*, seed, clients, budget_bytes, scenario='threshold', ablation=None):
    if type(seed) is not int or type(clients) is not int or clients < 10:
        raise ValueError('integer seed and at least ten clients are required')
    if type(budget_bytes) is not int or budget_bytes < 1 or scenario not in SCENARIOS:
        raise ValueError('invalid budget or scenario')
    if ablation is not None and ablation not in ABLATION_FLAGS:
        raise ValueError('unknown ablation')
    flags = dict.fromkeys(ABLATION_FLAGS.values(), True)
    if ablation:
        flags[ABLATION_FLAGS[ablation]] = False
    rng = random.Random(seed)
    threshold = 0.499999999
    target = {'threshold': 0.499999998, 'threshold_reject': 0.500000001,
              'unacceptable': 0.51}.get(scenario, 0.49)
    rows = []
    reference = witness(seed)
    for index in range(clients):
        losses = [target + rng.uniform(-0.0001, 0.0001) for _ in range(100)]
        shift = math.fsum(losses)/100-target
        losses = [value-shift for value in losses]
        rows.append(_Client(index, losses, scenario == 'runtime_fault' and index < clients//5,
                            reference))
    source_hash = digest([asdict(client.source) for client in rows])
    trace_hash = digest([(client.node, client.runtime_fault) for client in rows])
    graph = FailureLocalityGraph(1, LOSSY_FIELDS, {
        'loss_sum': ('mean_loss',), 'brier_sum': ('brier_score',),
        'calibration_confidence_sum': ('calibration_error',),
    })
    controller = RoundController(
        round_id=1, challenge=str(seed), model='synthetic-loss-operators-v1', config='protocol-study-v1',
        reference_witness=reference, decision_rule=DecisionRule('mean_loss', 'le', threshold),
        minimum_coverage=1.0,
    )
    sent = initial_bytes = recovery_bytes = 0
    precision_actions = reevaluation_actions = 0
    exhausted = False
    reports, packets, originals = {}, {}, {}
    ledger = None
    applied_ids = []
    action_limit = clients * 2
    action_trace = []

    def charge(size, recovery=False):
        nonlocal sent, initial_bytes, recovery_bytes, exhausted
        if sent + size > budget_bytes:
            exhausted = True
            return False
        sent += size
        if recovery:
            recovery_bytes += size
        else:
            initial_bytes += size
        return True

    challenge_size = len(_bytes({'challenge': str(seed), 'model': controller.model,
                                 'config': controller.config, 'threshold': threshold}))
    challenged = charge(challenge_size * clients)
    if challenged:
        for index, client in enumerate(rows):
            zero = dict.fromkeys(LOSSY_FIELDS, 0.0)
            risk = {name: float(client.probe != reference and flags['witness'] and name == 'loss_sum')
                    for name in LOSSY_FIELDS}
            policy = build_field_policies(client.initial, uncertainty=zero,
                                          witness_risk=risk, criticality=zero)
            if not flags['sensitivity']:
                policy = {name: replace(value, sensitivity=0.0) for name, value in policy.items()}
            encoded = encode_state(client.initial, policy, budget=224)
            payload = pack_transport(encoded, entropy=flags['entropy'])
            negative_vote = scenario == 'low_evidence_majority' and index < math.ceil(clients*0.6)
            capsule = Capsule(client.node, 1, 1, str(seed), controller.model, controller.config,
                              10.0, 100, 0.01 if negative_vote else 1.0,
                              str(index % 3), client.probe, not negative_vote, payload_digest(payload))
            envelope = {'capsule': asdict(capsule), 'payload': base64.b64encode(payload).decode()}
            if not charge(len(_bytes(envelope))):
                break
            # Feature removal is performed at the coordinator after reception;
            # source data and measured incoming envelopes stay identical.
            if not flags['witness']:
                capsule = replace(capsule, witness=reference)
            if not flags['evidence']:
                capsule = replace(capsule, quality=1.0)
            reports[client.node] = Submission(capsule, payload)
            packets[client.node] = encoded
            originals[client.node] = payload.hex()
    ledger = Ledger(originals)

    def recover(client, *, reevaluate=False):
        nonlocal precision_actions, reevaluation_actions
        if len(action_trace) >= action_limit:
            return False
        scope = tuple(sorted(graph.recovery_scope(('mean_loss',)))) if flags['locality'] else LOSSY_FIELDS
        kind = 'A2' if reevaluate else 'A1'
        request = {'kind': kind, 'node': client.node, 'fields': scope, 'challenge': str(seed)}
        if not charge(len(_bytes(request)), recovery=True):
            return False
        current = packets[client.node]
        values = client.reevaluate(scope) if reevaluate else {
            field: getattr(client.initial, field) for field in scope
        }
        replacement = dict(current.packets)
        for field, value in values.items():
            replacement[field] = encode(value if isinstance(value, tuple) else [value], 'f64')
        upgraded = replace(current, packets=replacement,
                           modes={name: _mode(packet) for name, packet in replacement.items()})
        payload = pack_transport(upgraded, entropy=flags['entropy'])
        previous = reports[client.node]
        capsule = replace(previous.capsule, seq=previous.capsule.seq+1,
                          witness=reference if reevaluate else previous.capsule.witness,
                          payload_digest=payload_digest(payload))
        response = {'capsule': asdict(capsule), 'payload': base64.b64encode(payload).decode()}
        if not charge(len(_bytes(response)), recovery=True):
            return False
        identifier = f'{kind}-{client.node}-{len(action_trace)}'
        if flags['reversible']:
            ledger.apply(client.node, payload.hex(), identifier)
            applied_ids.append(identifier)
        else:
            ledger.state[client.node] = payload.hex()
        reports[client.node] = Submission(capsule, payload)
        packets[client.node] = upgraded
        action_trace.append({'id': identifier, 'kind': kind, 'node': client.node, 'fields': scope})
        precision_actions += int(not reevaluate)
        reevaluation_actions += int(reevaluate)
        return True

    if flags['witness'] and flags['feedback'] and not exhausted:
        for client in rows:
            if client.probe != reference and client.node in reports:
                if not recover(client, reevaluate=True):
                    break
    result = controller.evaluate(reports.values(), now=10, expected_total_support=clients*100)
    if flags['feedback'] and not exhausted and result.reason == 'metric_uncertainty':
        # Actual received error contributions determine the refinement order.
        # Full source loss values are accessed only by clients responding to A1.
        ranked = sorted(rows, key=lambda client: (
            -metric_error_bound(packets[client.node], 'mean_loss'), client.node
        ))
        for client in ranked:
            if not recover(client):
                break
            result = controller.evaluate(reports.values(), now=10, expected_total_support=clients*100)
            if result.reason != 'metric_uncertainty':
                break
    decision = 'abstain' if exhausted else result.decision
    # Ground truth is used only here, after all decisions and actions.
    oracle = math.fsum(client.source.loss_sum for client in rows)/(clients*100)
    reference_decision = 'accept' if oracle <= threshold else 'reject'
    ledger_valid = ledger.verify() if flags['reversible'] else None
    compensation_conflicts = 0
    for identifier in reversed(applied_ids):
        try:
            ledger.undo(identifier)
        except ValueError:
            compensation_conflicts += 1
    return {
        'seed': seed, 'scenario': scenario, 'ablation': ablation or 'full',
        'disabled': ABLATION_FLAGS.get(ablation, ''), 'source_state_hash': source_hash,
        'fault_trace_hash': trace_hash, 'decision': decision,
        'reason': 'budget' if exhausted else result.reason,
        'reference_decision': reference_decision,
        'metric_value': result.metric_value, 'metric_error_bound': result.metric_error_bound,
        'wrong': int(decision != 'abstain' and decision != reference_decision),
        'abstained': int(decision == 'abstain'), 'coverage': result.coverage,
        'total_bytes': sent, 'initial_bytes': initial_bytes, 'recovery_bytes': recovery_bytes,
        'precision_actions': precision_actions, 'reevaluation_actions': reevaluation_actions,
        'fields_recomputed': sum(len(client.recomputed) for client in rows),
        'ledger_valid': ledger_valid, 'rollback_restored': ledger.state == originals,
        'compensation_conflicts': compensation_conflicts, 'action_trace': action_trace,
    }
