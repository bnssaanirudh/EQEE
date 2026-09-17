"""Bidirectional synthetic fixtures with an original-example rational oracle.

These deterministic fixtures test decisions, not statistical generalization.
The controller never receives the independent reference decision.
"""

import base64
from dataclasses import asdict, dataclass, replace
from fractions import Fraction
import hashlib
import json
import math
import time

from .codec import encode
from .evidence import Capsule, witness
from .locality import DecisionRule
from .pipeline import RoundController, Submission
from .precision import FieldPolicy, LOSSY_FIELDS, encode_state
from .schema import payload_digest
from .state import EvaluationState
from .transport import pack_transport


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def original_example_oracle(examples, comparator, threshold):
    """Compare the exact rational mean of supplied binary floats to threshold.

    Does not use sufficient statistics, codecs, or controller decision logic.
    Fraction avoids summation/rounding changing truth at equality boundaries.
    """
    if comparator not in ('le', 'ge') or not math.isfinite(threshold):
        raise ValueError('invalid oracle rule')
    values = tuple(value for client in examples for value in client)
    if not values or any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError('finite nonnegative original examples required')
    mean = sum((Fraction(value) for value in values), Fraction()) / len(values)
    boundary = Fraction(threshold)
    acceptable = mean <= boundary if comparator == 'le' else mean >= boundary
    return 'accept' if acceptable else 'reject'


@dataclass(frozen=True)
class StudyCase:
    case_id: str
    comparator: str
    threshold: float
    examples: tuple[tuple[float, ...], ...]
    region: str

    @property
    def reference(self):
        return original_example_oracle(self.examples, self.comparator, self.threshold)


def boundary_cases(clients=10):
    if type(clients) is not int or clients < 10:
        raise ValueError('at least ten clients required')
    cases = []
    # Mean and sums are exactly representable in f64; loss sum is halfway
    # between adjacent f16 numbers. Each client holds 64 original examples.
    target = 0.5 + 2**-13
    examples = tuple(tuple(target + (-1 if i % 2 else 1) * 2**-14
                           for i in range(64)) for _ in range(clients))
    for comparator in ('le', 'ge'):
        for name, delta, region in (
            ('below_far', -2**-6, 'outside_codec_error'),
            ('below_near', -2**-16, 'inside_codec_error'),
            ('equal_quantized', 0, 'equality'),
            ('above_near', 2**-16, 'inside_codec_error'),
            ('above_far', 2**-6, 'outside_codec_error'),
        ):
            cases.append(StudyCase(f'{comparator}_{name}', comparator,
                                   target + delta, examples, region))
        exact = tuple((0.25, 0.75) * 32 for _ in range(clients))
        cases.append(StudyCase(f'{comparator}_equal_exact', comparator, 0.5, exact, 'equality'))
    return tuple(cases)


def run_boundary_trial(case, *, mode='f16', budget_bytes=100_000):
    """Execute one round of the real codec/transport/controller (no recovery).

    Account serialized challenge fanout and received base64 envelopes as
    application bytes. CPU includes source-state/codec/controller work, but
    excludes independent oracle scoring. No socket/TLS/OS byte claim is made.
    """
    if mode not in ('f16', 'f64') or type(budget_bytes) is not int or budget_bytes < 1:
        raise ValueError('invalid mode or budget')
    started = time.process_time()
    reference = witness(401)
    controller = RoundController(
        round_id=1, challenge='boundary-v1', model='original-loss-fixtures-v1',
        config='decision-oracle-v1', reference_witness=reference,
        decision_rule=DecisionRule('mean_loss', case.comparator, case.threshold),
        minimum_coverage=1.0,
    )
    challenge = canonical_bytes({'challenge': controller.challenge, 'model': controller.model,
                                 'config': controller.config, 'comparator': case.comparator,
                                 'threshold': case.threshold, 'metric': 'mean_loss'})
    sent = 0
    exhausted = len(challenge) * len(case.examples) > budget_bytes
    reports = []
    if not exhausted:
        sent = len(challenge) * len(case.examples)
        for index, losses in enumerate(case.examples):
            if len(losses) != 64:
                raise ValueError('fixture state requires exactly 64 examples per client')
            state = EvaluationState(1, math.fsum(losses), 64, 48,
                                    ((24, 8), (8, 24)), (32, 32), (32, 32),
                                    (24.0, 24.0), (24, 24), 8.0)
            policies = {field: FieldPolicy(1, 0, 0, 0) for field in LOSSY_FIELDS}
            encoded = encode_state(state, policies, budget=10_000)
            packets = dict(encoded.packets)
            packets['loss_sum'] = encode([state.loss_sum], mode)
            encoded = replace(encoded, packets=packets, modes={**encoded.modes, 'loss_sum': mode})
            payload = pack_transport(encoded)
            capsule = Capsule(str(index), 1, 1, controller.challenge, controller.model,
                              controller.config, 10.0, 64, 1.0, str(index % 3),
                              reference, True, payload_digest(payload))
            envelope = canonical_bytes({'capsule': asdict(capsule),
                                        'payload': base64.b64encode(payload).decode()})
            if sent + len(envelope) > budget_bytes:
                exhausted = True
                break
            sent += len(envelope)
            reports.append(Submission(capsule, payload))
    result = controller.evaluate(reports, now=10, expected_total_support=sum(map(len, case.examples)))
    cpu_seconds = time.process_time() - started
    decision = 'abstain' if exhausted else result.decision
    truth = case.reference
    return {
        'schema_version': 1, 'case_id': case.case_id, 'region': case.region,
        'comparator': case.comparator, 'threshold': case.threshold,
        'mode': mode, 'budget_bytes': budget_bytes,
        'original_examples_hash': hashlib.sha256(canonical_bytes(case.examples)).hexdigest(),
        'reference_decision': truth, 'decision': decision,
        'reason': 'budget' if exhausted else result.reason,
        'metric_value': result.metric_value, 'metric_error_bound': result.metric_error_bound,
        'false_acceptance': int(decision == 'accept' and truth == 'reject'),
        'false_rejection': int(decision == 'reject' and truth == 'accept'),
        'abstained': int(decision == 'abstain'), 'coverage': result.coverage,
        'total_bytes': sent, 'initial_bytes': sent, 'recovery_bytes': 0,
        'cpu_seconds': cpu_seconds, 'submitted_clients': len(reports),
        'expected_clients': len(case.examples), 'precision_actions': 0,
        'population': 'admitted',
    }


def summarize_trials(rows):
    rows = tuple(rows)
    count = len(rows)
    acceptable = sum(r['reference_decision'] == 'accept' for r in rows)
    false_acceptance = sum(r['false_acceptance'] for r in rows)
    false_rejection = sum(r['false_rejection'] for r in rows)
    abstained = sum(r['abstained'] for r in rows)
    return {
        'trials': count, 'acceptable_cases': acceptable,
        'unacceptable_cases': count - acceptable,
        'false_acceptance': false_acceptance, 'false_rejection': false_rejection,
        'false_acceptance_rate': false_acceptance / (count - acceptable) if count > acceptable else None,
        'false_rejection_rate': false_rejection / acceptable if acceptable else None,
        'abstained': abstained, 'decision_coverage': (count - abstained) / count if count else None,
        'mean_admitted_coverage': sum(r['coverage'] for r in rows) / count if count else None,
        'total_bytes': sum(r['total_bytes'] for r in rows),
        'cpu_seconds': sum(r['cpu_seconds'] for r in rows),
    }
