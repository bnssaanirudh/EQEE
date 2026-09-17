"""Reproduce trust and population boundaries; no live service attacks."""
import collections, csv, dataclasses, hashlib, json, pathlib, sys
from unittest.mock import patch
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
from test_pipeline import state, submission
from eqee.pipeline import RoundController, Submission
from eqee.locality import DecisionRule
from eqee.evidence import witness
from eqee.schema import state_to_payload
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule

def controller(metric='mean_loss', threshold=.5, **kwargs):
    return RoundController(round_id=1, challenge='challenge', model='model', config='config',
        reference_witness=witness(9), decision_rule=DecisionRule(metric, 'ge' if metric=='accuracy' else 'le', threshold), **kwargs)

def run():
    out = {'scope': 'Local deterministic boundary demonstrations, not load tests or a cryptographic break.'}
    registry = KeyRegistry()
    reports = []
    for i in range(4):
        node, group = str(i), str(i % 2)
        private = generate_private_key()
        registry.add(node, private.public_key(), node=node, group=group)
        report = submission(node, group, payload=state_to_payload(state(loss_sum=1.0)))
        reports.append(Submission(sign_capsule(report.capsule, private, node), report.payload))
    result = controller(key_registry=registry, require_signature=True).evaluate(reports, now=10., expected_total_support=40)
    out['authorized_fabrication'] = {'reported_mean': .1, 'hypothetical_unobserved_true_mean': .9,
        'result': dataclasses.asdict(result), 'interpretation': 'Authentication proves sender identity, not the unobserved data or encoder honesty.'}
    import eqee.pipeline as pipeline
    with patch('eqee.pipeline.state_from_payload', wraps=pipeline.state_from_payload) as decoder:
        rejected = controller(key_registry=KeyRegistry(), require_signature=True).evaluate(
            [submission(str(i), str(i%2), payload=state_to_payload(state(loss_sum=2.+i))) for i in range(4)],
            now=10., expected_total_support=40)
        out['decode_before_authentication'] = {'decoder_calls': decoder.call_count, 'rejected_reports': len(rejected.rejected_nodes)}
    perfect = state(correct_count=10, confusion_matrix=((5,0),(0,5)), calibration_correct_count=(4,6),
                    calibration_confidence_sum=(4.,6.), loss_sum=.01, brier_sum=0.)
    result = controller('accuracy', .8, minimum_coverage=.75).evaluate(
        [submission(str(i), str(i%2), payload=state_to_payload(perfect)) for i in range(3)], now=10., expected_total_support=40)
    out['missing_population'] = {'result': dataclasses.asdict(result), 'full_population_accuracy_if_missing_client_all_wrong': .75,
        'full_population_identification_interval': [.75, 1.], 'interpretation': 'Current admitted-population contract is satisfied; a full-population claim would not be justified.'}
    for name in ('protocol', 'ablations'):
        with (ROOT / 'evidence' / 'protocol-study-v8' / (name+'.csv')).open(newline='') as f:
            rows = list(csv.DictReader(f))
        out[name] = {'rows': len(rows), 'reference_decisions': dict(collections.Counter(r['reference_decision'] for r in rows))}
    paths = ['eqee/pipeline.py', 'eqee/signing.py', 'eqee/protocol_study.py', 'tests/test_pipeline.py',
             'evidence/protocol-study-v8/protocol.csv', 'evidence/protocol-study-v8/ablations.csv']
    out['source_sha256'] = {p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths}
    assert out['authorized_fabrication']['result']['decision'] == 'accept'
    assert out['decode_before_authentication'] == {'decoder_calls': 4, 'rejected_reports': 4}
    assert out['missing_population']['result']['decision'] == 'accept'
    return out

if __name__ == '__main__':
    result = run()
    target = pathlib.Path(__file__).with_name('results.json')
    target.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(result, indent=2))
