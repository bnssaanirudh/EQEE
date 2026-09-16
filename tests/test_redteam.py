"""Regressions for untrusted coordinator inputs and persistent replay bounds."""
import dataclasses
import uuid
import struct
import unittest
from pathlib import Path

from eqee.evidence import witness
from eqee.locality import DecisionRule
from eqee.pipeline import RoundController
from eqee.replay import SQLiteReplayWindow
from eqee.schema import state_to_payload, verify_payload
from test_pipeline import state, submission
from eqee.aggregation import AggregateReport, aggregate_reports
from eqee.evidence import quorum
from eqee.signing import KeyRegistry, generate_private_key
from unittest.mock import patch
from eqee.schema import state_from_payload
from eqee.precision import encode_state, FieldPolicy, LOSSY_FIELDS
from eqee.transport import pack_transport


class RedTeamTests(unittest.TestCase):
    def test_large_error_certificates_abstain_without_overflow(self):
        for metric, field in (('mean_loss', 'loss_sum'), ('expected_calibration_error', 'calibration_confidence_sum')):
            encoded = encode_state(state(), {name:FieldPolicy(1, 0, 0, 1) for name in LOSSY_FIELDS}, budget=1000)
            packet = encoded.packets[field]
            encoded.packets[field] = dataclasses.replace(packet, error=1e308,
                wire=packet.wire[:5]+struct.pack('!d',1e308)+packet.wire[13:])
            payload = pack_transport(encoded)
            controller = self.controller()
            controller.decision_rule = DecisionRule(metric, 'le', .5)
            reports = [submission(str(i), str(i%2), payload=payload) for i in range(4)]
            with self.subTest(metric=metric):
                result = controller.evaluate(reports, now=10, expected_total_support=40)
                self.assertEqual(result.decision, 'abstain')

    def test_invalid_replay_sequence_does_not_hide_valid_report(self):
        replay = SQLiteReplayWindow(':memory:')
        try:
            controller = self.controller()
            controller.replay_window = replay
            reports = [submission(str(i), str(i%2)) for i in range(4)]
            bad = dataclasses.replace(reports[0], capsule=dataclasses.replace(reports[0].capsule, seq=2**63))
            result = controller.evaluate([bad]+reports, now=10, expected_total_support=40)
            self.assertEqual(result.decision, 'accept')
            self.assertEqual(result.admitted_nodes, ('0','1','2','3'))
            self.assertEqual(result.rejected_nodes, ('0',))
        finally:
            replay.close()

    def test_decode_cache_preserves_freshness_and_digest_checks(self):
        controller = self.controller()
        reports = [submission(str(i), str(i%2)) for i in range(4)]
        with patch('eqee.pipeline.state_from_payload', wraps=state_from_payload) as decode:
            first = controller.evaluate(reports, now=10, expected_total_support=40)
            second = controller.evaluate(reports, now=10, expected_total_support=40)
            self.assertEqual(first, second)
            self.assertEqual(decode.call_count, 1)
            stale = controller.evaluate(reports, now=10000, expected_total_support=40)
            self.assertEqual(stale.reason, 'no_admissible_state')
            tampered = [dataclasses.replace(r, capsule=dataclasses.replace(r.capsule, payload_digest='0'*64)) for r in reports]
            self.assertEqual(controller.evaluate(tampered, now=10, expected_total_support=40).reason, 'no_admissible_state')

    def test_deep_signed_capsule_is_rejected(self):
        registry = KeyRegistry()
        registry.add('key', generate_private_key().public_key(), node='0', group='0')
        nested = []
        for _ in range(1200):
            nested = [nested]
        capsule = dataclasses.replace(submission('0', '0').capsule,
                                      key_id='key', signature='00'*64, witness=nested)
        self.assertFalse(registry.verify(capsule))

    def test_decision_rule_rejects_non_string_names(self):
        for metric, comparator in ((['accuracy'], 'ge'), ('accuracy', [])):
            with self.assertRaises(ValueError):
                DecisionRule(metric, comparator, .5)

    def test_capsule_mutation_matrix_never_crashes_coordinator(self):
        base = submission('0', '0')
        values = [None, True, False, [], {}, '', 'x', '\u00e9'*64, -1, 0, 1,
                  1e308, float('inf'), float('nan'), 10**1000]
        for field in dataclasses.fields(base.capsule):
            for index, value in enumerate(values):
                with self.subTest(field=field.name, value_index=index):
                    report = dataclasses.replace(base, capsule=dataclasses.replace(base.capsule, **{field.name:value}))
                    result = self.controller().evaluate([report], now=10, expected_total_support=10)
                    self.assertEqual(result.decision, 'abstain')

    def test_inverse_width_subnormal_and_large_scores(self):
        reports = [AggregateReport(str(i), .5, 10, 5e-324, 1e308, 1e308, str(i%2)) for i in range(4)]
        for strategy in ('Q2', 'Q4', 'Q5'):
            with self.subTest(strategy=strategy):
                result = aggregate_reports(reports, strategy=strategy, expected_support=40)
                self.assertEqual(result.status, 'ok')
                self.assertEqual(result.value, .5)
                self.assertEqual(sum(result.weights.values()), 1.)

    def test_scalar_excess_support_rejected(self):
        reports = [AggregateReport(str(i), .5, 10, .1, 1, 1, str(i%2)) for i in range(4)]
        with self.assertRaises(ValueError):
            aggregate_reports(reports, strategy='Q1', expected_support=20)

    def test_direct_quorum_rejects_invalid_quality_or_vote(self):
        capsules = [submission(str(i), str(i%2)).capsule for i in range(4)]
        for changes in ({'quality':2}, {'valid':1}):
            changed = [dataclasses.replace(c, **changes) for c in capsules]
            self.assertEqual(quorum(changed)['reason'], 'invalid_evidence')

    def controller(self):
        return RoundController(round_id=1, challenge='challenge', model='model',
                               config='config', reference_witness=witness(9),
                               decision_rule=DecisionRule('accuracy', 'ge', .65))

    def test_non_ascii_digest_rejects_without_crash(self):
        self.assertFalse(verify_payload(b'payload', '\u00e9' * 64))
        result = self.controller().evaluate([submission('0', '0', digest='\u00e9'*64)],
                                             now=10, expected_total_support=10)
        self.assertEqual(result.decision, 'abstain')

    def test_incompatible_dimensions_abstain(self):
        other = state(calibration_count=(10,), calibration_confidence_sum=(5.2,),
                      calibration_correct_count=(7,))
        reports = [submission('0', '0'), submission('1', '1', payload=state_to_payload(other))]
        result = self.controller().evaluate(reports, now=10, expected_total_support=20)
        self.assertEqual((result.decision, result.reason), ('abstain', 'incompatible_state'))

    def test_overflowing_aggregate_abstains(self):
        payload = state_to_payload(state(loss_sum=1e308))
        result = self.controller().evaluate([submission(str(i), str(i%2), payload=payload)
                                             for i in range(4)], now=10, expected_total_support=40)
        self.assertEqual((result.decision, result.reason), ('abstain', 'incompatible_state'))

    def test_excess_support_abstains(self):
        result = self.controller().evaluate([submission('0', '0')], now=10, expected_total_support=1)
        self.assertEqual(result.reason, 'incompatible_state')

    def test_invalid_expected_population_raises_even_empty(self):
        for value in (0, -1, True, '10'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.controller().evaluate([], now=10, expected_total_support=value)

    def test_replay_rejects_out_of_range_without_poisoning_database(self):
        directory = Path(__file__).parent / 'runtime'
        directory.mkdir(exist_ok=True)
        path = directory / (uuid.uuid4().hex + '.db')
        try:
            replay = SQLiteReplayWindow(path, ttl_seconds=1e308)
            try:
                for fields in ({'node':['a']}, {'round_id':2**63}, {'sequence':2**63}, {'now':1e308}):
                    params = dict(node='a', round_id=1, sequence=1, now=10)
                    params.update(fields)
                    with self.subTest(fields=fields), self.assertRaises(ValueError):
                        replay.admit(**params)
                self.assertTrue(replay.admit('a', round_id=1, sequence=1, now=10))
            finally:
                replay.close()
        finally:
            for suffix in ('', '-wal', '-shm'):
                Path(str(path) + suffix).unlink(missing_ok=True)
