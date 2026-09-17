import unittest
from dataclasses import replace
from unittest.mock import patch
from eqee.pipeline import RoundController
from eqee.locality import DecisionRule
from eqee.evidence import witness
from eqee.signing import KeyRegistry
from test_pipeline import submission


class IngestLimitsTests(unittest.TestCase):
    def controller(self, **kwargs):
        return RoundController(round_id=1, challenge='challenge', model='model',
            config='config', reference_witness=witness(9),
            decision_rule=DecisionRule('accuracy', 'ge', .5), **kwargs)

    def test_unsigned_reports_never_decode_when_signatures_required(self):
        controller = self.controller(require_signature=True, key_registry=KeyRegistry())
        with patch.object(controller, '_decode_payload', side_effect=AssertionError('decoded')):
            result = controller.evaluate([submission('a', 'g')], now=10, expected_total_support=10)
        self.assertEqual(result.reason, 'no_admissible_state')

    def test_report_limit_stops_consuming_iterable(self):
        seen = []
        def reports():
            for i in range(100):
                seen.append(i)
                yield submission(str(i), str(i%2))
        controller = self.controller(max_reports=4)
        with self.assertRaisesRegex(ValueError, 'report limit'):
            controller.evaluate(reports(), now=10, expected_total_support=1000)
        self.assertEqual(len(seen), 5)

    def test_total_payload_limit_precedes_decoding(self):
        controller = self.controller(max_round_bytes=1)
        with patch.object(controller, '_decode_payload', side_effect=AssertionError('decoded')):
            with self.assertRaisesRegex(ValueError, 'round byte limit'):
                controller.evaluate([submission('a','g')], now=10, expected_total_support=10)

    def test_limit_validation(self):
        for name in ('max_reports', 'max_round_bytes'):
            for value in (True, 0, -1, 1.2):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    self.controller(**{name:value})

    def test_oversized_metadata_rejected_before_signature(self):
        controller = self.controller(require_signature=True, key_registry=KeyRegistry())
        report = submission('a','g')
        report = replace(report, capsule=replace(report.capsule, node='x'*10000, signature='1'*128))
        with patch.object(controller.key_registry, 'verify', side_effect=AssertionError('verified')):
            with self.assertRaisesRegex(ValueError, 'capsule'):
                controller.evaluate([report], now=10, expected_total_support=10)
