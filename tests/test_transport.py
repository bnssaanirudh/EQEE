"""Real compressed wire bytes, hostile framing, and interval decisions."""

from dataclasses import replace
import struct
import unittest
import zlib

from eqee.codec import encode
from eqee.evidence import witness
from eqee.locality import DecisionRule
from eqee.pipeline import RoundController, Submission
from eqee.precision import EXACT_FIELDS, FieldPolicy, decode_state, encode_state
from eqee.schema import payload_digest
from eqee.transport import (encode_transport, pack_transport, unpack_transport,
                            metric_error_bound)
from tests.test_pipeline import state, submission


def policies():
    return {name: FieldPolicy(1, 0, 0, 0) for name in
            ('loss_sum', 'calibration_confidence_sum', 'brier_sum')}


class NumericTransportTests(unittest.TestCase):
    def test_round_trip_and_budget_include_compression_and_framing(self):
        original = state(loss_sum=2.003)
        reference = pack_transport(encode_state(original, policies(), budget=1000),
                                   entropy=True)
        result = encode_transport(original, policies(), budget=len(reference), entropy=True)
        restored = unpack_transport(result)
        self.assertLessEqual(len(result), len(reference))
        self.assertEqual(decode_state(restored), original)
        raw = pack_transport(restored, entropy=False)
        self.assertLess(len(result), len(raw))
        with self.assertRaises(ValueError):
            encode_transport(original, policies(), budget=1, entropy=True)

    def test_nonzero_error_reaches_metric_bound(self):
        original = state(loss_sum=4.9998)
        encoded = encode_state(original, policies(), budget=222)
        restored = unpack_transport(pack_transport(encoded, entropy=True))
        decoded = decode_state(restored)
        bound = metric_error_bound(restored, 'mean_loss')
        self.assertGreater(bound, 0)
        self.assertLessEqual(abs(decoded.mean_loss-original.mean_loss), bound)
        self.assertEqual(metric_error_bound(restored, 'accuracy'), 0)

    def test_malformed_and_expansion_limited_frames(self):
        wire = pack_transport(encode_state(state(), policies(), budget=1000))
        for bad in (wire[:-1], wire+b'extra', b'EQEE\xff'+wire[5:],
                    wire[:6]+struct.pack('!I', 1)+wire[10:]):
            with self.subTest(length=len(bad)), self.assertRaises(ValueError):
                unpack_transport(bad)
        bomb = b'EQEE\x01\x01'+struct.pack('!I', 10)+zlib.compress(b' ' * 100_000)
        with self.assertRaises(ValueError):
            unpack_transport(bomb, max_decoded_bytes=1000)
        with self.assertRaises(ValueError):
            unpack_transport(wire, max_bytes=len(wire)-1)

    def test_exact_fields_require_count_codec_and_scalar_cardinality(self):
        encoded = encode_state(state(), policies(), budget=1000)
        for field in EXACT_FIELDS:
            packets = dict(encoded.packets)
            from eqee.codec import decode
            packets[field] = encode(decode(packets[field]), 'f64')
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode_state(replace(encoded, packets=packets))
        packets = dict(encoded.packets)
        packets['loss_sum'] = encode([2.0, 900.0], 'f64')
        with self.assertRaises(ValueError):
            decode_state(replace(encoded, packets=packets))

    def test_pipeline_abstains_on_compressed_threshold_then_accepts_refinement(self):
        current = state(loss_sum=4.9998)
        low = pack_transport(encode_state(current, policies(), budget=222))
        high = pack_transport(encode_state(current, policies(), budget=1000))
        controller = RoundController(
            round_id=1, challenge='challenge', model='model', config='config',
            reference_witness=witness(9),
            decision_rule=DecisionRule('mean_loss', 'le', 0.49999),
        )
        def reports(payload):
            return [Submission(replace(submission(str(i), str(i%2)).capsule,
                                       payload_digest=payload_digest(payload)), payload)
                    for i in range(4)]
        low_result = controller.evaluate(reports(low), now=10, expected_total_support=40)
        self.assertEqual(low_result.decision, 'abstain')
        self.assertEqual(low_result.reason, 'metric_uncertainty')
        self.assertGreater(low_result.metric_error_bound, 0)
        high_result = controller.evaluate(reports(high), now=10, expected_total_support=40)
        self.assertEqual(high_result.decision, 'accept')
        self.assertLess(high_result.metric_error_bound, 1e-12)


if __name__ == '__main__':
    unittest.main()
