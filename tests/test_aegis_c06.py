"""C06: Global Phase-01 Limits defaults and UTF-8 byte-bounded identifier validation."""
import unittest

from eqee.aegis_types import DecisionStatus, Limits, validate_id


class AegisLimitsAndIdTests(unittest.TestCase):
    def test_default_limits_match_phase01_spec(self):
        lim = Limits()
        self.assertEqual(lim.max_id_bytes, 128)
        self.assertEqual(lim.max_shards, 10_000)
        self.assertEqual(lim.max_paths, 10_000)
        self.assertEqual(lim.max_fields_per_block, 128)
        self.assertEqual(lim.min_bit_width, 1)
        self.assertEqual(lim.max_bit_width, 64)
        self.assertEqual(lim.max_wire_bytes, 1_048_576)
        self.assertEqual(lim.max_scenarios, 4096)
        self.assertEqual({s.value for s in DecisionStatus}, {'PASS', 'FAIL', 'ABSTAIN'})

    def test_invalid_limits_rejected(self):
        for kwargs in (
            {'max_id_bytes': 0}, {'max_id_bytes': -1}, {'max_id_bytes': True},
            {'max_shards': 0}, {'max_paths': -5}, {'max_fields_per_block': 0},
            {'min_bit_width': 0}, {'max_bit_width': 65}, {'min_bit_width': 16, 'max_bit_width': 8},
            {'max_wire_bytes': 0}, {'max_scenarios': 0}, {'max_abs_endpoint': 0},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Limits(**kwargs)

    def test_utf8_byte_length_and_invalid_ids(self):
        lim = Limits()
        self.assertEqual(validate_id('a' * 128, lim), 'a' * 128)
        with self.assertRaises(ValueError):
            validate_id('a' * 129, lim)
        # 2-byte UTF-8 char 'é': 64 chars == 128 bytes OK; 65 chars == 130 bytes rejected
        self.assertEqual(validate_id('é' * 64, lim), 'é' * 64)
        with self.assertRaises(ValueError):
            validate_id('é' * 65, lim)
        for bad in ('', '   ', True, 123, b'abc', 'bad\x00id', 'bad\nid'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_id(bad, lim)
