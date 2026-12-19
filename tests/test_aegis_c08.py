"""C08: FieldSpec validation and support-bound binary count hard domains."""
from fractions import Fraction
import unittest

from eqee.aegis_contract import FieldSpec, ShardSpec, validate_fields
from eqee.aegis_types import Interval, Limits


class AegisFieldSpecTests(unittest.TestCase):
    def test_count_domain_tied_to_support(self):
        ok = ShardSpec('S', ('m1', 'm2', 'm3'), (FieldSpec('correct_count', Interval(0, 3), Fraction(1), True),))
        validate_fields(ok)
        # n=3 with [0,4] rejected
        bad = ShardSpec('S', ('m1', 'm2', 'm3'), (FieldSpec('correct_count', Interval(0, 4), Fraction(1), True),))
        with self.assertRaises(ValueError):
            validate_fields(bad)
        # Negative lower bound for count rejected
        neg = ShardSpec('S', ('m1', 'm2', 'm3'), (FieldSpec('correct_count', Interval(-1, 3), Fraction(1), True),))
        with self.assertRaises(ValueError):
            validate_fields(neg)

    def test_scale_exact_duplicate_and_nonreduced_json_rejected(self):
        # Zero or negative scale rejected
        for scale in (Fraction(0), Fraction(-1, 2), 1, 0.5, True):
            with self.subTest(scale=scale), self.assertRaises(ValueError):
                FieldSpec('correct_count', Interval(0, 3), scale, True)
        # Non-bool exact rejected
        with self.assertRaises(ValueError):
            FieldSpec('correct_count', Interval(0, 3), Fraction(1), 1)
        # Duplicate field names rejected
        with self.assertRaises(ValueError):
            ShardSpec('S', ('m1',), (
                FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),
                FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),
            ))
        # Nonreduced scale in serialized dict rejected via parse_fraction
        with self.assertRaises(ValueError):
            FieldSpec.from_dict({'name': 'correct_count', 'domain': [0, 3], 'scale': [2, 4], 'exact': True})
        # max_fields_per_block cap enforced
        shard = ShardSpec('S', ('m1',), (
            FieldSpec('f1', Interval(0, 1), Fraction(1), True),
            FieldSpec('f2', Interval(0, 1), Fraction(1), True),
        ))
        with self.assertRaises(ValueError):
            validate_fields(shard, Limits(max_fields_per_block=1))
