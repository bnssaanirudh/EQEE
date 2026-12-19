"""C07: ShardSpec and disjoint registered-population partition validation."""
from fractions import Fraction
import unittest

from eqee.aegis_contract import FieldSpec, ShardSpec, validate_partition
from eqee.aegis_types import Interval, Limits


class AegisPartitionTests(unittest.TestCase):
    def _field(self, n):
        return (FieldSpec('correct_count', Interval(0, n), Fraction(1), True),)

    def test_disjoint_partition_counts_exact_support(self):
        a = ShardSpec('A', ('a', 'b'), self._field(2))
        b = ShardSpec('B', ('c',), self._field(1))
        self.assertEqual(validate_partition((a, b), ('a', 'b', 'c')), 3)
        self.assertEqual(a.support, 2)
        self.assertEqual(b.support, 1)

    def test_duplicate_missing_unregistered_and_shard_cap_rejected(self):
        a = ShardSpec('A', ('a', 'b'), self._field(2))
        dup_member = ShardSpec('B', ('b', 'c'), self._field(2))
        with self.assertRaises(ValueError):
            validate_partition((a, dup_member), ('a', 'b', 'c'))
        # Duplicate shard ID rejected
        with self.assertRaises(ValueError):
            validate_partition((a, ShardSpec('A', ('c',), self._field(1))), ('a', 'b', 'c'))
        # Missing registered member c rejected
        with self.assertRaises(ValueError):
            validate_partition((a,), ('a', 'b', 'c'))
        # Unregistered member d rejected
        with self.assertRaises(ValueError):
            validate_partition((a, ShardSpec('B', ('c', 'd'), self._field(2))), ('a', 'b', 'c'))
        # Duplicate inside single shard rejected
        with self.assertRaises(ValueError):
            ShardSpec('A', ('a', 'a'), self._field(2))
        # Empty partition / empty expected_members rejected
        with self.assertRaises(ValueError):
            validate_partition((), ('a',))
        with self.assertRaises(ValueError):
            validate_partition((a,), ())
        # Max shards limit enforced
        with self.assertRaises(ValueError):
            validate_partition((a, ShardSpec('B', ('c',), self._field(1))), ('a', 'b', 'c'), Limits(max_shards=1))
