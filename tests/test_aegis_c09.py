"""C09: Term, Constraint (g <= 0), and contract constraint compilation tests."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import Constraint, Term, compile_constraints
from eqee.aegis_contract import FieldSpec, ShardSpec
from eqee.aegis_types import Interval


class AegisConstraintsTests(unittest.TestCase):
    def _shards(self):
        return (
            ShardSpec('A', tuple(f'a{i}' for i in range(500)),
                      (FieldSpec('correct_count', Interval(0, 500), Fraction(1), True),)),
            ShardSpec('B', tuple(f'b{i}' for i in range(500)),
                      (FieldSpec('correct_count', Interval(0, 500), Fraction(1), True),)),
        )

    def test_compile_canonical_order_and_exact_form(self):
        shards = self._shards()
        # Deliberately pass unsorted terms
        c = Constraint('acc_800', (Term('B', 'correct_count', -1), Term('A', 'correct_count', -1)), 800)
        self.assertEqual([t.shard_id for t in c.terms], ['A', 'B'])
        compiled = compile_constraints((c,), shards)
        self.assertEqual(len(compiled), 1)
        self.assertEqual(compiled[0].offset, 800)

    def test_invalid_terms_and_duplicates_rejected(self):
        shards = self._shards()
        # Unknown shard / unknown field rejected
        with self.assertRaises(ValueError):
            compile_constraints((Constraint('x', (Term('Z', 'correct_count', -1),), 1),), shards)
        with self.assertRaises(ValueError):
            compile_constraints((Constraint('x', (Term('A', 'missing', -1),), 1),), shards)
        # Duplicate (shard, field) in same constraint rejected
        with self.assertRaises(ValueError):
            Constraint('dup_term', (Term('A', 'correct_count', -1), Term('A', 'correct_count', -2)), 0)
        # Duplicate constraint ID rejected
        c1 = Constraint('same', (Term('A', 'correct_count', -1),), 1)
        c2 = Constraint('same', (Term('B', 'correct_count', -1),), 1)
        with self.assertRaises(ValueError):
            compile_constraints((c1, c2), shards)
        # Zero coeff, bool coeff, empty terms, empty constraints rejected
        for bad_c in (0, True, False, 1.0):
            with self.assertRaises(ValueError):
                Term('A', 'correct_count', bad_c)
        with self.assertRaises(ValueError):
            Constraint('empty', (), 0)
        with self.assertRaises(ValueError):
            compile_constraints((), shards)
        # Incompatible field scales within one constraint rejected
        mixed = (
            ShardSpec('A', ('a1',), (FieldSpec('f', Interval(0, 10), Fraction(1, 10), True),)),
            ShardSpec('B', ('b1',), (FieldSpec('f', Interval(0, 10), Fraction(1, 100), True),)),
        )
        with self.assertRaises(ValueError):
            compile_constraints((Constraint('mix', (Term('A', 'f', 1), Term('B', 'f', 1)), 0),), mixed)
