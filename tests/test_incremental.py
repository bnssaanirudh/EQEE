import math
import random
import unittest
from eqee.incremental import ContributionTree
from eqee.state import aggregate_states
from test_pipeline import state


class IncrementalTests(unittest.TestCase):
    def test_seeded_replacements_match_batch(self):
        tree = ContributionTree(tuple(str(i) for i in range(32)))
        values, versions = {}, {}
        rng = random.Random(431)
        for _ in range(1000):
            node = str(rng.randrange(32))
            old = versions.get(node, 0)
            new = state(loss_sum=rng.random()*100)
            tree.replace(node, old, old+1, new)
            values[node], versions[node] = new, old+1
            actual, reference = tree.snapshot(), aggregate_states(values.values()).state
            self.assertEqual(actual.confusion_matrix, reference.confusion_matrix)
            self.assertEqual(actual.sample_count, reference.sample_count)
            self.assertLessEqual(abs(actual.loss_sum-reference.loss_sum), tree.loss_rounding_bound())
            self.assertLessEqual(tree.last_merge_count, 5)

    def test_duplicate_stale_and_failed_update_are_atomic(self):
        tree = ContributionTree(('a','b'))
        tree.replace('a',0,1,state())
        self.assertFalse(tree.replace('a',0,1,state()))
        before = tree.snapshot()
        with self.assertRaises(ValueError):
            tree.replace('a',0,2,state(loss_sum=3))
        tree.replace('b',0,1,state(loss_sum=1e308))
        before = tree.snapshot()
        with self.assertRaises((ValueError, OverflowError)):
            tree.replace('a',1,2,state(loss_sum=1e308))
        self.assertEqual(tree.snapshot(), before)

    def test_delete_and_reinsert(self):
        tree = ContributionTree(('a',))
        tree.replace('a',0,1,state())
        tree.replace('a',1,2,None)
        self.assertIsNone(tree.snapshot())
        tree.replace('a',2,3,state())
        self.assertEqual(tree.snapshot(), state())
