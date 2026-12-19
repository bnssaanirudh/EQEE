from fractions import Fraction
import math
import random
import unittest
from eqee.incremental import ContributionTree
from eqee.state import aggregate_states
from test_pipeline import state


class IncrementalTests(unittest.TestCase):
    def test_seeded_replacements_match_batch(self):
        tree = ContributionTree(tuple(str(i) for i in range(32)))
        values, versions, errs = {}, {}, {}
        rng = random.Random(431)
        for _ in range(1000):
            node = str(rng.randrange(32))
            old = versions.get(node, 0)
            new = state(loss_sum=rng.random()*100, brier_sum=rng.random()*10)
            err = rng.random()*0.05
            tree.replace(node, old, old+1, new, codec_error=err)
            values[node], versions[node], errs[node] = new, old+1, err
            actual, reference = tree.snapshot(), aggregate_states(values.values()).state
            self.assertEqual(actual.confusion_matrix, reference.confusion_matrix)
            self.assertEqual(actual.sample_count, reference.sample_count)
            self.assertLessEqual(abs(actual.loss_sum-reference.loss_sum), tree.loss_rounding_bound())
            self.assertLessEqual(abs(actual.mean_loss-reference.mean_loss), tree.metric_rounding_bound('mean_loss'))
            self.assertLessEqual(abs(actual.brier_score-reference.brier_score), tree.metric_rounding_bound('brier_score'))
            self.assertLessEqual(abs(actual.accuracy-reference.accuracy), tree.metric_rounding_bound('accuracy'))
            self.assertLessEqual(abs(actual.expected_calibration_error-reference.expected_calibration_error), tree.metric_rounding_bound('expected_calibration_error'))
            exact_num = sum(Fraction(errs[n]) * values[n].sample_count for n in values)
            exact_den = sum(values[n].sample_count for n in values)
            self.assertGreaterEqual(Fraction(tree.codec_error_bound()), exact_num / exact_den)
            self.assertLessEqual(tree.last_merge_count, 5)

    def test_duplicate_stale_and_failed_update_are_atomic(self):
        tree = ContributionTree(('a','b'))
        tree.replace('a',0,1,state(),codec_error=0.01)
        self.assertFalse(tree.replace('a',0,1,state(),codec_error=0.01))
        self.assertEqual(tree.node_codec_error('a'),0.01)
        with self.assertRaises(ValueError):
            tree.replace('a',0,2,state(loss_sum=3))
        with self.assertRaises(ValueError):
            tree.replace('a',1,2,state(),codec_error=-0.1)
        with self.assertRaises(ValueError):
            tree.replace('a',1,2,None,codec_error=0.1)
        tree.replace('b',0,1,state(loss_sum=1e308))
        before = tree.snapshot()
        before_err = tree.codec_error_bound()
        with self.assertRaises((ValueError, OverflowError)):
            tree.replace('a',1,2,state(loss_sum=1e308),codec_error=0.5)
        self.assertEqual(tree.snapshot(), before)
        self.assertEqual(tree.codec_error_bound(), before_err)

    def test_delete_and_reinsert(self):
        tree = ContributionTree(('a',))
        tree.replace('a',0,1,state(),codec_error=0.2)
        self.assertEqual(tree.versions(), {'a': 1})
        tree.replace('a',1,2,None)
        self.assertIsNone(tree.snapshot())
        self.assertEqual(tree.codec_error_bound(), 0.0)
        self.assertEqual(tree.versions(), {})
        tree.replace('a',2,3,state(),codec_error=0.05)
        self.assertEqual(tree.snapshot(), state())
        self.assertEqual(tree.node_codec_error('a'), 0.05)
        self.assertEqual(tree.node_version('a'), 3)
