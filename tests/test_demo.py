import unittest
import time
from eqee.demo import experiment


class DemoTests(unittest.TestCase):
    def test_coupling_repairs_threshold_case(self):
        row, ledger = experiment(11, 20, 'threshold', 'coupled', 200000)
        self.assertGreater(row['actions'], 0)
        self.assertEqual(row['decision'], row['reference_decision'])
        self.assertEqual(row['decision_flip'], 0)
        self.assertGreater(row['recovery_bytes'], 0)
        self.assertLess(row['recovered_fraction'], 1)
        self.assertTrue(ledger.verify())

    def test_budget_and_reproducibility(self):
        a, _ = experiment(7, 20, 'healthy', 'coupled', 1)
        self.assertEqual(a['decision'], 'abstain')
        self.assertEqual(a['reason'], 'budget')
        self.assertLessEqual(a['total_bytes'], 1)
        a, _ = experiment(7, 20, 'stale', 'coupled', 200000)
        b, _ = experiment(7, 20, 'stale', 'coupled', 200000)
        a.pop('elapsed_ms'); b.pop('elapsed_ms')
        self.assertEqual(a, b)
        self.assertEqual(a['rejected_reports'], 1)

    def test_500_client_scalability_smoke(self):
        started = time.perf_counter()
        row, ledger = experiment(41, 500, 'healthy', 'fp16', 2_000_000)
        elapsed = time.perf_counter() - started
        self.assertEqual(row['admitted'], 500)
        self.assertEqual(row['decision'], 'accept')
        self.assertTrue(ledger.verify())
        # This is a regression guard for accidental super-linear behavior on the
        # reference simulator, not a production SLO.
        self.assertLess(elapsed, 2.0)


if __name__ == '__main__':
    unittest.main()
