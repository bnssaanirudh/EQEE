import unittest
from unittest.mock import patch
import math

from eqee.benchmark import (
    ABLATIONS,
    COMPRESSION_VARIANTS,
    run_matrix,
    summarize_paired,
)


class BenchmarkHarnessTests(unittest.TestCase):
    def test_challenges_cannot_exceed_tiny_total_budget(self):
        result = run_matrix(seeds=(101,), clients=10, budget_bytes=1)
        for row in result['compression']:
            self.assertLessEqual(row['total_bytes'], 1)
            self.assertEqual(row['decision'], 'abstain')

    def test_adaptive_encoder_receives_only_local_statistics(self):
        from eqee.benchmark import _choose_packet, _compression_trial
        observed = []
        def checked(values, variant, threshold_distance):
            expected = abs(math.fsum(values) / 80 - 0.49999)
            # Inspect only the first client, whose sample count is 80.
            if not observed:
                self.assertAlmostEqual(threshold_distance, expected, places=15)
            observed.append(variant)
            return _choose_packet(values, variant, threshold_distance)
        with patch('eqee.benchmark._choose_packet', side_effect=checked):
            _compression_trial(101, 10, 50_000, 'C6')
        self.assertEqual(len(observed), 10)

    def test_paired_summary_rejects_duplicate_and_unmatched_rows(self):
        rows = run_matrix(seeds=(101, 103), clients=10, budget_bytes=50_000)['compression']
        with self.assertRaises(ValueError):
            summarize_paired(rows + [rows[0]], 'C0', 'C7')
        with self.assertRaises(ValueError):
            summarize_paired(rows[1:], 'C0', 'C7')

    def test_complete_registries_run_from_identical_seeded_states(self):
        self.assertEqual(set(COMPRESSION_VARIANTS), {f"C{i}" for i in range(8)})
        self.assertEqual(set(ABLATIONS), {f"A{i}" for i in range(7)})
        bundle = run_matrix(seeds=(101, 103), clients=10, budget_bytes=50_000)
        self.assertEqual(len(bundle["compression"]), 16)
        self.assertEqual(len(bundle["aggregation"]), 12)
        self.assertEqual(len(bundle["ablations"]), 84)
        self.assertEqual(len(bundle["protocol"]), 12)
        self.assertEqual({r['reference_decision'] for r in bundle['protocol']}, {'accept', 'reject'})
        controls = {(r['seed'], r['scenario']): r for r in bundle['protocol']}
        for row in bundle['ablations']:
            control = controls[row['seed'], row['scenario']]
            self.assertEqual(row['source_state_hash'], control['source_state_hash'])
            self.assertEqual(row['fault_trace_hash'], control['fault_trace_hash'])
            self.assertNotIn('proxy_source', row)
        for row in bundle["compression"]:
            self.assertLessEqual(row["total_bytes"], 50_000)
            self.assertIn(row["decision"], {"accept", "reject", "abstain"})
            self.assertEqual(row["state_hash"], bundle["state_hashes"][str(row["seed"])])

    def test_coupled_and_uncoupled_paired_summary_is_reproducible(self):
        first = run_matrix(seeds=(211, 223, 227, 229, 233), clients=20,
                           budget_bytes=100_000)
        second = run_matrix(seeds=(211, 223, 227, 229, 233), clients=20,
                            budget_bytes=100_000)
        self.assertEqual(first, second)
        summary = summarize_paired(first["compression"], "C2", "C7")
        self.assertEqual(summary["pairs"], 5)
        self.assertLessEqual(summary["ci95_low"], summary["mean_error_reduction"])
        self.assertGreaterEqual(summary["ci95_high"], summary["mean_error_reduction"])


if __name__ == "__main__":
    unittest.main()
