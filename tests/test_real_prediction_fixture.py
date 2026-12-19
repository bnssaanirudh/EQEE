"""Smoke and invariant tests for the bundled real-prediction Gate A fixture."""
import importlib.util
from pathlib import Path
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HAS_SKLEARN = importlib.util.find_spec('sklearn') is not None and importlib.util.find_spec('numpy') is not None


@unittest.skipUnless(HAS_SKLEARN, 'scikit-learn and numpy required for local real-prediction fixture')
class RealPredictionFixtureTests(unittest.TestCase):
    def test_gate_a_pilot_runs_zero_false_decisions(self):
        from experiments.decision_frontier import run_study
        out = Path('tests/runtime') / f'gate-a-{uuid.uuid4().hex}'
        summary = run_study(out, seeds=(7,), clients=10)
        self.assertEqual(summary['total_trials'], 60)
        for policy in ('full_f64_zlib', 'fixed_f16_uniform', 'eqee_selective'):
            stats = summary['by_policy'][policy]
            self.assertEqual(stats['false_accept'], 0, f'false accept in {policy}')
            self.assertEqual(stats['false_reject'], 0, f'false reject in {policy}')
        # Runtime fault regime must be recovered by eqee_selective
        rf_eqee = summary['by_regime_policy']['good_runtime_fault:eqee_selective']
        self.assertEqual(rf_eqee['abstained'], 0)
        self.assertGreater(rf_eqee['mean_reevaluation_actions'], 0)
        # Clear regimes must never trigger false recovery in eqee_selective
        gc_eqee = summary['by_regime_policy']['good_clear:eqee_selective']
        self.assertEqual(gc_eqee['mean_recovery_actions'], 0)
        self.assertEqual(gc_eqee['abstained'], 0)
