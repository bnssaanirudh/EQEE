"""C20: Opt-in local eqee.aegis_cli demo verification (research_fixture only)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AegisCliDemoTests(unittest.TestCase):
    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, '-m', 'eqee.aegis_cli', *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def test_demo_scenarios_and_fail_closed_flags(self):
        # Base scenario: PASS over fixed N=1000, still deploy_authorized=False
        p = self._run_cli('demo', '--scenario', 'base')
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data['protocol'], 'eqee-aegis/1')
        self.assertEqual(len(data['contract_id']), 64)
        self.assertEqual(data['registered_denominator'], 1000)
        self.assertEqual(data['decision'], 'PASS')
        self.assertEqual(data['trust_mode'], 'research_fixture')
        self.assertIs(data['deploy_authorized'], False)

        # Missing scenario: 100 missing shards -> [810, 910] correct -> ABSTAIN against 800/1000?
        # Wait: 810/1000 >= 800/1000 passes! Use missing_uncertain for [790, 890] -> ABSTAIN.
        pm = self._run_cli('demo', '--scenario', 'missing')
        self.assertEqual(pm.returncode, 0, pm.stderr)
        dm = json.loads(pm.stdout)
        self.assertEqual(dm['registered_denominator'], 1000)
        self.assertEqual(dm['admitted_support'], 900)
        self.assertEqual(dm['total_correct_interval'], [790, 890])
        self.assertEqual(dm['decision'], 'ABSTAIN')
        self.assertIs(dm['deploy_authorized'], False)

        # Fail scenario: 799/1000 -> FAIL
        pf = self._run_cli('demo', '--scenario', 'fail')
        self.assertEqual(pf.returncode, 0, pf.stderr)
        df = json.loads(pf.stdout)
        self.assertEqual(df['decision'], 'FAIL')
        self.assertIs(df['deploy_authorized'], False)

        # Invalid scenario exits nonzero
        bad = self._run_cli('demo', '--scenario', 'nonexistent')
        self.assertNotEqual(bad.returncode, 0)
