"""C40: 10-client CERT checkpoint CLI verifying all 10 allowed single revocations."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AegisCertCheckpointTests(unittest.TestCase):
    def test_cert_demo_10_clients_all_single_revocations_pass(self):
        p = subprocess.run(
            [sys.executable, '-m', 'eqee.aegis_cli', 'cert-demo'],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data['clients'], 10)
        self.assertEqual(data['registered_denominator'], 1000)
        self.assertEqual(data['k'], 1)
        self.assertEqual(data['robust_status'], 'PASS')
        self.assertEqual(data['single_revocations_verified'], 10)
        self.assertEqual(data['single_revocations_passed'], 10)
        self.assertEqual(data['trust_mode'], 'research_fixture')
        self.assertIs(data['deploy_authorized'], False)
        self.assertGreater(data['openings_performed'], 0)
