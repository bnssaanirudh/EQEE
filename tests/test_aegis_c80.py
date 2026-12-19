"""C80: EQEE-X local checkpoint demo ([185, 291] over unique N=300, threshold 180)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AegisXCheckpointTests(unittest.TestCase):
    def test_x_demo_unique_300_and_independent_backup_path(self):
        p = subprocess.run([sys.executable, '-m', 'eqee.aegis_cli', 'x-demo'],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        data = json.loads(p.stdout)
        self.assertEqual(data['registered_unique_N'], 300)
        self.assertEqual(data['threshold'], 180)
        self.assertEqual(data['before_robust_counts'][0], 94)
        self.assertEqual(data['before_status'], 'ABSTAIN')
        self.assertEqual(data['after_robust_counts'], [185, 291])
        self.assertEqual(data['after_status'], 'PASS')
        self.assertEqual(data['trust_mode'], 'research_fixture')
        self.assertIs(data['deploy_authorized'], False)
