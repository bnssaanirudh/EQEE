import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from eqee.cli import main
from eqee.config import load_config
from eqee.quickstart import run_reference_round


PROJECT = Path(__file__).parents[1]
CONFIG = PROJECT / "configs" / "reference.json"


class ConfigTests(unittest.TestCase):
    def test_reference_config_loads_and_runs_an_accepted_round(self):
        config = load_config(CONFIG)
        self.assertEqual(config.client_count, 4)
        result = run_reference_round(config)
        self.assertEqual(result.decision, "accept")
        self.assertAlmostEqual(result.metric_value, 0.7)
        self.assertEqual(result.admitted_nodes, ("node-0", "node-1", "node-2", "node-3"))

    def test_unknown_config_field_is_rejected(self):
        value = json.loads(CONFIG.read_text())
        value["unknown"] = True
        with self.assertRaises(ValueError):
            load_config(value)


class CliTests(unittest.TestCase):
    def test_validate_and_quickstart_commands_emit_machine_readable_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["validate-config", "--config", str(CONFIG)]), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "valid")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["quickstart", "--config", str(CONFIG)]), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["decision"], "accept")
        self.assertEqual(result["reason"], "bounded_metric")

    def test_example_runs_directly_from_project_root(self):
        completed = subprocess.run(
            [sys.executable, "examples/quickstart.py"],
            cwd=PROJECT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout)["decision"], "accept")


if __name__ == "__main__":
    unittest.main()
