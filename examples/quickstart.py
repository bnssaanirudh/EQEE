"""Run from the project root: python examples/quickstart.py"""

from dataclasses import asdict
import json
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[1]
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

from eqee.config import load_config
from eqee.quickstart import run_reference_round


config = load_config(PROJECT / "configs" / "reference.json")
print(json.dumps(asdict(run_reference_round(config)), indent=2))
