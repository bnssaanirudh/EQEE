"""Command-line interface for configuration checks and reference execution."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path

from .config import load_config
from .quickstart import run_reference_round


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="eqee")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("validate-config", "quickstart"):
        subcommand = commands.add_parser(command)
        subcommand.add_argument("--config", required=True, type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config = load_config(args.config)
    if args.command == "validate-config":
        output = {
            "status": "valid",
            "schema_version": config.schema_version,
            "config": str(args.config.resolve()),
        }
    else:
        output = asdict(run_reference_round(config))
    print(json.dumps(output, sort_keys=True, allow_nan=False))
    return 0
