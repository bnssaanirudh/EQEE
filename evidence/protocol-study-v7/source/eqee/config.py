"""Strict configuration loading for reproducible EQEE reference runs."""

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Mapping

from .locality import DecisionRule


CONFIG_FIELDS = frozenset({
    "schema_version",
    "round_id",
    "client_count",
    "samples_per_client",
    "witness_seed",
    "minimum_coverage",
    "max_payload_bytes",
    "decision",
})


def _integer(value: object, name: str, minimum: int) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


@dataclass(frozen=True)
class ProjectConfig:
    schema_version: int
    round_id: int
    client_count: int
    samples_per_client: int
    witness_seed: int
    minimum_coverage: float
    max_payload_bytes: int
    decision_rule: DecisionRule

    @property
    def expected_total_support(self) -> int:
        return self.client_count * self.samples_per_client


def load_config(source: str | Path | Mapping[str, object]) -> ProjectConfig:
    if isinstance(source, Mapping):
        value = dict(source)
    else:
        path = Path(source)
        if not path.is_file() or path.stat().st_size > 65_536:
            raise ValueError("configuration is missing or exceeds 64 KiB")
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("configuration is not valid UTF-8 JSON") from exc
    if type(value) is not dict or frozenset(value) != CONFIG_FIELDS:
        raise ValueError("configuration fields do not match schema version 1")
    if value["schema_version"] != 1 or type(value["schema_version"]) is not int:
        raise ValueError("unsupported configuration schema")
    decision = value["decision"]
    if type(decision) is not dict or frozenset(decision) != {
        "metric", "comparator", "threshold"
    }:
        raise ValueError("invalid decision configuration")
    minimum_coverage = value["minimum_coverage"]
    if isinstance(minimum_coverage, bool) or not isinstance(minimum_coverage, (int, float)):
        raise ValueError("minimum_coverage must be numeric")
    try:
        minimum_coverage = float(minimum_coverage)
    except (OverflowError, ValueError) as exc:
        raise ValueError("minimum_coverage must be finite") from exc
    if not 0 < minimum_coverage <= 1:
        raise ValueError("minimum_coverage must be in (0, 1]")
    samples = _integer(value["samples_per_client"], "samples_per_client", 4)
    if samples % 2:
        raise ValueError("reference samples_per_client must be even")
    return ProjectConfig(
        schema_version=1,
        round_id=_integer(value["round_id"], "round_id", 1),
        client_count=_integer(value["client_count"], "client_count", 3),
        samples_per_client=samples,
        witness_seed=_integer(value["witness_seed"], "witness_seed", 0),
        minimum_coverage=minimum_coverage,
        max_payload_bytes=_integer(value["max_payload_bytes"], "max_payload_bytes", 1),
        decision_rule=DecisionRule(**decision),
    )
