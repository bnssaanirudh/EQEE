"""Run the versioned bidirectional decision study into a NEW evidence directory.

Usage: python experiments/decision_oracle_study.py --out evidence/decision-oracle-v1
"""

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eqee.study_cases import boundary_cases, canonical_bytes, run_boundary_trial, summarize_trials


def write_study(output, *, clients=10):
    output = Path(output)
    # Deliberately refuse existing directories, including partial earlier runs.
    output.mkdir(parents=True, exist_ok=False)
    cases = boundary_cases(clients)
    config = {'schema_version': 1, 'clients': clients, 'modes': ['f16', 'f64'],
              'budgets': [1, 100_000], 'population': 'admitted',
              'source_type': 'synthetic original loss examples',
              'scope': 'one-round codec/controller validation; no recovery or efficiency claim'}
    sources = sorted((ROOT / 'eqee').glob('*.py')) + [Path(__file__).resolve()]
    test = ROOT / 'tests' / 'test_study_oracle.py'
    if test.exists():
        sources.append(test)
    before = {str(path.relative_to(ROOT)).replace('\\', '/'): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sources}
    for relative, expected in before.items():
        target = output / 'source_snapshot' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        data = (ROOT / relative).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise RuntimeError('source changed during snapshot')
        target.write_bytes(data)
    rows = [run_boundary_trial(case, mode=mode, budget_bytes=budget)
            for budget in config['budgets'] for mode in config['modes'] for case in cases]
    after = {relative: hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() for relative in before}
    if before != after:
        raise RuntimeError('source changed during study; incomplete output retained')
    summary = {'schema_version': 1, 'all': summarize_trials(rows),
               'by_mode_budget': {f'{mode}_{budget}': summarize_trials(
                   r for r in rows if r['mode'] == mode and r['budget_bytes'] == budget)
                   for budget in config['budgets'] for mode in config['modes']},
               'limitations': ['Synthetic deterministic fixtures are not independent statistical trials.',
                               'Admitted population; complete admission required for a decision.',
                               'Equality may abstain because the controller includes rounding allowance.',
                               'Application serialization bytes exclude sockets, TLS and retries.',
                               'No model evaluation, real dataset or efficiency superiority is established.']}
    artifacts = {'config.json': config, 'cases.json': [asdict(c) for c in cases],
                 'rows.json': rows, 'summary.json': summary}
    for name, value in artifacts.items():
        (output / name).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n', encoding='utf-8')
    manifest = {'schema_version': 1, 'python': platform.python_version(), 'platform': platform.platform(),
                'source_sha256': before, 'config_sha256': hashlib.sha256(canonical_bytes(config)).hexdigest(),
                'data_sha256': hashlib.sha256(canonical_bytes([asdict(c) for c in cases])).hexdigest(),
                'artifact_sha256': {name: hashlib.sha256((output / name).read_bytes()).hexdigest()
                                    for name in artifacts}}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--clients', type=int, default=10)
    args = parser.parse_args()
    print(json.dumps(write_study(args.out, clients=args.clients), indent=2))
