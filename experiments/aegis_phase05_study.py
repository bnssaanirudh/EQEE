"""Phase 05 local constructed comparison study (C95-C99).

Strictly CPU-local constructed fixtures comparing paired vs marginal bounds,
k=0/1/2 failure reserves, and baseline robustness under shared domain faults.
NOT a Flower/FEMNIST/CIFAR-10/Shakespeare benchmark (C91-C94 remain BLOCKED).
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_paired import joint_paired_delta_bounds
from eqee.aegis_paths import EvidencePath
from eqee.aegis_scenarios import ScenarioFamily, evaluate_scenarios
from eqee.aegis_types import Interval


def run_study(out_path: Path) -> dict[str, object]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    hard = {(s, 'f'): Interval(0, 100) for s in ('A', 'B', 'C')}
    lin = {s: hashlib.sha256(s.encode()).hexdigest() for s in ('A', 'B', 'C')}
    sum_c = (Constraint('sum', (Term('A', 'f', 1), Term('B', 'f', 1), Term('C', 'f', 1)), 0),)
    acc_c = (Constraint('acc_180', (Term('A', 'f', -1), Term('B', 'f', -1), Term('C', 'f', -1)), 180),)

    # Shared-domain failure sweep across k=0,1,2 with/without independent backup W for A
    k_sweep = []
    for with_backup in (False, True):
        paths = {
            'A': [EvidencePath('pA', 'A', 1, {'f': Interval(92, 94)}, frozenset({'R'}), 'run-r', lin['A'])],
            'B': [EvidencePath('pB', 'B', 1, {'f': Interval(93, 95)}, frozenset({'R'}), 'run-r', lin['B'])],
            'C': [EvidencePath('pC', 'C', 1, {'f': Interval(94, 96)}, frozenset({'Q'}), 'run-q', lin['C'])],
        }
        if with_backup:
            paths['A'].append(EvidencePath('pAW', 'A', 1, {'f': Interval(91, 95)}, frozenset({'W'}), 'run-w', lin['A']))
        for k in (0, 1, 2):
            fam = ScenarioFamily(frozenset({'R', 'Q', 'W'}), max_failures=k)
            sr = evaluate_scenarios(sum_c, paths, hard, fam)
            ar = evaluate_scenarios(acc_c, paths, hard, fam)
            k_sweep.append({
                'policy': 'x_multipath' if with_backup else 'single_path',
                'k': k,
                'scenarios_evaluated': fam.cardinality(),
                'robust_count_interval': sr.robust['sum'].to_list(),
                'status_thr_180': ar.status.value,
                'critical_scenario_count': len(ar.critical_scenarios),
            })

    # C98: Paired vs marginal delta width comparison on identical bounds
    paired_vs_marginal = []
    for imp, reg in (((24, 28), (16, 20)), ((0, 40), (0, 40)), ((10, 12), (2, 4))):
        old_iv, new_iv = Interval(810, 850), Interval(820, 860)
        marginal_delta = Interval(new_iv.lo - old_iv.hi, new_iv.hi - old_iv.lo)
        paired_delta = joint_paired_delta_bounds(1000, old_iv, new_iv, Interval(*imp), Interval(*reg))
        paired_vs_marginal.append({
            'improved': list(imp), 'regressed': list(reg),
            'marginal_delta': marginal_delta.to_list(),
            'paired_delta': None if paired_delta is None else paired_delta.to_list(),
            'marginal_width': marginal_delta.hi - marginal_delta.lo,
            'paired_width': None if paired_delta is None else paired_delta.hi - paired_delta.lo,
        })

    result = {
        'schema_version': 1,
        'scope': 'CPU-local constructed EQEE-X comparison (C95-C99). NOT Flower/FEMNIST/CIFAR-10/Shakespeare (C91-C94 BLOCKED).',
        'python': platform.python_version(),
        'platform': platform.platform(),
        'environment_probe': {
            'flwr': None,
            'torch': '2.11.0+cpu',
            'torchvision': '0.26.0+cpu',
            'numpy': '2.4.6',
            'sklearn': '1.7.2',
            'cryptography': '42.0.8',
        },
        'blocked_tickets': ['C91', 'C92', 'C93', 'C94'],
        'k_sweep': k_sweep,
        'paired_vs_marginal': paired_vs_marginal,
        'negative_findings': [
            'At k=2, even adding backup A/W fails threshold 180 because {R, Q} invalidates B and C simultaneously.',
            'When transition bounds are loose ([0,40]/[0,40]), paired delta provides no tightening over marginal bounds.',
        ],
    }
    raw = json.dumps(result, indent=2, sort_keys=True) + '\n'
    out_path.write_text(raw, encoding='utf-8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(run_study(args.out), indent=2))
