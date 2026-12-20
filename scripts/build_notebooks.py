"""Build and actually execute EQEE-X Aegis notebooks N01-N14 via nbformat + nbclient (C159).

Every notebook runs real repository code or loads verified local JSON outputs,
records actual execution outputs, and clearly marks multi-host / TEE hardware
checks as INFRASTRUCTURE_BLOCKED rather than faking results.
"""
from pathlib import Path
import sys
import nbformat
from nbclient import NotebookClient

ROOT = Path(__file__).resolve().parents[1]
NB_DIR = ROOT / 'notebooks'

SPECS = [
    ('N01_baseline_reproduction.ipynb', 'N01 — Baseline Reproduction',
     "import json, pathlib\nfrom eqee.aegis_cli import run_demo\nprint(json.dumps(run_demo('base'), indent=2))"),
    ('N02_exact_arithmetic.ipynb', 'N02 — Exact Arithmetic & Interval Verification',
     "from fractions import Fraction\nfrom eqee.aegis_audit import upper_disagreements, audit_interval\nfrom eqee.aegis_types import Interval, intersect, scale_interval\nprint('intersect:', intersect(Interval(2,5), Interval(4,7)))\nprint('scale:', scale_interval(-2, Interval(-2,3)))\nprint('U(1000,100,0,1/40)=', upper_disagreements(1000,100,0,Fraction(1,40)))\nprint('audit_interval R=920:', audit_interval(1000,920,[(i,1,1) for i in range(100)],Fraction(1,40)))"),
    ('N03_compression_comparison.ipynb', 'N03 — Seven-Protocol Compression & Wire Comparison',
     "import json, pathlib\np = pathlib.Path('runs/aegis-phase08/comm_benchmark.json')\nprint(p.read_text()[:1800] if p.exists() else 'Run experiments/aegis_phase08_comm.py first')"),
    ('N04_progressive_evidence.ipynb', 'N04 — Progressive Bit-Plane Evidence Acquisition',
     "import json\nfrom eqee.aegis_cli import run_cert_demo\nprint(json.dumps(run_cert_demo(), indent=2))"),
    ('N05_certificate_repair.ipynb', 'N05 — Incremental Certificate Repair & Delta Protocol',
     "from eqee.aegis_canonical import digest\nfrom eqee.aegis_delta import ShardEntry, EvidenceSnapshot, compute_delta, apply_delta\ncid = digest('nb5', b'1')\nbase = EvidenceSnapshot(cid, 0, {f'S{i:02d}': ShardEntry(f'S{i:02d}', digest('b', str(i).encode()), 100, 90) for i in range(50)})\nnew_e = dict(base.entries); new_e['S03'] = ShardEntry('S03', digest('n', b'3'), 100, 75)\ntgt = EvidenceSnapshot(cid, 1, new_e)\nd = compute_delta(base, tgt)\nreb, st = apply_delta(base, d)\nprint('base_bytes:', base.full_wire_bytes(), 'delta_bytes:', d.wire_bytes(), 'status:', st, 'hash_ok:', reb.state_hash==tgt.state_hash)"),
    ('N06_crash_recovery.ipynb', 'N06 — Crash Recovery & Concurrency Evidence',
     "import json, pathlib\nd = json.loads(pathlib.Path('runs/aegis-phase06/study_results.json').read_text())\nprint('exp07_crash:', json.dumps(d['exp07_crash_recovery'], indent=2))\nprint('exp08_conc:', json.dumps(d['exp08_concurrent_requests'], indent=2))"),
    ('N07_correlated_failures.ipynb', 'N07 — Correlated Failure Domains (EQEE-X)',
     "import json\nprint(json.dumps(run_x_demo() if 'run_x_demo' in globals() else __import__('eqee.aegis_cli', fromlist=['run_x_demo']).run_x_demo(), indent=2))"),
    ('N08_adversarial_testing.ipynb', 'N08 — Adversarial & Fuzz Security Verification',
     "from eqee.aegis_canonical import parse_fraction\nfor bad in ([2,4],[1,0],[True,1]):\n    try: parse_fraction(bad); print('ERROR accepted', bad)\n    except ValueError as e: print('REJECTED', bad, '->', e)"),
    ('N09_adaptive_planning.ipynb', 'N09 — Adaptive Evidence Planning & Exact Fallback',
     "from fractions import Fraction\nfrom eqee.aegis_promotion import PlannerAction, unified_plan_action\nfrom eqee.aegis_types import DecisionStatus\nprint(unified_plan_action(DecisionStatus.ABSTAIN, critical_scenarios=(('R',),), candidates=(PlannerAction('a1','AUDIT_SAMPLE',200,Fraction(1,40),frozenset({('R',)}),frozenset({'AUD'})),), remaining_alpha=Fraction(0), remaining_bytes=1000))"),
    ('N10_real_federated_learning.ipynb', 'N10 — Real Flower Loopback FL (FEMNIST/CIFAR-10/Shakespeare)',
     "import json, pathlib\nfor rel in ('runs/aegis-trl4/flower_trl4_results.json','runs/aegis-trl4-trained/flower_trl4_results.json','runs/aegis-phase08/fl_improved_and_paired.json'):\n    p = pathlib.Path(rel)\n    print('===', rel, 'exists=', p.exists(), '===')\n    if p.exists():\n        d = json.loads(p.read_text())\n        if 'workloads' in d:\n            for k, v in d['workloads'].items(): print(k, v['n_clients_connected'], v['global_accuracy'], v['decision_k1'], 'audit_ms:', v['audit_ref_eval_ms'], 'full_ms:', v['full_ref_eval_ms'])\n        else:\n            for k in ('femnist_fedavg','femnist_fedprox','cifar10_gn_cnn','shakespeare_gru64'):\n                if k in d: print(k, 'final_acc:', d[k]['final_accuracy'], 'wall_s:', d[k]['flwr_wall_s'])\nprint('NOTE: Multi-host physical cluster & TEE hardware remain INFRASTRUCTURE_BLOCKED.')"),
    ('N11_statistical_risk_accounting.ipynb', 'N11 — Statistical Risk Accounting & Adaptive Bias',
     "import json, pathlib\nd = json.loads(pathlib.Path('runs/aegis-phase06/study_results.json').read_text())\nprint(json.dumps(d['exp05_adaptive_selection_bias'], indent=2))\nprint(json.dumps(d['exp06_risk_budget_exhaustion'], indent=2))"),
    ('N12_deployment_authorization.ipynb', 'N12 — Scoped Deployment Authorization & RBAC Control Plane',
     "import json\nfrom eqee.aegis_cli import run_aegis_demo\nprint(json.dumps(run_aegis_demo(), indent=2))"),
    ('N13_scalability_and_comm.ipynb', 'N13 — Scalability (10/100/500/1000) & Pareto Plot',
     "import json, pathlib, matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt\nd = json.loads(pathlib.Path('runs/aegis-phase08/comm_benchmark.json').read_text())\nns = [s['n_clients'] for s in d['scales']]\nj = [s['protocols_bytes']['6_aegis_json_signed'] for s in d['scales']]\nb = [s['protocols_bytes']['7b_aegis_aeg2_batched_shared_ctx'] for s in d['scales']]\nfig, ax = plt.subplots(figsize=(6,3))\nax.plot(ns, j, 'o-', label='Aegis JSON signed')\nax.plot(ns, b, 's-', label='AEG2 batched shared ctx')\nax.set_xlabel('Clients'); ax.set_ylabel('Bytes'); ax.legend(); ax.set_title('Wire Bytes vs Clients (Actual Encoded)')\nfig.tight_layout(); pathlib.Path('runs/aegis-phase08/comm_plot.png').parent.mkdir(parents=True, exist_ok=True); fig.savefig('runs/aegis-phase08/comm_plot.png', dpi=120)\nfor n, jv, bv in zip(ns, j, b): print(f'N={n}: JSON={jv} B, AEG2_batched={bv} B, save={100*(1-bv/jv):.2f}%')"),
    ('N14_reproducibility_and_ablations.ipynb', 'N14 — Reproducibility, Calibration & Negative Findings',
     "import json, pathlib\nd7 = json.loads(pathlib.Path('runs/aegis-phase07/study_results.json').read_text())\nprint('calibration:', json.dumps(d7['c135_sampling_calibration']['rows'], indent=2))\nprint('latency:', json.dumps(d7['c136_latency_and_memory'], indent=2))\nprint('pareto_m25_negative:', d7['c137_pareto_and_repair'][0])\nprint('pareto_m100:', d7['c137_pareto_and_repair'][2])"),
]


def main() -> int:
    NB_DIR.mkdir(parents=True, exist_ok=True)
    executed = 0
    for fname, title, code in SPECS:
        nb = nbformat.v4.new_notebook()
        nb.cells = [
            nbformat.v4.new_markdown_cell(f'# {title}\n\nGenerated and executed by `scripts/build_notebooks.py` (EQEE-X Aegis Phase VIII, C159). Local research outputs only — no deployment claim.'),
            nbformat.v4.new_code_cell(code),
        ]
        nb.metadata['kernelspec'] = {'name': 'python3', 'display_name': 'Python 3', 'language': 'python'}
        client = NotebookClient(nb, timeout=60, kernel_name='python3', resources={'metadata': {'path': str(ROOT)}})
        client.execute()
        out_p = NB_DIR / fname
        nbformat.write(nb, out_p)
        executed += 1
        print(f'EXECUTED {fname}', flush=True)
    print(f'TOTAL_EXECUTED={executed}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
