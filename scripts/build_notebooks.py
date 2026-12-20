"""Build and independently execute EQEE-X Aegis notebooks N01-N14 via nbformat + nbclient (C159).

Every notebook executes real repository code live inside the kernel (zero blind
re-printing of stale cached JSON for N03/N06/N11/N13/N14). Where full multi-dataset
CPU training takes many minutes (~15 min), N10 runs a live 1-round Flower gRPC
loopback FedAvg + RiskLedger audit smoke test and separately cites archived
full-run outputs under tracked `evidence/` paths, explicitly tagging multi-host
physical cluster & TEE hardware as PARTIAL.
"""
from pathlib import Path
import nbformat
from nbclient import NotebookClient

ROOT = Path(__file__).resolve().parents[1]
NB_DIR = ROOT / 'notebooks'

N03_CODE = """\
import json
from experiments.aegis_phase08_comm import _bench_scale

rows = [_bench_scale(n, records_per_client=100) for n in (10, 100)]
for r in rows:
    print(f"=== LIVE N={r['n_clients']} ({r['measurement_mode']}, {r['records_total']} records) ===")
    print(json.dumps(r['protocols_bytes'], indent=2))
"""

N06_CODE = """\
import json, pathlib, tempfile
from experiments.aegis_phase06_study import exp07_crash_recovery, exp08_concurrent_requests

cfg = json.loads(pathlib.Path('configs/aegis_phase06.json').read_text(encoding='utf-8'))
with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    print('LIVE exp07_crash_recovery:', json.dumps(exp07_crash_recovery(work), indent=2))
    print('LIVE exp08_concurrent_requests:', json.dumps(exp08_concurrent_requests(cfg, work), indent=2))
"""

N08_CODE = """\
import importlib.util
from eqee.aegis_canonical import digest, parse_fraction

for bad in ([2, 4], [1, 0], [True, 1]):
    try:
        parse_fraction(bad)
        print('ERROR accepted', bad)
    except ValueError as e:
        print('REJECTED', bad, '->', e)

if importlib.util.find_spec('ecdsa') is not None:
    from eqee.aegis_zk_sum import prove_binary_sum, prove_binary_sum_for_report, verify_binary_sum_against_report
    from eqee.signing import Ed25519PrivateKey, KeyRegistry
    priv = Ed25519PrivateKey.generate()
    reg = KeyRegistry()
    reg.add('k-nb8', priv.public_key(), node='client-0', group='clients')
    members = tuple(f'm-{i}' for i in range(6))
    cid, md, dd, ed, pd = (digest(f'nb8-{x}', b'1') for x in 'cmdep')
    proof, report, _, _ = prove_binary_sum_for_report(
        [0, 0, 1, 0, 0, 1], shard_id='S0', members=members,
        contract_id=cid, model_digest=md, dataset_manifest_digest=dd,
        evaluator_digest=ed, preprocessing_digest=pd, generation=0,
        runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        private_key=priv, key_id='k-nb8', node='client-0', group='clients',
    )
    print('LIVE ZK bound verify:', verify_binary_sum_against_report(proof, report, reg, expected_members=members)[:2])
    swap, _ = prove_binary_sum([1, 1, 1, 1, 1, 1], contract_id=cid, model_digest=md, report_root=report.report_root)
    print('LIVE ZK vector-swap exploit:', verify_binary_sum_against_report(swap, report, reg, expected_members=members)[:2])
else:
    print('SKIPPED ZK check (ecdsa extra not installed)')
"""

N10_LIVE_CODE = """\
import importlib.util, pathlib, socket, tempfile, threading, time
from fractions import Fraction

if importlib.util.find_spec('flwr') and importlib.util.find_spec('torch'):
    import numpy as np, torch, torch.nn as nn
    import flwr as fl
    from flwr.client import NumPyClient, start_client
    from flwr.common import ndarrays_to_parameters
    from flwr.server import ServerConfig, start_server
    from flwr.server.strategy import FedAvg
    from eqee.aegis_audit import evaluate_audit_outcome
    from eqee.aegis_canonical import digest
    from eqee.aegis_challenge import generate_challenge
    from eqee.aegis_report import AuditSpec, build_binary_score_report, sign_report
    from eqee.aegis_risk import RiskLedger
    from eqee.signing import Ed25519PrivateKey

    torch.manual_seed(7)
    rng = np.random.default_rng(7)
    X = torch.tensor(rng.normal(size=(80, 4)).astype(np.float32))
    w_true = torch.tensor([1.0, -1.0, 0.5, -0.5])
    y = ((X @ w_true) > 0).long()

    def make_model():
        return nn.Linear(4, 2)

    def get_p(m):
        return [v.detach().cpu().numpy().copy() for v in m.state_dict().values()]

    def set_p(m, p):
        m.load_state_dict({k: torch.tensor(v) for k, v in zip(m.state_dict().keys(), p)}, strict=True)

    class TinyClient(NumPyClient):
        def __init__(self, idx):
            self.xs = X[idx * 40:(idx + 1) * 40]
            self.ys = y[idx * 40:(idx + 1) * 40]
            self.m = make_model()
        def get_parameters(self, config):
            return get_p(self.m)
        def fit(self, params, config):
            set_p(self.m, params)
            opt = torch.optim.SGD(self.m.parameters(), lr=0.2)
            for _ in range(5):
                opt.zero_grad()
                nn.functional.cross_entropy(self.m(self.xs), self.ys).backward()
                opt.step()
            return get_p(self.m), len(self.xs), {}
        def evaluate(self, params, config):
            set_p(self.m, params)
            with torch.no_grad():
                pred = self.m(self.xs).argmax(dim=1)
                acc = float((pred == self.ys).float().mean())
            return 1.0 - acc, len(self.xs), {'accuracy': acc}

    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
    addr = f'127.0.0.1:{port}'
    holder = {}
    class CaptureFedAvg(FedAvg):
        def aggregate_fit(self, server_round, results, failures):
            agg, metrics = super().aggregate_fit(server_round, results, failures)
            if agg is not None:
                holder['params'] = fl.common.parameters_to_ndarrays(agg)
            return agg, metrics

    def run_client(i):
        time.sleep(0.4)
        start_client(server_address=addr, client=TinyClient(i).to_client())

    t0 = time.perf_counter()
    threads = [threading.Thread(target=run_client, args=(i,), daemon=True) for i in range(2)]
    for t in threads:
        t.start()
    start_server(
        server_address=addr,
        config=ServerConfig(num_rounds=1),
        strategy=CaptureFedAvg(min_fit_clients=2, min_evaluate_clients=2, min_available_clients=2,
                               initial_parameters=ndarrays_to_parameters(get_p(make_model()))),
    )
    for t in threads:
        t.join(timeout=10)
    gm = make_model()
    set_p(gm, holder['params'])
    with torch.no_grad():
        bits = (gm(X).argmax(dim=1) == y).int().tolist()
    members = tuple(f'ex-{i:03d}' for i in range(len(bits)))
    cid, md, dd, ed, pd = (digest(f'nb10-{x}', b'1') for x in 'cmdep')
    rep = sign_report(
        build_binary_score_report(
            shard_id='S0', members=members, scores=bits, contract_id=cid,
            model_digest=md, dataset_manifest_digest=dd, evaluator_digest=ed,
            preprocessing_digest=pd, generation=0,
            runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
        ),
        Ed25519PrivateKey.generate(), key_id='k-nb10', node='loopback', group='clients',
    )
    with tempfile.TemporaryDirectory() as tmp:
        with RiskLedger(pathlib.Path(tmp) / 'risk.db') as ledger:
            ledger.configure_horizon('h-nb10', 'scope-nb10', Fraction(1, 20))
            spec = AuditSpec(
                audit_id='nb10-a0', contract_id=cid, report_root=rep.report_root,
                shard_id='S0', sample_count=len(bits), sample_size=20,
                alpha=Fraction(1, 40), risk_horizon='h-nb10',
                evaluator_id='ref-nb10', evaluator_digest=ed,
                reference_domain='REF', auditor_domain='AUD', rng_domain='RNG',
                commitment_domain='CMT', manifest_domain='MAN',
                generation=0, expires_at=9999999999, trust_mode='authenticated',
            )
            ch = generate_challenge(spec, ledger, rng_source='os_urandom', now=100)
            obs = [(i, bits[i], bits[i]) for i in ch.indices]
            out = evaluate_audit_outcome(len(bits), sum(bits), obs, Fraction(1, 40))
    print(f'LIVE_SYNTHETIC_GRPC_SMOKE: elapsed_s={time.perf_counter()-t0:.2f}, N={len(bits)}, R={sum(bits)}, m=20, interval=[{out.interval.lo}, {out.interval.hi}]')
else:
    print('SKIPPED live Flower loopback (flwr/torch not installed)')
"""

N10_ARCHIVE_CODE = """\
import hashlib, json, pathlib

print('=== ARCHIVED_FULL_RUN_REFERENCE (3 real datasets; full CPU runs ~15 min) ===')
for rel in (
    'evidence/aegis-trl4/flower_trl4_results.json',
    'evidence/aegis-trl4-trained/flower_trl4_results.json',
    'evidence/aegis-phase08/fl_improved_and_paired.json',
):
    p = pathlib.Path(rel)
    if p.exists():
        h = hashlib.sha256(p.read_bytes()).hexdigest()[:12]
        print(f'--- {rel} (sha256:{h}...) ---')
        d = json.loads(p.read_text(encoding='utf-8'))
        if 'workloads' in d:
            for k, v in d['workloads'].items():
                print(f"  {k}: clients={v['n_clients_connected']}, acc={v['global_accuracy']}, k1={v['decision_k1']}, audit_ms={v['audit_ref_eval_ms']}, full_ms={v['full_ref_eval_ms']}")
        else:
            for k in ('femnist_fedavg', 'femnist_fedprox', 'cifar10_gn_cnn', 'shakespeare_gru64'):
                if k in d:
                    print(f"  {k}: final_acc={d[k]['final_accuracy']}, wall_s={d[k]['flwr_wall_s']}")
print('STATUS: Physical multi-host cluster (C94/C134/C148) & TEE hardware (C123/C151) remain PARTIAL.')
"""

N11_CODE = """\
import json, pathlib, tempfile
from experiments.aegis_phase06_study import exp05_adaptive_selection_bias, exp06_risk_budget_exhaustion

cfg = json.loads(pathlib.Path('configs/aegis_phase06.json').read_text(encoding='utf-8'))
with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    print('LIVE exp05_adaptive_selection_bias:', json.dumps(exp05_adaptive_selection_bias(cfg, work), indent=2))
    print('LIVE exp06_risk_budget_exhaustion:', json.dumps(exp06_risk_budget_exhaustion(cfg, work), indent=2))
"""

N13_CODE = """\
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from experiments.aegis_phase08_comm import _bench_scale

scales = [_bench_scale(n, records_per_client=100) for n in (10, 100, 500, 1000)]
ns = [s['n_clients'] for s in scales]
j = [s['protocols_bytes']['6_aegis_json_signed'] for s in scales]
b = [s['protocols_bytes']['7b_aegis_aeg2_batched_shared_ctx'] for s in scales]
dl = [s['protocols_bytes']['7c_aegis_delta_repair_2pct'] for s in scales]
fig, ax = plt.subplots(figsize=(6, 3))
ax.plot(ns, j, 'o-', label='Aegis JSON signed')
ax.plot(ns, b, 's-', label='AGB2 batched shared ctx')
ax.plot(ns, dl, '^-', label='2% delta repair')
ax.set_xlabel('Clients')
ax.set_ylabel('Bytes')
ax.legend()
ax.set_title('Wire Bytes vs Clients (Live Encoded)')
fig.tight_layout()
import io
from IPython.display import Image, display
_buf = io.BytesIO()
fig.savefig(_buf, format='png', dpi=120)
plt.close(fig)
display(Image(data=_buf.getvalue()))
for n, jv, bv, dv in zip(ns, j, b, dl):
    print(f'LIVE N={n}: JSON={jv} B, AGB2_batched={bv} B (save={100*(1-bv/jv):.2f}%), delta2pct={dv} B')
"""

N14_CODE = """\
import json, pathlib
from experiments.aegis_phase07_study import _latency_and_rss, _pareto_and_repair, _sampling_calibration

cfg = json.loads(pathlib.Path('configs/aegis_phase07.json').read_text(encoding='utf-8'))
cal = _sampling_calibration(cfg)
lat = _latency_and_rss(cfg)
par = _pareto_and_repair(cfg)
print('LIVE calibration:', json.dumps(cal['rows'], indent=2))
print('LIVE latency:', json.dumps(lat, indent=2))
print('LIVE pareto_m25_negative:', par[0])
print('LIVE pareto_m100:', par[2])
"""

SPECS = [
    ('N01_baseline_reproduction.ipynb', 'N01 — Baseline Reproduction',
     ["import json\nfrom eqee.aegis_cli import run_demo\nprint(json.dumps(run_demo('base'), indent=2))"]),
    ('N02_exact_arithmetic.ipynb', 'N02 — Exact Arithmetic & Interval Verification',
     ["from fractions import Fraction\nfrom eqee.aegis_audit import upper_disagreements, audit_interval\nfrom eqee.aegis_types import Interval, intersect, scale_interval\nprint('intersect:', intersect(Interval(2,5), Interval(4,7)))\nprint('scale:', scale_interval(-2, Interval(-2,3)))\nprint('U(1000,100,0,1/40)=', upper_disagreements(1000,100,0,Fraction(1,40)))\nprint('audit_interval R=920:', audit_interval(1000,920,[(i,1,1) for i in range(100)],Fraction(1,40)))"]),
    ('N03_compression_comparison.ipynb', 'N03 — Seven-Protocol Compression & Wire Comparison (Live)',
     [N03_CODE]),
    ('N04_progressive_evidence.ipynb', 'N04 — Progressive Bit-Plane Evidence Acquisition',
     ["import json\nfrom eqee.aegis_cli import run_cert_demo\nprint(json.dumps(run_cert_demo(), indent=2))"]),
    ('N05_certificate_repair.ipynb', 'N05 — Incremental Certificate Repair & Delta Protocol',
     ["from eqee.aegis_canonical import digest\nfrom eqee.aegis_delta import ShardEntry, EvidenceSnapshot, compute_delta, apply_delta\ncid = digest('nb5', b'1')\nbase = EvidenceSnapshot(cid, 0, {f'S{i:02d}': ShardEntry(f'S{i:02d}', digest('b', str(i).encode()), 100, 90) for i in range(50)})\nnew_e = dict(base.entries); new_e['S03'] = ShardEntry('S03', digest('n', b'3'), 100, 75)\ntgt = EvidenceSnapshot(cid, 1, new_e)\nd = compute_delta(base, tgt)\nreb, st = apply_delta(base, d)\nprint('base_bytes:', base.full_wire_bytes(), 'delta_bytes:', d.wire_bytes(), 'status:', st, 'hash_ok:', reb.state_hash==tgt.state_hash)"]),
    ('N06_crash_recovery.ipynb', 'N06 — Crash Recovery & Concurrency Evidence (Live Subprocess)',
     [N06_CODE]),
    ('N07_correlated_failures.ipynb', 'N07 — Correlated Failure Domains (EQEE-X)',
     ["import json\nfrom eqee.aegis_cli import run_x_demo\nprint(json.dumps(run_x_demo(), indent=2))"]),
    ('N08_adversarial_testing.ipynb', 'N08 — Adversarial & ZK Binding Security Verification (Live)',
     [N08_CODE]),
    ('N09_adaptive_planning.ipynb', 'N09 — Adaptive Evidence Planning & Exact Fallback',
     ["from fractions import Fraction\nfrom eqee.aegis_promotion import PlannerAction, unified_plan_action\nfrom eqee.aegis_types import DecisionStatus\nprint(unified_plan_action(DecisionStatus.ABSTAIN, critical_scenarios=(('R',),), candidates=(PlannerAction('a1','AUDIT_SAMPLE',200,Fraction(1,40),frozenset({('R',)}),frozenset({'AUD'})),), remaining_alpha=Fraction(0), remaining_bytes=1000))"]),
    ('N10_real_federated_learning.ipynb', 'N10 — Real Flower Loopback FL (Live Smoke + Archived 3-Dataset Reference)',
     [N10_LIVE_CODE, N10_ARCHIVE_CODE]),
    ('N11_statistical_risk_accounting.ipynb', 'N11 — Statistical Risk Accounting & Adaptive Bias (Live)',
     [N11_CODE]),
    ('N12_deployment_authorization.ipynb', 'N12 — Scoped Deployment Authorization & RBAC Control Plane',
     ["import json\nfrom eqee.aegis_cli import run_aegis_demo\nprint(json.dumps(run_aegis_demo(), indent=2))"]),
    ('N13_scalability_and_comm.ipynb', 'N13 — Scalability (10/100/500/1000) & Pareto Plot (Live Encoded)',
     [N13_CODE]),
    ('N14_reproducibility_and_ablations.ipynb', 'N14 — Reproducibility, Calibration & Negative Findings (Live)',
     [N14_CODE]),
]


def main() -> int:
    NB_DIR.mkdir(parents=True, exist_ok=True)
    executed = 0
    for fname, title, code_cells in SPECS:
        nb = nbformat.v4.new_notebook()
        nb.cells = [
            nbformat.v4.new_markdown_cell(
                f'# {title}\n\nGenerated and executed live by `scripts/build_notebooks.py` '
                '(EQEE-X Aegis, C159). Local research outputs only — no deployment authorization claim.'
            ),
            *[nbformat.v4.new_code_cell(code) for code in code_cells],
        ]
        nb.metadata['kernelspec'] = {'name': 'python3', 'display_name': 'Python 3', 'language': 'python'}
        client = NotebookClient(nb, timeout=120, kernel_name='python3', resources={'metadata': {'path': str(ROOT)}})
        client.execute()
        out_p = NB_DIR / fname
        nbformat.write(nb, out_p)
        executed += 1
        print(f'EXECUTED {fname}', flush=True)
    print(f'TOTAL_EXECUTED={executed}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
