"""Phase VIII C146, C147, C149: Improved real Flower models + real paired checkpoint certification.

Fixes FEMNIST polarity inversion (flwrlabs/femnist stores white=1.0, black=0.0
with mean=0.976!), compares FedAvg vs FedProx(mu=0.01) on a compact CNN, runs
stronger GroupNorm CIFAR-10 CNN and deeper Shakespeare GRU with per-round
learning curves, and performs genuine paired certification (C149 / C98) on
successive real Flower global checkpoints evaluated on identical held-out sets.
"""
import argparse
import collections
from fractions import Fraction
import hashlib
import io
import json
import logging
from pathlib import Path
import random
import re
import socket
import sys
import tempfile
import threading
import time
import warnings

warnings.filterwarnings('ignore', category=DeprecationWarning)
logging.getLogger('flwr').setLevel(logging.ERROR)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from flwr.client import NumPyClient, start_client
from flwr.common import ndarrays_to_parameters, parameters_to_ndarrays
from flwr.server import ServerConfig, start_server
from flwr.server.strategy import FedAvg
import numpy as np
from PIL import Image
import pyarrow.parquet as pq
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from eqee.aegis_audit import evaluate_audit_outcome
from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_paired import PairedCounts, evaluate_paired_release_gate, joint_paired_delta_bounds
from eqee.aegis_risk import RiskLedger
from eqee.aegis_types import DecisionStatus, Interval


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def _get_params(m: nn.Module) -> list[np.ndarray]:
    return [v.detach().cpu().numpy().copy() for v in m.state_dict().values()]


def _set_params(m: nn.Module, p: list[np.ndarray]) -> None:
    m.load_state_dict({k: torch.tensor(v) for k, v in zip(m.state_dict().keys(), p)}, strict=True)


def _model_bytes(m: nn.Module) -> int:
    return sum(v.numel() * v.element_size() for v in m.state_dict().values())


class FEMNISTCNN(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Conv2d(1, 16, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(16, 32, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Flatten(),
            nn.Linear(32 * 7 * 7, 128), nn.ReLU(),
            nn.Linear(128, 62),
        )

    def forward(self, x):
        return self.net(x)


class CIFARGNNet(nn.Module):
    """GroupNorm CNN avoiding BatchNorm non-IID FedAvg running-stat drift."""

    def __init__(self) -> None:
        super().__init__()
        self.conv = nn.Sequential(
            nn.Conv2d(3, 24, 3, padding=1), nn.GroupNorm(4, 24), nn.ReLU(),
            nn.MaxPool2d(2),
            nn.Conv2d(24, 48, 3, padding=1), nn.GroupNorm(8, 48), nn.ReLU(),
            nn.MaxPool2d(2),
        )
        self.fc = nn.Sequential(nn.Flatten(), nn.Linear(48 * 8 * 8, 96), nn.ReLU(), nn.Linear(96, 10))

    def forward(self, x):
        return self.fc(self.conv(x))


class ShakespeareGRU2(nn.Module):
    def __init__(self, vocab_size: int) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, 32)
        self.gru = nn.GRU(32, 64, batch_first=True)
        self.fc = nn.Linear(64, vocab_size)

    def forward(self, x):
        out, _ = self.gru(self.emb(x))
        return self.fc(out[:, -1, :])


def load_femnist_inverted(n_clients: int = 100, seed: int = 20261220) -> tuple[list[dict], dict]:
    pq_path = ROOT / 'runs' / 'datasets' / 'femnist' / 'train-00000-of-00001.parquet'
    wc = collections.Counter(pq.read_table(pq_path, columns=['writer_id'])['writer_id'].to_pylist())
    eligible = sorted(w for w, cnt in wc.items() if cnt >= 120)
    rng = random.Random(seed)
    chosen = sorted(rng.sample(eligible, n_clients))
    chosen_set = set(chosen)
    by_x: dict[str, list[np.ndarray]] = collections.defaultdict(list)
    by_y: dict[str, list[int]] = collections.defaultdict(list)
    pf = pq.ParquetFile(pq_path)
    for rg in range(pf.num_row_groups):
        tbl = pf.read_row_group(rg, columns=['image', 'writer_id', 'character'])
        for w, y, d in zip(tbl['writer_id'].to_pylist(), tbl['character'].to_pylist(), tbl['image'].to_pylist()):
            if w in chosen_set:
                arr = np.asarray(Image.open(io.BytesIO(d['bytes'])).convert('L'), dtype=np.float32) / 255.0
                # Critical fix: flwrlabs/femnist stores white background=1.0, black stroke=0.0!
                inv = (1.0 - arr).reshape(1, 28, 28)
                by_x[w].append(inv)
                by_y[w].append(int(y))
    # Compute global TRAIN-only mean/std (zero eval leakage!).
    tr_means = []
    clients = []
    class_counts = collections.Counter()
    for w in chosen:
        xs = np.stack(by_x[w], axis=0)
        ys = np.asarray(by_y[w], dtype=np.int64)
        order = list(range(len(ys)))
        rng.shuffle(order)
        sp = int(0.7 * len(order))
        tr_i, ev_i = order[:sp], order[sp:]
        tr_means.append(xs[tr_i])
        for lbl in ys[tr_i].tolist():
            class_counts[lbl] += 1
        clients.append({
            'cid': f'w_{w}',
            'x_tr': xs[tr_i], 'y_tr': torch.from_numpy(ys[tr_i]),
            'x_ev': xs[ev_i], 'y_ev': torch.from_numpy(ys[ev_i]),
        })
    cat_tr = np.concatenate(tr_means, axis=0)
    mu = float(cat_tr.mean())
    sigma = float(cat_tr.std()) + 1e-6
    for c in clients:
        c['x_train'] = torch.from_numpy((c.pop('x_tr') - mu) / sigma)
        c['x_eval'] = torch.from_numpy((c.pop('x_ev') - mu) / sigma)
        c['y_train'] = c.pop('y_tr')
        c['y_eval'] = c.pop('y_ev')
    meta = {
        'preprocessing': 'invert_1_minus_x_train_standardized',
        'train_mean_after_invert': round(mu, 5),
        'train_std_after_invert': round(sigma, 5),
        'n_clients': n_clients,
        'total_train': int(sum(len(c['y_train']) for c in clients)),
        'total_eval': int(sum(len(c['y_eval']) for c in clients)),
        'distinct_train_classes': len(class_counts),
        'max_min_class_ratio': round(max(class_counts.values()) / max(1, min(class_counts.values())), 2),
    }
    return clients, meta


def load_cifar10_norm(n_clients: int = 20, seed: int = 20261220, max_train: int = 16000) -> tuple[list[dict], dict]:
    tr_p = ROOT / 'runs' / 'datasets' / 'cifar10' / 'train-00000-of-00001.parquet'
    ev_p = ROOT / 'runs' / 'datasets' / 'cifar10' / 'test-00000-of-00001.parquet'
    def dec(tbl):
        imgs = [np.asarray(Image.open(io.BytesIO(d['bytes'])).convert('RGB'), dtype=np.float32).transpose(2, 0, 1) / 255.0 for d in tbl['img'].to_pylist()]
        return np.stack(imgs, axis=0), np.asarray(tbl['label'].to_pylist(), dtype=np.int64)
    x_tr, y_tr = dec(pq.read_table(tr_p, columns=['img', 'label']))
    x_ev, y_ev = dec(pq.read_table(ev_p, columns=['img', 'label']))
    mean = x_tr.mean(axis=(0, 2, 3), keepdims=True)
    std = x_tr.std(axis=(0, 2, 3), keepdims=True) + 1e-6
    x_tr = (x_tr - mean) / std
    x_ev = (x_ev - mean) / std
    rng_np = np.random.default_rng(seed)
    pool = rng_np.choice(len(y_tr), size=max_train, replace=False)
    buckets = [[] for _ in range(n_clients)]
    for cls in range(10):
        ci = pool[y_tr[pool] == cls]
        props = rng_np.dirichlet(np.full(n_clients, 0.5))
        cuts = (np.cumsum(props) * len(ci)).astype(int)[:-1]
        for idx, ch in enumerate(np.split(ci, cuts)):
            buckets[idx].extend(ch.tolist())
    ev_chunks = np.array_split(rng_np.permutation(len(y_ev)), n_clients)
    clients = [
        {
            'cid': f'c10_{i:02d}',
            'x_train': torch.from_numpy(x_tr[np.asarray(buckets[i], dtype=np.int64)]),
            'y_train': torch.from_numpy(y_tr[np.asarray(buckets[i], dtype=np.int64)]),
            'x_eval': torch.from_numpy(x_ev[ev_chunks[i]]),
            'y_eval': torch.from_numpy(y_ev[ev_chunks[i]]),
        }
        for i in range(n_clients)
    ]
    return clients, {'n_clients': n_clients, 'total_train': max_train, 'total_eval': len(y_ev), 'norm': 'train_per_channel'}


def load_shakespeare_v2(n_clients: int = 20, seq_len: int = 30, max_seqs: int = 500) -> tuple[list[dict], int, dict]:
    text = (ROOT / 'runs' / 'datasets' / 'shakespeare' / 'pg100.txt').read_text(encoding='utf-8', errors='replace')
    s = text.find('THE SONNETS')
    e = text.rfind('*** END OF THE PROJECT GUTENBERG')
    body = text[s:e] if s != -1 and e != -1 else text
    pat = re.compile(r'^([A-Z][A-Z \'\-]{2,20})\.\s*(.*)$')
    skip = {'SCENE', 'ACT', 'PROLOGUE', 'EPILOGUE', 'CHORUS', 'ENTER', 'EXIT', 'EXEUNT', 'THE END', 'DRAMATIS PERSONAE'}
    roles: dict[str, list[str]] = collections.defaultdict(list)
    cur = None
    for line in body.splitlines():
        m = pat.match(line)
        if m and m.group(1) not in skip:
            cur = m.group(1).strip()
            if m.group(2):
                roles[cur].append(m.group(2))
        elif cur and line.strip():
            roles[cur].append(line.strip())
        elif not line.strip():
            cur = None
    top = [k for _, k in sorted(((len(' '.join(v)), k) for k, v in roles.items()), reverse=True)[:n_clients]]
    vocab = sorted(set('\n'.join(' '.join(roles[k]) for k in top)))
    c2i = {c: i for i, c in enumerate(vocab)}
    clients = []
    for k in top:
        st = ' '.join(roles[k])
        step = max(1, (len(st) - seq_len - 1) // max_seqs)
        xs, ys = [], []
        for pos in range(0, len(st) - seq_len - 1, step):
            xs.append([c2i[c] for c in st[pos:pos + seq_len]])
            ys.append(c2i[st[pos + seq_len]])
            if len(ys) >= max_seqs:
                break
        xa = np.asarray(xs, dtype=np.int64); ya = np.asarray(ys, dtype=np.int64)
        sp = int(0.7 * len(ya))
        clients.append({
            'cid': f'sh_{k.replace(" ", "_")}',
            'x_train': torch.from_numpy(xa[:sp]), 'y_train': torch.from_numpy(ya[:sp]),
            'x_eval': torch.from_numpy(xa[sp:]), 'y_eval': torch.from_numpy(ya[sp:]),
        })
    return clients, len(vocab), {'n_clients': n_clients, 'vocab_size': len(vocab), 'seq_len': seq_len,
                                 'total_train': int(sum(len(c['y_train']) for c in clients)),
                                 'total_eval': int(sum(len(c['y_eval']) for c in clients))}


def run_fl_curve(
    name: str, model_fn, clients: list[dict], *, num_rounds: int, fit_fraction: float, min_fit: int,
    local_epochs: int, lr: float, fedprox_mu: float = 0.0, capture_rounds: tuple[int, ...] = (), seed: int = 20261220,
) -> dict:
    torch.manual_seed(seed); np.random.seed(seed); random.seed(seed)
    torch.set_num_threads(1)
    n_clients = len(clients)
    init_m = model_fn()
    m_bytes = _model_bytes(init_m)
    init_p = _get_params(init_m)
    eval_x = torch.cat([c['x_eval'] for c in clients], dim=0)
    eval_y = torch.cat([c['y_eval'] for c in clients], dim=0)
    curve = []
    snaps: dict[int, list[np.ndarray]] = {}

    class CurveStrategy(FedAvg):
        def aggregate_fit(self, server_round, results, failures):
            agg, met = super().aggregate_fit(server_round, results, failures)
            if agg is not None:
                ps = parameters_to_ndarrays(agg)
                rm = model_fn(); _set_params(rm, ps); rm.eval()
                t0 = time.perf_counter_ns()
                with torch.no_grad():
                    preds = rm(eval_x).argmax(dim=1)
                    acc = float((preds == eval_y).float().mean().item())
                ev_ms = (time.perf_counter_ns() - t0) / 1e6
                curve.append({'round': server_round, 'heldout_accuracy': round(acc, 4), 'ref_eval_ms': round(ev_ms, 2)})
                if server_round in capture_rounds:
                    snaps[server_round] = [a.copy() for a in ps]
            return agg, met

    class Client(NumPyClient):
        def __init__(self, c):
            self.c = c
            self.m = model_fn()

        def get_parameters(self, cfg):
            return _get_params(self.m)

        def fit(self, params, cfg):
            _set_params(self.m, params)
            ref_tensors = [t.detach().clone() for t in self.m.parameters()] if fedprox_mu > 0 else None
            self.m.train()
            opt = torch.optim.Adam(self.m.parameters(), lr=lr)
            lf = nn.CrossEntropyLoss()
            dl = DataLoader(TensorDataset(self.c['x_train'], self.c['y_train']), batch_size=32, shuffle=True)
            for _ in range(local_epochs):
                for xb, yb in dl:
                    opt.zero_grad()
                    loss = lf(self.m(xb), yb)
                    if ref_tensors is not None:
                        prox = sum(((p - r) ** 2).sum() for p, r in zip(self.m.parameters(), ref_tensors))
                        loss = loss + 0.5 * fedprox_mu * prox
                    loss.backward()
                    opt.step()
            return _get_params(self.m), len(self.c['y_train']), {}

        def evaluate(self, params, cfg):
            return 0.0, len(self.c['y_eval']), {}

    port = _free_port(); addr = f'127.0.0.1:{port}'
    strat = CurveStrategy(
        fraction_fit=fit_fraction, min_fit_clients=min_fit,
        fraction_evaluate=0.0, min_evaluate_clients=0, min_available_clients=n_clients,
        initial_parameters=ndarrays_to_parameters(init_p),
    )
    t0 = time.perf_counter()
    cli_ts = []
    def launch():
        time.sleep(0.7)
        for c in clients:
            t = threading.Thread(target=lambda cc=c: start_client(server_address=addr, client=Client(cc).to_client()), daemon=True)
            t.start(); cli_ts.append(t)
            if n_clients >= 50:
                time.sleep(0.015)
    lt = threading.Thread(target=launch, daemon=True); lt.start()
    start_server(server_address=addr, config=ServerConfig(num_rounds=num_rounds), strategy=strat)
    lt.join(timeout=30)
    for t in cli_ts:
        t.join(timeout=180)
    wall = time.perf_counter() - t0
    return {
        'name': name, 'fedprox_mu': fedprox_mu, 'model_bytes': m_bytes,
        'flwr_wall_s': round(wall, 2), 'curve': curve,
        'final_accuracy': curve[-1]['heldout_accuracy'] if curve else 0.0,
        'snapshots': snaps,
    }


def paired_certify(name: str, model_fn, clients: list[dict], old_p, new_p, *, old_round: int, new_round: int, abs_thr: Fraction) -> dict:
    """C149 / C98: Real paired checkpoint certification on identical held-out records."""
    eval_x = torch.cat([c['x_eval'] for c in clients], dim=0)
    eval_y = torch.cat([c['y_eval'] for c in clients], dim=0)
    m_old = model_fn(); _set_params(m_old, old_p); m_old.eval()
    m_new = model_fn(); _set_params(m_new, new_p); m_new.eval()
    with torch.no_grad():
        b_old = (m_old(eval_x).argmax(dim=1) == eval_y).int().tolist()
        b_new = (m_new(eval_x).argmax(dim=1) == eval_y).int().tolist()
    n = len(eval_y)
    n00 = sum(1 for o, nw in zip(b_old, b_new) if o == 0 and nw == 0)
    n01 = sum(1 for o, nw in zip(b_old, b_new) if o == 0 and nw == 1)
    n10 = sum(1 for o, nw in zip(b_old, b_new) if o == 1 and nw == 0)
    n11 = sum(1 for o, nw in zip(b_old, b_new) if o == 1 and nw == 1)
    pc = PairedCounts(n00, n01, n10, n11)
    exact_delta = n01 - n10

    # True statistical paired audit (alpha_total=1/20 split 1/80 each across 4 audited streams via RiskLedger?
    # Better: use exact hypergeometric upper disagreement bound U on d_i = (b_new - b_old) indicators:
    # 1) marginal old (alpha=1/80), 2) marginal new (alpha=1/80), 3) n01 (alpha=1/80), 4) n10 (alpha=1/80) => total <= 1/20!
    m = min(n, max(100, n // 10))
    import secrets
    idxs = secrets.SystemRandom().sample(range(n), m)
    iv_old = evaluate_audit_outcome(n, sum(b_old), [(i, b_old[i], b_old[i]) for i in idxs], Fraction(1, 80)).interval
    iv_new = evaluate_audit_outcome(n, sum(b_new), [(i, b_new[i], b_new[i]) for i in idxs], Fraction(1, 80)).interval
    marginal_delta = [iv_new.lo - iv_old.hi, iv_new.hi - iv_old.lo]

    b_imp = [1 if (o == 0 and nw == 1) else 0 for o, nw in zip(b_old, b_new)]
    b_reg = [1 if (o == 1 and nw == 0) else 0 for o, nw in zip(b_old, b_new)]
    iv_imp = evaluate_audit_outcome(n, n01, [(i, b_imp[i], b_imp[i]) for i in idxs], Fraction(1, 80)).interval
    iv_reg = evaluate_audit_outcome(n, n10, [(i, b_reg[i], b_reg[i]) for i in idxs], Fraction(1, 80)).interval
    iv_joint = joint_paired_delta_bounds(n, iv_old, iv_new, iv_imp, iv_reg)
    iv_exact_joint = joint_paired_delta_bounds(
        n, Interval(sum(b_old), sum(b_old)), Interval(sum(b_new), sum(b_new)),
        Interval(n01, n01), Interval(n10, n10),
    )
    thr_cnt = int((abs_thr * n).__ceil__())
    abs_st = DecisionStatus.PASS if iv_new.lo >= thr_cnt else (DecisionStatus.FAIL if iv_new.hi < thr_cnt else DecisionStatus.ABSTAIN)
    d_st = DecisionStatus.ABSTAIN if iv_joint is None else (
        DecisionStatus.PASS if iv_joint.lo >= 0 else (DecisionStatus.FAIL if iv_joint.hi < 0 else DecisionStatus.ABSTAIN)
    )
    gate_st = evaluate_paired_release_gate(absolute_status=abs_st, delta_status=d_st, group_status=abs_st)
    return {
        'workload': name, 'old_round': old_round, 'new_round': new_round, 'N': n,
        'paired_counts': {'n00': n00, 'n01_improved': n01, 'n10_regressed': n10, 'n11': n11},
        'exact_delta_count': exact_delta,
        'exact_delta_pct': round(100.0 * exact_delta / n, 3),
        'marginal_old_interval': iv_old.to_list(),
        'marginal_new_interval': iv_new.to_list(),
        'marginal_naive_delta_interval': marginal_delta,
        'marginal_naive_delta_width': marginal_delta[1] - marginal_delta[0],
        'audited_n01_interval': iv_imp.to_list(),
        'audited_n10_interval': iv_reg.to_list(),
        'joint_paired_delta_interval': iv_joint.to_list() if iv_joint is not None else None,
        'joint_paired_delta_width': (iv_joint.hi - iv_joint.lo) if iv_joint is not None else None,
        'exact_paired_delta_interval': iv_exact_joint.to_list(),
        'absolute_status': abs_st.value,
        'delta_status': d_st.value,
        'combined_release_gate': gate_st.value,
        'alpha_total': '1/20',
        'threshold_count': thr_cnt,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=ROOT / 'runs' / 'aegis-phase08')
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    out: dict = {'schema': 'eqee-aegis-phase08-fl/1'}

    print('[1/4] FEMNIST (100 real writers, inverted+norm, CNN) FedAvg vs FedProx...', flush=True)
    fem_c, fem_meta = load_femnist_inverted(n_clients=100)
    r_avg = run_fl_curve('femnist_cnn_fedavg', FEMNISTCNN, fem_c, num_rounds=8, fit_fraction=0.3, min_fit=30, local_epochs=2, lr=0.002, fedprox_mu=0.0, capture_rounds=(4, 8))
    r_prox = run_fl_curve('femnist_cnn_fedprox', FEMNISTCNN, fem_c, num_rounds=8, fit_fraction=0.3, min_fit=30, local_epochs=2, lr=0.002, fedprox_mu=0.01)
    print(f"  -> FEMNIST FedAvg={r_avg['final_accuracy']} ({r_avg['flwr_wall_s']}s), FedProx={r_prox['final_accuracy']} ({r_prox['flwr_wall_s']}s)", flush=True)
    out['femnist_meta'] = fem_meta
    out['femnist_fedavg'] = {k: v for k, v in r_avg.items() if k != 'snapshots'}
    out['femnist_fedprox'] = {k: v for k, v in r_prox.items() if k != 'snapshots'}

    print('[2/4] CIFAR-10 (20 Dirichlet non-IID, GroupNorm CNN, 16k train / 10k test)...', flush=True)
    c10_c, c10_meta = load_cifar10_norm(n_clients=20, max_train=16000)
    r_c10 = run_fl_curve('cifar10_gn_cnn', CIFARGNNet, c10_c, num_rounds=8, fit_fraction=0.5, min_fit=10, local_epochs=2, lr=0.002, capture_rounds=(4, 8))
    print(f"  -> CIFAR-10 GN-CNN={r_c10['final_accuracy']} ({r_c10['flwr_wall_s']}s)", flush=True)
    out['cifar10_meta'] = c10_meta
    out['cifar10_gn_cnn'] = {k: v for k, v in r_c10.items() if k != 'snapshots'}

    print('[3/4] Shakespeare (20 speaker roles, GRU-64, seq_len=30)...', flush=True)
    sh_c, vocab, sh_meta = load_shakespeare_v2(n_clients=20, seq_len=30, max_seqs=500)
    r_sh = run_fl_curve('shakespeare_gru64', lambda: ShakespeareGRU2(vocab), sh_c, num_rounds=8, fit_fraction=0.5, min_fit=10, local_epochs=2, lr=0.005, capture_rounds=(4, 8))
    print(f"  -> Shakespeare GRU-64={r_sh['final_accuracy']} ({r_sh['flwr_wall_s']}s)", flush=True)
    out['shakespeare_meta'] = sh_meta
    out['shakespeare_gru64'] = {k: v for k, v in r_sh.items() if k != 'snapshots'}

    print('[4/4] C149 Real paired checkpoint certification (round 4 vs round 8)...', flush=True)
    out['paired_certification'] = [
        paired_certify('femnist_100', FEMNISTCNN, fem_c, r_avg['snapshots'][4], r_avg['snapshots'][8], old_round=4, new_round=8, abs_thr=Fraction(1, 2)),
        paired_certify('cifar10_20', CIFARGNNet, c10_c, r_c10['snapshots'][4], r_c10['snapshots'][8], old_round=4, new_round=8, abs_thr=Fraction(2, 5)),
        paired_certify('shakespeare_20', lambda: ShakespeareGRU2(vocab), sh_c, r_sh['snapshots'][4], r_sh['snapshots'][8], old_round=4, new_round=8, abs_thr=Fraction(3, 10)),
    ]
    res_p = args.out / 'fl_improved_and_paired.json'
    res_p.write_text(json.dumps(out, indent=2, sort_keys=True), encoding='utf-8')
    print('DONE:', res_p, 'sha256:', hashlib.sha256(res_p.read_bytes()).hexdigest(), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
