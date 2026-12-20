"""Real Flower (gRPC) + PyTorch + EQEE-X Aegis federated evaluation harness (C91-C99, C131, C134).

Runs actual loopback Flower gRPC server and NumPyClient instances (single-host
lab — explicitly NOT a multi-host WAN cluster) on three real downloaded
datasets stored under gitignored runs/datasets/:
  - FEMNIST (flwrlabs/femnist, NIST SD19 real writer_id partitions, 100 clients)
  - CIFAR-10 (uoft-cs/cifar10, Dirichlet non-IID alpha=0.5, 20 clients)
  - Shakespeare (Project Gutenberg pg100.txt, real speaker roles, 20 clients)

Applies real Ed25519-signed BinaryScoreReports, SQLite WAL RiskLedger
(reserve-before-draw OS CSPRNG), real PyTorch reference re-evaluation on
challenged records only, correlated-failure scenario checks, negative
small-margin/shared-R/k=2 regimes, and standalone receipt verification.
"""
import argparse
import collections
from fractions import Fraction
import hashlib
import io
import json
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

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import flwr as fl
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
from eqee.aegis_canonical import canonical_bytes, digest, fraction_pair
from eqee.aegis_challenge import ChallengeResponse, generate_challenge, verify_challenge_responses
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_domains import DomainRegistry, DomainSpec
from eqee.aegis_paths import EvidencePath
from eqee.aegis_promotion import (
    AuditReceipt,
    evaluate_joint_risk_scenarios,
    promote_audit_to_path,
    sign_audit_receipt,
    verify_audit_receipt,
)
from eqee.aegis_report import (
    AuditSpec,
    BinaryScoreReport,
    build_binary_score_report,
    sign_report,
    verify_report_consistency,
    verify_report_signature,
)
from eqee.aegis_risk import RiskLedger
from eqee.aegis_scenarios import ScenarioFamily
from eqee.aegis_types import Interval
from eqee.aegis_verifier import verify_receipt_document
from eqee.signing import Ed25519PrivateKey, KeyRegistry


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def _get_params(model: nn.Module) -> list[np.ndarray]:
    return [v.detach().cpu().numpy().copy() for v in model.state_dict().values()]


def _set_params(model: nn.Module, params: list[np.ndarray]) -> None:
    keys = list(model.state_dict().keys())
    state = {k: torch.tensor(v) for k, v in zip(keys, params)}
    model.load_state_dict(state, strict=True)


def _model_digest(model: nn.Module) -> str:
    h = hashlib.sha256(b'eqee-aegis/1:model-weights\x00')
    for v in model.state_dict().values():
        h.update(v.detach().cpu().numpy().tobytes())
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Models (lightweight CPU PyTorch)
# ---------------------------------------------------------------------------
class FEMNISTMLP(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.net = nn.Sequential(nn.Flatten(), nn.Linear(784, 128), nn.ReLU(), nn.Linear(128, 62))

    def forward(self, x):
        return self.net(x)


class CIFARCNN(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.conv = nn.Sequential(
            nn.Conv2d(3, 16, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
            nn.Conv2d(16, 32, 3, padding=1), nn.ReLU(), nn.MaxPool2d(2),
        )
        self.fc = nn.Sequential(nn.Flatten(), nn.Linear(32 * 8 * 8, 64), nn.ReLU(), nn.Linear(64, 10))

    def forward(self, x):
        return self.fc(self.conv(x))


class ShakespeareGRU(nn.Module):
    def __init__(self, vocab_size: int) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, 24)
        self.gru = nn.GRU(24, 48, batch_first=True)
        self.fc = nn.Linear(48, vocab_size)

    def forward(self, x):
        out, _ = self.gru(self.emb(x))
        return self.fc(out[:, -1, :])


# ---------------------------------------------------------------------------
# Real dataset loaders (strictly disjoint train / held-out eval partitions)
# ---------------------------------------------------------------------------
def load_femnist(n_clients: int = 100, seed: int = 20261220) -> tuple[list[dict], dict]:
    pq_path = ROOT / 'runs' / 'datasets' / 'femnist' / 'train-00000-of-00001.parquet'
    tbl_meta = pq.read_table(pq_path, columns=['writer_id'])
    wc = collections.Counter(tbl_meta['writer_id'].to_pylist())
    eligible = sorted(w for w, cnt in wc.items() if cnt >= 120)
    rng = random.Random(seed)
    chosen = sorted(rng.sample(eligible, n_clients))
    chosen_set = set(chosen)

    # Read only rows belonging to chosen writers.
    by_writer_x: dict[str, list[np.ndarray]] = collections.defaultdict(list)
    by_writer_y: dict[str, list[int]] = collections.defaultdict(list)
    pf = pq.ParquetFile(pq_path)
    for rg in range(pf.num_row_groups):
        tbl = pf.read_row_group(rg, columns=['image', 'writer_id', 'character'])
        wids = tbl['writer_id'].to_pylist()
        chars = tbl['character'].to_pylist()
        imgs = tbl['image'].to_pylist()
        for w, y, img_d in zip(wids, chars, imgs):
            if w in chosen_set:
                im = Image.open(io.BytesIO(img_d['bytes'])).convert('L')
                arr = np.asarray(im, dtype=np.float32).reshape(1, 28, 28) / 255.0
                by_writer_x[w].append(arr)
                by_writer_y[w].append(int(y))

    clients = []
    total_eval = 0
    total_train = 0
    for idx, w in enumerate(chosen):
        xs = np.stack(by_writer_x[w], axis=0)
        ys = np.asarray(by_writer_y[w], dtype=np.int64)
        order = list(range(len(ys)))
        rng.shuffle(order)
        split = int(0.7 * len(order))
        tr_idx, ev_idx = order[:split], order[split:]
        total_train += len(tr_idx)
        total_eval += len(ev_idx)
        clients.append({
            'cid': f'w_{w}',
            'x_train': torch.from_numpy(xs[tr_idx]),
            'y_train': torch.from_numpy(ys[tr_idx]),
            'x_eval': torch.from_numpy(xs[ev_idx]),
            'y_eval': torch.from_numpy(ys[ev_idx]),
            'member_ids': tuple(f'femnist:{w}:{j}' for j in ev_idx),
        })
    meta = {
        'dataset': 'FEMNIST (flwrlabs/femnist, NIST SD19 real writer_id)',
        'file': 'runs/datasets/femnist/train-00000-of-00001.parquet',
        'sha256': _sha256_file(pq_path),
        'n_clients': n_clients,
        'total_train': total_train,
        'total_eval': total_eval,
        'partition_mode': 'natural_writer_id_70_30_disjoint',
        'classes': 62,
    }
    return clients, meta


def _decode_pq_images(tbl) -> tuple[np.ndarray, np.ndarray]:
    imgs = []
    labels = tbl['label'].to_pylist()
    for d in tbl['img'].to_pylist():
        im = Image.open(io.BytesIO(d['bytes'])).convert('RGB')
        arr = np.asarray(im, dtype=np.float32).transpose(2, 0, 1) / 255.0
        imgs.append(arr)
    return np.stack(imgs, axis=0), np.asarray(labels, dtype=np.int64)


def load_cifar10(n_clients: int = 20, seed: int = 20261220, max_train: int = 10000) -> tuple[list[dict], dict]:
    tr_path = ROOT / 'runs' / 'datasets' / 'cifar10' / 'train-00000-of-00001.parquet'
    ev_path = ROOT / 'runs' / 'datasets' / 'cifar10' / 'test-00000-of-00001.parquet'
    x_tr, y_tr = _decode_pq_images(pq.read_table(tr_path, columns=['img', 'label']))
    x_ev, y_ev = _decode_pq_images(pq.read_table(ev_path, columns=['img', 'label']))
    rng_np = np.random.default_rng(seed)

    # Subsample train pool deterministically for bounded CPU wall time; keep FULL 10,000 test split.
    tr_pool = rng_np.choice(len(y_tr), size=max_train, replace=False)
    # Non-IID Dirichlet(0.5) assignment across n_clients.
    tr_buckets = [[] for _ in range(n_clients)]
    for cls in range(10):
        cls_idxs = tr_pool[y_tr[tr_pool] == cls]
        props = rng_np.dirichlet(np.full(n_clients, 0.5))
        cuts = (np.cumsum(props) * len(cls_idxs)).astype(int)[:-1]
        for ci, chunk in enumerate(np.split(cls_idxs, cuts)):
            tr_buckets[ci].extend(chunk.tolist())

    ev_order = rng_np.permutation(len(y_ev))
    ev_chunks = np.array_split(ev_order, n_clients)
    clients = []
    for ci in range(n_clients):
        ti = np.asarray(tr_buckets[ci], dtype=np.int64)
        ei = ev_chunks[ci]
        clients.append({
            'cid': f'c10_{ci:02d}',
            'x_train': torch.from_numpy(x_tr[ti]),
            'y_train': torch.from_numpy(y_tr[ti]),
            'x_eval': torch.from_numpy(x_ev[ei]),
            'y_eval': torch.from_numpy(y_ev[ei]),
            'member_ids': tuple(f'cifar10:test:{int(j)}' for j in ei),
        })
    meta = {
        'dataset': 'CIFAR-10 (uoft-cs/cifar10)',
        'train_file': 'runs/datasets/cifar10/train-00000-of-00001.parquet',
        'train_sha256': _sha256_file(tr_path),
        'test_file': 'runs/datasets/cifar10/test-00000-of-00001.parquet',
        'test_sha256': _sha256_file(ev_path),
        'n_clients': n_clients,
        'total_train': int(sum(len(c['y_train']) for c in clients)),
        'total_eval': int(sum(len(c['y_eval']) for c in clients)),
        'partition_mode': 'dirichlet_0.5_train_disjoint_full_10k_test',
        'classes': 10,
    }
    return clients, meta


def load_shakespeare(n_clients: int = 20, seq_len: int = 20, max_seqs_per_role: int = 400) -> tuple[list[dict], int, dict]:
    sh_path = ROOT / 'runs' / 'datasets' / 'shakespeare' / 'pg100.txt'
    text = sh_path.read_text(encoding='utf-8', errors='replace')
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
    ranked = sorted(((len(' '.join(v)), k) for k, v in roles.items()), reverse=True)
    top_roles = [k for _, k in ranked[:n_clients]]
    # Shared ASCII printable vocabulary built strictly from top roles.
    joined_all = '\n'.join(' '.join(roles[k]) for k in top_roles)
    vocab = sorted(set(joined_all))
    c2i = {ch: i for i, ch in enumerate(vocab)}

    clients = []
    for k in top_roles:
        s_txt = ' '.join(roles[k])
        step = max(1, (len(s_txt) - seq_len - 1) // max_seqs_per_role)
        xs, ys = [], []
        for pos in range(0, len(s_txt) - seq_len - 1, step):
            xs.append([c2i[c] for c in s_txt[pos:pos + seq_len]])
            ys.append(c2i[s_txt[pos + seq_len]])
            if len(ys) >= max_seqs_per_role:
                break
        xs_a = np.asarray(xs, dtype=np.int64)
        ys_a = np.asarray(ys, dtype=np.int64)
        split = int(0.7 * len(ys_a))
        tag = k.replace(' ', '_')
        clients.append({
            'cid': f'sh_{tag}',
            'x_train': torch.from_numpy(xs_a[:split]),
            'y_train': torch.from_numpy(ys_a[:split]),
            'x_eval': torch.from_numpy(xs_a[split:]),
            'y_eval': torch.from_numpy(ys_a[split:]),
            'member_ids': tuple(f'shakespeare:{tag}:{j}' for j in range(split, len(ys_a))),
        })
    meta = {
        'dataset': 'Shakespeare (Project Gutenberg pg100.txt, real speaker roles)',
        'file': 'runs/datasets/shakespeare/pg100.txt',
        'sha256': _sha256_file(sh_path),
        'n_clients': n_clients,
        'vocab_size': len(vocab),
        'seq_len': seq_len,
        'total_train': int(sum(len(c['y_train']) for c in clients)),
        'total_eval': int(sum(len(c['y_eval']) for c in clients)),
        'partition_mode': 'speaker_role_70_30_contiguous_disjoint',
    }
    return clients, len(vocab), meta


# ---------------------------------------------------------------------------
# Real Flower gRPC execution + EQEE-X Aegis verification pipeline
# ---------------------------------------------------------------------------
def _run_workload(
    name: str,
    model_fn,
    clients: list[dict],
    ds_meta: dict,
    *,
    num_rounds: int = 2,
    fit_fraction: float = 1.0,
    min_fit: int = 20,
    local_epochs: int = 1,
    lr: float = 0.05,
    optimizer_kind: str = 'sgd',
    batch_size: int = 32,
    threshold_fraction: Fraction,
    seed: int = 20261220,
) -> dict:
    torch.manual_seed(seed)
    np.random.seed(seed)
    random.seed(seed)
    n_clients = len(clients)
    init_model = model_fn()
    init_params = _get_params(init_model)

    # Keys per client for real Ed25519 signing of BinaryScoreReports.
    key_reg = KeyRegistry()
    client_keys: dict[str, tuple[str, Ed25519PrivateKey]] = {}
    for ci, c in enumerate(clients):
        priv = Ed25519PrivateKey.generate()
        kid = f'{name}-k-{ci:03d}'
        key_reg.add(kid, priv.public_key(), node=c['cid'], group='flwr-clients')
        client_keys[c['cid']] = (kid, priv)
    coord_priv = Ed25519PrivateKey.generate()
    key_reg.add(f'{name}-coord', coord_priv.public_key(), node='coordinator', group='verifiers')

    contract_id = digest(f'trl4-{name}-contract', canonical_bytes(ds_meta))
    ds_digest = digest(f'trl4-{name}-data', canonical_bytes(ds_meta))
    eval_digest = digest(f'trl4-{name}-eval', b'pytorch-argmax-exact-binary-v1')
    pre_digest = digest(f'trl4-{name}-pre', b'standard-float32-or-char-id')

    collected_reports: dict[str, tuple[BinaryScoreReport, list[int], float]] = {}
    eval_lock = threading.Lock()
    final_params_holder: dict[str, list[np.ndarray]] = {}
    fit_client_count = {'total': 0}

    class Strategy(FedAvg):
        def aggregate_fit(self, server_round, results, failures):
            fit_client_count['total'] += len(results)
            agg_p, metrics = super().aggregate_fit(server_round, results, failures)
            if agg_p is not None:
                final_params_holder['params'] = parameters_to_ndarrays(agg_p)
            return agg_p, metrics

    class AegisFlowerClient(NumPyClient):
        def __init__(self, cdata: dict) -> None:
            self.cdata = cdata
            self.model = model_fn()

        def get_parameters(self, config):
            return _get_params(self.model)

        def fit(self, parameters, config):
            _set_params(self.model, parameters)
            self.model.train()
            if optimizer_kind == 'adam':
                opt = torch.optim.Adam(self.model.parameters(), lr=lr)
            else:
                opt = torch.optim.SGD(self.model.parameters(), lr=lr, momentum=0.9 if name == 'cifar10' else 0.0)
            loss_fn = nn.CrossEntropyLoss()
            ds = TensorDataset(self.cdata['x_train'], self.cdata['y_train'])
            dl = DataLoader(ds, batch_size=batch_size, shuffle=True)
            for _ in range(local_epochs):
                for xb, yb in dl:
                    opt.zero_grad()
                    loss = loss_fn(self.model(xb), yb)
                    loss.backward()
                    opt.step()
            return _get_params(self.model), len(ds), {'cid': self.cdata['cid']}

        def evaluate(self, parameters, config):
            _set_params(self.model, parameters)
            self.model.eval()
            t0 = time.perf_counter_ns()
            with torch.no_grad():
                logits = self.model(self.cdata['x_eval'])
                preds = logits.argmax(dim=1)
                scores = (preds == self.cdata['y_eval']).int().tolist()
                loss_val = float(nn.CrossEntropyLoss()(logits, self.cdata['y_eval']).item())
            eval_ms = (time.perf_counter_ns() - t0) / 1e6
            md = _model_digest(self.model)
            rep = build_binary_score_report(
                shard_id=self.cdata['cid'],
                members=self.cdata['member_ids'],
                scores=scores,
                contract_id=contract_id,
                model_digest=md,
                dataset_manifest_digest=ds_digest,
                evaluator_digest=eval_digest,
                preprocessing_digest=pre_digest,
                generation=0,
                runtime_domain='R',
                commitment_domain='CMT',
                manifest_domain='MAN',
            )
            kid, priv = client_keys[self.cdata['cid']]
            signed = sign_report(rep, priv, key_id=kid, node=self.cdata['cid'], group='flwr-clients')
            with eval_lock:
                collected_reports[self.cdata['cid']] = (signed, scores, eval_ms)
            correct = sum(scores)
            n_ev = len(scores)
            return loss_val, n_ev, {
                'cid': self.cdata['cid'],
                'correct': correct,
                'report_root': signed.report_root,
                'packed_bits_bytes': len(signed.packed_bits),
            }

    port = _free_port()
    addr = f'127.0.0.1:{port}'
    import logging
    logging.getLogger('flwr').setLevel(logging.ERROR)
    torch.set_num_threads(1)
    strategy = Strategy(
        fraction_fit=fit_fraction,
        min_fit_clients=min_fit,
        fraction_evaluate=1.0,
        min_evaluate_clients=n_clients,
        min_available_clients=n_clients,
        initial_parameters=ndarrays_to_parameters(init_params),
    )

    t_flwr0 = time.perf_counter()
    client_errs: list[str] = []

    def _run_cli(cdata: dict):
        try:
            start_client(server_address=addr, client=AegisFlowerClient(cdata).to_client())
        except Exception as exc:
            client_errs.append(f"{cdata['cid']}: {exc}")

    def _launch_clients():
        time.sleep(0.8)
        for cdata in clients:
            t = threading.Thread(target=_run_cli, args=(cdata,), daemon=True)
            t.start()
            cli_threads.append(t)
            if n_clients >= 50:
                time.sleep(0.015)

    cli_threads: list[threading.Thread] = []
    launcher = threading.Thread(target=_launch_clients, daemon=True)
    launcher.start()
    # flwr.server.start_server registers OS signal handlers, so it MUST run on the main thread.
    start_server(
        server_address=addr,
        config=ServerConfig(num_rounds=num_rounds),
        strategy=strategy,
    )
    launcher.join(timeout=30)
    for t in cli_threads:
        t.join(timeout=180)
    flwr_wall_s = time.perf_counter() - t_flwr0
    if client_errs:
        raise RuntimeError(f'Flower error ({name}): clients={client_errs[:3]}')
    assert len(collected_reports) == n_clients, f'expected {n_clients} reports, got {len(collected_reports)}'

    # Verify every single real Flower client's Ed25519 signature & full binary vector consistency!
    all_members_seen: set[str] = set()
    total_report_wire_bytes = 0
    total_packed_bits_bytes = 0
    for cdata in clients:
        rep, _, _ = collected_reports[cdata['cid']]
        assert verify_report_signature(rep, key_reg), f'sig fail on {cdata["cid"]}'
        bits = verify_report_consistency(rep, cdata['member_ids'], expected_contract_id=contract_id)
        assert len(all_members_seen.intersection(cdata['member_ids'])) == 0
        all_members_seen.update(cdata['member_ids'])
        total_packed_bits_bytes += len(rep.packed_bits)
        total_report_wire_bytes += len(canonical_bytes({
            'bits_hex': rep.packed_bits.hex(), 'claimed_correct': rep.claimed_correct,
            'contract_id': rep.contract_id, 'members_hash': rep.members_hash,
            'model_digest': rep.model_digest, 'report_root': rep.report_root,
            'signature': rep.signature, 'key_id': rep.key_id,
        }))

    # Pool clients into 2 disjoint execution cohorts (A, B) over the exact global model weights
    # and run REAL PyTorch reference re-evaluation on CSPRNG-challenged records ONLY vs full rerun!
    ref_model = model_fn()
    _set_params(ref_model, final_params_holder['params'])
    ref_model.eval()
    ref_md = _model_digest(ref_model)

    half = n_clients // 2
    cohort_defs = [('A', clients[:half]), ('B', clients[half:])]
    doms = DomainRegistry((
        DomainSpec('R', 'runtime', 'flwr-primary-cpu', 'org-a'),
        DomainSpec('AUD_A', 'auditor', 'ref-cpu-a', 'org-b'),
        DomainSpec('REF_A', 'reference_evaluator', 'pytorch-ref-a', 'org-b'),
        DomainSpec('RNG_A', 'rng', 'os-urandom-a', 'org-b'),
        DomainSpec('AUD_B', 'auditor', 'ref-cpu-b', 'org-c'),
        DomainSpec('REF_B', 'reference_evaluator', 'pytorch-ref-b', 'org-c'),
        DomainSpec('RNG_B', 'rng', 'os-urandom-b', 'org-c'),
        DomainSpec('CMT', 'commitment', 'sha256-vec', 'shared', 'global_trust'),
        DomainSpec('MAN', 'manifest', 'registry-v1', 'shared', 'global_trust'),
    ))

    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / f'{name}_risk.db'
        primary_paths = {}
        enhanced_paths = {}
        hard_domains = {}
        cohort_summaries = []
        total_audit_records = 0
        total_full_ref_ms = 0.0
        total_audit_ref_ms = 0.0
        total_disagreements = 0
        total_correct = 0
        total_n = 0
        audit_refs = []
        comm_challenge_resp_bytes = 0

        with RiskLedger(db) as ledger:
            ledger.configure_horizon(f'trl4-{name}', f'{name}-2cohort', Fraction(1, 20))
            for cname, group in cohort_defs:
                cx = torch.cat([c['x_eval'] for c in group], dim=0)
                cy = torch.cat([c['y_eval'] for c in group], dim=0)
                cmem = tuple(m for c in group for m in c['member_ids'])
                cscores = [s for c in group for s in collected_reports[c['cid']][1]]
                n_c = len(cscores)
                r_c = sum(cscores)
                total_n += n_c
                total_correct += r_c
                lin = digest(f'trl4-{name}-cohort', canonical_bytes(list(cmem)))
                rep_c = build_binary_score_report(
                    shard_id=cname, members=cmem, scores=cscores,
                    contract_id=contract_id, model_digest=ref_md,
                    dataset_manifest_digest=lin, evaluator_digest=eval_digest,
                    preprocessing_digest=pre_digest, generation=0,
                    runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
                )
                rep_c = sign_report(rep_c, coord_priv, key_id=f'{name}-coord', node='coordinator', group='verifiers')

                # Full exact PyTorch reference wall-clock baseline.
                t_full = time.perf_counter_ns()
                with torch.no_grad():
                    full_preds = ref_model(cx).argmax(dim=1)
                    _ = (full_preds == cy).int().tolist()
                full_ms = (time.perf_counter_ns() - t_full) / 1e6
                total_full_ref_ms += full_ms

                # Audit 10% of cohort (minimum 100, capped at n_c) using real OS CSPRNG!
                m_c = min(n_c, max(100, n_c // 10))
                spec = AuditSpec(
                    audit_id=f'{name}-audit-{cname}', contract_id=contract_id,
                    report_root=rep_c.report_root, shard_id=cname,
                    sample_count=n_c, sample_size=m_c, alpha=Fraction(1, 40),
                    risk_horizon=f'trl4-{name}', evaluator_id=f'ref-{cname}',
                    evaluator_digest=eval_digest, reference_domain=f'REF_{cname}',
                    auditor_domain=f'AUD_{cname}', rng_domain=f'RNG_{cname}',
                    commitment_domain='CMT', manifest_domain='MAN',
                    generation=0, expires_at=999999, trust_mode='authenticated',
                )
                tx = generate_challenge(spec, ledger, rng_source='os_urandom', now=10)
                idx_t = torch.tensor(list(tx.indices), dtype=torch.long)
                t_aud = time.perf_counter_ns()
                with torch.no_grad():
                    ref_sub_preds = ref_model(cx[idx_t]).argmax(dim=1)
                    ref_sub_bits = (ref_sub_preds == cy[idx_t]).int().tolist()
                aud_ms = (time.perf_counter_ns() - t_aud) / 1e6
                total_audit_ref_ms += aud_ms

                bits_c = rep_c.unpacked_bits()
                resps = [
                    ChallengeResponse(tx.audit_id, tx.transcript_digest, i, bits_c[i], rb)
                    for i, rb in zip(tx.indices, ref_sub_bits)
                ]
                smp = verify_challenge_responses(tx, rep_c, resps, now=15)
                out = evaluate_audit_outcome(n_c, r_c, smp, Fraction(1, 40))
                total_disagreements += out.observed_disagreements
                total_audit_records += m_c
                comm_challenge_resp_bytes += len(canonical_bytes({'indices': list(tx.indices), 'nonce_hex': tx.nonce_hex}))
                comm_challenge_resp_bytes += len(canonical_bytes([{'i': i, 'r': r, 't': t} for i, r, t in smp]))

                path_a, promo_rsn = promote_audit_to_path(
                    spec, rep_c, smp, doms, ledger, data_lineage=lin,
                    field_name='correct_count', runtime_failed=True,
                )
                assert path_a is not None, promo_rsn
                hard_domains[(cname, 'correct_count')] = Interval(0, n_c)
                primary_paths[cname] = [EvidencePath(f'p-{cname}', cname, 1, {'correct_count': Interval(r_c, r_c)}, frozenset({'R'}), 'flwr-primary', lin)]
                enhanced_paths[cname] = primary_paths[cname] + [path_a]
                cohort_summaries.append({
                    'cohort': cname, 'N': n_c, 'claimed_correct': r_c,
                    'accuracy': round(r_c / n_c, 4), 'm_audited': m_c,
                    'disagreements': out.observed_disagreements,
                    'U': out.upper_disagreements, 'interval': out.interval.to_list(),
                    'full_ref_ms': round(full_ms, 3), 'audit_ref_ms': round(aud_ms, 3),
                })
                audit_refs.append({
                    'audit_id': spec.audit_id, 'report_root': rep_c.report_root, 'shard_id': cname,
                    'sample_size': m_c, 'observed_disagreements': out.observed_disagreements,
                    'upper_disagreements': out.upper_disagreements, 'alpha': [1, 40],
                    'interval': out.interval.to_list(), 'rng_source': tx.rng_source,
                    'is_fixture_rng': tx.is_fixture_rng,
                })

            # Evaluate joint scenarios: independent k=1, correlated-R k=1 (negative), and k=2 (negative).
            thr_count = int((threshold_fraction * total_n).__ceil__())
            sum_c = (Constraint('total_correct', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1)), 0),)
            dec_c = (Constraint('acc_ge_thr', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), thr_count),)
            rev = frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'AUD_B', 'REF_B', 'RNG_B'})
            before_sum = evaluate_joint_risk_scenarios(
                sum_c, primary_paths, hard_domains, ScenarioFamily(rev, max_failures=1),
                domain_registry=doms, risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon=f'trl4-{name}',
            )
            after_sum = evaluate_joint_risk_scenarios(
                sum_c, enhanced_paths, hard_domains, ScenarioFamily(rev, max_failures=1),
                domain_registry=doms, risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon=f'trl4-{name}',
            )
            after_dec = evaluate_joint_risk_scenarios(
                dec_c, enhanced_paths, hard_domains, ScenarioFamily(rev, max_failures=1),
                domain_registry=doms, risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon=f'trl4-{name}',
            )
            after_k2 = evaluate_joint_risk_scenarios(
                dec_c, enhanced_paths, hard_domains, ScenarioFamily(rev, max_failures=2),
                domain_registry=doms, risk_limit=Fraction(1, 20), risk_ledger=ledger, risk_horizon=f'trl4-{name}',
            )
            by_scen = {
                ('+').join(sorted(sr.failed)) or 'none': sr.bounds_by_constraint['total_correct'].to_list()
                for sr in after_sum.robust.by_scenario
            }
            receipt = sign_audit_receipt(
                AuditReceipt(
                    contract_id=contract_id, generation=0, risk_horizon=f'trl4-{name}',
                    risk_limit=[1, 20], total_risk_spent=list(fraction_pair(after_sum.risk_spent)),
                    unique_risk_events={k: list(fraction_pair(v)) for k, v in sorted(after_sum.unique_risk_events.items())},
                    registered_denominator=total_n, k_failures=1,
                    before_bounds=before_sum.robust.robust['total_correct'].to_list(),
                    after_bounds=after_sum.robust.robust['total_correct'].to_list(),
                    by_scenario=by_scen, decision=after_dec.robust.status.value,
                    evidence_basis=after_sum.evidence_basis, audit_refs=tuple(audit_refs),
                    trust_mode='authenticated', deploy_authorized=False,
                ),
                coord_priv, key_id=f'{name}-coord', node='coordinator', group='verifiers',
            )
            doc = receipt.to_dict()
            doc['receipt_hash'] = receipt.receipt_hash
            ver = verify_receipt_document(doc, key_registry=key_reg, require_signature=True)

    # Tamper test on a real client report (flip one bit): must reject!
    tampered_c = clients[0]
    t_rep, _, _ = collected_reports[tampered_c['cid']]
    bad_bits = bytearray(t_rep.packed_bits)
    bad_bits[0] ^= 1
    tampered_rep = BinaryScoreReport(**{**t_rep.__dict__, 'packed_bits': bytes(bad_bits)})
    tamper_rejected = False
    try:
        verify_report_consistency(tampered_rep, tampered_c['member_ids'])
    except ValueError:
        tamper_rejected = True

    return {
        'workload': name,
        'execution_mode': 'real_flwr_grpc_loopback_single_host',
        'is_multi_host_cluster': False,
        'flwr_version': fl.__version__,
        'torch_version': torch.__version__,
        'dataset_meta': ds_meta,
        'n_clients_connected': n_clients,
        'num_rounds': num_rounds,
        'total_fit_participations': fit_client_count['total'],
        'flwr_wall_s': round(flwr_wall_s, 3),
        'registered_unique_N': total_n,
        'total_correct': total_correct,
        'global_accuracy': round(total_correct / total_n, 4),
        'predeclared_threshold': f'{threshold_fraction.numerator}/{threshold_fraction.denominator}',
        'threshold_count': thr_count,
        'before_bounds_k1': receipt.before_bounds,
        'after_bounds_k1': receipt.after_bounds,
        'decision_k1': after_dec.robust.status.value,
        'decision_k2_negative': after_k2.robust.status.value,
        'risk_spent': f'{after_sum.risk_spent.numerator}/{after_sum.risk_spent.denominator}',
        'records_full_rerun': total_n,
        'records_audited': total_audit_records,
        'record_savings_pct': round(100.0 * (1.0 - total_audit_records / total_n), 2),
        'observed_disagreements': total_disagreements,
        'full_ref_eval_ms': round(total_full_ref_ms, 3),
        'audit_ref_eval_ms': round(total_audit_ref_ms, 3),
        'total_packed_bits_bytes': total_packed_bits_bytes,
        'total_signed_report_bytes': total_report_wire_bytes,
        'challenge_plus_response_bytes': comm_challenge_resp_bytes,
        'cohorts': cohort_summaries,
        'standalone_receipt_verified': ver['ok'],
        'tampered_real_report_rejected': tamper_rejected,
        'receipt_hash': receipt.receipt_hash,
        'deploy_authorized': False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=ROOT / 'runs' / 'aegis-trl4')
    parser.add_argument('--mode', choices=('baseline_sgd', 'trained_adam'), default='baseline_sgd')
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    is_adam = (args.mode == 'trained_adam')
    opt_k = 'adam' if is_adam else 'sgd'
    rounds = 6 if is_adam else 2

    results = {}
    t_all = time.perf_counter()

    # 1. FEMNIST — 100 real NIST SD19 writer Flower gRPC clients
    print(f'[1/3] Loading FEMNIST (100 real writer clients, {args.mode})...', flush=True)
    fem_clients, fem_meta = load_femnist(n_clients=100)
    results['femnist_100'] = _run_workload(
        'femnist', FEMNISTMLP, fem_clients, fem_meta,
        num_rounds=rounds, fit_fraction=0.35 if is_adam else 0.25, min_fit=35 if is_adam else 25,
        local_epochs=3 if is_adam else 2, lr=0.005 if is_adam else 0.1, optimizer_kind=opt_k,
        threshold_fraction=Fraction(1, 2),
    )
    print('  -> FEMNIST done:', results['femnist_100']['global_accuracy'], results['femnist_100']['decision_k1'], f"{results['femnist_100']['flwr_wall_s']}s", flush=True)

    # 2. CIFAR-10 — 20 real Dirichlet non-IID Flower gRPC clients (full 10k test set)
    print(f'[2/3] Loading CIFAR-10 (20 non-IID clients, full 10k test, {args.mode})...', flush=True)
    c10_clients, c10_meta = load_cifar10(n_clients=20, max_train=10000)
    results['cifar10_20'] = _run_workload(
        'cifar10', CIFARCNN, c10_clients, c10_meta,
        num_rounds=rounds, fit_fraction=1.0 if is_adam else 0.5, min_fit=20 if is_adam else 10,
        local_epochs=2 if is_adam else 1, lr=0.003 if is_adam else 0.02, optimizer_kind=opt_k,
        threshold_fraction=Fraction(3, 10),
    )
    print('  -> CIFAR-10 done:', results['cifar10_20']['global_accuracy'], results['cifar10_20']['decision_k1'], f"{results['cifar10_20']['flwr_wall_s']}s", flush=True)

    # 3. Shakespeare — 20 real speaker-role Flower gRPC clients
    print(f'[3/3] Loading Shakespeare (20 real speaker roles, {args.mode})...', flush=True)
    sh_clients, vocab_size, sh_meta = load_shakespeare(n_clients=20)
    results['shakespeare_20'] = _run_workload(
        'shakespeare', lambda: ShakespeareGRU(vocab_size), sh_clients, sh_meta,
        num_rounds=rounds, fit_fraction=1.0 if is_adam else 0.5, min_fit=20 if is_adam else 10,
        local_epochs=3 if is_adam else 2, lr=0.01 if is_adam else 0.1, optimizer_kind=opt_k,
        threshold_fraction=Fraction(1, 4),
    )
    print('  -> Shakespeare done:', results['shakespeare_20']['global_accuracy'], results['shakespeare_20']['decision_k1'], f"{results['shakespeare_20']['flwr_wall_s']}s", flush=True)

    summary = {
        'schema': 'eqee-aegis-flower-trl4/1',
        'lab_scope': 'single_host_loopback_flwr_grpc_real_datasets',
        'is_multi_host_cluster': False,
        'flwr_version': fl.__version__,
        'torch_version': torch.__version__,
        'cryptography_version': __import__('cryptography').__version__,
        'total_wall_s': round(time.perf_counter() - t_all, 3),
        'workloads': results,
    }
    out_json = args.out / 'flower_trl4_results.json'
    out_json.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding='utf-8')
    sha = hashlib.sha256(out_json.read_bytes()).hexdigest()
    (args.out / 'SHA256SUMS').write_text(f'{sha}  flower_trl4_results.json\n', encoding='utf-8')
    print('DONE:', out_json, 'sha256:', sha, flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
