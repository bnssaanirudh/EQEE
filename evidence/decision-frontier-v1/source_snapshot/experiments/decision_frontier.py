"""Research Gate A pilot: frozen real-data predictions (scikit-learn local).

Compares full_f64_zlib, fixed_f16_uniform, and eqee_selective on identical
held-out prediction partitions, signed envelopes, and DurableRound accounting.
This is a CPU-local pilot on bundled BSD-3-Clause scikit-learn datasets, NOT
the TRL 4 Flower workloads (FEMNIST, CIFAR-10, Shakespeare).
"""
import argparse
from dataclasses import replace
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import platform
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eqee.adapters import state_from_predictions
from eqee.codec import encode
from eqee.contracts import ClientSupport, DecisionContract
from eqee.evidence import Capsule, witness
from eqee.locality import FailureLocalityGraph
from eqee.orchestrator import DurableRound, canonical, encode_submission
from eqee.pipeline import Submission
from eqee.precision import FieldPolicy, LOSSY_FIELDS, encode_state
from eqee.round_store import RoundStore
from eqee.schema import payload_digest
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule
from eqee.transport import pack_transport


def _load_real_predictions(dataset_name, seed):
    import numpy as np
    from sklearn.datasets import load_breast_cancer, load_digits
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import StandardScaler

    if dataset_name == 'breast_cancer':
        data = load_breast_cancer()
        bins = 10
    elif dataset_name == 'digits':
        data = load_digits()
        bins = 15
    else:
        raise ValueError(f'unsupported dataset: {dataset_name}')

    x_train, x_test, y_train, y_test = train_test_split(
        data.data, data.target, test_size=0.4, random_state=seed, stratify=data.target
    )
    scaler = StandardScaler().fit(x_train)
    x_train_s = scaler.transform(x_train)
    x_test_s = scaler.transform(x_test)
    model = LogisticRegression(max_iter=2000, random_state=seed).fit(x_train_s, y_train)
    probs = model.predict_proba(x_test_s)
    # Normalize rows strictly to sum=1 for adapter tolerance.
    probs = np.clip(probs, 1e-12, 1.0)
    probs = probs / probs.sum(axis=1, keepdims=True)
    losses = -np.log(probs[np.arange(len(y_test)), y_test])

    # Produce a genuinely degraded/miscalibrated variant by mixing with uniform.
    classes = probs.shape[1]
    uniform = np.full_like(probs, 1.0 / classes)
    degraded_probs = 0.55 * probs + 0.45 * uniform
    degraded_probs = degraded_probs / degraded_probs.sum(axis=1, keepdims=True)
    degraded_losses = -np.log(degraded_probs[np.arange(len(y_test)), y_test])

    data_digest = hashlib.sha256(
        canonical({'dataset': dataset_name, 'seed': seed, 'y_test': [int(v) for v in y_test]})
    ).hexdigest()
    return {
        'dataset': dataset_name, 'classes': int(classes), 'bins': bins,
        'data_digest': data_digest,
        'good': (y_test.tolist(), probs.tolist(), losses.tolist()),
        'bad': (y_test.tolist(), degraded_probs.tolist(), degraded_losses.tolist()),
    }


def _partition_indices(labels, clients, partition, seed):
    import numpy as np
    rng = np.random.default_rng(seed)
    n = len(labels)
    if partition == 'iid':
        order = rng.permutation(n)
        return [sorted(chunk.tolist()) for chunk in np.array_split(order, clients)]
    if partition == 'dirichlet_0.3':
        labels_arr = np.asarray(labels)
        buckets = [[] for _ in range(clients)]
        for cls in np.unique(labels_arr):
            idx = np.where(labels_arr == cls)[0]
            rng.shuffle(idx)
            proportions = rng.dirichlet(np.full(clients, 0.3))
            cuts = (np.cumsum(proportions) * len(idx)).astype(int)[:-1]
            for cid, part in enumerate(np.split(idx, cuts)):
                buckets[cid].extend(part.tolist())
        # Guarantee every client gets at least one sample by borrowing from largest.
        for cid in range(clients):
            if not buckets[cid]:
                donor = max(range(clients), key=lambda k: len(buckets[k]))
                buckets[cid].append(buckets[donor].pop())
        return [sorted(b) for b in buckets]
    raise ValueError(f'unknown partition: {partition}')


def _make_framed_payload(state, mode):
    policies = {f: FieldPolicy(1, 0, 0, 0) for f in LOSSY_FIELDS}
    enc = encode_state(state, policies, budget=100_000)
    pkts = dict(enc.packets)
    for field in LOSSY_FIELDS:
        values = getattr(state, field)
        pkts[field] = encode(values if isinstance(values, tuple) else [values], mode)
    enc = replace(enc, packets=pkts, modes={**enc.modes, **{f: mode for f in LOSSY_FIELDS}})
    return pack_transport(enc, entropy=True)


def _exact_oracle_mean_loss(losses, threshold):
    mean = sum((Fraction(float(v)) for v in losses), Fraction()) / len(losses)
    return 'accept' if mean <= Fraction(threshold) else 'reject'


def _build_client_states(bundle, variant, indices):
    labels, probs, losses = bundle[variant]
    states = []
    for idx in indices:
        st = state_from_predictions(
            [labels[i] for i in idx],
            [probs[i] for i in idx],
            [losses[i] for i in idx],
            calibration_bins=bundle['bins'],
        )
        states.append(st)
    return states


def run_policy(policy, *, contract, keys, registry, round_num, challenge, ref_witness,
               true_states, threshold, reference_decision, fault_nodes, graph, db_dir):
    clients = len(true_states)
    db_path = Path(db_dir) / f'{policy}-{round_num}.db'
    base_mode = 'f64' if policy == 'full_f64_zlib' else 'f16'
    started = time.perf_counter()

    # Account challenge fanout explicitly alongside DurableRound bytes.
    challenge_bytes = len(canonical({
        'challenge': challenge, 'model': contract.model_digest,
        'config': contract.contract_hash, 'threshold': threshold,
    })) * clients

    def make_report(idx, st, mode, seq, probe):
        node = str(idx)
        payload = _make_framed_payload(st, mode)
        cap = Capsule(node, round_num, seq, challenge, contract.model_digest,
                      contract.contract_hash, 10.0, st.sample_count, 1.0,
                      str(idx % 2), probe, True, payload_digest(payload))
        return Submission(sign_capsule(cap, keys[node], node), payload)

    recovery_actions = 0
    precision_actions = 0
    reevaluation_actions = 0
    extra_control_bytes = 0

    with RoundStore(db_path) as store:
        runner = DurableRound(
            store, contract, key_registry=registry, round_number=round_num,
            challenge=challenge, reference_witness=ref_witness,
            response_reserve_bytes=32768,
        )
        for idx, st in enumerate(true_states):
            is_fault = idx in fault_nodes
            submitted_state = replace(st, loss_sum=st.loss_sum + 25.0) if is_fault else st
            probe = tuple(v + 0.1 for v in ref_witness) if is_fault else ref_witness
            report = make_report(idx, submitted_state, base_mode, 1, probe)
            if policy == 'eqee_selective':
                runner.ingest(report, now=10.0, quarantine_witness_mismatch=True)
            else:
                try:
                    runner.ingest(report, now=10.0, quarantine_witness_mismatch=False)
                except ValueError:
                    # Non-recovering baselines reject witness-mismatched reports
                    # without scheduling selective reevaluation.
                    pass

        if policy == 'fixed_f16_uniform':
            ev, info = runner.evaluate_current(now=10.0)
            if ev.decision == 'abstain' and info['quarantined']:
                pass
            elif ev.decision == 'abstain' and ev.reason == 'threshold_overlap':
                # Uniform baseline upgrades ALL clients to f64 in one round.
                for idx, st in enumerate(true_states):
                    if str(idx) in info['fresh_nodes']:
                        req = canonical({'kind': 'UNIFORM_F64', 'node': str(idx), 'challenge': challenge})
                        extra_control_bytes += len(req)
                        rep = make_report(idx, st, 'f64', 2, ref_witness)
                        runner.ingest(rep, now=11.0)
                        recovery_actions += 1
                        precision_actions += 1
        elif policy == 'eqee_selective':
            for _ in range(clients * 2):
                act = runner.plan_recovery(now=10.0, graph=graph, estimated_cpu_per_action=0.001, estimated_latency_per_action=0.01)
                if act is None:
                    break
                idx = int(act['node'])
                next_seq = act['source_version'] + 1
                rep = make_report(idx, true_states[idx], 'f64', next_seq, ref_witness)
                runner.apply_recovery_response(rep, action_id=act['action_id'], now=11.0)
                recovery_actions += 1
                if act['kind'] == 'PRECISION_UPGRADE':
                    precision_actions += 1
                else:
                    reevaluation_actions += 1

        receipt = runner.finish(now=11.0)

    elapsed = time.perf_counter() - started
    total_bytes = challenge_bytes + extra_control_bytes + receipt.actual_bytes
    return {
        'policy': policy,
        'reference_decision': reference_decision,
        'decision': receipt.decision,
        'reason': receipt.reason,
        'false_accept': int(receipt.decision == 'accept' and reference_decision == 'reject'),
        'false_reject': int(receipt.decision == 'reject' and reference_decision == 'accept'),
        'abstained': int(receipt.decision == 'abstain'),
        'coverage': receipt.evidence.admitted_support / receipt.evidence.expected_support,
        'total_bytes': total_bytes,
        'challenge_bytes': challenge_bytes,
        'round_store_bytes': receipt.actual_bytes,
        'extra_control_bytes': extra_control_bytes,
        'recovery_actions': recovery_actions,
        'precision_actions': precision_actions,
        'reevaluation_actions': reevaluation_actions,
        'cpu_seconds': receipt.cpu_seconds,
        'wall_seconds': elapsed,
    }


def _summarize(rows):
    rows = list(rows)
    n = len(rows)
    acc = sum(r['reference_decision'] == 'accept' for r in rows)
    unacc = n - acc
    fa = sum(r['false_accept'] for r in rows)
    fr = sum(r['false_reject'] for r in rows)
    ab = sum(r['abstained'] for r in rows)
    return {
        'trials': n,
        'acceptable': acc,
        'unacceptable': unacc,
        'false_accept': fa,
        'false_reject': fr,
        'abstained': ab,
        'decision_coverage': (n - ab) / n if n else None,
        'mean_admitted_coverage': sum(r['coverage'] for r in rows) / n if n else None,
        'mean_total_bytes': sum(r['total_bytes'] for r in rows) / n if n else None,
        'mean_recovery_actions': sum(r['recovery_actions'] for r in rows) / n if n else None,
        'mean_precision_actions': sum(r['precision_actions'] for r in rows) / n if n else None,
        'mean_reevaluation_actions': sum(r['reevaluation_actions'] for r in rows) / n if n else None,
        'mean_cpu_seconds': sum(r['cpu_seconds'] for r in rows) / n if n else None,
        'mean_wall_seconds': sum(r['wall_seconds'] for r in rows) / n if n else None,
    }


def run_study(output_dir, *, seeds=(1, 2, 3, 4, 5), clients=10):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=False)
    graph = FailureLocalityGraph(1, LOSSY_FIELDS, {
        'loss_sum': ('mean_loss',),
        'brier_sum': ('brier_score',),
        'calibration_confidence_sum': ('expected_calibration_error',),
    })
    sources = sorted((ROOT / 'eqee').glob('*.py')) + [Path(__file__).resolve()]
    manifest_file = ROOT / 'data' / 'manifests' / 'sklearn_local_v1.json'
    if manifest_file.exists():
        sources.append(manifest_file)
    source_hashes = {
        p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sources
    }
    for rel, expected in source_hashes.items():
        dst = output / 'source_snapshot' / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = (ROOT / rel).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
        dst.write_bytes(raw)

    policies = ('full_f64_zlib', 'fixed_f16_uniform', 'eqee_selective')
    rows = []
    dataset_digests = {}
    round_num = 1
    with tempfile.TemporaryDirectory() as tmp:
        for dataset in ('breast_cancer', 'digits'):
            for seed in seeds:
                bundle = _load_real_predictions(dataset, seed)
                dataset_digests[f'{dataset}_seed{seed}'] = bundle['data_digest']
                good_mean = math.fsum(bundle['good'][2]) / len(bundle['good'][2])
                bad_mean = math.fsum(bundle['bad'][2]) / len(bundle['bad'][2])
                # Regimes:
                # 1. good_clear: good model comfortably accepted
                # 2. bad_clear: degraded model clearly rejected
                # 3. near_accept: threshold just above good_mean (inside f16 uncertainty)
                # 4. near_reject: threshold just below good_mean (inside f16 uncertainty)
                # 5. good_runtime_fault: 2/10 clients suffer injected loss-operator fault
                regimes = (
                    ('good_clear', 'good', (good_mean + bad_mean) / 2.0, frozenset()),
                    ('bad_clear', 'bad', (good_mean + bad_mean) / 2.0, frozenset()),
                    ('near_accept', 'good', good_mean + 2e-5, frozenset()),
                    ('near_reject', 'good', max(0.0, good_mean - 2e-5), frozenset()),
                    ('good_runtime_fault', 'good', (good_mean + bad_mean) / 2.0, frozenset({0, 1})),
                )
                for partition in ('iid', 'dirichlet_0.3'):
                    indices = _partition_indices(bundle['good'][0], clients, partition, seed * 100 + (0 if partition == 'iid' else 1))
                    keys = {str(i): generate_private_key() for i in range(clients)}
                    registry = KeyRegistry()
                    for i in range(clients):
                        node = str(i)
                        registry.add(node, keys[node].public_key(), node=node, group=str(i % 2))
                    for regime_name, variant, threshold, fault_nodes in regimes:
                        true_states = _build_client_states(bundle, variant, indices)
                        ref_decision = _exact_oracle_mean_loss(bundle[variant][2], threshold)
                        expected_support = tuple(
                            ClientSupport(str(i), str(i % 2), st.sample_count)
                            for i, st in enumerate(true_states)
                        )
                        contract = DecisionContract(
                            tenant_id='gate-a-pilot',
                            round_id=f'{dataset}-{partition}-{regime_name}-s{seed}',
                            coordinator_epoch=1,
                            model_digest=hashlib.sha256(f'{dataset}-{variant}-s{seed}'.encode()).hexdigest(),
                            dataset_manifest_digest=bundle['data_digest'],
                            preprocessing_digest=hashlib.sha256(b'standard-scaler-v1').hexdigest(),
                            schema_digest=hashlib.sha256(b'state-v1').hexdigest(),
                            metric='mean_loss',
                            comparator='le',
                            threshold=threshold,
                            population='registered',
                            expected_support=expected_support,
                            missingness_policy='abstain',
                            trust_policy='pilot_honest_source',
                            deadline=100.0,
                            byte_limit=clients * 100_000,
                            cpu_limit_seconds=60.0,
                            value_range=None,
                        )
                        ref_w = witness(seed * 17 + round_num)
                        challenge = f'gate-a-{round_num}'
                        for policy in policies:
                            result = run_policy(
                                policy, contract=contract, keys=keys, registry=registry,
                                round_num=round_num, challenge=challenge, ref_witness=ref_w,
                                true_states=true_states, threshold=threshold,
                                reference_decision=ref_decision, fault_nodes=fault_nodes,
                                graph=graph, db_dir=tmp,
                            )
                            result.update({
                                'dataset': dataset, 'partition': partition,
                                'regime': regime_name, 'seed': seed, 'clients': clients,
                            })
                            rows.append(result)
                        round_num += 1

    by_policy = {p: _summarize(r for r in rows if r['policy'] == p) for p in policies}
    by_regime_policy = {
        f'{regime}:{policy}': _summarize(r for r in rows if r['regime'] == regime and r['policy'] == policy)
        for regime in ('good_clear', 'bad_clear', 'near_accept', 'near_reject', 'good_runtime_fault')
        for policy in policies
    }
    by_dataset_policy = {
        f'{dataset}:{policy}': _summarize(r for r in rows if r['dataset'] == dataset and r['policy'] == policy)
        for dataset in ('breast_cancer', 'digits')
        for policy in policies
    }
    f64_mean = by_policy['full_f64_zlib']['mean_total_bytes']
    uni_mean = by_policy['fixed_f16_uniform']['mean_total_bytes']
    eqee_mean = by_policy['eqee_selective']['mean_total_bytes']
    summary = {
        'schema_version': 1,
        'scope': 'CPU-local Research Gate A pilot on bundled BSD-3-Clause scikit-learn datasets (breast_cancer, digits). NOT the TRL 4 Flower workloads (FEMNIST, CIFAR-10, Shakespeare).',
        'clients': clients,
        'seeds': list(seeds),
        'total_trials': len(rows),
        'by_policy': by_policy,
        'by_dataset_policy': by_dataset_policy,
        'by_regime_policy': by_regime_policy,
        'comparisons': {
            'eqee_vs_f64_byte_delta': eqee_mean - f64_mean,
            'eqee_vs_f64_byte_ratio': eqee_mean / f64_mean,
            'eqee_vs_uniform_byte_delta': eqee_mean - uni_mean,
            'eqee_vs_uniform_byte_ratio': eqee_mean / uni_mean,
        },
        'limitations': [
            'Bundled scikit-learn datasets are small CPU-local pilot benchmarks, not FEMNIST/CIFAR-10/Shakespeare.',
            'Logical clients execute in one process without real sockets, TLS headers, or Flower RPC.',
            'Runtime faults are synthetically injected on 2/10 clients with observable witness deviations.',
            'Five seeds provide directional pilot signal only, not a formal power claim.',
            'Error certificates assume honest encoders; signatures do not prove private data truthfulness.',
        ],
    }
    config = {'schema_version': 1, 'seeds': list(seeds), 'clients': clients,
              'datasets': ['breast_cancer', 'digits'], 'partitions': ['iid', 'dirichlet_0.3'],
              'policies': list(policies)}
    artifacts = {'config.json': config, 'rows.json': rows, 'summary.json': summary}
    for name, value in artifacts.items():
        (output / name).write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n', encoding='utf-8')
    manifest = {
        'schema_version': 1, 'python': platform.python_version(), 'platform': platform.platform(),
        'dataset_digests': dataset_digests, 'source_sha256': source_hashes,
        'config_sha256': hashlib.sha256(canonical(config)).hexdigest(),
        'artifact_sha256': {name: hashlib.sha256((output / name).read_bytes()).hexdigest() for name in artifacts},
    }
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--clients', type=int, default=10)
    args = parser.parse_args()
    print(json.dumps(run_study(args.out, clients=args.clients), indent=2))
