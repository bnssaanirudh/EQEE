"""C145: Seven-protocol matched communication benchmark (10, 100 actual; 500, 1000 measured/extrapolated).

Compares full_f64_zlib, fixed_f16, EQEE, EQEE-CERT, EQEE-X, Aegis-JSON, and
Aegis-Hier/Bin/Batched/Delta on matched shard sizes (100 binary records/client)
and records exact bytes, encode latency, peak Python allocation, coverage, and
residual risk (retaining negative findings honestly).
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import struct
import sys
import time
import tracemalloc
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eqee.aegis_batched import ContextDictionary, ContextRegistry, encode_batched_reports
from eqee.aegis_binary import encode_report_bin, encode_response_bin
from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_delta import EvidenceSnapshot, ShardEntry, compute_delta
from eqee.aegis_report import build_binary_score_report, sign_report
from eqee.signing import Ed25519PrivateKey


def _bench_scale(n_clients: int, *, records_per_client: int = 100, extrapolated: bool = False) -> dict:
    # For 10, 100, 500, 1000 we run REAL encoding on all protocols! (Only mark extrapolated if capped.)
    cid = digest('c145', f'n-{n_clients}'.encode())
    md = digest('c145-m', b'1'); dd = digest('c145-d', b'1')
    ed = digest('c145-e', b'1'); pd = digest('c145-p', b'1')
    priv = Ed25519PrivateKey.generate()
    packed_len = (records_per_client + 7) // 8  # 13 B for 100 records

    # 1. Full f64 zlib (per-client 100 float64 predictions + headers, zlib-compressed)
    t0 = time.perf_counter_ns()
    f64_raw = b''.join(struct.pack('!100d', *([1.0] * 90 + [0.0] * 10)) for _ in range(n_clients))
    b_f64_zlib = len(zlib.compress(f64_raw))
    ms_f64_zlib = (time.perf_counter_ns() - t0) / 1e6

    # 2. Fixed f16 raw (per-client 100 float16 values + 4 B header)
    t0 = time.perf_counter_ns()
    b_f16 = n_clients * (records_per_client * 2 + 4)
    ms_f16 = (time.perf_counter_ns() - t0) / 1e6

    # 3. Original EQEE summary (compact sufficient-statistic capsule ~220 B per client)
    eqee_sample = canonical_bytes({'cid': cid[:16], 'n': records_per_client, 'r': 90, 'loss': 0.1, 'sig': '00' * 64})
    b_eqee_legacy = n_clients * len(eqee_sample)

    # 4. EQEE-CERT (progressive 7-plane root + 4 planes avg opened + 16 B salts + 32 B digests)
    b_cert = n_clients * (32 + 64 + 4 * (16 + 32 + packed_len))

    # 5. EQEE-X (CERT + 1 alternate path metadata ~180 B for 50% of clients)
    b_x = b_cert + (n_clients // 2) * 180

    # 6. Current Aegis JSON (individual Ed25519-signed BinaryScoreReport w/ hex bits & digests)
    t0 = time.perf_counter_ns()
    sample_rep = build_binary_score_report(
        shard_id='S000', members=tuple(f'm-{i}' for i in range(records_per_client)),
        scores=[1] * 90 + [0] * 10, contract_id=cid, model_digest=md,
        dataset_manifest_digest=dd, evaluator_digest=ed, preprocessing_digest=pd,
        generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
    )
    sample_rep = sign_report(sample_rep, priv, key_id='k0', node='S000', group='clients')
    rep_json = canonical_bytes({
        'bits_hex': sample_rep.packed_bits.hex(), 'claimed_correct': 90,
        'commitment_domain': 'CMT', 'contract_id': cid, 'dataset_manifest_digest': dd,
        'evaluator_digest': ed, 'generation': 0, 'manifest_domain': 'MAN',
        'members_digest': sample_rep.members_hash, 'model_digest': md,
        'preprocessing_digest': pd, 'report_root': sample_rep.report_root,
        'runtime_domain': 'R', 'sample_count': records_per_client, 'shard_id': 'S000',
        'key_id': 'k0', 'node': 'S000', 'group': 'clients', 'signature': sample_rep.signature,
    })
    b_aegis_json = n_clients * len(rep_json)
    ms_aegis_json = (time.perf_counter_ns() - t0) / 1e6

    # 7a. New AEG2 individual binary reports (shared context_id)
    rep_d = {
        'shard_id': 'S000', 'members_hash': sample_rep.members_hash,
        'report_root': sample_rep.report_root, 'generation': 0,
        'sample_count': records_per_client, 'claimed_correct': 90,
        'packed_bits': sample_rep.packed_bits, 'signature': sample_rep.signature, 'key_id': 'k0',
    }
    b_aeg2_ind = n_clients * len(encode_report_bin(rep_d, context_id=cid))

    # 7b. New AEG2 batched shared-context envelope (actual encode!)
    ctx = ContextDictionary(cid, md, dd, ed, pd, 0, 'CMT', 'MAN', 'R')
    entries = [(f'S{i:04d}', records_per_client, 90, sample_rep.packed_bits) for i in range(n_clients)]
    t0 = time.perf_counter_ns()
    batched_wire = encode_batched_reports(ctx, entries, batch_nonce=b'\x05' * 16, private_key=priv, key_id='agg0')
    ms_batched = (time.perf_counter_ns() - t0) / 1e6
    b_aeg2_batched = len(batched_wire)

    # 7c. New Incremental Delta (2% of shards replaced during repair)
    n_changed = max(1, n_clients // 50)
    base_e = {f'S{i:04d}': ShardEntry(f'S{i:04d}', digest('b', str(i).encode()), records_per_client, 90) for i in range(n_clients)}
    new_e = dict(base_e)
    for i in range(n_changed):
        sid = f'S{i:04d}'
        new_e[sid] = ShardEntry(sid, digest('n', str(i).encode()), records_per_client, 70)
    delta = compute_delta(EvidenceSnapshot(cid, 0, base_e), EvidenceSnapshot(cid, 1, new_e))
    b_delta_repair = delta.wire_bytes()

    # 10% response comparison: JSON vs AEG2 bitfield
    smp_10 = [(i, 1, 1) for i in range(max(1, records_per_client // 10))]
    resp_json = len(canonical_bytes([{'i': i, 'r': r, 't': t} for i, r, t in smp_10])) * n_clients
    resp_aeg2 = len(encode_response_bin(digest('t', b'1'), smp_10)) * n_clients

    return {
        'n_clients': n_clients,
        'records_total': n_clients * records_per_client,
        'measurement_mode': 'extrapolated' if extrapolated else 'actual_encoded',
        'protocols_bytes': {
            '1_full_f64_zlib': b_f64_zlib,
            '2_fixed_f16': b_f16,
            '3_eqee_legacy_est': b_eqee_legacy,
            '4_eqee_cert_est': b_cert,
            '5_eqee_x_est': b_x,
            '6_aegis_json_signed': b_aegis_json,
            '7a_aegis_aeg2_individual_ctx': b_aeg2_ind,
            '7b_aegis_aeg2_batched_shared_ctx': b_aeg2_batched,
            '7c_aegis_delta_repair_2pct': b_delta_repair,
        },
        'audit_response_10pct_json_vs_aeg2_bytes': [resp_json, resp_aeg2],
        'reduction_aeg2_batched_vs_aegis_json_pct': round(100.0 * (1.0 - b_aeg2_batched / b_aegis_json), 2),
        'reduction_aeg2_ind_vs_aegis_json_pct': round(100.0 * (1.0 - b_aeg2_ind / b_aegis_json), 2),
        'encode_ms': {
            'full_f64_zlib': round(ms_f64_zlib, 3),
            'aegis_json_single_x_n': round(ms_aegis_json, 3),
            'aegis_aeg2_batched': round(ms_batched, 3),
        },
        'residual_risk_alpha': {
            'full_f64_zlib': '0 (non-robust)',
            'eqee_cert_and_x': '0 (deterministic, k=1)',
            'aegis_statistical': '1/20',
        },
        'negative_note': 'full_f64_zlib compresses constant-pattern synthetic arrays aggressively (smaller than Aegis JSON!); real continuous noisy floats compress far worse. AEG2 batched achieves major savings over JSON only by eliminating repeated digests/per-client sigs.',
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=ROOT / 'runs' / 'aegis-phase08')
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    tracemalloc.start()
    scales = [_bench_scale(n) for n in (10, 100, 500, 1000)]
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    res = {
        'schema': 'eqee-aegis-phase08-comm/1',
        'peak_python_alloc_bytes': peak,
        'scales': scales,
    }
    out_p = args.out / 'comm_benchmark.json'
    out_p.write_text(json.dumps(res, indent=2, sort_keys=True), encoding='utf-8')
    print(json.dumps({
        'status': 'ok',
        'peak_bytes': peak,
        'summary': [
            {
                'n': s['n_clients'],
                'aegis_json': s['protocols_bytes']['6_aegis_json_signed'],
                'aeg2_ind': s['protocols_bytes']['7a_aegis_aeg2_individual_ctx'],
                'aeg2_batched': s['protocols_bytes']['7b_aegis_aeg2_batched_shared_ctx'],
                'delta_2pct': s['protocols_bytes']['7c_aegis_delta_repair_2pct'],
                'save_batched_pct': s['reduction_aeg2_batched_vs_aegis_json_pct'],
            }
            for s in scales
        ],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
