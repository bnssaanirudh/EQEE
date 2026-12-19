"""C59: Local application-byte and timing fixture experiment for CERT openings.

Measures actual encoded eqee-aegis/1 frame bytes (requests + responses + headers
+ salts + digests) vs full-opening baseline on constructed 10-client fixtures.
Records negative results honestly; no network/TLS/wire claims are made.
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import platform
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_constraints import compile_accuracy_constraint
from eqee.aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from eqee.aegis_controller import CertController
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, encode_frame
from eqee.aegis_frontier import encode_open_request, encode_open_response
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_types import DecisionStatus, Interval


def run_fixture(true_correct: int, label: str) -> dict[str, object]:
    shards = tuple(
        ShardSpec(f'S{i}', tuple(f'm-{i}-{j:02d}' for j in range(100)),
                  (FieldSpec('correct_count', Interval(0, 100), Fraction(1), True),))
        for i in range(10)
    )
    acc = compile_accuracy_constraint('acc_ge_4_5', shards, Fraction(4, 5))
    contract = EvaluationContractV1(
        tenant_id='phase03-bench', round_id=f'bench-{label}', generation=0,
        baseline_digest=hashlib.sha256(b'b').hexdigest(),
        model_digest=hashlib.sha256(b'm').hexdigest(),
        dataset_manifest_digest=hashlib.sha256(b'd').hexdigest(),
        evaluator_digest=hashlib.sha256(b'e').hexdigest(),
        preprocessing_digest=hashlib.sha256(b'p').hexdigest(),
        shards=shards, expected_members=tuple(m for s in shards for m in s.members),
        constraints=(acc,), failure_policy='single_unit', risk_horizon='bench',
        risk_budget=Fraction(0), issued_at=1, expires_at=1000,
    )
    units = tuple(FailureUnit(f'u{i}', (f'S{i}',)) for i in range(10))
    comms = {}
    for i in range(10):
        desc = BlockDescriptor(width=7, offset=0, scale=Fraction(1), count=1, context=f'b:{label}:S{i}')
        comms[f'S{i}'] = commit_block(desc, (true_correct,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x22' * 14)

    # Full baseline: open all 7 planes per client in one batch response each
    t0 = time.perf_counter()
    full_bytes = 0
    for i in range(10):
        sid = f'S{i}'
        req_p = encode_open_request(request_id=f'full-{sid}', start_plane=0, end_plane=7, expected_root=comms[sid].root)
        resp_p = encode_open_response(request_id=f'full-{sid}', expected_root=comms[sid].root, chunks=comms[sid].chunks)
        req_h = FrameHeader(PROTOCOL_VERSION, 'OPEN_REQUEST', contract.contract_id, 'coord', 1, 'ch', f'full-{sid}', 1, 0)
        resp_h = FrameHeader(PROTOCOL_VERSION, 'OPEN_RESPONSE', contract.contract_id, sid, 1, 'ch', f'full-{sid}', 1, 0)
        full_bytes += len(encode_frame(req_h, req_p)) + len(encode_frame(resp_h, resp_p))
    full_ms = (time.perf_counter() - t0) * 1000.0

    # Progressive 1-plane-at-a-time CERT loop
    t1 = time.perf_counter()
    ctrl = CertController(contract, units, k=1, field_names=('correct_count',))
    for sid, comm in comms.items():
        ctrl.register_root(sid, version=1, descriptor=comm.descriptor, root=comm.root)
    prog_bytes = 0
    openings = 0
    while True:
        ev = ctrl.evaluate()
        if ev.robust_status != DecisionStatus.ABSTAIN:
            break
        act = ctrl.plan_next(byte_budget=1_000_000, cpu_budget=60.0, seconds_left=60.0, iterations_left=100)
        if act is None:
            break
        sid = act.shard_id
        plane = ctrl.registry.frontier(sid).opened_planes
        req_id = f'p-{sid}-{plane}'
        req_p = encode_open_request(request_id=req_id, start_plane=plane, end_plane=plane + 1, expected_root=comms[sid].root)
        resp_p = encode_open_response(request_id=req_id, expected_root=comms[sid].root, chunks=(comms[sid].chunks[plane],))
        req_h = FrameHeader(PROTOCOL_VERSION, 'OPEN_REQUEST', contract.contract_id, 'coord', 1, 'ch', req_id, openings + 1, 0)
        resp_h = FrameHeader(PROTOCOL_VERSION, 'OPEN_RESPONSE', contract.contract_id, sid, 1, 'ch', req_id, openings + 1, 0)
        prog_bytes += len(encode_frame(req_h, req_p)) + len(encode_frame(resp_h, resp_p))
        ctrl.apply_opening(sid, expected_version=1, chunks=(comms[sid].chunks[plane],))
        openings += 1
    prog_ms = (time.perf_counter() - t1) * 1000.0
    final_ev = ctrl.evaluate()
    return {
        'label': label,
        'per_client_correct': true_correct,
        'robust_status': final_ev.robust_status.value,
        'openings_performed': openings,
        'full_batch_planes': 70,
        'progressive_app_bytes': prog_bytes,
        'full_batch_app_bytes': full_bytes,
        'byte_ratio_prog_vs_full': round(prog_bytes / full_bytes, 4),
        'progressive_ms': round(prog_ms, 3),
        'full_batch_ms': round(full_ms, 3),
        'note': 'Negative byte ratio >1.0 indicates per-plane request/response headers outweighed plane savings for 1-field blocks.',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    cases = [
        run_fixture(99, 'clear_high_99'),
        run_fixture(92, 'moderate_92'),
        run_fixture(89, 'tight_abstain_89'),
    ]
    report = {
        'schema_version': 1,
        'scope': 'Constructed 10-client application-byte/timing fixture (NO network/TLS/wire/real-model claims).',
        'python': platform.python_version(),
        'platform': platform.platform(),
        'cases': cases,
    }
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
