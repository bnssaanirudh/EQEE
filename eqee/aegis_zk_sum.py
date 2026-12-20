"""EQEE-X Aegis Pedersen + CDS94 1-out-of-2 NIZK binary-sum proof backend (C152 / C124).

Cryptographic construction (using maintained `ecdsa` NIST P-256 arithmetic):
  - Group: NIST P-256 (prime order n, generator G).
  - Second generator H: deterministic nothing-up-my-sleeve SHA-256 hash-to-curve
    ('eqee-aegis/2:pedersen-H:v1'); discrete log log_G(H) is unknown.
  - Per-bit commitment: C_i = b_i * G + r_i * H with CSPRNG r_i in Z_n.
  - Per-bit validity: Cramer-Damgard-Schoenmakers (CDS94) Fiat-Shamir
    1-out-of-2 OR-proof showing C_i opens to 0 OR 1 without revealing b_i.
  - Aggregate sum consistency: homomorphic C_sum = sum(C_i) - R * G = (sum r_i) * H
    with Schnorr knowledge-of-opening proof bound to (contract_id, model_digest,
    report_root, N, R, commitments_root).

Honest cryptographic scope:
  - Honest-verifier zero knowledge (HVZK) in the Random Oracle Model (SHA-256)
    under the Discrete Log assumption on NIST P-256.
  - Proves binary validity (b_i in {0, 1}) and exact sum (sum b_i == R).
  - Does NOT prove the prover honestly ran ML inference to produce b_i, nor does
    it make R differentially private.
"""
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import time
from typing import Sequence

from ecdsa import NIST256p
from ecdsa.ellipticcurve import Point, INFINITY

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex

_CURVE = NIST256p.curve
_P = _CURVE.p()
_A = _CURVE.a()
_B = _CURVE.b()
_G = NIST256p.generator
_N = NIST256p.order
_TAG_H = b'eqee-aegis/2:pedersen-H:v1'
_TAG_BIT_CH = b'eqee-aegis/2:cds94-bit:'
_TAG_SUM_CH = b'eqee-aegis/2:sum-schnorr:'
_TAG_ROOT = 'eqee-aegis/2:pedersen-commits-root'


def _point_to_compressed(pt: Point) -> bytes:
    if pt == INFINITY:
        return b'\x00' * 33
    prefix = b'\x02' if (pt.y() % 2 == 0) else b'\x03'
    return prefix + pt.x().to_bytes(32, 'big')


def _compressed_to_point(raw: bytes) -> Point:
    if type(raw) is not bytes or len(raw) != 33:
        raise ValueError('compressed EC point must be 33 bytes')
    if raw == b'\x00' * 33:
        return INFINITY
    prefix = raw[0]
    if prefix not in (2, 3):
        raise ValueError('invalid compressed point prefix')
    x = int.from_bytes(raw[1:], 'big')
    if not (0 <= x < _P):
        raise ValueError('point x coordinate out of field')
    rhs = (pow(x, 3, _P) + _A * x + _B) % _P
    # P-256 has p % 4 == 3, so sqrt is pow(rhs, (p+1)//4, p).
    y = pow(rhs, (_P + 1) // 4, _P)
    if (y * y) % _P != rhs:
        raise ValueError('compressed point not on NIST P-256 curve')
    if (y % 2) != (prefix & 1):
        y = _P - y
    return Point(_CURVE, x, y, _N)


def _derive_generator_h() -> Point:
    for ctr in range(1000):
        h = hashlib.sha256(_TAG_H + ctr.to_bytes(4, 'big')).digest()
        x = int.from_bytes(h, 'big') % _P
        rhs = (pow(x, 3, _P) + _A * x + _B) % _P
        y = pow(rhs, (_P + 1) // 4, _P)
        if (y * y) % _P == rhs:
            pt = Point(_CURVE, x, y, _N)
            if pt != INFINITY and pt != _G:
                return pt
    raise RuntimeError('failed to derive second generator H')


_H = _derive_generator_h()


def _hash_scalar(tag: bytes, *parts: bytes) -> int:
    h = hashlib.sha256(tag)
    for part in parts:
        h.update(len(part).to_bytes(4, 'big'))
        h.update(part)
    return int.from_bytes(h.digest(), 'big') % _N


def _rand_scalar() -> int:
    return secrets.randbelow(_N - 1) + 1


@dataclass(frozen=True)
class BinarySumProof:
    contract_id: str
    model_digest: str
    report_root: str
    sample_count: int
    claimed_correct: int
    commitments_root: str
    commitments: tuple[bytes, ...]  # 33 B each
    bit_proofs: tuple[tuple[bytes, bytes, int, int, int], ...]  # (A0, A1, e0, s0, s1)
    sum_A: bytes  # 33 B
    sum_s: int
    scheme: str = 'nistp256_pedersen_cds94_hvzk'

    def serialized_bytes(self) -> int:
        # 33*N commitments + (33+33+32+32+32)*N bit proofs + (33+32) sum proof + 96 B context hashes
        return 96 + 8 + len(self.commitments) * 33 + len(self.bit_proofs) * 162 + 65


def prove_binary_sum(
    bits: Sequence[int],
    *,
    contract_id: str,
    model_digest: str,
    report_root: str,
) -> tuple[BinarySumProof, float]:
    """Generate a genuine HVZK proof of b_i in {0,1} and sum(b_i) == R; returns (proof, gen_ms)."""
    t0 = time.perf_counter_ns()
    for nm, val in (('contract_id', contract_id), ('model_digest', model_digest), ('report_root', report_root)):
        if not is_sha256_hex(val):
            raise ValueError(f'{nm} must be lowercase SHA-256 hex')
    if not bits:
        raise ValueError('bits must be nonempty')
    n_len = len(bits)
    ctx_b = bytes.fromhex(contract_id) + bytes.fromhex(model_digest) + bytes.fromhex(report_root)

    commitments: list[bytes] = []
    bit_proofs: list[tuple[bytes, bytes, int, int, int]] = []
    r_sum = 0
    total_r = 0
    for idx, b in enumerate(bits):
        if type(b) is not int or b not in (0, 1):
            raise ValueError('bit must be strict int 0 or 1')
        r = _rand_scalar()
        r_sum = (r_sum + r) % _N
        total_r += b
        c_pt = (r * _H) if b == 0 else (_G + r * _H)
        c_raw = _point_to_compressed(c_pt)
        commitments.append(c_raw)
        idx_b = idx.to_bytes(4, 'big')
        if b == 0:
            e1 = _rand_scalar()
            s1 = _rand_scalar()
            a1_pt = s1 * _H + ((-e1) % _N) * (c_pt + (-1) * _G)
            k0 = _rand_scalar()
            a0_pt = k0 * _H
            a0_raw = _point_to_compressed(a0_pt)
            a1_raw = _point_to_compressed(a1_pt)
            e = _hash_scalar(_TAG_BIT_CH, ctx_b, idx_b, c_raw, a0_raw, a1_raw)
            e0 = (e - e1) % _N
            s0 = (k0 + e0 * r) % _N
        else:
            e0 = _rand_scalar()
            s0 = _rand_scalar()
            a0_pt = s0 * _H + ((-e0) % _N) * c_pt
            k1 = _rand_scalar()
            a1_pt = k1 * _H
            a0_raw = _point_to_compressed(a0_pt)
            a1_raw = _point_to_compressed(a1_pt)
            e = _hash_scalar(_TAG_BIT_CH, ctx_b, idx_b, c_raw, a0_raw, a1_raw)
            e1 = (e - e0) % _N
            s1 = (k1 + e1 * r) % _N
        bit_proofs.append((a0_raw, a1_raw, e0, s0, s1))

    commits_root = digest(_TAG_ROOT, b''.join(commitments))
    k_sum = _rand_scalar()
    sum_a_raw = _point_to_compressed(k_sum * _H)
    e_sum = _hash_scalar(
        _TAG_SUM_CH, ctx_b, n_len.to_bytes(4, 'big'), total_r.to_bytes(4, 'big'),
        bytes.fromhex(commits_root), sum_a_raw,
    )
    sum_s = (k_sum + e_sum * r_sum) % _N
    gen_ms = (time.perf_counter_ns() - t0) / 1e6
    proof = BinarySumProof(
        contract_id=contract_id, model_digest=model_digest, report_root=report_root,
        sample_count=n_len, claimed_correct=total_r, commitments_root=commits_root,
        commitments=tuple(commitments), bit_proofs=tuple(bit_proofs),
        sum_A=sum_a_raw, sum_s=sum_s,
    )
    return proof, gen_ms


def verify_binary_sum(
    proof: BinarySumProof,
    *,
    expected_contract_id: str,
    expected_model_digest: str,
    expected_report_root: str,
    expected_claimed_correct: int | None = None,
) -> tuple[bool, str, float]:
    """Verify every CDS94 1-out-of-2 bit proof and homomorphic sum opening."""
    t0 = time.perf_counter_ns()
    if type(proof) is not BinarySumProof:
        return False, 'invalid_proof_type', (time.perf_counter_ns() - t0) / 1e6
    if proof.scheme != 'nistp256_pedersen_cds94_hvzk':
        return False, 'unsupported_proof_scheme', (time.perf_counter_ns() - t0) / 1e6
    if (
        proof.contract_id != expected_contract_id
        or proof.model_digest != expected_model_digest
        or proof.report_root != expected_report_root
    ):
        return False, 'context_mismatch', (time.perf_counter_ns() - t0) / 1e6
    if expected_claimed_correct is not None and proof.claimed_correct != expected_claimed_correct:
        return False, 'claimed_correct_mismatch', (time.perf_counter_ns() - t0) / 1e6
    if len(proof.commitments) != proof.sample_count or len(proof.bit_proofs) != proof.sample_count:
        return False, 'length_mismatch', (time.perf_counter_ns() - t0) / 1e6
    commits_root = digest(_TAG_ROOT, b''.join(proof.commitments))
    if not hmac.compare_digest(commits_root, proof.commitments_root):
        return False, 'commitments_root_mismatch', (time.perf_counter_ns() - t0) / 1e6

    ctx_b = bytes.fromhex(proof.contract_id) + bytes.fromhex(proof.model_digest) + bytes.fromhex(proof.report_root)
    c_acc = INFINITY
    try:
        for idx in range(proof.sample_count):
            c_raw = proof.commitments[idx]
            c_pt = _compressed_to_point(c_raw)
            a0_raw, a1_raw, e0, s0, s1 = proof.bit_proofs[idx]
            a0_pt = _compressed_to_point(a0_raw)
            a1_pt = _compressed_to_point(a1_raw)
            if not (0 <= e0 < _N and 0 <= s0 < _N and 0 <= s1 < _N):
                return False, 'scalar_out_of_range', (time.perf_counter_ns() - t0) / 1e6
            e = _hash_scalar(_TAG_BIT_CH, ctx_b, idx.to_bytes(4, 'big'), c_raw, a0_raw, a1_raw)
            e1 = (e - e0) % _N
            if s0 * _H != a0_pt + e0 * c_pt:
                return False, f'cds94_branch0_fail:{idx}', (time.perf_counter_ns() - t0) / 1e6
            if s1 * _H != a1_pt + e1 * (c_pt + (-1) * _G):
                return False, f'cds94_branch1_fail:{idx}', (time.perf_counter_ns() - t0) / 1e6
            c_acc = c_acc + c_pt
        c_sum = c_acc + (-(proof.claimed_correct % _N)) * _G
        sum_a_pt = _compressed_to_point(proof.sum_A)
        if not (0 <= proof.sum_s < _N):
            return False, 'sum_scalar_out_of_range', (time.perf_counter_ns() - t0) / 1e6
        e_sum = _hash_scalar(
            _TAG_SUM_CH, ctx_b, proof.sample_count.to_bytes(4, 'big'),
            proof.claimed_correct.to_bytes(4, 'big'), bytes.fromhex(commits_root), proof.sum_A,
        )
        if proof.sum_s * _H != sum_a_pt + e_sum * c_sum:
            return False, 'sum_opening_fail', (time.perf_counter_ns() - t0) / 1e6
    except ValueError as exc:
        return False, f'ec_decode_fail:{exc}', (time.perf_counter_ns() - t0) / 1e6
    return True, 'verified_hvzk_pedersen_cds94', (time.perf_counter_ns() - t0) / 1e6


def prove_binary_sum_for_report(
    bits: Sequence[int],
    *,
    shard_id: str,
    members: Sequence[str],
    contract_id: str,
    model_digest: str,
    dataset_manifest_digest: str,
    evaluator_digest: str,
    preprocessing_digest: str,
    generation: int,
    runtime_domain: str,
    commitment_domain: str,
    manifest_domain: str,
    private_key=None,
    key_id: str = '',
    node: str = '',
    group: str = '',
):
    """Commit to bits FIRST, bind commitments_root INTO report_root & Ed25519 signature, then prove.

    Closes the vector-substitution attack: a prover cannot reuse an honest
    report_root with a CDS94 proof over a different bit vector because the
    signed report_root itself commits directly to commitments_root.
    """
    from .aegis_report import build_zk_bound_report, sign_report

    t0 = time.perf_counter_ns()
    if not bits or len(bits) != len(members):
        raise ValueError('bits must be nonempty and match members length')
    n_len = len(bits)
    commitments: list[bytes] = []
    blindings: list[int] = []
    bit_vals: list[int] = []
    for b in bits:
        if type(b) is not int or b not in (0, 1):
            raise ValueError('bit must be strict int 0 or 1')
        r = _rand_scalar()
        blindings.append(r)
        bit_vals.append(b)
        c_pt = (r * _H) if b == 0 else (_G + r * _H)
        commitments.append(_point_to_compressed(c_pt))
    total_r = sum(bit_vals)
    commits_root = digest(_TAG_ROOT, b''.join(commitments))

    report = build_zk_bound_report(
        shard_id=shard_id, members=members, sample_count=n_len, claimed_correct=total_r,
        commitments_root=commits_root, contract_id=contract_id, model_digest=model_digest,
        dataset_manifest_digest=dataset_manifest_digest, evaluator_digest=evaluator_digest,
        preprocessing_digest=preprocessing_digest, generation=generation,
        runtime_domain=runtime_domain, commitment_domain=commitment_domain,
        manifest_domain=manifest_domain,
    )
    if private_key is not None:
        report = sign_report(report, private_key, key_id=key_id, node=node, group=group)

    ctx_b = bytes.fromhex(contract_id) + bytes.fromhex(model_digest) + bytes.fromhex(report.report_root)
    bit_proofs: list[tuple[bytes, bytes, int, int, int]] = []
    r_sum = 0
    for idx, (b, r, c_raw) in enumerate(zip(bit_vals, blindings, commitments)):
        r_sum = (r_sum + r) % _N
        c_pt = _compressed_to_point(c_raw)
        idx_b = idx.to_bytes(4, 'big')
        if b == 0:
            e1 = _rand_scalar()
            s1 = _rand_scalar()
            a1_pt = s1 * _H + ((-e1) % _N) * (c_pt + (-1) * _G)
            k0 = _rand_scalar()
            a0_raw = _point_to_compressed(k0 * _H)
            a1_raw = _point_to_compressed(a1_pt)
            e = _hash_scalar(_TAG_BIT_CH, ctx_b, idx_b, c_raw, a0_raw, a1_raw)
            e0 = (e - e1) % _N
            s0 = (k0 + e0 * r) % _N
        else:
            e0 = _rand_scalar()
            s0 = _rand_scalar()
            a0_pt = s0 * _H + ((-e0) % _N) * c_pt
            k1 = _rand_scalar()
            a0_raw = _point_to_compressed(a0_pt)
            a1_raw = _point_to_compressed(k1 * _H)
            e = _hash_scalar(_TAG_BIT_CH, ctx_b, idx_b, c_raw, a0_raw, a1_raw)
            e1 = (e - e0) % _N
            s1 = (k1 + e1 * r) % _N
        bit_proofs.append((a0_raw, a1_raw, e0, s0, s1))

    k_sum = _rand_scalar()
    sum_a_raw = _point_to_compressed(k_sum * _H)
    e_sum = _hash_scalar(
        _TAG_SUM_CH, ctx_b, n_len.to_bytes(4, 'big'), total_r.to_bytes(4, 'big'),
        bytes.fromhex(commits_root), sum_a_raw,
    )
    sum_s = (k_sum + e_sum * r_sum) % _N
    gen_ms = (time.perf_counter_ns() - t0) / 1e6
    proof = BinarySumProof(
        contract_id=contract_id, model_digest=model_digest, report_root=report.report_root,
        sample_count=n_len, claimed_correct=total_r, commitments_root=commits_root,
        commitments=tuple(commitments), bit_proofs=tuple(bit_proofs),
        sum_A=sum_a_raw, sum_s=sum_s,
    )
    return proof, report, tuple(blindings), gen_ms


def verify_binary_sum_against_report(
    proof: BinarySumProof,
    report,
    key_registry,
    *,
    expected_members: Sequence[str] | None = None,
) -> tuple[bool, str, float]:
    """Verify ZK proof is cryptographically bound to the EXACT signed report vector root."""
    from .aegis_report import BinaryScoreReport, _compute_report_root, members_digest, verify_report_signature

    t0 = time.perf_counter_ns()
    if type(report) is not BinaryScoreReport:
        return False, 'invalid_report_type', (time.perf_counter_ns() - t0) / 1e6
    if not report.uses_zk_sum_proof or report.sum_proof_mode != 'nistp256_pedersen_cds94_hvzk':
        return False, 'report_not_zk_bound', (time.perf_counter_ns() - t0) / 1e6
    if report.packed_bits != b'':
        return False, 'zk_report_must_not_embed_plaintext_bits', (time.perf_counter_ns() - t0) / 1e6
    if proof.sample_count != report.sample_count:
        return False, 'sample_count_mismatch', (time.perf_counter_ns() - t0) / 1e6
    if not report.commitments_root or not is_sha256_hex(report.commitments_root):
        return False, 'missing_commitments_root_binding', (time.perf_counter_ns() - t0) / 1e6
    if expected_members is not None:
        if len(expected_members) != report.sample_count or not hmac.compare_digest(members_digest(expected_members), report.members_hash):
            return False, 'member_manifest_mismatch', (time.perf_counter_ns() - t0) / 1e6
    if not verify_report_signature(report, key_registry):
        return False, 'invalid_or_missing_report_signature', (time.perf_counter_ns() - t0) / 1e6
    recomputed_root = _compute_report_root(
        shard_id=report.shard_id, contract_id=report.contract_id,
        model_digest=report.model_digest, dataset_manifest_digest=report.dataset_manifest_digest,
        evaluator_digest=report.evaluator_digest, preprocessing_digest=report.preprocessing_digest,
        generation=report.generation, sample_count=report.sample_count,
        claimed_correct=report.claimed_correct, members_hash=report.members_hash,
        packed_bits=report.packed_bits, runtime_domain=report.runtime_domain,
        commitment_domain=report.commitment_domain, manifest_domain=report.manifest_domain,
        commitments_root=report.commitments_root,
    )
    if not hmac.compare_digest(recomputed_root, report.report_root):
        return False, 'report_root_commitments_mismatch', (time.perf_counter_ns() - t0) / 1e6
    if not hmac.compare_digest(proof.commitments_root, report.commitments_root):
        return False, 'proof_vector_not_bound_to_report_root', (time.perf_counter_ns() - t0) / 1e6
    ok, rsn, _ = verify_binary_sum(
        proof,
        expected_contract_id=report.contract_id,
        expected_model_digest=report.model_digest,
        expected_report_root=report.report_root,
        expected_claimed_correct=report.claimed_correct,
    )
    return ok, rsn, (time.perf_counter_ns() - t0) / 1e6


def verify_vector_matches_commitments(
    bits: Sequence[int], blindings: Sequence[int], proof: BinarySumProof
) -> bool:
    """Explicit opening check (for audit/debug; revealing blindings drops hiding)."""
    if len(bits) != proof.sample_count or len(blindings) != proof.sample_count:
        return False
    for b, r, c_raw in zip(bits, blindings, proof.commitments):
        if type(b) is not int or b not in (0, 1) or type(r) is not int:
            return False
        expected = _point_to_compressed((r * _H) if b == 0 else (_G + r * _H))
        if not hmac.compare_digest(expected, c_raw):
            return False
    return True
