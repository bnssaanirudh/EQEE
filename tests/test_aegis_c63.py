"""C63-C65, C76-C78: Multi-path evidence, independence, intersection, equivocation, path frames."""
import unittest

from eqee.aegis_canonical import digest
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, sign_envelope
from eqee.aegis_paths import (
    EvidencePath,
    FixtureRecomputeAdapter,
    PATH_FRAME_DOMAIN,
    check_independent_reference,
    detect_equivocation,
    intersect_surviving_paths,
    path_frame_binding,
    verify_path_envelope,
)
from eqee.aegis_types import Interval
from eqee.signing import KeyRegistry, generate_private_key


class AegisPathsTests(unittest.TestCase):
    def _p(self, pid, sid, iv, deps, prov='org-a', lin='1' * 64, ver=1):
        return EvidencePath(pid, sid, ver, {'correct_count': iv}, frozenset(deps), prov, lin)

    def test_shared_domain_invalidation_and_independence_check(self):
        pa = self._p('pA', 'A', Interval(92, 94), {'R'}, prov='run-r')
        pb = self._p('pB', 'B', Interval(92, 94), {'R'}, prov='run-r')
        # Shared R invalidates both A and B simultaneously
        self.assertEqual(intersect_surviving_paths((pa,), field_name='correct_count', hard_domain=Interval(0, 100), failed_domains=frozenset({'R'})), (Interval(0, 100), 'missing_domain'))
        self.assertEqual(intersect_surviving_paths((pb,), field_name='correct_count', hard_domain=Interval(0, 100), failed_domains=frozenset({'R'})), (Interval(0, 100), 'missing_domain'))
        # Duplicate provenance or different data lineage rejected as independent ref
        self.assertEqual(check_independent_reference(pa, self._p('pA2', 'A', Interval(91, 95), {'W'}, prov='run-r'))[0], False)
        self.assertEqual(check_independent_reference(pa, self._p('pA2', 'A', Interval(91, 95), {'W'}, prov='run-w', lin='2' * 64))[0], False)
        self.assertEqual(check_independent_reference(pa, self._p('pA2', 'A', Interval(91, 95), {'W'}, prov='run-w'))[0], True)

    def test_intersection_contradiction_equivocation_and_fixture_adapter(self):
        p1 = self._p('p1', 'A', Interval(92, 94), {'R'}, prov='run-r')
        p2 = self._p('p2', 'A', Interval(93, 95), {'W'}, prov='run-w')
        self.assertEqual(intersect_surviving_paths((p1, p2), field_name='correct_count', hard_domain=Interval(0, 100)), (Interval(93, 94), 'ok'))
        p_bad = self._p('p3', 'A', Interval(98, 99), {'Q'}, prov='run-q')
        self.assertEqual(intersect_surviving_paths((p1, p_bad), field_name='correct_count', hard_domain=Interval(0, 100)), (None, 'contradiction'))
        # Equivocation: same path_id with conflicting bounds detected
        p1_alt = self._p('p1', 'A', Interval(50, 55), {'R'}, prov='run-r')
        self.assertEqual(detect_equivocation((p1, p1_alt)), ['p1'])
        # Fixture recompute adapter explicitly cannot certify real reference
        rec = FixtureRecomputeAdapter().recompute('A', 'ref-A', 93)
        self.assertFalse(rec.is_real_reference_certificate)
        self.assertEqual(rec.trust_mode, 'research_fixture')

    def test_path_specific_frame_rejects_cross_path_or_epoch_tamper(self):
        pa = self._p('pA', 'A', Interval(92, 94), {'R'}, prov='run-r', ver=2)
        pb = self._p('pB', 'A', Interval(92, 94), {'W'}, prov='run-w', ver=2)
        key = generate_private_key()
        reg = KeyRegistry(); reg.add('k1', key.public_key(), node='A', group='g')
        cid = 'a' * 64
        payload = digest(PATH_FRAME_DOMAIN, path_frame_binding(pa, cid, 1)).encode('ascii')
        hdr = FrameHeader(PROTOCOL_VERSION, 'ROOT', cid, 'A', 2, 'ch', 'rq', 1, 1)
        env = sign_envelope(hdr, payload, key, key_id='k1', node='A', group='g')
        self.assertTrue(verify_path_envelope(env, reg, path=pa, expected_contract_id=cid, expected_generation=1))
        self.assertFalse(verify_path_envelope(env, reg, path=pb, expected_contract_id=cid, expected_generation=1))
        self.assertFalse(verify_path_envelope(env, reg, path=pa, expected_contract_id=cid, expected_generation=2))
