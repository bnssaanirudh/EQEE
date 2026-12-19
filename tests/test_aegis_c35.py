"""C35: Complete proof-inclusive frame costs and exact-mode fallback comparison."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, encode_frame
from eqee.aegis_frontier import encode_open_request, encode_open_response
from eqee.aegis_planner import (
    exact_fallback_cost_bytes,
    plane_body_bytes,
    plane_opening_cost_bytes,
    prefer_exact_fallback,
)


class AegisProofCostTests(unittest.TestCase):
    def test_128_field_plane_body_and_full_header_cost(self):
        # 128 fields -> 16B packed bits + 16B salt + 32B digest = 64 bytes
        self.assertEqual(plane_body_bytes(128), 64)
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=128, context='c128')
        comm = commit_block(desc, tuple(i % 16 for i in range(128)), lambda p: bytes([p + 1]) * 16)
        req_payload = encode_open_request(request_id='r1', start_plane=0, end_plane=1, expected_root=comm.root)
        resp_payload = encode_open_response(request_id='r1', expected_root=comm.root, chunks=comm.chunks[:1])
        req_hdr = FrameHeader(PROTOCOL_VERSION, 'OPEN_REQUEST', 'a' * 64, 'coord', 1, 'ch', 'r1', 1, 0)
        resp_hdr = FrameHeader(PROTOCOL_VERSION, 'OPEN_RESPONSE', 'a' * 64, 's1', 1, 'ch', 'r1', 1, 0)
        actual_total = len(encode_frame(req_hdr, req_payload)) + len(encode_frame(resp_hdr, resp_payload))
        est = plane_opening_cost_bytes(
            field_count=128,
            planes=1,
            req_header_bytes=len(encode_frame(req_hdr, req_payload)) - len(req_payload),
            resp_header_bytes=len(encode_frame(resp_hdr, resp_payload)) - len(resp_payload),
            req_meta_bytes=len(req_payload),
            resp_meta_bytes=len(resp_payload) - len(comm.chunks[0].body_bytes),
        )
        self.assertEqual(est, actual_total)
        # When remaining planes cost more than exact raw bytes (e.g. 16 planes vs 8 bytes/field), prefer exact fallback
        self.assertTrue(prefer_exact_fallback(remaining_planes=16, field_count=1, raw_value_bytes=8))
        self.assertLess(exact_fallback_cost_bytes(1, 8), plane_opening_cost_bytes(1, 16))
