"""C26: Typed ROOT / OPEN_REQUEST / OPEN_RESPONSE payloads and bounded framing."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, decode_frame, encode_frame
from eqee.aegis_frontier import (
    decode_open_request,
    decode_open_response,
    decode_root_payload,
    encode_open_request,
    encode_open_response,
    encode_root_payload,
)
from eqee.aegis_types import Limits


class AegisTypedFramesTests(unittest.TestCase):
    def test_root_and_open_roundtrip_and_context_rejections(self):
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=2, context='ctx:1')
        comm = commit_block(desc, (5, 9), lambda p: bytes([p + 1]) * 16)
        root_bytes = encode_root_payload(desc, comm.root, source_version=1, support=2)
        hdr = FrameHeader(PROTOCOL_VERSION, 'ROOT', 'a' * 64, 'S1', 1, 'ch', 'rq', 1, 0)
        wire = encode_frame(hdr, root_bytes)
        dh, dp = decode_frame(wire)
        got = decode_root_payload(dp, expected_context='ctx:1', expected_version=1)
        self.assertEqual(got['root'], comm.root)
        self.assertGreater(len(wire), len(root_bytes))  # overhead accounted
        with self.assertRaises(ValueError):
            decode_root_payload(dp, expected_context='wrong', expected_version=1)
        with self.assertRaises(ValueError):
            decode_root_payload(dp, expected_context='ctx:1', expected_version=2)

        req_bytes = encode_open_request(request_id='r1', start_plane=0, end_plane=2, expected_root=comm.root)
        req = decode_open_request(req_bytes, expected_request_id='r1', expected_root=comm.root)
        self.assertEqual((req['start_plane'], req['end_plane']), (0, 2))
        with self.assertRaises(ValueError):
            decode_open_request(req_bytes, expected_request_id='wrong', expected_root=comm.root)
        with self.assertRaises(ValueError):
            encode_open_request(request_id='r1', start_plane=2, end_plane=1, expected_root=comm.root)

        resp_bytes = encode_open_response(request_id='r1', expected_root=comm.root, chunks=comm.chunks[:2])
        resp = decode_open_response(resp_bytes, expected_request_id='r1', expected_root=comm.root, descriptor=desc)
        self.assertEqual(len(resp['chunks']), 2)
        with self.assertRaises(ValueError):
            decode_open_response(resp_bytes, expected_request_id='r2', expected_root=comm.root, descriptor=desc)
        with self.assertRaises(ValueError):
            decode_open_response(resp_bytes + b'\x00', expected_request_id='r1', expected_root=comm.root, descriptor=desc)
        with self.assertRaises(ValueError):
            decode_open_response(resp_bytes, expected_request_id='r1', expected_root=comm.root, descriptor=desc, limits=Limits(max_wire_bytes=10))
