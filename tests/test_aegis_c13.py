"""C13: Bounded binary encode_frame / decode_frame with zero compression in P01."""
import unittest

from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, decode_frame, encode_frame
from eqee.aegis_types import Limits


class AegisFrameWireTests(unittest.TestCase):
    def _header(self):
        return FrameHeader(
            protocol=PROTOCOL_VERSION, kind='OPEN_RESPONSE',
            contract_id='b' * 64, source_id='s1', source_version=2,
            challenge='ch', request_id='rq', sequence=3, generation=1,
        )

    def test_exact_roundtrip_and_limits(self):
        hdr = self._header()
        payload = b'\x00\x01\x02hello'
        wire = encode_frame(hdr, payload)
        got_hdr, got_payload = decode_frame(wire)
        self.assertEqual(got_hdr, hdr)
        self.assertEqual(got_payload, payload)

        # Truncated frame rejected
        with self.assertRaises(ValueError):
            decode_frame(wire[:-1])
        # Trailing extra byte rejected
        with self.assertRaises(ValueError):
            decode_frame(wire + b'\x00')
        # Oversized wire rejected before JSON decode
        with self.assertRaises(ValueError):
            decode_frame(wire, Limits(max_wire_bytes=len(wire) - 1))
        with self.assertRaises(ValueError):
            encode_frame(hdr, b'x' * 500, Limits(max_wire_bytes=200))
        # Legacy EQEE frame magic explicitly rejected
        with self.assertRaises(ValueError):
            decode_frame(b'EQEE\x01\x00\x00\x00\x00\x04test')
        # Invalid length header rejected
        with self.assertRaises(ValueError):
            decode_frame(b'AEG1\x00\x00\x00\xff\x00\x00\x00\x00{}')
        # Non-bytes rejected
        with self.assertRaises(ValueError):
            decode_frame('not-bytes')
        with self.assertRaises(ValueError):
            encode_frame(hdr, 'not-bytes')
