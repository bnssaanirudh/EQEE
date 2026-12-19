"""C39: Deterministic fuzz / property tests enforcing hard caps and roundtrip integrity."""
from fractions import Fraction
import random
import unittest

from eqee.aegis_canonical import canonical_bytes, parse_canonical, parse_fraction
from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, decode_frame, encode_frame
from eqee.aegis_frontier import decode_open_response, encode_open_response
from eqee.aegis_types import Limits


class AegisFuzzPropertyTests(unittest.TestCase):
    def test_malformed_frames_and_inputs_reject_boundedly(self):
        rng = random.Random(20261239)
        lim = Limits(max_wire_bytes=2048)
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=8, context='fuzz:1')
        comm = commit_block(desc, tuple(rng.randrange(16) for _ in range(8)), lambda p: rng.randbytes(16))

        # 300 random malformed byte buffers must reject with ValueError (never crash)
        for _ in range(300):
            raw = rng.randbytes(rng.randint(0, 300))
            with self.assertRaises(ValueError):
                decode_frame(raw, lim)
            with self.assertRaises(ValueError):
                parse_canonical(raw, max_bytes=256)
            with self.assertRaises(ValueError):
                decode_open_response(raw, expected_request_id='r1', expected_root=comm.root, descriptor=desc, limits=lim)

        # 100 valid random frame roundtrips succeed
        for i in range(100):
            hdr = FrameHeader(
                PROTOCOL_VERSION,
                rng.choice(('CONTRACT', 'ROOT', 'OPEN_REQUEST', 'OPEN_RESPONSE', 'REVOKE', 'RECEIPT')),
                comm.root, f'src-{i}', i, f'ch-{i}', f'rq-{i}', i + 1, i % 3,
            )
            payload = rng.randbytes(rng.randint(0, 256))
            wire = encode_frame(hdr, payload, lim)
            dh, dp = decode_frame(wire, lim)
            self.assertEqual((dh, dp), (hdr, payload))
            # Mutate one random byte -> must fail decode or yield strictly different payload only
            if len(wire) > 12:
                pos = rng.randrange(len(wire))
                mutated = bytearray(wire)
                mutated[pos] ^= 0x01
                if pos < 12:
                    with self.assertRaises(ValueError):
                        decode_frame(bytes(mutated), lim)
                else:
                    try:
                        mh, mp = decode_frame(bytes(mutated), lim)
                    except ValueError:
                        pass
                    else:
                        self.assertNotEqual((mh, mp), (hdr, payload))
        # Valid open response roundtrip
        resp = encode_open_response(request_id='r1', expected_root=comm.root, chunks=comm.chunks[:2], limits=lim)
        parsed = decode_open_response(resp, expected_request_id='r1', expected_root=comm.root, descriptor=desc, limits=lim)
        self.assertEqual(len(parsed['chunks']), 2)
        # Non-reduced random rationals rejected
        for k in range(2, 20):
            with self.assertRaises(ValueError):
                parse_fraction([k, k * 2])
