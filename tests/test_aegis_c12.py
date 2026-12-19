"""C12: FrameHeader validation and canonical roundtrip."""
import unittest

from eqee.aegis_frames import FRAME_KINDS, FrameHeader, PROTOCOL_VERSION


def make_header(**overrides):
    defaults = dict(
        protocol=PROTOCOL_VERSION,
        kind='ROOT',
        contract_id='a' * 64,
        source_id='shard-1',
        source_version=1,
        challenge='chal-1',
        request_id='req-1',
        sequence=1,
        generation=0,
    )
    defaults.update(overrides)
    return FrameHeader(**defaults)


class AegisFrameHeaderTests(unittest.TestCase):
    def test_valid_kinds_and_roundtrip(self):
        self.assertEqual(FRAME_KINDS, frozenset({
            'CONTRACT', 'ROOT', 'OPEN_REQUEST', 'OPEN_RESPONSE', 'REVOKE', 'RECEIPT',
        }))
        for kind in sorted(FRAME_KINDS):
            hdr = make_header(kind=kind)
            self.assertEqual(FrameHeader.from_dict(hdr.to_dict()), hdr)

    def test_invalid_protocol_kind_ids_seq_generation_rejected(self):
        for kwargs in (
            {'protocol': 'eqee-aegis/2'},
            {'kind': 'UNKNOWN'},
            {'contract_id': 'bad'},
            {'source_id': ''},
            {'challenge': 'x' * 129},
            {'request_id': 'bad\nid'},
            {'source_version': -1},
            {'source_version': True},
            {'sequence': 0},
            {'sequence': -2},
            {'sequence': False},
            {'generation': -1},
            {'generation': True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                make_header(**kwargs)
        # Unknown key in dict rejected
        d = make_header().to_dict()
        d['extra'] = 1
        with self.assertRaises(ValueError):
            FrameHeader.from_dict(d)
