"""C03: Strict canonical JSON/UTF-8 serialization and bounded parser tests."""
import unittest

from eqee.aegis_canonical import canonical_bytes, parse_canonical


class AegisCanonicalJsonTests(unittest.TestCase):
    def test_sorted_compact_utf8(self):
        self.assertEqual(canonical_bytes({'b': 2, 'a': 1}), b'{"a":1,"b":2}')
        self.assertEqual(canonical_bytes({'z': 'é', 'a': [1, 2]}), '{"a":[1,2],"z":"é"}'.encode('utf-8'))

    def test_roundtrip_and_strict_rejections(self):
        data = b'{"a":1,"b":2}'
        self.assertEqual(parse_canonical(data, max_bytes=32), {'a': 1, 'b': 2})
        # Non-canonical ordering and whitespace rejected
        with self.assertRaises(ValueError):
            parse_canonical(b'{"b":2,"a":1}', max_bytes=64)
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a": 1}', max_bytes=64)
        # Duplicate keys rejected
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a":1,"a":2}', max_bytes=64)
        # NaN / Infinity rejected in both directions
        with self.assertRaises(ValueError):
            canonical_bytes({'a': float('nan')})
        with self.assertRaises(ValueError):
            canonical_bytes({'a': float('inf')})
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a":NaN}', max_bytes=64)
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a":Infinity}', max_bytes=64)
        # Oversized rejected (cap=8)
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a":1234}', max_bytes=8)
        # Empty, non-bytes, invalid UTF-8, non-string dict keys rejected
        for bad in (b'', '{"a":1}', b'\xff\xfe'):
            with self.assertRaises(ValueError):
                parse_canonical(bad, max_bytes=64)
        with self.assertRaises(ValueError):
            canonical_bytes({1: 'x'})
        with self.assertRaises(ValueError):
            canonical_bytes({'s': {1, 2}})
        with self.assertRaises(ValueError):
            parse_canonical(b'{"a":1}', max_bytes=0)
