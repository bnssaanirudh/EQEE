"""C04: Canonical Fraction serialization and length-delimited domain digests."""
from fractions import Fraction
import unittest

from eqee.aegis_canonical import digest, fraction_pair, parse_fraction


class AegisCanonicalFractionDigestTests(unittest.TestCase):
    def test_fraction_canonical_reduction_and_rejections(self):
        self.assertEqual(fraction_pair(Fraction(2, 4)), [1, 2])
        self.assertEqual(fraction_pair(Fraction(-6, 4)), [-3, 2])
        self.assertEqual(fraction_pair(Fraction(0, 5)), [0, 1])
        self.assertEqual(parse_fraction([1, 2]), Fraction(1, 2))
        self.assertEqual(parse_fraction([0, 1]), Fraction(0, 1))
        self.assertEqual(parse_fraction([-3, 2]), Fraction(-3, 2))
        # Incoming noncanonical, zero denominator, negative denominator, bool rejected
        for bad in (
            [2, 4], [0, 2], [1, 0], [1, -2], [-1, -2],
            [True, 1], [1, True], [False, 1],
            (1, 2), [1.0, 2], ['1', 2], [1], [1, 2, 3], '1/2',
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_fraction(bad)
        for bad in (0.5, 1, True, '1/2'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fraction_pair(bad)

    def test_domain_separated_length_delimited_digest(self):
        payload = b'{"a":1}'
        d_contract = digest('contract', payload)
        d_frame = digest('frame', payload)
        self.assertEqual(len(d_contract), 64)
        self.assertNotEqual(d_contract, d_frame)
        # Length delimiter prevents boundary concatenation collisions
        self.assertNotEqual(digest('ab', b'c'), digest('a', b'bc'))
        for bad_tag, bad_payload in (('', b'x'), (' ', b'x'), ('a' * 129, b'x'), (b'tag', b'x'), ('ok', 'not-bytes')):
            with self.assertRaises(ValueError):
                digest(bad_tag, bad_payload)
