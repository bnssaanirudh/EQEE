"""C61-C62: Failure domain registry and unique-shard manifest/lineage tests."""
import unittest

from eqee.aegis_domains import DomainRegistry, DomainSpec, validate_unique_shard_manifest


class AegisDomainsTests(unittest.TestCase):
    def test_domain_registry_rejects_duplicates_and_unknowns(self):
        r = DomainSpec('R', 'runtime', 'gpu-a', 'org-1', 'revocable')
        w = DomainSpec('W', 'runtime', 'cpu-b', 'org-2', 'revocable')
        reg = DomainRegistry((r, w))
        self.assertEqual(reg.ids, frozenset({'R', 'W'}))
        self.assertEqual(reg.validate_deps({'R', 'W'}), frozenset({'R', 'W'}))
        with self.assertRaises(ValueError):
            reg.register(r)
        with self.assertRaises(ValueError):
            reg.validate_deps({'R', 'UNKNOWN'})
        with self.assertRaises(ValueError):
            DomainSpec('X', 'magic', 'cpu', 'org')
        with self.assertRaises(ValueError):
            reg.validate_deps(set())

    def test_unique_shard_manifest_and_mandatory_lineage(self):
        lin = {'A': '1' * 64, 'B': '2' * 64}
        self.assertEqual(
            validate_unique_shard_manifest({'A': ('a1', 'a2'), 'B': ('b1',)}, ('a1', 'a2', 'b1'), data_lineage=lin),
            3,
        )
        # Overlapping member rejected
        with self.assertRaises(ValueError):
            validate_unique_shard_manifest({'A': ('a1', 'a2'), 'B': ('a2', 'b1')}, ('a1', 'a2', 'b1'), data_lineage=lin)
        # Missing lineage rejected
        with self.assertRaises(ValueError):
            validate_unique_shard_manifest({'A': ('a1', 'a2'), 'B': ('b1',)}, ('a1', 'a2', 'b1'), data_lineage={'A': '1' * 64})
