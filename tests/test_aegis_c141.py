"""C141: Hierarchical client->cohort->coordinator aggregation tests."""
import unittest

from eqee.aegis_canonical import digest
from eqee.aegis_hierarchy import (
    aggregate_cohort,
    aggregate_coordinator,
    verify_client_inclusion_in_cohort,
    verify_cohort_aggregate,
    verify_coordinator_aggregate,
)
from eqee.aegis_report import BinaryScoreReport, build_binary_score_report, sign_report
from eqee.signing import Ed25519PrivateKey, KeyRegistry


def _mk_reports(cid, md, dd, ed, pd, shard_ids, reg, *, gen=0, runtime='R'):
    out = []
    for i, sid in enumerate(shard_ids):
        priv = Ed25519PrivateKey.generate()
        kid = f'k-{sid}'
        reg.add(kid, priv.public_key(), node=sid, group='clients')
        rep = build_binary_score_report(
            shard_id=sid, members=tuple(f'{sid}-{j}' for j in range(10)),
            scores=[1] * 8 + [0] * 2, contract_id=cid, model_digest=md,
            dataset_manifest_digest=dd, evaluator_digest=ed, preprocessing_digest=pd,
            generation=gen, runtime_domain=runtime, commitment_domain='CMT', manifest_domain='MAN',
        )
        out.append(sign_report(rep, priv, key_id=kid, node=sid, group='clients'))
    return out


class AegisHierarchyTests(unittest.TestCase):
    def test_hierarchy_merkle_inclusion_domains_and_tamper_rejections(self):
        cid = digest('h-c', b'1'); md = digest('h-m', b'1'); dd = digest('h-d', b'1')
        ed = digest('h-e', b'1'); pd = digest('h-p', b'1')
        c_reg, a_reg, coord_reg = KeyRegistry(), KeyRegistry(), KeyRegistry()
        r_a = _mk_reports(cid, md, dd, ed, pd, ['S0', 'S1', 'S2'], c_reg, runtime='R_A')
        r_b = _mk_reports(cid, md, dd, ed, pd, ['S3', 'S4'], c_reg, runtime='R_B')
        p_a, p_b, p_coord = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        a_reg.add('agg-a', p_a.public_key(), node='cohort-a', group='aggs')
        a_reg.add('agg-b', p_b.public_key(), node='cohort-b', group='aggs')
        coord_reg.add('coord-1', p_coord.public_key(), node='coord', group='coords')

        coh_a, proofs_a = aggregate_cohort(
            'A', r_a, c_reg, aggregator_private_key=p_a, agg_key_id='agg-a',
            agg_node='cohort-a', agg_group='aggs', cohort_domain='COH_A',
            expected_shard_ids=frozenset({'S0', 'S1', 'S2'}),
        )
        coh_b, _ = aggregate_cohort(
            'B', r_b, c_reg, aggregator_private_key=p_b, agg_key_id='agg-b',
            agg_node='cohort-b', agg_group='aggs', cohort_domain='COH_B',
            expected_shard_ids=frozenset({'S3', 'S4'}),
        )
        self.assertFalse(coh_a.is_cryptographic_aggregate_signature)
        self.assertEqual(coh_a.signature_scheme, 'ed25519_merkle_cohort_attestation')
        self.assertTrue(verify_cohort_aggregate(coh_a, a_reg))
        self.assertIn('R_A', coh_a.failure_domains)
        self.assertIn('COH_A', coh_a.failure_domains)
        for rep in r_a:
            self.assertTrue(verify_client_inclusion_in_cohort(rep, coh_a, proofs_a[rep.shard_id]))

        # Modified contribution fails Merkle inclusion check.
        tampered = BinaryScoreReport(**{**r_a[0].__dict__, 'claimed_correct': 9})
        self.assertFalse(verify_client_inclusion_in_cohort(tampered, coh_a, proofs_a['S0']))

        # Omitted, duplicated, or substituted shards reject.
        with self.assertRaises(ValueError):
            aggregate_cohort('A', r_a[:-1], c_reg, aggregator_private_key=p_a, agg_key_id='agg-a',
                             agg_node='cohort-a', agg_group='aggs', cohort_domain='COH_A',
                             expected_shard_ids=frozenset({'S0', 'S1', 'S2'}))
        with self.assertRaises(ValueError):
            aggregate_cohort('A', r_a + [r_a[0]], c_reg, aggregator_private_key=p_a, agg_key_id='agg-a',
                             agg_node='cohort-a', agg_group='aggs', cohort_domain='COH_A')

        # Coordinator combines disjoint cohorts and preserves unique N & union failure domains.
        coord = aggregate_coordinator(
            [coh_a, coh_b], a_reg, coord_private_key=p_coord, coord_key_id='coord-1',
            coord_node='coord', coord_group='coords', expected_cohort_ids=frozenset({'A', 'B'}),
        )
        self.assertTrue(verify_coordinator_aggregate(coord, coord_reg))
        self.assertFalse(coord.is_cryptographic_aggregate_signature)
        self.assertEqual(coord.unique_population_n, 50)
        self.assertEqual(coord.total_correct, 40)
        self.assertTrue({'R_A', 'R_B', 'COH_A', 'COH_B', 'CMT', 'MAN'} <= coord.failure_domains)

        # Overlapping shards across cohorts reject.
        coh_dup, _ = aggregate_cohort(
            'B_DUP', [r_a[0], r_b[0]], c_reg, aggregator_private_key=p_b, agg_key_id='agg-b',
            agg_node='cohort-b', agg_group='aggs', cohort_domain='COH_B',
        )
        with self.assertRaises(ValueError):
            aggregate_coordinator([coh_a, coh_dup], a_reg, coord_private_key=p_coord,
                                  coord_key_id='coord-1', coord_node='coord', coord_group='coords')
