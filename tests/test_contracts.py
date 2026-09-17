import unittest
from dataclasses import FrozenInstanceError, replace
from eqee.contracts import ClientSupport, DecisionContract
from eqee.receipts import DecisionReceipt
from eqee.uncertainty import Interval, evaluate_evidence

def contract(**changes):
    values = dict(tenant_id='tenant', round_id='round', coordinator_epoch=1,
                  model_digest='a'*64, dataset_manifest_digest='b'*64,
                  preprocessing_digest='c'*64, schema_digest='d'*64,
                  metric='accuracy', comparator='ge', threshold=.8,
                  population='registered', expected_support=(ClientSupport('a', 'g', 30), ClientSupport('b', 'g', 10)),
                  missingness_policy='worst_case', trust_policy='trusted_manifest',
                  deadline=100., byte_limit=10000, cpu_limit_seconds=10., value_range=(0., 1.))
    values.update(changes)
    return DecisionContract(**values)

class ContractsTests(unittest.TestCase):
    def test_canonical_roundtrip_and_order(self):
        c = contract()
        self.assertEqual(c, DecisionContract.from_dict(c.to_dict()))
        self.assertEqual(c.contract_hash, replace(c, expected_support=tuple(reversed(c.expected_support))).contract_hash)
        for field, value in [('tenant_id','other'), ('dataset_manifest_digest','e'*64), ('preprocessing_digest','f'*64), ('threshold',.9), ('coordinator_epoch',2)]:
            self.assertNotEqual(c.contract_hash, replace(c, **{field: value}).contract_hash)
        with self.assertRaises(FrozenInstanceError):
            c.threshold = .9
    def test_validation(self):
        for changes in [dict(deadline=float('nan')), dict(coordinator_epoch=True), dict(population='all'), dict(expected_support=()), dict(value_range=(1.,0.)), dict(model_digest='bad'), dict(expected_support=(ClientSupport('a','g',1),ClientSupport('a','h',2)))]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                contract(**changes)
        for support in [0,-1,True,1.5]:
            with self.assertRaises(ValueError):
                ClientSupport('n','g',support)
    def test_bindings(self):
        c = contract()
        c.validate_binding(contract_hash=c.contract_hash, tenant_id='tenant', coordinator_epoch=1)
        for changes in [dict(contract_hash='f'*64),dict(tenant_id='other'),dict(coordinator_epoch=2)]:
            binding=dict(contract_hash=c.contract_hash, tenant_id='tenant', coordinator_epoch=1)
            binding.update(changes)
            with self.assertRaises(ValueError):
                c.validate_binding(**binding)
    def test_receipt_roundtrip(self):
        c=contract()
        evidence=evaluate_evidence(c, Interval(1.,1.,'codec'), admitted_support={'a':30}, now=1.)
        receipt=DecisionReceipt.from_evidence(c,evidence,actual_bytes=100,cpu_seconds=.1)
        self.assertEqual(receipt,DecisionReceipt.from_dict(receipt.to_dict()))
        self.assertEqual(receipt.population,'registered')
        self.assertEqual(receipt.decision,'abstain')
        self.assertEqual(receipt.contract_hash,c.contract_hash)

    def test_receipt_rejects_other_contract_evidence(self):
        c=contract()
        evidence=evaluate_evidence(c,Interval(1.,1.,'codec'),admitted_support={'a':30},now=1.)
        with self.assertRaises(ValueError):
            DecisionReceipt.from_evidence(contract(threshold=.7),evidence)
        with self.assertRaises(ValueError):
            replace(evidence,admitted_support=41)
        with self.assertRaises(ValueError):
            replace(evidence,decision='accept',interval=None)

    def test_canonical_metric_ranges_and_receipt_fields(self):
        contract(metric='brier_score',value_range=(0.,2.))
        contract(metric='expected_calibration_error')
        for metric,bounds in [('brier_score',(0.,.1)),('macro_f1',(0.,1.)),('ece',(0.,1.)),('mean_loss',(-1.,2.))]:
            with self.assertRaises(ValueError):
                contract(metric=metric,value_range=bounds)
        c=contract()
        e=evaluate_evidence(c,Interval(1.,1.,'codec'),admitted_support={'a':30},now=1.)
        data=DecisionReceipt.from_evidence(c,e).to_dict()
        data['unknown']=True
        with self.assertRaises(ValueError):
            DecisionReceipt.from_dict(data)
