import dataclasses
import unittest
from eqee.contract_pipeline import evaluate_contract
from eqee.contracts import ClientSupport
from eqee.evidence import witness
from eqee.schema import state_to_payload
from test_contracts import contract
from test_pipeline import state, submission


class ContractPipelineTests(unittest.TestCase):
    def fixture(self):
        c = contract(expected_support=tuple(ClientSupport(str(i),str(i%2),10) for i in range(4)))
        perfect = state(correct_count=10, confusion_matrix=((5,0),(0,5)),
            calibration_correct_count=(4,6), calibration_confidence_sum=(4.,6.), brier_sum=0.)
        reports = []
        for i in range(3):
            report = submission(str(i),str(i%2),payload=state_to_payload(perfect))
            reports.append(dataclasses.replace(report,capsule=dataclasses.replace(report.capsule,
                model=c.model_digest,config=c.contract_hash)))
        return c,reports

    def test_registered_population_abstains_where_admitted_accepts(self):
        c,reports=self.fixture()
        receipt=evaluate_contract(c,reports,round_number=1,challenge='challenge',reference_witness=witness(9),now=10.,require_signature=False)
        self.assertEqual(receipt.decision,'abstain')
        self.assertLessEqual(receipt.evidence.interval.lower,.75)
        self.assertEqual(receipt.population,'registered')

    def test_wrong_contract_cannot_produce_acceptance(self):
        c,reports=self.fixture()
        c=dataclasses.replace(c,population='admitted')
        receipt=evaluate_contract(c,reports,round_number=1,challenge='challenge',reference_witness=witness(9),now=10.,require_signature=False)
        self.assertEqual(receipt.decision,'abstain')

    def test_default_requires_signatures(self):
        c,reports=self.fixture()
        with self.assertRaises(ValueError):
            evaluate_contract(c,reports,round_number=1,challenge='challenge',reference_witness=witness(9),now=10.)
