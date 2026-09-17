import unittest
from eqee.uncertainty import Interval, registered_mean_interval, decide, evaluate_evidence
from test_contracts import contract

class UncertaintyTests(unittest.TestCase):
    def test_counterexample(self):
        result=registered_mean_interval(Interval(1.,1.,'codec'),admitted=30,expected=40,value_range=(0.,1.))
        self.assertEqual((result.lower,result.upper),(.75,1.))
        self.assertEqual(decide(result,comparator='ge',threshold=.8),'abstain')
    def test_exhaustive_binary_missing_values(self):
        for expected in range(1,9):
            for admitted in range(expected+1):
                for successes in range(admitted+1):
                    mean=successes/admitted if admitted else 0.
                    bound=registered_mean_interval(Interval(mean,mean,'codec'),admitted=admitted,expected=expected,value_range=(0.,1.))
                    for missing_success in range(expected-admitted+1):
                        truth=(successes+missing_success)/expected
                        self.assertLessEqual(bound.lower,truth+1e-15)
                        self.assertGreaterEqual(bound.upper,truth-1e-15)
    def test_equality_and_boundaries(self):
        for comparator in ['ge','le']:
            self.assertEqual(decide(Interval(.8,.8,'codec'),comparator=comparator,threshold=.8),'accept')
            self.assertEqual(decide(Interval(.7,.9,'codec'),comparator=comparator,threshold=.8),'abstain')
        self.assertEqual(decide(Interval(.1,.7,'codec'),comparator='ge',threshold=.8),'reject')
        self.assertEqual(decide(Interval(.9,1.,'codec'),comparator='le',threshold=.8),'reject')
    def test_evidence_reasons_and_components(self):
        c=contract()
        e=evaluate_evidence(c,Interval(1.,1.,'codec'),admitted_support={'a':30},now=1.)
        self.assertEqual(e.decision,'abstain')
        self.assertEqual(e.reason,'threshold_overlap')
        self.assertIsNone(e.sampling)
        self.assertIsNotNone(e.missingness)
        self.assertEqual(evaluate_evidence(c,Interval(1.,1.,'codec'),admitted_support={'a':30,'b':10},now=100.).reason,'deadline_expired')
        self.assertEqual(evaluate_evidence(c,None,admitted_support={},now=1.).reason,'zero_support')
        self.assertEqual(evaluate_evidence(contract(metric='mean_loss',value_range=None),Interval(1.,1.,'codec'),admitted_support={'a':30},now=1.).reason,'unbounded_missingness')
        self.assertEqual(evaluate_evidence(contract(metric='expected_calibration_error'),Interval(0.,0.,'codec'),admitted_support={'a':30},now=1.).reason,'unsupported_nonlinear_missingness')
        full=evaluate_evidence(c,Interval(.79,.81,'codec'),admitted_support={'a':30,'b':10},rounding_error=.01,now=1.)
        self.assertLessEqual(full.interval.lower,.78)
        self.assertGreaterEqual(full.interval.upper,.82)
        admitted=evaluate_evidence(contract(population='admitted'),Interval(1.,1.,'codec'),admitted_support={'a':30},now=1.)
        self.assertEqual(admitted.decision,'accept')
    def test_reject_invalid_support_and_intervals(self):
        for support in [{'unknown':1},{'a':31},{'a':True},{'a':-1}]:
            with self.assertRaises(ValueError):
                evaluate_evidence(contract(),Interval(1.,1.,'codec'),admitted_support=support,now=1.)
        for bounds in [(float('nan'),1.),(1.,0.),(0.,float('inf'))]:
            with self.assertRaises(ValueError):
                Interval(*bounds,'codec')
        with self.assertRaises(ValueError):
            registered_mean_interval(Interval(1.,1.,'codec'),admitted=41,expected=40,value_range=(0.,1.))

    def test_nonlinear_missingness_never_uses_mean_formula(self):
        # One fixed calibration bin: full ECE=|sum(confidence)-correct|/N.
        # Every enumerated completion remains unresolved by this API, which has
        # no calibration sufficient-statistics input and must abstain.
        for confidence in (0.,.5,1.):
            for correct in (0,1):
                ece=abs(confidence-correct)
                e=evaluate_evidence(contract(metric='expected_calibration_error'),Interval(ece,ece,'codec'),admitted_support={'a':1},now=1.)
                for missing_confidence in (0.,.5,1.):
                    for missing_correct in (0,1):
                        truth=abs(confidence+missing_confidence-correct-missing_correct)/2
                        self.assertTrue(0 <= truth <= 1)
                        self.assertEqual(e.decision,'abstain')
                        self.assertEqual(e.reason,'unsupported_nonlinear_missingness')
