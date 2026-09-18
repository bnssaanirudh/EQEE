import http.client
import json
import threading
import unittest
from eqee.web import make_server


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method='GET', path='/', body=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=15)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def post(self, value):
        return self.request('POST', '/api/trial', json.dumps(value), {'Content-Type':'application/json'})

    def test_assets_and_security_headers(self):
        for path in ('/', '/app.js', '/style.css'):
            status, headers, body = self.request(path=path)
            self.assertEqual(status, 200)
            self.assertTrue(body)
            self.assertEqual(headers['X-Content-Type-Options'], 'nosniff')
            self.assertIn("default-src 'self'", headers['Content-Security-Policy'])
        self.assertEqual(self.request(path='/../../README.md')[0], 404)
        self.assertEqual(self.request(path='/eqee/pipeline.py')[0], 404)

    def test_receipts_endpoint_requires_explicit_local_configuration(self):
        status,_,body=self.request(path='/api/receipts?ledger=../../private.db')
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body),{'configured':False,'receipts':[]})

    def test_trial_executes_real_protocol(self):
        status, _, body = self.post(dict(seed=1, clients=10, budget_bytes=100000, scenario='runtime_fault', ablation=None))
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result['decision'], 'accept')
        self.assertGreater(result['reevaluation_actions'], 0)
        self.assertTrue(result['ledger_valid'])
        self.assertEqual(result['total_bytes'], result['initial_bytes'] + result['recovery_bytes'])

    def test_budget_exhaustion_is_a_result(self):
        status, _, body = self.post(dict(seed=0, clients=10, budget_bytes=1, scenario='healthy', ablation=None))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['reason'], 'budget')

    def test_bad_json_and_schema(self):
        for body in ('[]', '{', '{"seed":1,"seed":2}', '{"seed":NaN}', '['*2000):
            self.assertEqual(self.request('POST','/api/trial',body,{'Content-Type':'application/json'})[0], 400)
        for value in ({}, {'clients':True}, {'clients':101}, {'seed':-1}, {'extra':'x'}):
            self.assertEqual(self.post(value)[0], 400)

    def test_cross_origin_host_body_and_busy_limits(self):
        self.assertEqual(self.request(headers={'Host':'attacker.invalid'})[0], 403)
        self.assertEqual(self.request('POST','/api/trial','{}',{'Content-Type':'application/json','Origin':'https://attacker.invalid'})[0], 403)
        self.assertEqual(self.request('POST','/api/trial','{}',{'Content-Type':'text/plain'})[0], 415)
        self.assertEqual(self.request('POST','/api/trial','x'*9000,{'Content-Type':'application/json'})[0], 413)
        self.server.trial_lock.acquire()
        try:
            self.assertEqual(self.post(dict(seed=1, clients=10, budget_bytes=100000, scenario='healthy', ablation=None))[0], 409)
        finally:
            self.server.trial_lock.release()
