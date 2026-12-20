"""C157: Real backend-backed observability endpoint tests."""
import json
import threading
import unittest
import urllib.request

from eqee.web import make_server


class AegisObservabilityTests(unittest.TestCase):
    def test_overview_endpoint_returns_genuine_backend_state(self):
        with make_server(0) as srv:
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                url = f'http://127.0.0.1:{srv.server_port}/api/aegis/overview'
                with urllib.request.urlopen(url, timeout=5) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                self.assertEqual(data['scope'], 'local_genuine_backend_data_only')
                self.assertFalse(data['deploy_authorized_default'])
                self.assertIn('db_configured', data)
                self.assertFalse(data['db_configured']['aegis_cert_db'])
                self.assertIsInstance(data['comm_benchmark_summary'], list)
            finally:
                srv.shutdown()
                t.join(timeout=5)
