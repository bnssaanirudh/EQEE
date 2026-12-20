"""C148: Distributed Flower worker registry, auth, timeout, reconnect, topology honesty tests."""
import unittest

from eqee.aegis_distributed import ClusterManifest, WorkerConfig, WorkerRegistry


class AegisDistributedTests(unittest.TestCase):
    def test_topology_honesty_and_worker_lifecycle(self):
        # Cannot label non-physical workers as multi_host_physical or require no TLS.
        with self.assertRaises(ValueError):
            ClusterManifest('c1', '127.0.0.1', 8080, False, 30, 3, (WorkerConfig('w1', '127.0.0.1', 9001, 'd1', True),), 'multi_host_physical')
        with self.assertRaises(ValueError):
            ClusterManifest('c1', '127.0.0.1', 8080, True, 30, 3, (WorkerConfig('w1', '127.0.0.1', 9001, 'd1', False),), 'multi_host_physical')
        with self.assertRaises(ValueError):
            ClusterManifest('c1', '127.0.0.1', 8080, False, 30, 3, (WorkerConfig('w1', '127.0.0.1', 9001, 'd1', True),), 'docker_compose_single_host')
        # Valid multi-host template passes validation.
        m = ClusterManifest('c1', 'coord.example', 8443, True, 30, 3, (WorkerConfig('w1', 'a.example', 9001, 'org-a', True),), 'multi_host_physical')
        self.assertEqual(len(m.workers), 1)

        tok = 'super-secret-token-value-1234'
        reg = WorkerRegistry(tok, heartbeat_timeout_s=10, max_reconnects=1)
        reg.register('w1', tok, failure_domain='d1', now=0)
        with self.assertRaises(ValueError):
            reg.register('w1', 'wrong-token-value-0000', failure_domain='d1', now=1)
        with self.assertRaises(ValueError):
            reg.register('w1', tok, failure_domain='d1', now=1, reconnect=False)
        self.assertEqual(reg.active_workers(now=5), ['w1'])
        self.assertEqual(reg.timed_out_workers(now=15), ['w1'])
        # Reconnect within limit succeeds; switching failure domain fails; exceeding max_reconnects fails.
        with self.assertRaises(ValueError):
            reg.register('w1', tok, failure_domain='d2', now=20, reconnect=True)
        reg.register('w1', tok, failure_domain='d1', now=20, reconnect=True)
        with self.assertRaises(ValueError):
            reg.register('w1', tok, failure_domain='d1', now=25, reconnect=True)
        reg.mark_failed('w1', reason='remote_crash')
        self.assertEqual(reg.active_workers(now=21), [])
