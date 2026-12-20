"""EQEE-X Aegis distributed Flower worker coordinator guard (C148).

Provides worker registration with constant-time auth token validation,
duplicate-client protection, timeout/heartbeat expiry, reconnection allowance,
remote-failure quarantine, and deployment-topology honesty checks (never
labels loopback threads or local Docker containers as physical hosts).
"""
from dataclasses import dataclass
import hmac
from typing import Mapping

from .aegis_types import validate_id


@dataclass(frozen=True)
class WorkerConfig:
    worker_id: str
    host: str
    port: int
    failure_domain: str
    is_physical_host: bool = False


@dataclass(frozen=True)
class ClusterManifest:
    cluster_id: str
    coordinator_host: str
    coordinator_port: int
    tls_enabled: bool
    heartbeat_timeout_s: int
    max_reconnect_attempts: int
    workers: tuple[WorkerConfig, ...]
    deployment_kind: str  # 'local_loopback' | 'docker_compose_single_host' | 'multi_host_physical'

    def __post_init__(self) -> None:
        validate_id(self.cluster_id, name='cluster_id')
        if self.deployment_kind not in ('local_loopback', 'docker_compose_single_host', 'multi_host_physical'):
            raise ValueError('invalid deployment_kind')
        if type(self.heartbeat_timeout_s) is not int or self.heartbeat_timeout_s <= 0:
            raise ValueError('heartbeat_timeout_s must be positive int')
        if type(self.max_reconnect_attempts) is not int or self.max_reconnect_attempts < 0:
            raise ValueError('max_reconnect_attempts must be nonnegative int')
        if not self.workers:
            raise ValueError('at least one worker required')
        seen = set()
        for w in self.workers:
            validate_id(w.worker_id, name='worker_id')
            validate_id(w.failure_domain, name='failure_domain')
            if w.worker_id in seen:
                raise ValueError(f'duplicate worker_id in manifest: {w.worker_id}')
            seen.add(w.worker_id)
        if self.deployment_kind == 'multi_host_physical':
            if not self.tls_enabled:
                raise ValueError('multi_host_physical deployment requires tls_enabled=True')
            if not all(w.is_physical_host for w in self.workers):
                raise ValueError('non-physical workers cannot claim multi_host_physical topology')
        else:
            if any(w.is_physical_host for w in self.workers):
                raise ValueError('local/docker topologies cannot label workers as independent physical hosts')


class WorkerRegistry:
    """Tracks authenticated Flower workers, timeouts, reconnects, and duplicate guards."""

    def __init__(self, expected_token: str, *, heartbeat_timeout_s: int = 30, max_reconnects: int = 3) -> None:
        if type(expected_token) is not str or len(expected_token) < 16:
            raise ValueError('auth token must be at least 16 chars')
        self._token = expected_token
        self.timeout_s = heartbeat_timeout_s
        self.max_reconnects = max_reconnects
        self._workers: dict[str, dict[str, object]] = {}

    def register(self, worker_id: str, token: str, *, failure_domain: str, now: int, reconnect: bool = False) -> None:
        validate_id(worker_id, name='worker_id')
        validate_id(failure_domain, name='failure_domain')
        if not hmac.compare_digest(token, self._token):
            raise ValueError('worker authentication failed')
        prev = self._workers.get(worker_id)
        if prev is not None:
            if not reconnect:
                raise ValueError(f'duplicate worker registration rejected: {worker_id}')
            if prev['failure_domain'] != failure_domain:
                raise ValueError('reconnecting worker cannot switch failure_domain')
            if int(prev['reconnects']) >= self.max_reconnects:
                raise ValueError(f'max reconnect attempts exceeded for {worker_id}')
            prev['reconnects'] = int(prev['reconnects']) + 1
            prev['last_seen'] = now
            prev['status'] = 'ACTIVE'
            return
        self._workers[worker_id] = {
            'failure_domain': failure_domain,
            'last_seen': now,
            'reconnects': 0,
            'status': 'ACTIVE',
        }

    def heartbeat(self, worker_id: str, *, now: int) -> None:
        if worker_id not in self._workers:
            raise ValueError(f'unknown worker_id: {worker_id}')
        self._workers[worker_id]['last_seen'] = now

    def mark_failed(self, worker_id: str, *, reason: str) -> None:
        validate_id(reason, name='reason')
        if worker_id not in self._workers:
            raise ValueError(f'unknown worker_id: {worker_id}')
        self._workers[worker_id]['status'] = 'FAILED'
        self._workers[worker_id]['reason'] = reason

    def active_workers(self, *, now: int) -> list[str]:
        out = []
        for wid, st in sorted(self._workers.items()):
            if st['status'] == 'ACTIVE' and (now - int(st['last_seen'])) <= self.timeout_s:
                out.append(wid)
        return out

    def timed_out_workers(self, *, now: int) -> list[str]:
        return [
            wid for wid, st in sorted(self._workers.items())
            if st['status'] == 'ACTIVE' and (now - int(st['last_seen'])) > self.timeout_s
        ]
