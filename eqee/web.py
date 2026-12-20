"""Bounded loopback research console; not a public deployment server."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.resources import files
import json
import logging
from pathlib import Path
import sqlite3
import threading
from urllib.parse import urlsplit

from .protocol_study import ABLATION_FLAGS, SCENARIOS, run_protocol_trial
from .schema import _reject_constant, _unique_object
from .receipt_view import read_receipts

ASSETS = {'/': ('index.html', 'text/html; charset=utf-8'),
          '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
          '/style.css': ('style.css', 'text/css; charset=utf-8')}


def validate_trial(value):
    expected = {'seed', 'clients', 'budget_bytes', 'scenario', 'ablation'}
    if type(value) is not dict or set(value) != expected:
        raise ValueError('Provide exactly seed, clients, budget_bytes, scenario and ablation.')
    for key, low, high in (('seed', 0, 2**32-1), ('clients', 10, 100), ('budget_bytes', 1, 10_000_000)):
        if type(value[key]) is not int or not low <= value[key] <= high:
            raise ValueError(f'{key} must be an integer from {low} to {high}.')
    if type(value['scenario']) is not str or value['scenario'] not in SCENARIOS:
        raise ValueError('Unknown scenario.')
    if value['ablation'] is not None and (type(value['ablation']) is not str or value['ablation'] not in ABLATION_FLAGS):
        raise ValueError('Unknown ablation.')
    return value


class ConsoleServer(HTTPServer):
    def __init__(self, port, ledger=None, aegis_db=None, aegis_audit_db=None):
        super().__init__(('127.0.0.1', port), Handler)
        self.trial_lock = threading.Lock()
        self.ledger = ledger
        self.aegis_db = aegis_db
        self.aegis_audit_db = aegis_audit_db
        self.slots = threading.BoundedSemaphore(8)
        self.pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix='eqee-http')

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.pool.submit(self.handle_connection, request, client_address)

    def handle_connection(self, request, client_address):
        try:
            request.settimeout(10)
            self.finish_request(request, client_address)
        except (OSError, TimeoutError):
            pass
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self.slots.release()

    def server_close(self):
        super().server_close()
        self.pool.shutdown(wait=True)


class Handler(BaseHTTPRequestHandler):
    server_version = 'EQEE'
    sys_version = ''

    def log_message(self, format, *args):
        # Request paths may contain attacker-controlled terminal sequences.
        pass

    def respond(self, status, value, content_type='application/json; charset=utf-8'):
        body = value if isinstance(value, bytes) else json.dumps(value, allow_nan=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def trusted_request(self):
        port = self.server.server_port
        hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        if len(self.headers.get_all('Host', [])) != 1 or self.headers.get('Host') not in hosts:
            self.respond(403, {'error':'Unrecognized local host.'})
            return False
        origins = self.headers.get_all('Origin', [])
        if origins and (len(origins) != 1 or origins[0] != 'http://' + self.headers['Host']):
            self.respond(403, {'error':'Cross-origin requests are not allowed.'})
            return False
        return True

    def do_GET(self):
        if not self.trusted_request():
            return
        path = urlsplit(self.path).path
        if path == '/api/health':
            self.respond(200, {'status':'ready', 'scope':'local synthetic research'})
        elif path == '/api/receipts':
            if self.server.ledger is None:
                self.respond(200, {'configured':False,'receipts':[]})
            else:
                try:
                    self.respond(200, {'configured':True,'receipts':read_receipts(self.server.ledger)})
                except (ValueError, sqlite3.Error, RecursionError):
                    self.respond(503, {'error':'The selected local ledger could not be read.'})
        elif path == '/api/aegis/receipts':
            if self.server.aegis_db is None:
                self.respond(200, {'configured':False,'receipts':[]})
            else:
                try:
                    from .aegis_store import read_receipts_ro
                    self.respond(200, {'configured':True,'receipts':read_receipts_ro(self.server.aegis_db, limit=20)})
                except (ValueError, sqlite3.Error, RecursionError):
                    self.respond(503, {'error':'The selected local Aegis database could not be read.'})
        elif path == '/api/aegis/audits':
            if self.server.aegis_audit_db is None:
                self.respond(200, {'configured':False,'audits':[]})
            else:
                try:
                    from .aegis_promotion import read_audit_receipts_ro
                    self.respond(200, {'configured':True,'audits':read_audit_receipts_ro(self.server.aegis_audit_db, limit=20)})
                except (ValueError, sqlite3.Error, RecursionError):
                    self.respond(503, {'error':'The selected local Aegis audit database could not be read.'})
        elif path == '/api/aegis/overview':
            # Genuine backend-backed observability snapshot (never invents dashboard metrics).
            root = Path(__file__).resolve().parents[1]
            def _load_opt(sub_rel):
                for base in ('evidence', 'runs'):
                    fp = root / base / sub_rel
                    if fp.is_file():
                        return json.loads(fp.read_text(encoding='utf-8'))
                return None
            comm = _load_opt('aegis-phase08/comm_benchmark.json')
            fl_res = _load_opt('aegis-trl4-trained/flower_trl4_results.json')
            fl_imp = _load_opt('aegis-phase08/fl_improved_and_paired.json')
            p8_p = _load_opt('aegis-phase07/study_results.json')
            self.respond(200, {
                'scope': 'local_genuine_backend_data_only',
                'deploy_authorized_default': False,
                'db_configured': {
                    'legacy_ledger': self.server.ledger is not None,
                    'aegis_cert_db': self.server.aegis_db is not None,
                    'aegis_audit_db': self.server.aegis_audit_db is not None,
                },
                'comm_benchmark_available': comm is not None,
                'comm_benchmark_summary': [
                    {'n_clients': s['n_clients'], 'aegis_json': s['protocols_bytes']['6_aegis_json_signed'],
                     'aeg2_batched': s['protocols_bytes']['7b_aegis_aeg2_batched_shared_ctx'],
                     'delta_2pct': s['protocols_bytes']['7c_aegis_delta_repair_2pct']}
                    for s in comm['scales']
                ] if comm else [],
                'flower_workloads': {
                    k: {'clients': v['n_clients_connected'], 'accuracy': v['global_accuracy'],
                        'decision_k1': v['decision_k1'], 'decision_k2': v['decision_k2_negative'],
                        'records_saved_pct': v['record_savings_pct']}
                    for k, v in fl_res['workloads'].items()
                } if fl_res else None,
                'fl_improved_available': fl_imp is not None,
                'phase07_pareto_available': p8_p is not None,
            })
        elif path in ASSETS:
            name, content_type = ASSETS[path]
            self.respond(200, files('eqee').joinpath('static', name).read_bytes(), content_type)
        else:
            self.respond(404, {'error':'Route not found.'})

    def do_POST(self):
        if not self.trusted_request():
            return
        if self.path != '/api/trial':
            self.respond(404, {'error':'Route not found.'})
            return
        if self.headers.get_content_type() != 'application/json':
            self.respond(415, {'error':'Use application/json.'})
            return
        lengths = self.headers.get_all('Content-Length', [])
        if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            self.respond(400, {'error':'A single valid Content-Length is required.'})
            return
        if len(lengths[0]) > 5 or int(lengths[0]) > 8192:
            self.respond(413, {'error':'Request exceeds 8192 bytes.'})
            return
        try:
            data = self.rfile.read(int(lengths[0]))
            if len(data) != int(lengths[0]):
                raise ValueError('Incomplete request body.')
            value = json.loads(data.decode('utf-8'), parse_constant=_reject_constant, object_pairs_hook=_unique_object)
            options = validate_trial(value)
        except (ValueError, RecursionError) as exc:
            self.respond(400, {'error':str(exc)[:300]})
            return
        if not self.server.trial_lock.acquire(blocking=False):
            self.respond(409, {'error':'A trial is already running. Try again when it completes.'})
            return
        try:
            result = run_protocol_trial(**options)
            result['request'] = options
            self.respond(200, result)
        except (ValueError, OverflowError):
            logging.exception('Protocol trial rejected')
            self.respond(422, {'error':'The protocol could not evaluate this configuration.'})
        except Exception:
            logging.exception('Protocol trial failed')
            self.respond(500, {'error':'Trial failed. See the local server log.'})
        finally:
            self.server.trial_lock.release()


def make_server(port=8765, ledger=None, aegis_db=None, aegis_audit_db=None):
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError('port must be an integer from 0 to 65535')
    if ledger is not None:
        ledger=Path(ledger).resolve()
        if not ledger.is_file(): raise ValueError('ledger must be an existing database file')
    if aegis_db is not None:
        aegis_db=Path(aegis_db).resolve()
        if not aegis_db.is_file(): raise ValueError('aegis_db must be an existing database file')
    if aegis_audit_db is not None:
        aegis_audit_db=Path(aegis_audit_db).resolve()
        if not aegis_audit_db.is_file(): raise ValueError('aegis_audit_db must be an existing database file')
    return ConsoleServer(port,ledger,aegis_db,aegis_audit_db)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--ledger',type=Path,help='Existing local database to inspect read-only')
    parser.add_argument('--aegis-db',type=Path,help='Existing local Aegis database to inspect read-only')
    parser.add_argument('--aegis-audit-db',type=Path,help='Existing local Aegis audit receipt database to inspect read-only')
    args = parser.parse_args(argv)
    with make_server(args.port,args.ledger,args.aegis_db,args.aegis_audit_db) as server:
        print(f'EQEE console: http://127.0.0.1:{server.server_port} (Ctrl+C to stop)', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
