"""Exercise the running local console across scenario and budget boundaries."""
import argparse
import http.client
import json
from pathlib import Path
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error('output already exists')
    rows = []
    for clients in (10, 100):
        for scenario in ('healthy', 'threshold', 'runtime_fault', 'low_evidence_majority'):
            for ablation in (None, 'A0', 'A1', 'A2', 'A3', 'A4', 'A5', 'A6'):
                for budget in (1, 1_000_000):
                    request = dict(seed=2**32-1, clients=clients, scenario=scenario,
                                   ablation=ablation, budget_bytes=budget)
                    connection = http.client.HTTPConnection('127.0.0.1', args.port, timeout=30)
                    start = time.perf_counter()
                    try:
                        connection.request('POST', '/api/trial', json.dumps(request), {'Content-Type':'application/json'})
                        response = connection.getresponse()
                        result = json.loads(response.read())
                        if (response.status != 200 or result['total_bytes'] > budget
                                or result['total_bytes'] != result['initial_bytes'] + result['recovery_bytes']
                                or result['decision'] not in ('accept', 'reject', 'abstain')):
                            raise ValueError(f'failed trial: {request}, {result}')
                        rows.append(dict(request=request, decision=result['decision'], bytes=result['total_bytes'],
                                         wall_ms=round(1000*(time.perf_counter()-start), 3)))
                    finally:
                        connection.close()
        print(f'Completed {clients} clients', flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({'runs':len(rows), 'checks':'HTTP status, decisions, byte budget and accounting',
                                   'rows':rows}, indent=2)+'\n', encoding='utf-8')
    print(f'PASS: {len(rows)} HTTP trials')


if __name__ == '__main__':
    main()
