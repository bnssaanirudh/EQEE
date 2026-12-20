"""Verify SHA-256 integrity of locally downloaded datasets against data/manifests/*_v1.json."""
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    manifests = sorted((ROOT / 'data' / 'manifests').glob('*_v1.json'))
    ok = True
    report = []
    for mp in manifests:
        data = json.loads(mp.read_text(encoding='utf-8'))
        if 'files' in data:
            for role, info in data['files'].items():
                p = ROOT / info['local_path']
                if not p.is_file():
                    report.append({'manifest': mp.name, 'role': role, 'status': 'ABSENT'})
                    continue
                actual = sha256_file(p)
                match = actual == info['sha256']
                ok = ok and match
                report.append({'manifest': mp.name, 'role': role, 'status': 'PASS' if match else 'FAIL'})
        elif 'local_path' in data and 'sha256' in data:
            p = ROOT / data['local_path']
            if not p.is_file():
                report.append({'manifest': mp.name, 'status': 'ABSENT'})
                continue
            actual = sha256_file(p)
            match = actual == data['sha256']
            ok = ok and match
            report.append({'manifest': mp.name, 'status': 'PASS' if match else 'FAIL'})
    print(json.dumps({'ok': ok, 'datasets': report}, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
