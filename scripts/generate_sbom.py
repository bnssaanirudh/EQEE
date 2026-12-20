"""Generate a CycloneDX-1.5-style JSON SBOM and pinned environment snapshot."""
import importlib.metadata as meta
import json
from pathlib import Path
import platform
import sys

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    out_dir = ROOT / 'runs' / 'aegis-phase08'
    out_dir.mkdir(parents=True, exist_ok=True)
    components = []
    pins = []
    for dist in sorted(meta.distributions(), key=lambda d: (d.metadata.get('Name') or '').lower()):
        name = dist.metadata.get('Name') or ''
        ver = dist.version or ''
        if not name:
            continue
        components.append({
            'type': 'library',
            'name': name,
            'version': ver,
            'purl': f'pkg:pypi/{name.lower()}@{ver}',
        })
        pins.append(f'{name}=={ver}')
    sbom = {
        'bomFormat': 'CycloneDX',
        'specVersion': '1.5',
        'metadata': {
            'component': {'type': 'application', 'name': 'eqee', 'version': '0.4.0'},
            'properties': [
                {'name': 'python_version', 'value': sys.version},
                {'name': 'platform', 'value': platform.platform()},
            ],
        },
        'components': components,
    }
    (out_dir / 'sbom.json').write_text(json.dumps(sbom, indent=2), encoding='utf-8')
    (out_dir / 'requirements-lock.txt').write_text('\n'.join(pins) + '\n', encoding='utf-8')
    print(json.dumps({'components': len(components), 'out': str(out_dir)}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
