"""Check a locally trusted benchmark bundle and replay its archived Python source.

Never run this on an untrusted downloaded bundle: its source is executable code.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    bundle, output = args.bundle.resolve(), args.out.resolve()
    if output.exists():
        parser.error('replay output must be a new directory')
    manifest = json.loads((bundle/'manifest.json').read_text(encoding='utf-8'))
    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    # Manifest paths are filenames, never arbitrary filesystem paths.
    for section in ('source_sha256', 'artifact_sha256'):
        if any(Path(name).name != name or '/' in name or '\\' in name for name in manifest[section]):
            raise ValueError('invalid manifest path')
    checks = {
        'config': digest(bundle/'config.json') == manifest['config_sha256'],
        'sources': all(digest(bundle/'source'/'eqee'/name) == value for name,value in manifest['source_sha256'].items()),
        'csv_hashes': all(digest(bundle/name) == value for name,value in manifest['artifact_sha256'].items()),
    }
    if not all(checks.values()):
        raise ValueError(f'bundle integrity failed: {checks}')
    env = dict(os.environ)
    env.pop('PYTHONPATH', None)
    subprocess.run([sys.executable, '-m', 'eqee.benchmark', '--config', str(bundle/'config.json'), '--out', str(output)],
                   cwd=bundle/'source', env=env, check=True)
    checks['archived_replay_exact'] = all(digest(output/name) == value for name,value in manifest['artifact_sha256'].items())
    (output/'reproduction-check.json').write_text(json.dumps(checks, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(checks))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
