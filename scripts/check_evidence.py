"""Verify source/config/CSV hashes of all archived protocol-study bundles."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    count = 0
    for bundle in sorted((ROOT/'evidence').glob('protocol-study-v*')):
        manifest = json.loads((bundle/'manifest.json').read_text(encoding='utf-8'))
        checks = [(bundle/'config.json', manifest['config_sha256'])]
        checks += [(bundle/'source'/'eqee'/name, value) for name,value in manifest['source_sha256'].items()]
        checks += [(bundle/name, value) for name,value in manifest['artifact_sha256'].items()]
        for path, expected in checks:
            if not path.resolve().is_relative_to(bundle.resolve()):
                raise ValueError('manifest path leaves bundle')
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError(f'Hash mismatch: {path.relative_to(ROOT)}')
            count += 1
    for bundle in sorted((ROOT/'evidence').glob('decision-oracle-v*')):
        manifest = json.loads((bundle/'manifest.json').read_text(encoding='utf-8'))
        checks = [(bundle/'source_snapshot'/name, value) for name,value in manifest['source_sha256'].items()]
        checks += [(bundle/name, value) for name,value in manifest['artifact_sha256'].items()]
        for path, expected in checks:
            if not path.resolve().is_relative_to(bundle.resolve()):
                raise ValueError('manifest path leaves bundle')
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError(f'Hash mismatch: {path.relative_to(ROOT)}')
            count += 1
    for bundle in sorted((ROOT/'evidence').glob('durable-recovery-v*')):
        manifest = json.loads((bundle/'manifest.json').read_text(encoding='utf-8'))
        checks = [(bundle/'source_snapshot'/name, value) for name,value in manifest['source_sha256'].items()]
        checks += [(bundle/name, value) for name,value in manifest['artifact_sha256'].items()]
        for path, expected in checks:
            if not path.resolve().is_relative_to(bundle.resolve()):
                raise ValueError('manifest path leaves bundle')
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError(f'Hash mismatch: {path.relative_to(ROOT)}')
            count += 1
    if not count:
        raise ValueError('No archived protocol evidence found')
    print(f'PASS: {count} archived source/config/CSV hashes')


if __name__ == '__main__':
    main()
