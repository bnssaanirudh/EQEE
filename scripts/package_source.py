"""Create a deterministic portable source ZIP and its file-hash manifest."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    output = args.out.resolve()
    if output.exists():
        parser.error('output already exists; choose a new snapshot name')
    selected = []
    extensions = {'.py', '.md', '.json', '.csv', '.txt', '.html', '.css', '.js', '.toml', '.ps1', '.yml', '.yaml'}
    for directory in ('eqee', 'tests', 'configs', 'docs', 'scripts', 'experiments', 'evidence', '.github'):
        for path in (ROOT/directory).rglob('*'):
            relative = path.relative_to(ROOT)
            if path.is_file() and path.suffix in extensions and not {'__pycache__', 'runtime'} & set(relative.parts):
                selected.append(path)
    selected.extend(path for path in ROOT.iterdir() if path.is_file()
                    and (path.suffix in extensions or path.name in ('.gitignore', '.gitattributes', '.editorconfig')))
    contents = {path.relative_to(ROOT).as_posix(): path.read_bytes() for path in sorted(set(selected))}
    manifest = {'scope':'portable source and local research evidence; no Git history or installed wheel',
                'sha256':{name:hashlib.sha256(data).hexdigest() for name,data in contents.items()}}
    contents['SOURCE_MANIFEST.json'] = (json.dumps(manifest, indent=2)+'\n').encode()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for name,data in sorted(contents.items()):
            info = zipfile.ZipInfo('EQEE/'+name, date_time=(1980,1,1,0,0,0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info,data)
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError('archive CRC check failed')
        for name,expected in manifest['sha256'].items():
            if hashlib.sha256(archive.read('EQEE/'+name)).hexdigest() != expected:
                raise ValueError(f'archive hash mismatch: {name}')
    print(json.dumps({'path':str(output),'files':len(contents),'sha256':hashlib.sha256(output.read_bytes()).hexdigest()}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
