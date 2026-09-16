"""Verify console assets are included in the built wheel."""
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    wheels = list((ROOT/'dist').glob('eqee-*.whl'))
    if len(wheels) != 1:
        raise ValueError('Expected exactly one built EQEE wheel')
    with zipfile.ZipFile(wheels[0]) as archive:
        for name in ('index.html', 'app.js', 'style.css'):
            if archive.read('eqee/static/'+name) != (ROOT/'eqee'/'static'/name).read_bytes():
                raise ValueError(f'Packaged asset differs: {name}')
        if archive.testzip() is not None:
            raise ValueError('Wheel CRC check failed')
    print('PASS: wheel contains all three matching UI assets')


if __name__ == '__main__':
    main()
