"""Validate the public downloads before publishing a release."""
from pathlib import Path
import sys

out = Path(sys.argv[1])
readme = Path('README.md').read_text(encoding='utf-8')
for name, magic in {
    'blackbox.exe': b'MZ',
    'BlackBox.dmg': b'koly',
    'blackbox-amd64.deb': b'!<arch>\n',
    'blackbox-x86_64.rpm': b'\xed\xab\xee\xdb',
    'blackbox-x86_64.AppImage': b'\x7fELF',
}.items():
    assert f'https://github.com/Noname400/black-box/releases/latest/download/{name}' in readme, name
    data = (out / name).read_bytes()
    if name.endswith('.dmg'):
        data = data[-512:]
    assert data.startswith(magic), name
    print(name, 'OK')
