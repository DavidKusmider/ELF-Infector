"""Run with python3 tests/inspect.py from the repository root."""
import os
import subprocess as sp
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    exe = root / 'elf-inspect'
    sp.run(['gcc', '-fPIE', '-pie', '-Wl,-z,relro,-z,now', 'inspector/main.S',
            '-o', exe], check=True)

    def inspect(*args, valid=False):
        p = sp.run([exe, *args], capture_output=True, text=True, timeout=3)
        if p.returncode != int(not valid) or bool(p.stderr) == valid:
            raise AssertionError((args, p))
        return p.stdout

    source = Path('/usr/bin/ls').resolve()
    before = source.read_bytes()
    report = inspect(source, valid=True)
    print(report, end='')
    reference = sp.check_output(['readelf', '-h', source], text=True,
                                env=dict(os.environ, LC_ALL='C'))
    count = reference.split('Number of program headers:')[1].split()[0]
    if (f'Program headers: {count}\n' not in report or
            f'File bytes: {len(before)}\n' not in report or source.read_bytes() != before):
        raise AssertionError('Reference or integrity check failed')
    inspect()
    inspect(root)
    inspect(root / 'missing')
    link = root / 'link'
    link.symlink_to(source)
    inspect(link)
    pipe = root / 'pipe'
    os.mkfifo(pipe)
    inspect(pipe)
    fixture = root / 'data'
    for data in (b'', before[:63], before[:64], bytes(100)):
        fixture.write_bytes(data)
        inspect(fixture)
    for offset, value in [(4, 1), (5, 2), (6, 0), (18, 0), (20, 0),
                          (52, 0), (54, 0), (32, 0)]:
        data = bytearray(before)
        data[offset] = value
        fixture.write_bytes(data)
        inspect(fixture)
    print('18 cases passed; input unchanged')
