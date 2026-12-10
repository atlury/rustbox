#!/usr/bin/env python3
"""Count state must survive a flushed output buffer for LF and NUL profiles."""
from pathlib import Path
import subprocess
from gnu_oracle import gnu_tool
ORACLE = gnu_tool('head')

binary = Path(__file__).resolve().parents[1] / '.lake/build/bin/rboxv'
for delimiter, flags in [(b'\n', []), (b'\0', ['-z'])]:
    data = delimiter + b'x' * 65535 + delimiter + b'extra' + delimiter
    args = [*flags, '-n2']
    expected = data[:65537]
    actual = subprocess.run([str(binary), 'head', *args], input=data,
                            capture_output=True, check=True, timeout=10)
    reference = subprocess.run([ORACLE.path, *args], input=data,
                               capture_output=True, check=True, timeout=10)
    assert actual.stdout == reference.stdout == expected
    assert actual.stderr == b''
print('2 delimiter-count tests passed across an output-buffer flush')
