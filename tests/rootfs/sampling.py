"""Bounded free and vmstat samples, including the initial hidden baseline."""
import os
from pathlib import Path
import subprocess
import sys
import time

if not __debug__:
    raise SystemExit("run with Python assertions enabled")

root, ref, trace = map(Path, sys.argv[1:])
env = dict(os.environ, LC_ALL='C')


def invoke(exe, *args, ok=True):
    start = time.monotonic()
    p = subprocess.run([exe, *args], capture_output=True, env=env, timeout=12)
    elapsed = time.monotonic() - start
    assert p.returncode == int(not ok), (p.args, p.returncode, p.stderr)
    assert ok or not p.stdout
    return p.stdout.decode().splitlines(), elapsed


def snapshot():
    rows = {}
    for file in ('stat', 'vmstat'):
        for row in Path('/proc', file).read_text().splitlines():
            name, *values = row.split()
            if name in ('cpu', 'intr', 'ctxt', 'pgpgin', 'pgpgout'):
                rows[name] = list(map(int, values[:10]))
    return rows


def check_cpu(data):
    rows = [list(map(int, line.split())) for line in data]
    for fields in rows:
        assert len(fields) == 18 and min(fields) >= 0
        assert max(fields[-6:]) <= 100 and abs(sum(fields[-6:]) - 100) <= 3
    return rows


for args, count in [(('-s', '0.1', '-c', '3'), 3), (('--seconds=.1', '--count=2', '-twb'), 2)]:
    lines, elapsed = invoke(root/'free', *args)
    expected, _ = invoke(ref/'bin/free', *args)
    labels = lambda data: [s.split()[0] if s.strip() else '' for s in data]
    assert labels(lines) == labels(expected), (lines, expected)
    assert lines.count('') == count-1 and elapsed >= (count-1)*.1
    values = [int(s.split()[1]) for s in lines if s.startswith('Mem:')]
    assert len(values) == count and len(set(values)) == 1
    print('free', count, 'reports in', round(elapsed, 3), 's')

# A final sleep here would exceed the subprocess deadline.
invoke(root/'free', '-s', '30', '-c', '1')
invoke(root/'vmstat', '30', '1')
all_rows = []
for args, count in [(('-n', '1', '3'), 3), (('-y', '1', '1'), 1)]:
    before = snapshot()
    lines, elapsed = invoke(root/'vmstat', *args)
    after = snapshot()
    expected, _ = invoke(ref/'bin/vmstat', *args)
    assert len(lines) == len(expected) == count + 2
    assert lines[1].split() == expected[1].split()
    rows = check_cpu(lines[2:])
    all_rows.extend(lines[2:])
    waits = count - int('-y' not in args)
    assert elapsed >= waits
    # Cumulative deltas outside the process bound the sum of the rounded
    # interval rates. The minimum observed uptime difference is 0.99 s.
    for i, name in enumerate(['pgpgin', 'pgpgout', 'intr', 'ctxt'], 8):
        delta = after[name][0] - before[name][0]
        assert sum(r[i] for r in rows[-waits:]) <= delta/.99 + waits, (name, delta, rows)
    print('vmstat', count, 'reports after', waits, 'waits in', round(elapsed, 3), 's')

for cmd, args in [('free', ['-s0']), ('free', ['-c0']), ('free', ['-s-1']),
                  ('free', ['-sbad']), ('vmstat', ['0']), ('vmstat', ['1', '0']),
                  ('vmstat', ['-y']), ('vmstat', ['-s', '1']), ('vmstat', ['1', '2', '3'])]:
    invoke(root/cmd, *args, ok=False)
trace.write_text('\n'.join(all_rows)+'\n')
print('9 invalid requests rejected before output')
