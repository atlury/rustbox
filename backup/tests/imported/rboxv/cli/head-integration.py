#!/usr/bin/env python3
"""GNU-guided nonnegative head byte profile and explicit runtime limits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time
from valgrind_baseline import inspect
from gnu_oracle import gnu_tool
ORACLE = gnu_tool('head')

parser = argparse.ArgumentParser()
parser.add_argument('--valgrind', action='store_true')
parser.add_argument('--log-dir', type=Path)
parser.add_argument('--report', type=Path)
opts = parser.parse_args()
ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / '.lake/build/bin/rboxv'
MODE = 'valgrind' if opts.valgrind else 'native'
LOG = opts.log_dir or ROOT / 'logs' / ('head-' + MODE)
LOG.mkdir(parents=True, exist_ok=True)
rows = []
started = time.monotonic()
VG = ['valgrind', '--leak-check=full', '--show-leak-kinds=all',
      '--errors-for-leak-kinds=definite,indirect,possible', '--error-exitcode=0', '--track-fds=yes']
baseline = None
if opts.valgrind:
    log = LOG / 'lean-runtime-baseline.log'
    subprocess.run([*VG, f'--log-file={log}', str(BINARY), 'true'], check=True, timeout=60)
    baseline = inspect(log.read_text(), log)


def run(label, args=(), data=b'', expected=b'', status=0, error=False, stdout=None,
        executable=BINARY, oracle=True, **kwargs):
    command = [str(executable), 'head', *args]
    log = LOG / f'{len(rows):03d}-{label}.log'
    if opts.valgrind:
        command = [*VG, f'--log-file={log}', *command]
    result = subprocess.run(command, input=data, stdout=stdout or subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=60, **kwargs)
    assert result.returncode == status, (label, result.returncode, result.stderr)
    assert bool(result.stderr) == error, (label, result.stderr)
    if stdout is None:
        assert result.stdout == expected, (label, result.stdout[:200], expected[:200])
    if opts.valgrind:
        assert inspect(log.read_text(), log) == baseline, label
    elif oracle and status == 0 and stdout is None:
        gnu = subprocess.run([ORACLE.path, *args], input=data,
                             capture_output=True, check=True, timeout=15,
                             **{k: v for k, v in kwargs.items() if k == 'cwd'})
        assert gnu.stdout == result.stdout, label
    rows.append({'case': label, 'passed': True, 'exit': result.returncode,
                 'runtime_reports': baseline,
                 'valgrind_log': str(log.relative_to(ROOT)) if opts.valgrind else None})


with tempfile.TemporaryDirectory(prefix='rboxv-head-') as name:
    temp = Path(name)
    data = bytes(range(256)) * 513
    for count in [0, 1, 2, 65535, 65536, 65537, 131329, 2**128]:
        run(f'byte-count-{count}', ['-c', str(count)], data, data[:count], oracle=count < 2**64)
    for n, args in enumerate([['-c3'], ['--bytes=3'], ['--bytes', '3'], ['-c1', '-c3']]):
        run(f'count-options-{n}', args, b'\0\xff\nmore', b'\0\xff\n')
    one, two = temp / 'one', temp / ' file\t 漢字 '
    one.write_bytes(b'one\0more')
    two.write_bytes(b'\xfftwo\n')
    run('file-headers', ['-c3', str(one), str(two)], expected=
        f'==> {one} <==\n'.encode() + b'one\n' + f'==> {two} <==\n'.encode() + b'\xfftw')
    run('quiet-files', ['-c3', '-q', str(one), str(two)], expected=b'one\xfftw')
    run('verbose-stdin', ['-c3', '-v'], b'abcde', b'==> standard input <==\nabc')
    run('last-header-option', ['-c3', '-v', '--silent'], b'abcde', b'abc')
    run('repeat-stdin', ['-c2', '-q', '-', '-'], b'abcdef', b'abcd')
    run('mixed-inputs', ['-c2', '-q', str(one), '-', str(two)], b'abcdef', b'onab\xfft')
    dash = temp / '-c3'
    dash.write_bytes(b'literal')
    run('terminator', ['-c3', '--', '-c3'], expected=b'lit', cwd=temp)
    run('missing-continue', ['-c3', '-q', str(temp / 'missing'), str(one)],
        expected=b'one', status=1, error=True)
    run('directory-continue', ['-c3', '-q', str(temp), str(one)],
        expected=b'one', status=1, error=True)
    run('zero-missing', ['-c0', str(temp / 'missing')], status=1, error=True)
    for n, args in enumerate([['-c'], ['-c3', '-X']]):
        run(f'invalid-{n}', args, status=1, error=True)
    run('negative-count', ['-c-1'], b'abc', b'ab')
    run('suffix-count', ['-c1K'], b'abc', b'abc')
    with open('/dev/full', 'wb', buffering=0) as output:
        run('full-output', ['-c3'], b'abcde', status=1, error=True, stdout=output)
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, 'wb', buffering=0) as output:
        run('broken-pipe', ['-c3'], b'abcde', status=1, error=True, stdout=output)
    # Regression for the inherited line path: preserve the selected final LF.
    # This is not a general proof or a streaming claim for line mode.
    run('line-delimiter-regression', ['-n2'], b'a\nb\nc\n', b'a\nb\n')
    run('line-unterminated-regression', ['-n2'], b'a\nb', b'a\nb')
    if not opts.valgrind:
        for count in [0, 3]:
            process = subprocess.Popen([str(BINARY), 'head', '-c', str(count)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                if count:
                    process.stdin.write(b'abc');process.stdin.flush()
                assert process.wait(timeout=5) == 0, 'head waited for EOF after its prefix'
                assert process.stdout.read() == b'abc'[:count]
                assert process.stderr.read() == b''
            finally:
                if process.poll() is None: process.kill();process.wait()
                process.stdin.close();process.stdout.close();process.stderr.close()
            rows.append({'case': f'prefix-{count}-finishes-before-eof', 'passed': True})
        large = temp / 'large'
        with large.open('wb') as output:
            for _ in range(32): output.write(bytes(range(256)) * 4096)
        usage = temp / 'max-rss'
        with open('/dev/null', 'wb') as output:
            result = subprocess.run(['/usr/bin/time', '-f', '%M', '-o', str(usage),
                                     str(BINARY), 'head', '-c', '33554432', str(large)],
                                    stdout=output, stderr=subprocess.PIPE, timeout=20)
        assert result.returncode == 0 and result.stderr == b'', result.stderr
        peak = int(usage.read_text())
        assert peak < 65536, f'32 MiB head used {peak} KiB RSS'
        rows.append({'case': 'bounded-memory', 'passed': True, 'input_bytes': 33554432, 'max_rss_kib': peak})
    if os.geteuid() == 0 and not opts.valgrind:
        temp.chmod(0o755)
        copy = temp / 'rboxv';shutil.copy2(BINARY, copy);copy.chmod(0o755)
        secret = temp / 'unreadable';secret.write_bytes(b'private fixture');secret.chmod(0o600)
        run('permission-continue', ['-c3', '-q', str(secret), str(one)], expected=b'one', status=1,
            error=True, executable=copy, user=65534, group=65534, extra_groups=[], cwd=temp)

summary = {'mode': MODE, 'reference_oracle': ORACLE.metadata, 'binary_sha256': hashlib.sha256(BINARY.read_bytes()).hexdigest(),
           'cases': rows, 'passed': len(rows), 'failed': 0,
           'elapsed_seconds': round(time.monotonic() - started, 3),
           'gnu_comparison': 'successful prefix, stdin, file, header and option cases' if not opts.valgrind else 'not repeated',
           'known_limits': ['Line mode has separate proof and integration evidence',
                            'Complete platform/reference behavior remains under review',
                            'Exact diagnostics, signals, resource limits and native/runtime refinement remain open'],
           'valgrind_acceptance': 'No additional reports beyond the disclosed runtime baseline' if opts.valgrind else None}
(opts.report or ROOT / 'evidence' / f'head-{MODE}.json').write_text(json.dumps(summary, indent=2) + '\n')
print(f'head {MODE}: {len(rows)} cases passed')
