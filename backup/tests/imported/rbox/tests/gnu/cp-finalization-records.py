#!/usr/bin/env python3
"""Compare GNU cp close errors, diagnostic writes, and final stream order."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def run(binary, style, close_injection=None, write_injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-finalization-') as work:
        root = Path(work)
        (root/'source').write_bytes(b'source data\n')
        (root/'second').write_bytes(b'second data\n')
        (root/'out').mkdir()
        input_error = style in ['input-error', 'both-errors']
        output_error = style in ['output-error', 'both-errors']
        if input_error:
            (root/'out/source').write_bytes(b'previous data\n')
        args = (['-iv', 'source', 'second', 'out'] if input_error else
                [*(['-v'] if style != 'quiet' else []), 'source', 'out'])

        def setup():
            if input_error:
                descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                os.dup2(descriptor, 0)
                os.close(descriptor)
            if output_error:
                descriptor = os.open('/dev/full', os.O_WRONLY)
                os.dup2(descriptor, 1)
                os.close(descriptor)

        trace = root/'trace'
        command = ['strace', '-qq', '-s', '0', '--argv0=cp', '-e', 'trace=write,close',
                   '-o', str(trace)]
        if close_injection:
            command += ['-e', 'inject=close:'+close_injection]
        if write_injection:
            command += ['-e', 'inject=write:'+write_injection]
        result = subprocess.run([*command, binary, '--reflink=never', *args], cwd=root,
                                input=b'y\ny\n', capture_output=True, timeout=20,
                                preexec_fn=setup,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C', 'TERM': 'dumb'})
        lines = trace.read_text().splitlines()
        writes = [line for line in lines if line.startswith('write(')]
        closes = [line for line in lines if line.startswith('close(')]
        targets = [i for i, line in enumerate(writes, 1) if line.startswith('write(2,')]
        close_targets = {int(re.match(r'close\((\d+)\)', line).group(1)): i
                         for i, line in enumerate(closes, 1) if re.match(r'close\([012]\)', line)}
        stderr_events = [re.sub(r'\s+= ', ' = ', writes[i-1]) for i in targets]
        stream_events = [re.sub(r'\s+= ', ' = ', line) for line in lines
                         if re.match(r'(write\([12],|close\([012]\))', line)]
        if close_injection:
            assert any('(INJECTED)' in line for line in closes), (style, close_injection, lines)
        if write_injection:
            assert any('(INJECTED)' in line for line in stderr_events), (style, write_injection, lines)
        tree = [(path.name, path.stat().st_mode & 0o7777, path.read_bytes())
                for path in sorted((root/'out').iterdir())]
        return (result.returncode, result.stdout, result.stderr, tree, stream_events), targets, close_targets, stderr_events


def main():
    cases = 0
    for style in ['quiet', 'verbose', 'input-error', 'output-error', 'both-errors']:
        baseline, _, expected_closes, _ = run(ORACLE, style)
        actual, _, actual_closes, _ = run(RBOX, style)
        assert baseline == actual, (style, 'baseline', baseline, actual)
        assert baseline[0] == (0 if style in ['quiet', 'verbose'] else 1)
        assert expected_closes.keys() == actual_closes.keys()
        variants = [(None, None)]
        for descriptor in expected_closes:
            for error in ['EIO', 'EBADF', 'EINTR']:
                variants.append((f'error={error}:when={expected_closes[descriptor]}',
                                 f'error={error}:when={actual_closes[descriptor]}'))
        for expected_close, actual_close in variants:
            expected, expected_targets, _, events = run(ORACLE, style, expected_close)
            actual, actual_targets, _, _ = run(RBOX, style, actual_close)
            assert expected == actual, (style, expected_close, expected, actual)
            assert expected[3] == baseline[3], (style, 'close failure changed the copy result')
            assert len(expected_targets) == len(actual_targets)
            cases += 1
            for event, expected_target, actual_target in zip(events, expected_targets, actual_targets):
                requested = int(re.search(r', (\d+)\) = ', event).group(1))
                results = ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN', 'retval=0']
                if requested > 1:
                    results.append(f'retval={min(3, requested-1)}')
                for result in results:
                    want, _, _, _ = run(ORACLE, style, expected_close, result+f':when={expected_target}')
                    got, _, _, _ = run(RBOX, style, actual_close, result+f':when={actual_target}')
                    assert want == got, (style, expected_close, expected_target, result, want, got)
                    assert want[3] == baseline[3], (style, 'diagnostic failure changed the copy result')
                    cases += 1
    print(f'GNU cp finalization: {cases} exact status/output/tree/stream-order comparisons pass')


if __name__ == '__main__':
    main()
