#!/usr/bin/env python3
"""Compare GNU cp help/version records and pipe/terminal write failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def run(binary, option, term, terminal, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-help-stream-') as work:
        trace = Path(work)/'trace'
        args = ['strace', '-qq', '-s', '0', '--argv0=cp', '-e', 'trace=write', '-o', str(trace)]
        if injection:
            args += ['-e', 'inject=write:'+injection]
        pty = os.openpty() if terminal else None
        chunks = []
        def read_terminal():
            while True:
                try:
                    data = os.read(pty[0], 4096)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
        if pty:
            reader = threading.Thread(target=read_terminal)
            reader.start()
        try:
            result = subprocess.run([*args, binary, option], cwd=work,
                                    stdout=pty[1] if pty else subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=20,
                                    env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C', 'TERM': term})
        finally:
            if pty:
                os.close(pty[1])
                reader.join(timeout=5)
                os.close(pty[0])
                assert not reader.is_alive(), 'terminal reader did not finish'
        writes = [line for line in trace.read_text().splitlines() if line.startswith('write(')]
        targets = [i for i, line in enumerate(writes, 1) if line.startswith('write(1,')]
        events = [re.sub(r'\s+= ', ' = ', writes[i-1]) for i in targets]
        if injection:
            assert any('(INJECTED)' in line for line in events), (injection, writes)
        return (result.returncode, b''.join(chunks) if pty else result.stdout, result.stderr, events), targets


def compare(want, got, case):
    assert want == got, (case, want[0], got[0], want[1][:240], got[1][:240],
                         want[2], got[2], want[3], got[3])


def main():
    cases = 0
    for option in ['--help', '--version']:
        for term in ['dumb', 'xterm']:
            for terminal in [False, True]:
                expected, expected_targets = run(ORACLE, option, term, terminal)
                actual, actual_targets = run(RBOX, option, term, terminal)
                compare(expected, actual, (option, term, terminal, 'baseline'))
                assert expected[0] == 0 and not expected[2]
                assert len(expected_targets) == len(actual_targets) > 0
                cases += 1
                for event, expected_target, actual_target in zip(expected[3], expected_targets, actual_targets):
                    requested = int(re.search(r', (\d+)\) = ', event).group(1))
                    results = ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN',
                               'retval=0']
                    # A successful write cannot exceed its requested length.
                    if requested > 1:
                        results.append(f'retval={min(3, requested-1)}')
                    for result in results:
                        want, _ = run(ORACLE, option, term, terminal, result+f':when={expected_target}')
                        got, _ = run(RBOX, option, term, terminal, result+f':when={actual_target}')
                        compare(want, got, (option, term, terminal, expected_target, result))
                        cases += 1
    print(f'GNU cp help streams: {cases} exact pipe/terminal state/output/write comparisons pass')


if __name__ == '__main__':
    main()
