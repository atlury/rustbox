#!/usr/bin/env python3
"""Compare cp descriptor metadata, transfer ordering, and error cleanup."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))
CALLS = ['fstat', 'newfstatat', 'statx', 'read', 'write', 'close', 'utimensat']
STAT_CALLS = set(CALLS[:3])


def run(command, options, existing, owner, injection=None, target_calls=None):
    target_calls = STAT_CALLS if target_calls is None else target_calls
    with tempfile.TemporaryDirectory(prefix='rbox-cp-owned-stat-') as work:
        root = Path(work)
        (root/'source').write_bytes(b'copy metadata\n'*256)
        os.chmod(root/'source', 0o640)
        if owner:
            os.chown(root/'source', 12345, 23456)
        if existing:
            (root/'dest').write_bytes(b'existing destination\n')
            os.chmod(root/'dest', 0o600)
        args = ['strace', '-qq', '-yy', '-s', '0', '-e', 'trace='+','.join(CALLS),
                '-o', str(root/'trace')]
        if injection:
            args += ['-e', 'inject='+injection]
        result = subprocess.run([*args, *command, '--debug', '--reflink=never',
                                 *options, 'source', 'dest'], cwd=root, capture_output=True,
                                timeout=15, env={**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC0'})
        assert (root/'trace').exists(), (args, result.stderr)
        counts = dict.fromkeys(CALLS, 0)
        events = []
        targets = []
        for line in (root/'trace').read_text().splitlines():
            call = line.split('(', 1)[0]
            if call not in counts:
                continue
            counts[call] += 1
            match = re.match(r'\w+\(\d+<[^>]+/(source|dest)>', line)
            if not match:
                continue
            label = match[1]
            if call in target_calls:
                targets.append((label, call, counts[call]))
            outcome = line.rsplit(' = ', 1)[1].replace(' (INJECTED)', '')
            if call in STAT_CALLS:
                events.append(('stat', label, outcome))
            elif call in ['read', 'write']:
                request = re.search(r', (\d+)\) = ', line)[1]
                events.append((call, label, request, outcome))
            else:
                events.append((call, label, outcome))
        if injection:
            assert '(INJECTED)' in (root/'trace').read_text(), injection
        snapshot = None
        if (root/'dest').exists():
            metadata = (root/'dest').stat()
            snapshot = (metadata.st_mode & 0o7777, metadata.st_uid, metadata.st_gid,
                        metadata.st_size, (root/'dest').read_bytes())
        return (result.returncode, result.stdout, result.stderr, snapshot, events), targets


def main():
    if not shutil.which('strace'):
        raise SystemExit('strace is required')
    policies = [[], ['-p'], ['--preserve=ownership'], ['--preserve=timestamps'],
                ['--attributes-only'], ['--attributes-only', '-p'],
                ['--attributes-only', '--preserve=timestamps'],
                ['--attributes-only', '--preserve=ownership']]
    cases = 0
    for existing in [False, True]:
        for owner in ([False, True] if os.geteuid() == 0 else [False]):
            for options in policies:
                expected, expected_targets = run([ORACLE], options, existing, owner)
                actual, actual_targets = run([RBOX, 'cp'], options, existing, owner)
                assert actual == expected, (options, existing, owner, expected, actual)
                labels = [target[0] for target in expected_targets]
                need_destination = '--attributes-only' not in options or any(
                    opt in options for opt in ['-p', '--preserve=ownership'])
                assert labels == (['source', 'dest'] if need_destination else ['source']), labels
                assert [target[0] for target in actual_targets] == labels
                cases += 1
                for expected_target, actual_target in zip(expected_targets, actual_targets):
                    for error in ['EIO', 'EINTR', 'EBADF', 'EOVERFLOW', 'ENOMEM']:
                        def inject(target):
                            return f'{target[1]}:error={error}:when={target[2]}'
                        want, _ = run([ORACLE], options, existing, owner, inject(expected_target))
                        got, _ = run([RBOX, 'cp'], options, existing, owner, inject(actual_target))
                        assert got == want, (options, existing, owner, expected_target[0], error,
                                             want, got)
                        assert want[0] == 1
                        assert not any(event[0] in ['read', 'write', 'utimensat']
                                       for event in want[4]), want
                        closed = [event[1] for event in want[4] if event[0] == 'close']
                        assert closed == (['source'] if expected_target[0] == 'source'
                                          else ['dest', 'source']), closed
                        cases += 1
    print(f'GNU cp owned stat: {cases} descriptor-state, transfer-order, and cleanup comparisons pass')


if __name__ == '__main__':
    main()
