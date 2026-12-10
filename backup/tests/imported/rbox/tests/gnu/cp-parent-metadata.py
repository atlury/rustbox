#!/usr/bin/env python3
"""Compare GNU parent metadata lookup/restoration order and finite errors."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))
CALLS = ['stat', 'lstat', 'newfstatat', 'statx', 'mkdir', 'mkdirat',
         'chmod', 'fchmodat', 'fchmodat2', 'lchown', 'fchownat', 'utimensat']
PARENTS = {'src', 'src/sub', 'out/src', 'out/src/sub'}
PATHS = ['out/src', 'out/src/sub', 'out/src/sub/file']


def run(binary, options, existing, future, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-parent-metadata-') as work:
        root = Path(work)
        started = time.time_ns()
        (root/'src/sub').mkdir(parents=True)
        (root/'src/sub/file').write_bytes(b'parent metadata\n')
        (root/'out').mkdir()
        if existing:
            (root/'out/src').mkdir()
        if existing == 'all':
            (root/'out/src/sub').mkdir()
        for index, name in enumerate(['src', 'src/sub', 'src/sub/file']):
            path = root/name
            # Keep owner access here so this test targets parent stat/mkdir
            # and preserved metadata. Read-only temporary permission repair
            # uses platform-specific lchmod fallbacks tested by cp-complex.
            path.chmod(0o750 if index == 1 else 0o751 if index == 0 else 0o640)
            seconds = 2208988800 if future else 946684800
            stamp = (seconds*10**9 + 123456789 + index,
                     (seconds+1000)*10**9 + 987654321 + index)
            os.utime(path, ns=stamp)
            assert (path.stat().st_atime_ns, path.stat().st_mtime_ns) == stamp
        for name in PATHS[:2]:
            if (root/name).exists():
                os.utime(root/name, ns=(1000000000111222333, 1100000000444555666))
        trace = root/'trace'
        command = ['strace', '--argv0=cp', '-qq', '-yy', '-s', '4096', '-e', 'trace='+','.join(CALLS),
                   '-o', str(trace)]
        if injection:
            command += ['-e', 'inject='+injection]
        result = subprocess.run([*command, binary, '--reflink=never', '-v', '--parents',
                                 *options, 'src/sub/file', 'out'], cwd=root, capture_output=True,
                                timeout=20, env={**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC0'})
        ended = time.time_ns()
        events, targets = [], []
        counts = dict.fromkeys(CALLS, 0)
        for line in trace.read_text().splitlines():
            call = line.split('(', 1)[0]
            if call not in counts:
                continue
            counts[call] += 1
            direct = re.match(r'\w+\("([^"]+)"', line)
            at = re.match(r'\w+\((AT_FDCWD|\d+)(?:<([^>]+)>)?, (?:"([^"]*)"|NULL)', line)
            if direct:
                path = direct[1]
            elif at:
                base = at[2] or ''
                path = at[3] if at[3] is not None else base
                if at[3] and at[1] != 'AT_FDCWD':
                    path = posixpath.join(base, path)
            else:
                continue
            path = posixpath.normpath(path.removeprefix(work+'/'))
            if path not in PARENTS:
                continue
            kind = ('stat' if call in CALLS[:4] else 'mkdir' if call.startswith('mkdir') else
                    'chmod' if 'chmod' in call else 'chown' if 'chown' in call else 'times')
            physical = call in ['lstat', 'lchown'] or 'AT_SYMLINK_NOFOLLOW' in line
            outcome = line.rsplit(' = ', 1)[1].replace(' (INJECTED)', '')
            events.append((kind, path, physical, outcome))
            targets.append((call, counts[call]))
        if injection:
            assert '(INJECTED)' in trace.read_text(), (injection, trace.read_text())
        snapshot = []
        # Inspect explicit names before directory enumeration or file reads
        # can change their access times. Creation-time fields are compared as
        # current only when they lie within this fixture's actual time window.
        for name in PATHS:
            path = root/name
            if path.exists():
                metadata = path.stat()
                normalize = lambda value: 'current' if started <= value <= ended else value
                snapshot.append((name, metadata.st_mode & 0o7777, metadata.st_uid, metadata.st_gid,
                                 normalize(metadata.st_atime_ns), normalize(metadata.st_mtime_ns)))
        contents = (root/PATHS[-1]).read_bytes() if (root/PATHS[-1]).is_file() else None
        for name in ['src/sub', 'src', 'out/src/sub', 'out/src']:
            if (root/name).is_dir():
                (root/name).chmod(0o700)
        return (result.returncode, result.stdout, result.stderr, snapshot, contents, events), targets


def main():
    total = 0
    for existing in ['', 'first', 'all']:
        for options in [[], ['-p'], ['--preserve=timestamps'], ['-a']]:
            for future in [False, True]:
                baseline, expected_targets = run(ORACLE, options, existing, future)
                actual, actual_targets = run(RBOX, options, existing, future)
                assert baseline == actual, (options, existing, future, 'baseline', baseline, actual)
                assert baseline[0] == 0 and len(expected_targets) == len(actual_targets) > 0
                total += 1
                # Ordinary timestamps exercise each failure position; the
                # second profile separately verifies post-2038 nanoseconds.
                if future:
                    continue
                for expected_target, actual_target in zip(expected_targets, actual_targets):
                    for error in ['EIO', 'EACCES', 'ENOENT', 'EINTR', 'ENOSYS']:
                        def inject(target):
                            return f'{target[0]}:error={error}:when={target[1]}'
                        want, _ = run(ORACLE, options, existing, future, inject(expected_target))
                        got, _ = run(RBOX, options, existing, future, inject(actual_target))
                        assert want == got, (options, existing, expected_target, error, want, got)
                        total += 1
    print(f'GNU cp parent metadata: {total} exact status/output/metadata/order comparisons pass')


if __name__ == '__main__':
    main()
