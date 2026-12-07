#!/usr/bin/env python3
"""Compare GNU same-file metadata lookup order and finite lookup errors."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))
CALLS = ['stat', 'lstat', 'newfstatat', 'statx']
NAMES = {'.', 'src', 'alias', 'src/file', 'src/link', 'alias/file', 'out', 'out/file'}


def run(binary, source, layout, options, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-identity-') as work:
        root = Path(work)
        (root/'src').mkdir()
        (root/'src/file').write_bytes(b'original source\n')
        (root/'src/link').symlink_to('file')
        (root/'alias').symlink_to('src')
        (root/'out').mkdir()
        if layout == 'hard':
            os.link(root/'src/file', root/'out/file')
        elif layout == 'link':
            (root/'out/file').symlink_to('../src/file')
        elif layout == 'linked-link':
            os.link(root/'src/link', root/'out/file', follow_symlinks=False)
        elif layout == 'existing':
            (root/'out/file').write_bytes(b'previous destination\n')
        trace = root/'trace'
        args = ['strace', '--argv0=cp', '-qq', '-yy', '-s', '4096',
                '-e', 'trace='+','.join(CALLS), '-o', str(trace)]
        if injection:
            args += ['-e', 'inject='+injection]
        operands = ['src/file', 'alias/file', 'out'] if source == 'repeated' else [source, 'out/file']
        result = subprocess.run([*args, binary, '-v', '--reflink=never', *options, *operands],
                                cwd=root, capture_output=True, timeout=15,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C'})
        counts = dict.fromkeys(CALLS, 0)
        events, targets = [], []
        for line in trace.read_text().splitlines():
            call = line.split('(', 1)[0]
            if call not in counts:
                continue
            counts[call] += 1
            direct = re.match(r'\w+\("([^"]+)"', line)
            at = re.match(r'\w+\((AT_FDCWD|\d+)(?:<([^>]+)>)?, "([^"]+)"', line)
            if direct:
                name = direct[1]
            elif at:
                name = at[3] if at[1] == 'AT_FDCWD' else posixpath.join(at[2] or '', at[3])
            else:
                continue  # Open-descriptor validation has its own test suite.
            name = posixpath.normpath(name.removeprefix(work+'/'))
            if name not in NAMES:
                continue
            physical = call == 'lstat' or 'AT_SYMLINK_NOFOLLOW' in line
            outcome = line.rsplit(' = ', 1)[1].replace(' (INJECTED)', '')
            events.append((name, physical, outcome))
            targets.append((call, counts[call]))
        if injection:
            assert '(INJECTED)' in trace.read_text(), injection
        tree, identities = [], {}
        for parent in ['src', 'out']:
            for path in sorted((root/parent).iterdir()):
                metadata = path.lstat()
                key = metadata.st_dev, metadata.st_ino
                group = identities.setdefault(key, len(identities))
                content = os.readlink(path) if path.is_symlink() else path.read_bytes()
                tree.append((str(path.relative_to(root)), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid,
                             metadata.st_nlink, group, content))
        return (result.returncode, result.stdout, result.stderr, tree, events), targets


def main():
    total = 0
    for source in ['src/file', 'src/link', 'repeated']:
        for layout in ['absent', 'existing', 'hard', 'link', 'linked-link']:
            for options in [[], ['-P'], ['-L'], ['-b'], ['-l'], ['--remove-destination']]:
                want, expected_targets = run(ORACLE, source, layout, options)
                got, actual_targets = run(RBOX, source, layout, options)
                assert want == got, (source, layout, options, 'baseline', want, got)
                assert len(expected_targets) == len(actual_targets) > 0
                total += 1
                for expected, actual in zip(expected_targets, actual_targets):
                    for error in ['EIO', 'EACCES', 'ENOENT', 'EINTR', 'ENOSYS']:
                        def inject(target):
                            return f'{target[0]}:error={error}:when={target[1]}'
                        want, _ = run(ORACLE, source, layout, options, inject(expected))
                        got, _ = run(RBOX, source, layout, options, inject(actual))
                        assert want == got, (source, layout, options, expected, error, want, got)
                        total += 1
    print(f'GNU cp identity metadata: {total} exact status/output/tree/lookup-order comparisons pass')


if __name__ == '__main__':
    main()
