#!/usr/bin/env python3
"""Compare GNU source file-set identity/name decisions and unique-inode lookup cost."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


def run(command, options, sources, existing):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-source-set-') as work:
        root = Path(work)
        for name in ['a/sub', 'other', 'out']:
            (root / name).mkdir(parents=True)
        (root / 'a/file').write_bytes(b'source data\n')
        (root / 'a/file').chmod(0o640)
        os.link(root / 'a/file', root / 'a/hard')
        os.link(root / 'a/file', root / 'other/file')
        (root / 'a/link').symlink_to('file')
        (root / 'alias').symlink_to('a')
        (root / 'alias2').symlink_to('a')
        if existing:
            (root / 'out/file').write_bytes(b'old target\n')
        operands = [str(root / name[1:]) if name.startswith('@') else name for name in sources]
        result = subprocess.run(command + options + operands + ['out'], cwd=root,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C'},
                                input=b'y\ny\ny\n', capture_output=True, timeout=10)
        snapshot = []
        for directory, dirs, files in os.walk(root / 'out', followlinks=False):
            for name in sorted(dirs + files):
                path = Path(directory) / name
                metadata = path.lstat()
                content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
                snapshot.append((str(path.relative_to(root)).replace(str(root), '<ROOT>'), stat.S_IFMT(metadata.st_mode),
                                 stat.S_IMODE(metadata.st_mode), content))
        # Absolute operand spellings differ between the two isolated runs.
        normalize = lambda text: text.replace(os.fsencode(root), b'<ROOT>')
        return result.returncode, normalize(result.stdout), normalize(result.stderr), sorted(snapshot)


def trace_unique(command):
    if shutil.which('strace') is None:
        print('SKIP source-set trace: requires strace')
        return
    with tempfile.TemporaryDirectory(prefix='rbox-cp-source-set-trace-') as work:
        root = Path(work)
        (root / 'a').mkdir()
        (root / 'out').mkdir()
        names = [f'a/file-{index}' for index in range(64)]
        for name in names:
            (root / name).write_bytes(b'data')
        log = root / 'trace'
        result = subprocess.run(['strace', '-qq', '-e', 'trace=getcwd,readlink,readlinkat', '-o', str(log),
                                 *command, *names, 'out'], cwd=root,
                                env={**os.environ, 'LC_ALL': 'C'}, capture_output=True, timeout=30)
        assert result.returncode == 0 and not result.stderr, result
        assert not log.read_text().strip(), log.read_text()
        assert len(list((root / 'out').iterdir())) == 64
        print('Unique-source trace: 64 files, zero getcwd/readlink calls')


def main():
    candidate = str(Path(os.environ.get('RBOX_PATH', 'target/release/rbox')).resolve())
    oracle = str(Path(os.environ.get('RBOX_GNU_PREFIX', '/opt/gnu/coreutils-9.11')) / 'bin/cp')
    pairs = [
        ['a/file', 'a/file'], ['a/file', './a/file'], ['a/file', 'a/./file'],
        ['a/file', 'a/sub/../file'], ['a/file', 'a//file'], ['a/file', '@a/file'],
        ['a/file', 'alias/file'], ['a/file', 'alias/./file'], ['a/file', 'alias//file'],
        ['alias/file', 'alias/file'], ['alias/file', 'alias2/file'],
        ['alias/file', 'a/file'], ['alias//file', 'a/file'],
        ['a/file', 'a/hard'], ['a/file', 'other/file'], ['a/file', 'a/link'],
        ['a/link', 'a/link'], ['a/link', 'alias/link'],
        ['out/file', 'a/file', 'out/file'], ['a/file', 'out/file', 'a/file'],
    ]
    policies = [['-v'], ['-av'], ['-Lv'], ['-Pv'], ['-Hv'], ['-vn'], ['-vf'],
                ['-v', '--remove-destination'], ['-vb'], ['-v', '--backup=numbered'],
                ['-v', '--parents'], ['-Rv']]
    passed = failed = 0
    for existing in [False, True]:
        for sources in pairs:
            for options in policies:
                expected = run([oracle], options, sources, existing)
                actual = run([candidate, 'cp'], options, sources, existing)
                ok = expected == actual
                passed += ok
                failed += not ok
                if not ok:
                    print(f'FAIL {sources} {options} existing={existing}\nGNU: {expected!r}\nRbox: {actual!r}')
    print(f'GNU cp source file-set: {passed} pass, {failed} fail', flush=True)
    if not failed:
        trace_unique([oracle])
        trace_unique([candidate, 'cp'])
    return bool(failed)


if __name__ == '__main__':
    raise SystemExit(main())
