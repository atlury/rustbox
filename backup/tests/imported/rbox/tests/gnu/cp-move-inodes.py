#!/usr/bin/env python3
"""Compare hard-link groups through mv's cross-filesystem copy boundary."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import stat
import subprocess
import tempfile


def run(command, layout, options, existing, check_memory=False, stdout_failure=False):
    with tempfile.TemporaryDirectory(prefix='rbox-move-inodes-src-') as work, \
            tempfile.TemporaryDirectory(prefix='rbox-move-inodes-dst-', dir='/dev/shm') as cross:
        root = Path(work)
        source = root / 'src'
        source.mkdir()
        destination = Path(cross) / 'out'
        destination.mkdir()
        assert source.stat().st_dev != destination.stat().st_dev, 'requires distinct filesystems'
        if layout in ['files', 'retained-link']:
            first, second = source / 'a', source / 'b'
            operands = ['a', 'b']
        elif layout == 'tree':
            (source / 'tree').mkdir()
            first, second = source / 'tree/a', source / 'tree/b'
            operands = ['tree']
        else:
            (source / 'left').mkdir()
            (source / 'right').mkdir()
            first, second = source / 'left/file', source / 'right/file'
            operands = ['left', 'right']
        first.write_bytes(b'linked data\n')
        first.chmod(0o640)
        os.utime(first, (946684800, 946684800))
        os.link(first, second)
        if layout == 'retained-link':
            os.link(first, source / 'keep')
        if existing:
            for name in operands:
                target = destination / name
                if (source / name).is_dir():
                    target.mkdir()
                else:
                    target.write_bytes(b'old target\n')
                    target.chmod(0o600)
                    os.utime(target, (915148800, 915148800))
        invocation = command + options + [str(source / name) for name in operands] + [str(destination)]
        if check_memory:
            invocation = ['valgrind', '--leak-check=full', '--show-leak-kinds=all',
                          '--track-fds=yes', '--errors-for-leak-kinds=definite,indirect',
                          '--error-exitcode=99', '--log-file=' + str(root / 'valgrind.log')] + invocation
        with open('/dev/full' if stdout_failure else '/dev/null', 'wb') as stream:
            result = subprocess.run(invocation, env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C'},
                                    stdout=stream if stdout_failure else subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=30)
        if check_memory:
            log = (root / 'valgrind.log').read_text()
            assert 'ERROR SUMMARY: 0 errors' in log, log
            assert 'in use at exit: 0 bytes in 0 blocks' in log, log
            assert 'FILE DESCRIPTORS: 3 open (3 std) at exit.' in log \
                or 'FILE DESCRIPTORS: 3 open (3 inherited) at exit.' in log, log
        rows, identities = [], {}
        for label, directory in [('SRC', source), ('DST', destination)]:
            for path in sorted(directory.rglob('*')):
                st = path.lstat()
                relative = label + '/' + str(path.relative_to(directory))
                group = identities.setdefault((st.st_dev, st.st_ino), relative)
                regular = stat.S_ISREG(st.st_mode)
                rows.append((relative, stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), group,
                             path.read_bytes() if regular else None, st.st_mtime_ns if regular else None))
        def normalize(text):
            return text.replace(os.fsencode(source), b'SRC').replace(os.fsencode(destination), b'DST')
        return result.returncode, normalize(result.stdout or b''), normalize(result.stderr), rows


def main():
    candidate = str(Path(os.environ.get('RBOX_PATH', 'target/release/rbox')).resolve())
    oracle = str(Path(os.environ.get('RBOX_GNU_PREFIX', '/opt/gnu/coreutils-9.11')) / 'bin/mv')
    passed = failed = 0
    for layout in ['files', 'retained-link', 'tree', 'split-directories']:
        for existing in [False, True]:
            for options in [[], ['-v'], ['-b'], ['-bv']]:
                expected = run([oracle], layout, options, existing)
                actual = run([candidate, 'mv'], layout, options, existing,
                             os.environ.get('RBOX_MOVE_VALGRIND') == '1')
                if actual == expected:
                    passed += 1
                else:
                    failed += 1
                    print('FAIL', layout, existing, options, '\nGNU:', expected, '\nRbox:', actual)
    for layout in ['files', 'tree']:
        expected = run([oracle], layout, ['-v'], False, stdout_failure=True)
        actual = run([candidate, 'mv'], layout, ['-v'], False,
                     os.environ.get('RBOX_MOVE_VALGRIND') == '1', stdout_failure=True)
        if actual == expected:
            passed += 1
        else:
            failed += 1
            print('FAIL stdout error', layout, '\nGNU:', expected, '\nRbox:', actual)
    print(f'GNU mv copied-inode groups: {passed} pass, {failed} fail')
    return bool(failed)


if __name__ == '__main__':
    raise SystemExit(main())
