#!/usr/bin/env python3
"""Compare command-line source checks and --parents preparation with GNU cp."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import stat
import shutil
import subprocess
import tempfile


def run(command, source, options, layout, ordinary, destination='out'):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-command-metadata-') as work:
        root = Path(work)
        root.chmod(0o755)
        (root / 'a/dir').mkdir(parents=True)
        (root / 'a/dir').chmod(0o750)
        (root / 'a/dir/leaf').write_bytes(b'nested data\n')
        (root / 'a/file').write_bytes(b'file data\n')
        (root / 'a/file').chmod(0o640)
        (root / 'a/link-dir').symlink_to('dir')
        (root / 'out').mkdir()
        (root / 'out').chmod(0o777)
        (root / 'existing').write_bytes(b'existing destination\n')
        if layout == 'existing-parent':
            (root / 'out/a').mkdir()
            (root / 'out/a').chmod(0o755)
        elif layout == 'non-directory-parent':
            (root / 'out/a').write_bytes(b'parent is a file\n')
        credentials = {'user': 65534, 'group': 65534, 'extra_groups': []} if ordinary else {}
        result = subprocess.run(command + options + [source, destination], cwd=root,
                                capture_output=True, timeout=10,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C'}, **credentials)
        tree = []
        for directory, dirs, files in os.walk(root, followlinks=False):
            if Path(directory) == root:
                dirs.remove('a')
            for name in dirs + files:
                path = Path(directory) / name
                st = path.lstat()
                content = os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None
                tree.append((str(path.relative_to(root)), stat.S_IFMT(st.st_mode),
                             stat.S_IMODE(st.st_mode), content))
        return result.returncode, result.stdout, result.stderr, sorted(tree)


def compare(candidate):
    oracle = str(Path(os.environ.get('RBOX_GNU_PREFIX', '/opt/gnu/coreutils-9.11')) / 'bin/cp')
    policies = [[], ['-v'], ['--parents'], ['-v', '--parents'], ['-R', '--parents'],
                ['-H', '--parents'], ['-P', '--parents'], ['--strip-trailing-slashes', '--parents'],
                ['-v', '--parents', '--preserve=mode'], ['-Rpv', '--parents']]
    passed = failed = 0
    users = [False, True] if os.geteuid() == 0 else [False]
    for ordinary in users:
        for source in ['a/dir', 'a/link-dir', 'a/file', 'a/missing']:
            for suffix in ['', '/']:
                for layout in ['new-parent', 'existing-parent', 'non-directory-parent']:
                    for options in policies:
                        expected = run([oracle], source + suffix, options, layout, ordinary)
                        actual = run([candidate, 'cp'], source + suffix, options, layout, ordinary)
                        if expected == actual:
                            passed += 1
                        else:
                            failed += 1
                            if failed <= 12:
                                print('FAIL', ordinary, source + suffix, layout, options,
                                      '\nGNU:', expected, '\nRbox:', actual)
    # GNU applies --strip-trailing-slashes to sources in the target-directory
    # branch only; the destination and two-file branch retain their spelling.
    for source in ['a/dir', 'a/link-dir', 'a/file', 'a/missing']:
        for suffix in ['/', '//']:
            for destination in ['out', 'out/', 'new', 'new/', 'existing', 'existing/']:
                for flags in [[], ['-R'], ['-T']]:
                    options = flags + ['--strip-trailing-slashes']
                    expected = run([oracle], source + suffix, options, 'new-parent', False, destination)
                    actual = run([candidate, 'cp'], source + suffix, options, 'new-parent', False, destination)
                    if expected == actual:
                        passed += 1
                    else:
                        failed += 1
                        if failed <= 12:
                            print('FAIL strip', source + suffix, destination, options,
                                  '\nGNU:', expected, '\nRbox:', actual)
    print(f'GNU cp command metadata: {passed} pass, {failed} fail')
    return bool(failed)


def main():
    original = Path(os.environ.get('RBOX_PATH', 'target/release/rbox')).resolve()
    # Ordinary-user cases cannot traverse the root-owned build directory.
    with tempfile.TemporaryDirectory(prefix='rbox-cp-command-bin-') as work:
        root = Path(work)
        root.chmod(0o755)
        binary = root / 'rbox'
        shutil.copyfile(original, binary)
        binary.chmod(0o755)
        return compare(str(binary))


if __name__ == '__main__':
    raise SystemExit(main())
