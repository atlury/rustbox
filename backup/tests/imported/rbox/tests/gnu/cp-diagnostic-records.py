#!/usr/bin/env python3
"""Compare GNU cp errno diagnostics and their finite stderr write failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def run(binary, style, width, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-diagnostic-records-') as work:
        root = Path(work)
        (root/'out').mkdir()
        name = "name-' " + 'x'*width
        source = root/name
        source.write_bytes(b'source data\n'*512)
        source.chmod(0o640)
        extra = []
        if style == 'missing':
            args = [name+'-missing', 'out']
        elif style == 'parent-missing':
            args = ['--parents', name+'-missing/sub/file', 'out']
        elif style == 'parent-notdir':
            args = ['--parents', name+'/sub/file', 'out']
        elif style == 'target-notdir':
            args = ['-t', name, name]
        elif style == 'target-missing':
            args = ['-t', name+'-missing', name]
        elif style == 'mkdir-denied':
            parent = root/(name+'-directory')
            parent.mkdir()
            (parent/'file').write_bytes(b'child data\n')
            (root/'out').chmod(0o500)
            args = ['--parents', parent.name+'/file', 'out']
        elif style == 'data-full':
            (root/'out'/name).symlink_to('/dev/full')
            args = [name, 'out']
        elif style == 'timestamp':
            args = ['--attributes-only', '--preserve=timestamps', name, 'out']
            extra = ['-e', 'inject=utimensat:error=EIO:when=1']
        else:
            raise AssertionError(style)
        if os.geteuid() == 0:
            for path in [root, *root.rglob('*')]:
                os.chown(path, 65534, 65534, follow_symlinks=False)

        def ordinary_user():
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

        trace = root/'trace'
        command = ['strace', '-qq', '-s', '0', '--argv0=cp', '-e', 'trace=write,utimensat',
                   '-o', str(trace), *extra,
                   *(['-e', 'inject=write:'+injection] if injection else []),
                   binary, '-v', '--reflink=never', '--sparse=never', *args]
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=20,
                                preexec_fn=ordinary_user,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C', 'TERM': 'dumb'})
        lines = trace.read_text().splitlines()
        if extra:
            assert any(line.startswith('utimensat(') and '(INJECTED)' in line for line in lines), lines
        writes = [line for line in lines if line.startswith('write(')]
        targets = [i for i, line in enumerate(writes, 1) if line.startswith('write(2,')]
        events = [re.sub(r'\s+= ', ' = ', writes[i-1]) for i in targets]
        if injection:
            assert any('(INJECTED)' in line for line in events), (style, injection, writes)
        tree = []
        for path in sorted((root/'out').rglob('*')):
            metadata = path.lstat()
            contents = (os.readlink(path) if path.is_symlink() else
                        path.read_bytes() if path.is_file() else None)
            tree.append((str(path.relative_to(root/'out')), stat.S_IFMT(metadata.st_mode),
                         stat.S_IMODE(metadata.st_mode), contents))
        # Restore fixture access so ordinary test runners can remove it.
        (root/'out').chmod(0o700)
        return (result.returncode, result.stdout, result.stderr, tree, events), targets


def main():
    cases = 0
    with tempfile.TemporaryDirectory(prefix='rbox-cp-diagnostic-binary-') as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries)/'rbox')
        shutil.copy2(RBOX, candidate)
        os.chmod(candidate, 0o755)
        for style in ['missing', 'parent-missing', 'parent-notdir', 'target-notdir',
                      'target-missing', 'mkdir-denied', 'data-full', 'timestamp']:
            for width in [0, 180]:
                baseline, expected_targets = run(ORACLE, style, width)
                actual, actual_targets = run(candidate, style, width)
                assert baseline == actual, (style, width, 'baseline', baseline, actual)
                assert baseline[0] == 1 and len(expected_targets) == len(actual_targets) > 0, baseline
                cases += 1
                for event, expected_target, actual_target in zip(baseline[4], expected_targets, actual_targets):
                    requested = int(re.search(r', (\d+)\) = ', event).group(1))
                    results = ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN', 'retval=0']
                    if requested > 1:
                        results.append(f'retval={min(3, requested-1)}')
                    for result in results:
                        want, _ = run(ORACLE, style, width, result+f':when={expected_target}')
                        got, _ = run(candidate, style, width, result+f':when={actual_target}')
                        assert want == got, (style, width, expected_target, result, want, got)
                        assert want[3] == baseline[3], (style, 'stderr failure changed the copy result')
                        cases += 1
    print(f'GNU cp errno diagnostics: {cases} exact status/output/tree/write comparisons pass')


if __name__ == '__main__':
    main()
