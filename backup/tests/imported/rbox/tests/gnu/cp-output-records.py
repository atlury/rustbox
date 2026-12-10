#!/usr/bin/env python3
"""Compare finite cp removal, skip, parent, and unbackup output records."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def run(command, style, count, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-output-records-') as work:
        root = Path(work)
        (root/'out').mkdir()
        names = []
        if style == 'unbackup':
            (root/'src').mkdir()
            (root/'src/file').write_bytes(b'source payload\n')
            destination = root/'out'
            for i in range(20):
                destination /= f'component-{i:02d}-' + 'x'*96
            destination.mkdir(parents=True)
            (destination/'target').write_bytes(b'old payload\n')
            # Two valid paths in one record exceed stdout's 4 KiB buffer.
            # A failed relative symbolic-link request restores the backup.
            args = ['-sbv', 'src/file', str((destination/'target').relative_to(root))]
        else:
            for i in range(count):
                name = f"source-{i:03d}-' name"
                if style == 'parents':
                    name += '/sub/file'
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'source payload\n')
                path.chmod(0o640)
                names.append(name)
                if style in ['removed', 'skipped']:
                    target = root/'out'/name
                    target.write_bytes(b'old payload\n')
                    target.chmod(0o600)
            options = {
                'removed': ['-v', '--remove-destination'],
                'skipped': ['--debug', '--update=none'],
                'parents': ['-v', '--parents'],
            }[style]
            args = [*options, '--attributes-only', *names, 'out']
        trace_args = ['strace', '-qq', '-s', '0', '-e', 'trace=write', '-o', str(root/'trace')]
        if injection:
            trace_args += ['-e', 'inject=write:'+injection]
        result = subprocess.run([*trace_args, *command, *args], cwd=root, capture_output=True,
                                timeout=20, env={**os.environ, 'LC_ALL': 'C'})
        calls = [line for line in (root/'trace').read_text().splitlines() if line.startswith('write(')]
        targets = [i for i, line in enumerate(calls, 1) if line.startswith('write(1,')]
        events = [calls[i-1] for i in targets]
        if injection:
            assert any('(INJECTED)' in line for line in events), (style, injection, calls)
        tree = []
        for directory, directories, files in os.walk(root/'out', followlinks=False):
            for name in sorted(directories + files):
                path = Path(directory)/name
                metadata = path.lstat()
                contents = (os.readlink(path) if path.is_symlink() else
                            path.read_bytes() if path.is_file() else None)
                tree.append((str(path.relative_to(root/'out')), stat.S_IFMT(metadata.st_mode),
                             stat.S_IMODE(metadata.st_mode), contents))
        return (result.returncode, result.stdout, result.stderr, sorted(tree), events), targets


def compare(want, got, case):
    assert want == got, (case, want[0], got[0], want[1][:200], got[1][:200],
                         want[2][:200], got[2][:200], want[4], got[4])


def main():
    cases = 0
    for style, count in [(s, n) for s in ['removed', 'skipped', 'parents'] for n in [1, 160]] + [('unbackup', 1)]:
        baseline, expected_targets = run([ORACLE], style, count)
        actual, actual_targets = run([RBOX, 'cp'], style, count)
        compare(baseline, actual, (style, count, 'baseline'))
        assert baseline[0] == (1 if style == 'unbackup' else 0), baseline[:3]
        assert len(expected_targets) == len(actual_targets) > 0
        cases += 1
        for expected_target, actual_target in zip(expected_targets, actual_targets):
            for result in ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN',
                           'retval=3', 'retval=0']:
                want, _ = run([ORACLE], style, count, result+f':when={expected_target}')
                got, _ = run([RBOX, 'cp'], style, count, result+f':when={actual_target}')
                compare(want, got, (style, count, expected_target, result))
                assert want[3] == baseline[3], (style, 'output failure changed the copy result')
                cases += 1
    print(f'GNU cp output records: {cases} exact state/output/write comparisons pass')


if __name__ == '__main__':
    main()
