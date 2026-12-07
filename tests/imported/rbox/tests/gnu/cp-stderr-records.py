#!/usr/bin/env python3
"""Compare GNU cp prompt/warning records and finite stderr write failures."""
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
    with tempfile.TemporaryDirectory(prefix='rbox-cp-stderr-records-') as work:
        root = Path(work)
        (root/'out').mkdir()
        name = "source-' " + 'x'*width
        if style.startswith('warning') and width:
            name = ('parent-' + 'x'*100 + '/')*2 + name
        source = root/name
        source.parent.mkdir(parents=True, exist_ok=True)
        if style == 'warning-directory':
            source.mkdir()
            (source/'file').write_bytes(b'source data\n')
            args = ['-av', name, name, name, 'out']
        else:
            source.write_bytes(b'source data\n')
            source.chmod(0o640)
            if style == 'warning-file':
                args = ['-v', '--reflink=never', name, name, name, 'out']
            else:
                second = 'second-' + 'x'*width
                (root/second).write_bytes(b'second data\n')
                for target in [Path(name).name, second]:
                    (root/'out'/target).write_bytes(b'previous data\n')
                    (root/'out'/target).chmod(0o400 if style in ['unwritable', 'replace'] else 0o600)
                args = ['-iv', '--reflink=never', *(['-f'] if style == 'replace' else []),
                        name, second, 'out']
        # The mode-dependent prompts must run without root's access shortcut.
        # Only these newly created fixtures change ownership.
        if os.geteuid() == 0:
            for path in [root, *root.rglob('*')]:
                os.chown(path, 65534, 65534)

        def ordinary_user():
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

        trace = root/'trace'
        args = ['strace', '-qq', '-s', '0', '--argv0=cp', '-e', 'trace=write',
                '-o', str(trace), *(['-e', 'inject=write:'+injection] if injection else []),
                binary, *args]
        response = b'n\nn\n' if style in ['decline', 'unwritable'] else b'y\ny\n'
        result = subprocess.run(args, cwd=root, input=response, capture_output=True,
                                timeout=20, preexec_fn=ordinary_user,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C', 'TERM': 'dumb'})
        writes = [line for line in trace.read_text().splitlines() if line.startswith('write(')]
        targets = [i for i, line in enumerate(writes, 1) if line.startswith('write(2,')]
        events = [re.sub(r'\s+= ', ' = ', writes[i-1]) for i in targets]
        if injection:
            assert any('(INJECTED)' in line for line in events), (style, injection, writes)
        tree = []
        for path in sorted((root/'out').rglob('*')):
            metadata = path.lstat()
            tree.append((str(path.relative_to(root/'out')), stat.S_IFMT(metadata.st_mode),
                         stat.S_IMODE(metadata.st_mode), path.read_bytes() if path.is_file() else None))
        return (result.returncode, result.stdout, result.stderr, tree, events), targets


def compare(want, got, case):
    assert want == got, (case, want, got)


def main():
    cases = 0
    # Make the executable accessible to the ordinary child without changing
    # permissions on a user's checkout (which may live beneath /root).
    with tempfile.TemporaryDirectory(prefix='rbox-cp-stderr-binary-') as binaries:
        os.chmod(binaries, 0o755)
        candidate = str(Path(binaries)/'rbox')
        shutil.copy2(RBOX, candidate)
        os.chmod(candidate, 0o755)
        for style in ['warning-file', 'warning-directory', 'accept', 'decline', 'unwritable', 'replace']:
            for width in [0, 100, 220]:
                baseline, expected_targets = run(ORACLE, style, width)
                actual, actual_targets = run(candidate, style, width)
                compare(baseline, actual, (style, width, 'baseline'))
                expected_status = 1 if style in ['decline', 'unwritable'] else 0
                assert baseline[0] == expected_status and len(expected_targets) == len(actual_targets) > 0, (style, width, baseline)
                cases += 1
                for event, expected_target, actual_target in zip(baseline[4], expected_targets, actual_targets):
                    requested = int(re.search(r', (\d+)\) = ', event).group(1))
                    results = ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN', 'retval=0']
                    if requested > 1:
                        results.append(f'retval={min(3, requested-1)}')
                    for result in results:
                        want, _ = run(ORACLE, style, width, result+f':when={expected_target}')
                        got, _ = run(candidate, style, width, result+f':when={actual_target}')
                        compare(want, got, (style, width, expected_target, result))
                        assert want[3] == baseline[3], (style, 'stderr failure changed the copy result')
                        cases += 1
    print(f'GNU cp stderr records: {cases} exact status/output/tree/write comparisons pass')


if __name__ == '__main__':
    main()
