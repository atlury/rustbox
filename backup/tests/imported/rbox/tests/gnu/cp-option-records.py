#!/usr/bin/env python3
"""Compare GNU cp option matching, diagnostic records, and write failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import os
import hashlib
from pathlib import Path
import re
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def option_prefixes():
    source = Path(os.environ.get('GNU_CP_SOURCE', '/opt/src/coreutils-9.11/src/cp.c')).read_bytes()
    assert hashlib.sha256(source).hexdigest() == '0423bdf59ba39320fe5030c2bdc3b8c2689b44a2679f7c09f48409aa2cab4340'
    table = source.decode().split('long_opts[] =', 1)[1].split('\n};', 1)[0]
    names = re.findall(r'\{"([^"]+)",', table) + ['help', 'version']
    # The context macro belongs to the excluded SELinux implementation.
    assert len(names) == 30
    return sorted({name[:length] for name in names for length in range(1, len(name)+1)})


def run(binary, arguments, environment, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-option-records-') as work:
        root = Path(work)
        (root/'source/sub').mkdir(parents=True)
        (root/'source/sub/file').write_bytes(b'copy option data\n')
        (root/'out').mkdir()
        trace = root/'trace'
        command = ['strace', '-qq', '-s', '0', '--argv0=cp', '-e', 'trace=write', '-o', str(trace)]
        if injection:
            command += ['-e', 'inject=write:'+injection]
        env = {key: value for key, value in os.environ.items() if key not in
               ['POSIXLY_CORRECT', 'VERSION_CONTROL', 'SIMPLE_BACKUP_SUFFIX', 'RBOX_LEGACY_CP']}
        env.update(LC_ALL='C', LANGUAGE='C', TERM='dumb')
        env.update(environment)
        result = subprocess.run([*command, binary, *arguments], cwd=root, capture_output=True,
                                timeout=20, env=env)
        writes = [line for line in trace.read_text().splitlines() if line.startswith('write(')]
        targets = [i for i, line in enumerate(writes, 1) if line.startswith('write(2,')]
        events = [re.sub(r'\s+= ', ' = ', writes[i-1]) for i in targets]
        if injection:
            assert any('(INJECTED)' in line for line in events), (arguments, injection, writes)
        tree = []
        for path in sorted((root/'out').rglob('*')):
            metadata = path.lstat()
            tree.append((str(path.relative_to(root/'out')), stat.S_IFMT(metadata.st_mode),
                         stat.S_IMODE(metadata.st_mode), path.read_bytes() if path.is_file() else None))
        return (result.returncode, result.stdout, result.stderr, tree, events), targets


def main():
    long_value = "invalid-' " + 'x'*300
    errors = [
        ['--unknown'], ['--unknown='+long_value], ['-?'], [b'-\xff'], ['-vQ'],
        ['-t'], ['-S'], ['--suf'], ['--target-d'], ['--no-pres'],
        ['--arch=x'], ['--help=x'], ['--vers=x'], ['--pa=x'], ['--pat=x'],
        ['--p'], ['--p='+long_value], ['--=x'],
        ['--sparse=bogus'], ['--sparse=a'], ['--sparse='], ['--reflink=a'], ['--update=n'],
        ['--preserve=z'], ['--no-preserve='+long_value], ['--backup=bad'], ['--backup=n'],
        ['-ls'], ['-bn'], ['--reflink=always', '--sparse=never'],
        ['-t', 'out', '--target-directory=out'], ['--target-directory=out', '-t', 'out'],
        ['-T', '-t', 'out'], ['--parents', 'source/sub/file', 'target'],
        ['--preserve=xattr', 'source/sub/file', 'out'], [], ['source/sub/file'],
        ['-T', 'source/sub/file', 'second', 'target'],
    ]
    cases = [(args, {}, 1) for args in errors]
    cases += [(['-b'], {'VERSION_CONTROL': long_value}, 1)]
    cases += [(['-v', alias, 'source/sub/file', 'out'], {}, 0)
              for alias in ['--pa', '--par', '--pat', '--parents', '--path']]
    total = 0
    for arguments, environment, status in cases:
        baseline, expected_targets = run(ORACLE, arguments, environment)
        actual, actual_targets = run(RBOX, arguments, environment)
        assert baseline == actual, (arguments, environment, 'baseline', baseline, actual)
        assert baseline[0] == status and len(expected_targets) == len(actual_targets), baseline
        total += 1
        for event, expected_target, actual_target in zip(baseline[4], expected_targets, actual_targets):
            requested = int(re.search(r', (\d+)\) = ', event).group(1))
            results = ['error=EINTR', 'error=EIO', 'error=ENOSPC', 'error=EAGAIN', 'retval=0']
            if requested > 1:
                results.append(f'retval={min(3, requested-1)}')
            for result in results:
                want, _ = run(ORACLE, arguments, environment, result+f':when={expected_target}')
                got, _ = run(RBOX, arguments, environment, result+f':when={actual_target}')
                assert want == got, (arguments, environment, expected_target, result, want, got)
                assert want[3] == baseline[3], (arguments, 'stderr failure changed copied files')
                total += 1
    print(f'GNU cp option records: {total} exact status/output/tree/write comparisons pass')
    prefixes = 0
    for prefix in option_prefixes():
        for suffix in ['', '=', '=invalid']:
            arguments = ['--'+prefix+suffix]
            expected, _ = run(ORACLE, arguments, {})
            actual, _ = run(RBOX, arguments, {})
            assert expected == actual, (arguments, 'option-table prefix', expected, actual)
            prefixes += 1
    print(f'GNU cp option prefixes: {prefixes} exact comparisons from the pinned GNU table pass')


if __name__ == '__main__':
    main()
