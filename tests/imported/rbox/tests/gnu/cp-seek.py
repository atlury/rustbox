#!/usr/bin/env python3
"""Compare cp sparse seeks, truncation, and bounded injected syscall errors."""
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


def run(command, layout, policy, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-seek-') as t:
        root = Path(t)
        if layout == 'dense':
            (root/'source').write_bytes(b'a'*512 + b'\0'*4096 + b'b'*512 + b'\0'*32768)
        else:
            with (root/'source').open('wb') as f:
                f.truncate(32768)
                if layout != 'empty':
                    for offset in ([0, 16384] if layout == 'interior' else [4096, 16384]):
                        f.seek(offset)
                        f.write(b'x'*4096)
        args = ['strace', '-qq', '-yy', '-e', 'trace=lseek,ftruncate,fallocate', '-o', str(root/'trace')]
        if injection:
            args += ['-e', 'inject='+injection]
        p = subprocess.run([*args, *command, '--debug', '--reflink=never', '--sparse='+policy,
                            'source', 'dest'], cwd=root, capture_output=True, timeout=15,
                           env={**os.environ, 'LC_ALL': 'C'})
        assert (root/'trace').exists(), (args, p.stderr)
        lines = (root/'trace').read_text().splitlines()
        trace = []
        for line in lines:
            if line.startswith(('lseek(', 'ftruncate(', 'fallocate(')):
                normalized = re.sub(r'\((\d+)<[^>]+/(source|dest)>, ', r'(\2, ', line, count=1)
                assert normalized != line, line
                trace.append(normalized)
        if injection:
            assert any('(INJECTED)' in line for line in trace), (layout, policy, injection, trace)
        dest = root/'dest'
        snapshot = None
        if dest.exists():
            st = dest.stat()
            snapshot = (st.st_mode & 0o7777, st.st_size, st.st_blocks, dest.read_bytes())
        return p.returncode, p.stdout, p.stderr, snapshot, trace


def main():
    if not shutil.which('strace'):
        raise SystemExit('strace is required')
    cases = 0
    coverage = set()
    for layout in ['leading', 'interior', 'empty', 'dense']:
        for policy in ['never', 'auto', 'always']:
            expected = run([ORACLE], layout, policy)
            actual = run([RBOX, 'cp'], layout, policy)
            assert actual == expected, (layout, policy, expected[:3], actual[:3], expected[4], actual[4])
            cases += 1
            indices = {'lseek': 0, 'ftruncate': 0, 'fallocate': 0}
            for call in expected[4]:
                syscall = call.split('(')[0]
                indices[syscall] += 1
                coverage.add(call.split(' = ')[0])
                for error in ['EIO', 'EINVAL', 'ENXIO', 'EINTR', 'EOPNOTSUPP', 'ENOSYS']:
                    injection = f'{syscall}:error={error}:when={indices[syscall]}'
                    want = run([ORACLE], layout, policy, injection)
                    got = run([RBOX, 'cp'], layout, policy, injection)
                    assert got == want, (layout, policy, injection, want[:3], got[:3], want[4], got[4])
                    cases += 1
            if layout == 'interior':
                # Model a filesystem reporting only the implicit EOF hole.
                injection = 'lseek:retval=32768:when=2'
                want = run([ORACLE], layout, policy, injection)
                got = run([RBOX, 'cp'], layout, policy, injection)
                assert got == want, (layout, policy, injection, want[:3], got[:3], want[4], got[4])
                cases += 1
            if layout != 'dense':
                # A bounded report of a later extent followed by a real EOF
                # reaches GNU's SEEK_END size recheck. The file stays 32 KiB.
                injection = 'lseek:retval=65536:when=1'
                want = run([ORACLE], layout, policy, injection)
                got = run([RBOX, 'cp'], layout, policy, injection)
                assert got == want, (layout, policy, injection, want[:3], got[:3], want[4], got[4])
                cases += 1
    print(f'GNU cp seeks: {cases} exact state/diagnostic/syscall comparisons pass; {len(coverage)} distinct calls')


if __name__ == '__main__':
    main()
