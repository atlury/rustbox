#!/usr/bin/env python3
"""Compare owned-descriptor advice and timestamp calls with pinned GNU cp."""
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
SOURCE_TIMES = (946684800123456789, 978307200987654321)
DEST_TIMES = (1000000000111222333, 1100000000444555666)
ERRORS = ['EINTR', 'EIO', 'EINVAL', 'ENOSYS', 'EBADF', 'ESPIPE']


def run(command, arguments, layout, timestamp_case=False, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-owned-metadata-') as work:
        root = Path(work)
        if layout == 'sparse':
            with (root/'source').open('wb') as source:
                source.truncate(32768)
                source.seek(4096)
                source.write(b'x'*4096)
        else:
            (root/'source').write_bytes(b'copy data\n'*512)
        os.utime(root/'source', ns=SOURCE_TIMES)
        if timestamp_case:
            (root/'dest').write_bytes(b'keep existing data\n')
            os.chmod(root/'source', 0o640)
            os.chmod(root/'dest', 0o600)
            os.utime(root/'dest', ns=DEST_TIMES)
        calls = ('utimensat',) if timestamp_case else ('fadvise64',)
        trace_args = ['strace', '-qq', '-yy', '-e', 'trace='+','.join(calls),
                      '-o', str(root/'trace')]
        if injection:
            trace_args += ['-e', 'inject='+injection]
        result = subprocess.run([*trace_args, *command, '--debug', *arguments,
                                 'source', 'dest'], cwd=root, capture_output=True,
                                timeout=15, env={**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC0'})
        assert (root/'trace').exists(), (trace_args, result.stderr)
        trace = []
        for line in (root/'trace').read_text().splitlines():
            if line.startswith(tuple(call+'(' for call in calls)):
                normalized = re.sub(r'\(\d+<[^>]+/(source|dest)>, ', r'(\1, ', line, count=1)
                if normalized == line:
                    normalized = re.sub(r'\(AT_FDCWD<[^>]+>, "dest", ',
                                        '(AT_FDCWD, "dest", ', line, count=1)
                assert normalized != line, line
                trace.append(normalized)
        if injection:
            assert any('(INJECTED)' in line for line in trace), (arguments, injection, trace)
        snapshot = None
        if (root/'dest').exists():
            metadata = (root/'dest').stat()
            # Read timestamps before reading bytes, which can update atime.
            times = (metadata.st_atime_ns, metadata.st_mtime_ns) if timestamp_case else None
            snapshot = (metadata.st_mode & 0o7777, metadata.st_size, metadata.st_blocks,
                        times, (root/'dest').read_bytes())
        return result.returncode, result.stdout, result.stderr, snapshot, trace


def compare(arguments, layout, timestamp_case=False, injection=None):
    expected = run([ORACLE], arguments, layout, timestamp_case, injection)
    actual = run([RBOX, 'cp'], arguments, layout, timestamp_case, injection)
    assert actual == expected, (arguments, layout, injection, expected, actual)
    return expected


def main():
    if not shutil.which('strace'):
        raise SystemExit('strace is required')
    advice_cases = 0
    for layout in ['dense', 'sparse']:
        for reflink in ['never', 'auto', 'always']:
            for sparse in ['never', 'auto', 'always']:
                if reflink == 'always' and sparse != 'auto':
                    continue  # GNU rejects these before opening a descriptor.
                args = ['--reflink='+reflink, '--sparse='+sparse]
                baseline = compare(args, layout)
                advice_cases += 1
                if baseline[4]:
                    assert len(baseline[4]) == 1, baseline[4]
                    assert baseline[4][0] == 'fadvise64(source, 0, 0, POSIX_FADV_SEQUENTIAL) = 0'
                    for error in ERRORS:
                        result = compare(args, layout, injection='fadvise64:error='+error+':when=1')
                        assert result[:4] == baseline[:4], (args, error, baseline, result)
                        advice_cases += 1
    timestamp_cases = 0
    for preserve in ['--preserve=timestamps', '-p', '-a', '--preserve=all']:
        args = ['--attributes-only', preserve]
        baseline = compare(args, 'dense', timestamp_case=True)
        assert baseline[3][3] == SOURCE_TIMES, baseline
        assert sum(line.startswith('utimensat(') for line in baseline[4]) == 1, baseline[4]
        timestamp_cases += 1
        for error in [*ERRORS, 'EPERM', 'EACCES']:
            result = compare(args, 'dense', timestamp_case=True,
                             injection='utimensat:error='+error+':when=1')
            assert result[3][3] == (SOURCE_TIMES if error == 'ENOSYS' else DEST_TIMES), result
            timestamp_cases += 1
        result = compare(args, 'dense', timestamp_case=True,
                         injection='utimensat:error=ENOSYS')
        assert result[3][3] == DEST_TIMES, result
        assert sum(line.startswith('utimensat(') for line in result[4]) == 2, result[4]
        timestamp_cases += 1
    print(f'GNU cp owned metadata: {advice_cases} advice and {timestamp_cases} timestamp '
          'state/diagnostic/syscall comparisons pass')


if __name__ == '__main__':
    main()
