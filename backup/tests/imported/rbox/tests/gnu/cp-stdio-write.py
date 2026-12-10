#!/usr/bin/env python3
"""Compare glibc's file writer and finite cp stdout flush results."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import errno
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
GLIBC = Path(os.environ.get('GLIBC_SOURCE', '/root/upstream-work/glibc-2.43'))
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT/'target/cp-audit/release/rbox'))


def checked(args):
    result = subprocess.run(args, capture_output=True, timeout=30)
    assert result.returncode == 0, (args, result.stderr)
    return result.stdout


def model_cases(work):
    source = (GLIBC/'libio/fileops.c').read_bytes()
    pin = re.search(r'SHA-256: ([0-9a-f]{64})', (ROOT/'src/io/stdio_write.rs').read_text())[1]
    assert hashlib.sha256(source).hexdigest() == pin
    source = source.decode()
    function = source[source.index('ssize_t\n_IO_new_file_write ('):source.index('size_t\n_IO_new_file_xsputn (')]
    header = (GLIBC/'libio/libio.h').read_text()
    defines = '\n'.join(re.search(r'^#define '+name+r'\s+\S+', header, re.M)[0]
                        for name in ['_IO_ERR_SEEN', '_IO_FLAGS2_NOTCANCEL'])
    c = r'''
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
typedef struct { int _flags, _flags2, _fileno; long long _offset; size_t _total_written; } ModelFile;
#define FILE ModelFile
static char storage[128];
static char **events;
static int remaining;
static ssize_t scripted_write(int fd, const void *data, size_t count) {
  (void)fd;
  long long result = remaining ? (remaining--, strtoll(*events++, 0, 10)) : (long long)count;
  printf("W %zu %zu %lld\n", (size_t)((const char *)data-storage), count, result);
  if (result < 0) { errno = -result; return -1; }
  return result;
}
#define __write scripted_write
#define __write_nocancel scripted_write
'''
    c += defines + '\n' + function + r'''
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  ModelFile file = {0};
  events = argv+2; remaining = argc-2;
  ssize_t count = strtoll(argv[1], 0, 10);
  ssize_t result = _IO_new_file_write(&file, storage, count);
  printf("R %zu %d\n", (size_t)result, file._flags & _IO_ERR_SEEN ? errno : 0);
  return 0;
}
'''
    rust = r'''
#[path = "FULL_WRITE"] mod full_write;
pub use full_write::Error as FullWriteError;
#[path = "STDIO_WRITE"] mod stdio_write;
fn main() {
    let mut args = std::env::args().skip(1);
    let count: usize = args.next().unwrap().parse().unwrap();
    let result = stdio_write::write(count, |offset, request| {
        let result: i64 = args.next().map(|s| s.parse().unwrap()).unwrap_or(request as i64);
        println!("W {offset} {request} {result}");
        if result < 0 { Err(-result as i32) } else { Ok(result as usize) }
    });
    let (written, error) = match result { Ok(n) => (n, 0), Err(e) => (e.written, e.errno) };
    println!("R {written} {error}");
}
'''.replace('FULL_WRITE', str(ROOT/'src/io/full_write.rs')).replace('STDIO_WRITE', str(ROOT/'src/io/stdio_write.rs'))
    (work/'oracle.c').write_text(c)
    (work/'model.rs').write_text(rust)
    checked(['cc', '-O2', str(work/'oracle.c'), '-o', str(work/'oracle')])
    deps = ROOT/'target/cp-audit/release/deps'
    libc = max(deps.glob('liblibc-*.rlib'), key=lambda p: p.stat().st_mtime)
    checked(['rustc', '--edition=2024', '-C', 'panic=abort', '--extern', f'libc={libc}', '-L', f'dependency={deps}',
             str(work/'model.rs'), '-o', str(work/'model')])
    cases = [(0, []), (7, []), (7, [2, 3, 2]), (7, [0, 7]), (7, [2, 0, 5])]
    for error in [errno.EINTR, errno.EIO, errno.ENOSPC, errno.EINVAL, errno.EAGAIN, errno.EBADF]:
        for prefix in [[], [2], [2, 0]]:
            cases.append((7, prefix + [-error]))
    vg = ['valgrind', '--quiet', '--error-exitcode=97', '--leak-check=full',
          '--errors-for-leak-kinds=definite,indirect'] if os.environ.get('RBOX_WRITE_VALGRIND') else []
    for count, events in cases:
        args = list(map(str, [count, *events]))
        want = checked([*vg, str(work/'oracle'), *args])
        got = checked([*vg, str(work/'model'), *args])
        assert got == want, (args, want, got)
    print(f'glibc stdio writer: {len(cases)} exact call/prefix/error traces pass')


def copy_case(command, count, backup, injection=None):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-stdio-write-') as work:
        root = Path(work)
        (root/'out').mkdir()
        names = [f'source-{i:03d}' for i in range(count)]
        for name in names:
            (root/name).write_bytes(b'copy payload\n')
            if backup:
                (root/'out'/name).write_bytes(b'old payload\n')
        args = ['strace', '-qq', '-s', '0', '-e', 'trace=write', '-o', str(root/'trace')]
        if injection:
            args += ['-e', 'inject=write:'+injection]
        # Attributes-only isolates stdout writes from copy-data writes.
        result = subprocess.run([*args, *command, '-bv' if backup else '-v',
                                 '--attributes-only', *names, 'out'],
                                cwd=root, capture_output=True, timeout=15,
                                env={**os.environ, 'LC_ALL': 'C'})
        lines = (root/'trace').read_text().splitlines()
        events = [line for line in lines if line.startswith('write(1,')]
        if injection:
            assert any('(INJECTED)' in line for line in events), (injection, lines)
        tree = [(p.name, p.stat().st_mode & 0o7777, p.read_bytes()) for p in sorted((root/'out').iterdir())]
        return result.returncode, result.stdout, result.stderr, tree, events


def main():
    with tempfile.TemporaryDirectory(prefix='rbox-stdio-write-oracle-') as work:
        model_cases(Path(work))
    cases = 0
    for count in [1, 200]:
        for backup in [False, True]:
            baseline = copy_case([ORACLE], count, backup)
            actual = copy_case([RBOX, 'cp'], count, backup)
            assert actual == baseline, (count, backup, baseline[:3], actual[:3])
            cases += 1
            for index in range(1, len(baseline[4])+1):
                for result in ['error=EINTR', 'error=EIO', 'error=ENOSPC',
                               'error=EAGAIN', 'retval=3', 'retval=0']:
                    injection = result+f':when={index}'
                    want = copy_case([ORACLE], count, backup, injection)
                    got = copy_case([RBOX, 'cp'], count, backup, injection)
                    assert got == want, (count, backup, injection, want[:3], got[:3], want[4], got[4])
                    cases += 1
    print(f'GNU cp stdout: {cases} exact state/output/write comparisons pass')


if __name__ == '__main__':
    main()
