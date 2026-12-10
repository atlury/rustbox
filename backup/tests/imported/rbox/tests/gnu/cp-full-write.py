#!/usr/bin/env python3
"""Compare owned-write control flow with pinned GNU sources and cp write failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
import errno
import hashlib
import os
from pathlib import Path
import shutil
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
GNU = Path(os.environ.get('GNU_COREUTILS_SOURCE', '/opt/src/coreutils-9.11'))
BUILD = Path(os.environ.get('GNU_COREUTILS_BUILD', '/opt/build/coreutils-9.11'))
ORACLE = os.environ.get('GNU_CP', '/opt/gnu/coreutils-9.11/bin/cp')
RBOX = os.environ.get('RBOX_PATH', str(ROOT / 'target/cp-audit/release/rbox'))

C = r'''
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "full-write.h"
static char storage[128];
static char **events;
static int remaining;
ssize_t oracle_write(int fd, const void *buffer, size_t count) {
  (void)fd;
  long long result = remaining ? (remaining--, strtoll(*events++, 0, 10)) : (long long)count;
  printf("W %zu %zu %lld\n", (size_t)((const char *)buffer-storage), count, result);
  if (result < 0) { errno = (int)-result; return -1; }
  return result;
}
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  idx_t count = strtoll(argv[1], 0, 10);
  events = argv+2; remaining = argc-2;
  idx_t n = full_write(1, storage, count);
  printf("R %zu %d\n", (size_t)n, n == count ? 0 : errno);
  return 0;
}
'''
RUST = r'''
#[path = "MODULE"] mod full_write;
fn main() {
    let mut args = std::env::args().skip(1);
    let count: usize = args.next().unwrap().parse().unwrap();
    let result = full_write::full_write(count, |offset, request| {
        let result: i64 = args.next().map(|s| s.parse().unwrap()).unwrap_or(request as i64);
        println!("W {offset} {request} {result}");
        if result < 0 { Err(-result as i32) } else { Ok(result as usize) }
    });
    let (n, error) = match result { Ok(n) => (n, 0), Err(e) => (e.written, e.errno) };
    println!("R {n} {error}");
}
'''


def checked(cmd, **kwargs):
    result = subprocess.run(cmd, capture_output=True, **kwargs)
    if result.returncode:
        raise AssertionError((cmd, result.returncode, result.stderr.decode(errors='replace')))
    return result


def helper_cases(work):
    module = ROOT/'src/io/full_write.rs'
    pins = re.findall(r'(full-write\.c|safe-write\.c|safe-read\.c|sys-limits\.h): ([0-9a-f]{64})',
                      module.read_text())
    assert len(pins) == 4
    for name, digest in pins:
        assert hashlib.sha256((GNU/'lib'/name).read_bytes()).hexdigest() == digest, name
    (work/'oracle.c').write_text(C)
    (work/'hook.h').write_text('#include <config.h>\n#include <unistd.h>\nssize_t oracle_write(int, const void *, size_t);\n')
    (work/'model.rs').write_text(RUST.replace('MODULE', str(module)))
    include = ['-I'+str(BUILD), '-I'+str(BUILD/'lib'), '-I'+str(GNU/'lib')]
    checked(['cc', '-O2', *include, '-Dwrite=oracle_write', '-include', str(work/'hook.h'),
             str(work/'oracle.c'), str(GNU/'lib/full-write.c'), str(GNU/'lib/safe-write.c'),
             '-o', str(work/'oracle')])
    deps = ROOT/'target/cp-audit/release/deps'
    libc = max(deps.glob('liblibc-*.rlib'), key=lambda p: p.stat().st_mtime)
    checked(['rustc', '--edition=2024', '-C', 'panic=abort', '--extern', f'libc={libc}',
             '-L', f'dependency={deps}', str(work/'model.rs'), '-o', str(work/'model')])
    scenarios = [(0, []), (7, []), (7, [2, 3, 2]), (7, [-errno.EINTR, 7]),
                 (7, [2, -errno.EINTR, 3, -errno.EINTR, 2])]
    for error in [0, errno.EIO, errno.ENOSPC, errno.EINVAL, errno.EAGAIN, errno.EBADF]:
        for prefix in [[], [2], [2, -errno.EINTR]]:
            scenarios.append((7, prefix + [-error]))
    maximum = (2**31-1) >> 20 << 20
    for count in [maximum-1, maximum, maximum+1, maximum+2**20, 2**32+17]:
        scenarios.append((count, [-errno.EINVAL, -errno.EIO]))
        scenarios.append((count, [-errno.EINTR, -errno.EINVAL, 0]))
        if count > maximum:
            scenarios.append((count, [-errno.EINVAL, 2, -errno.EINVAL, -errno.ENOSPC]))
    vg = ['valgrind', '--quiet', '--error-exitcode=97', '--leak-check=full',
          '--errors-for-leak-kinds=definite,indirect'] if os.environ.get('RBOX_WRITE_VALGRIND') else []
    for count, events in scenarios:
        args = list(map(str, [count, *events]))
        expected = checked([*vg, str(work/'oracle'), *args]).stdout
        actual = checked([*vg, str(work/'model'), *args]).stdout
        assert actual == expected, (count, events, expected, actual)
    print(f'GNU full_write/safe_write: {len(scenarios)} call traces and partial-count/error results match')


def copy_case(command, layout, policy, injection):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-write-') as t:
        work = Path(t)
        payload = {
            'plain': b'x'*4096,
            'zeros': b'x'*512 + b'\0'*4096 + b'y'*512,
            'large': b'x'*(1024*1024+17),
        }[layout]
        (work/'source').write_bytes(payload)
        trace = ['strace', '-qq', '-e', 'trace=write', '-o', str(work/'trace')]
        if injection:
            trace += ['-e', 'inject=write:'+injection]
        p = subprocess.run([*trace, *command, '--reflink=never', '--sparse='+policy, 'source', 'dest'],
                           cwd=work, capture_output=True, timeout=15,
                           env={**os.environ, 'LC_ALL': 'C'})
        assert '(INJECTED)' in (work/'trace').read_text() or not injection, injection
        dest = work/'dest'
        return (p.returncode, p.stdout, p.stderr, dest.exists(),
                dest.read_bytes() if dest.exists() else None,
                dest.stat().st_mode & 0o7777 if dest.exists() else None)


def main():
    if not shutil.which('strace'):
        raise SystemExit('strace is required for controlled write-result checks')
    with tempfile.TemporaryDirectory(prefix='rbox-full-write-oracle-') as t:
        helper_cases(Path(t))
    total = 0
    for layout in ['plain', 'zeros', 'large']:
        for policy in ['never', 'auto', 'always']:
            injections = [None, 'retval=0:when=1', 'error=EINTR:when=1',
                          'error=EIO:when=1', 'error=ENOSPC:when=1']
            # Fail or interrupt after a real successful write as well. These
            # cases compare the exact prefix retained in the destination.
            if layout == 'large' or (layout == 'zeros' and policy == 'always'):
                injections += ['retval=0:when=2', 'error=EINTR:when=2',
                               'error=EIO:when=2', 'error=ENOSPC:when=2']
            for injection in injections:
                expected = copy_case([ORACLE], layout, policy, injection)
                actual = copy_case([RBOX, 'cp'], layout, policy, injection)
                assert actual == expected, (layout, policy, injection, expected[:4], actual[:4])
                total += 1
    print(f'GNU cp write-result cases: {total} exact exit/output/destination comparisons pass')


if __name__ == '__main__':
    main()
