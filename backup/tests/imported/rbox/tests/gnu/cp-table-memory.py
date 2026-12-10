#!/usr/bin/env python3
"""Compare GNU hash rehash rollback with controlled logical allocation failures."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def main():
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location('tables', here / 'cp-destination-set.py')
    tables = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tables)
    repo = here.parents[1]
    source = Path(os.environ.get('RBOX_GNU_SOURCE', '/opt/src/coreutils-9.11'))
    build = Path(os.environ.get('RBOX_GNU_BUILD', '/opt/build/coreutils-9.11'))
    assert hashlib.sha256((source / 'lib/hash.c').read_bytes()).hexdigest() == \
        '5a072eb53e25a176c4871f7e30a8361f8cd1a8db81ae72615220cdd2a279ab50'
    assert hashlib.sha256((source / 'src/cp-hash.c').read_bytes()).hexdigest() == \
        '3355bfa1b4ca4aa07832d4d89178d656604295791dd28b113926b4eee0832557'
    c = replace_once(tables.C_ORACLE, '#include "hash.c"', r'''
#include <errno.h>
#include <stdlib.h>
static long node_budget = -1;
static bool deny_buckets = false;
static void *table_malloc(size_t size);
static void *table_calloc(size_t count, size_t size);
#define malloc table_malloc
#define calloc table_calloc
#include "hash.c"
#undef malloc
#undef calloc
static void *table_malloc(size_t size) {
    if (size == sizeof(struct hash_entry) && node_budget >= 0) {
        if (!node_budget) { errno = ENOMEM; return NULL; }
        node_budget--;
    }
    return malloc(size);
}
static void *table_calloc(size_t count, size_t size) {
    if (deny_buckets) { errno = ENOMEM; return NULL; }
    return calloc(count, size);
}
''')
    c = replace_once(c, '    uint64_t digest = 0;', r'''
    if (op == 'h' || op == 'b') {
      node_budget = dev ? (long)dev - 1 : -1;
      deny_buckets = op == 'b';
      seen = hash_rehash(table, ino);
      if (!seen && errno != ENOMEM) return 4;
      node_budget = -1;
      deny_buckets = false;
    }
    uint64_t digest = 0;
''')
    code = (repo / 'src/applets/file/cp/file_set.rs').read_text()
    # Inject a failure at the logical allocation boundary, leaving the actual
    # transfer/rollback code unchanged. Rust's arena can have spare capacity;
    # these tests intentionally compare GNU node requests, not malloc counts.
    code = replace_once(code, '            self.nodes.try_reserve(1)',
                        '            crate::memory::node_request()?;\n            self.nodes.try_reserve(1)')
    code = replace_once(code, '    result.try_reserve_exact(size)',
                        '    crate::memory::bucket_request()?;\n    result.try_reserve_exact(size)')
    prefix = tables.RUST_PREFIX.replace('mod source_set {', r'''
mod memory {
    use std::sync::atomic::{AtomicI64, AtomicBool, Ordering};
    pub static NODE_BUDGET: AtomicI64 = AtomicI64::new(-1);
    pub static DENY_BUCKETS: AtomicBool = AtomicBool::new(false);
    pub fn node_request() -> Result<(), crate::file_set::Error> {
        let remaining = NODE_BUDGET.load(Ordering::Relaxed);
        if remaining == 0 { return Err(crate::file_set::Error::Memory); }
        if remaining > 0 { NODE_BUDGET.fetch_sub(1, Ordering::Relaxed); }
        Ok(())
    }
    pub fn bucket_request() -> Result<(), crate::file_set::Error> {
        if DENY_BUCKETS.load(Ordering::Relaxed) { Err(crate::file_set::Error::Memory) }
        else { Ok(()) }
    }
}
mod source_set {
''')
    suffix = replace_once(tables.RUST_SUFFIX, 'pub(super) fn state(', r'''
pub(super) fn resize(table: &mut FileSet, request: usize) -> bool {
    bucket_size(request).and_then(|size| table.rehash(size)).is_ok()
}
pub(super) fn state(''')
    suffix = replace_once(suffix, '        let seen = if copied', '        let mut seen = if copied')
    suffix = replace_once(suffix, '        let (buckets, used, count, free, digest)', r'''
        if fields[0] == "h" || fields[0] == "b" {
            use std::sync::atomic::Ordering;
            memory::NODE_BUDGET.store(st.st_dev as i64 - 1, Ordering::Relaxed);
            memory::DENY_BUCKETS.store(fields[0] == "b", Ordering::Relaxed);
            seen = file_set::resize(&mut table, st.st_ino as usize);
            memory::NODE_BUDGET.store(-1, Ordering::Relaxed);
            memory::DENY_BUCKETS.store(false, Ordering::Relaxed);
        }
        let (buckets, used, count, free, digest)''')
    with tempfile.TemporaryDirectory(prefix='rbox-cp-table-memory-') as work:
        root = Path(work)
        (root / 'a').mkdir()
        (root / 'oracle.c').write_text(c)
        names = (repo / 'src/applets/file/cp/source_set.rs').read_text()
        (root / 'table.rs').write_text(prefix + names + '\n}\nmod file_set {\n' + code + suffix)
        subprocess.run(['cc', '-O2', '-I' + str(build / 'lib'), '-I' + str(source / 'lib'),
                        '-I' + str(build), '-I' + str(build / 'src'), '-I' + str(source / 'src'),
                        str(root / 'oracle.c'), str(build / 'lib/libcoreutils.a'),
                        '-o', str(root / 'oracle')], check=True, capture_output=True, timeout=60)
        subprocess.run(['rustc', '--edition=2021', '-O', str(root / 'table.rs'),
                        '-o', str(root / 'table')], check=True, capture_output=True, timeout=60)
        passed = failures = states = 0
        for mode in ['source', 'destination', 'copied']:
            for budget in [0, 1, 2, 7, 15, 31, 63, None]:
                # 1283 is the prime bucket count for request 1024. These
                # distinct old keys collide when moved into the larger table.
                commands = [('r', 1, 1283 * (index + 1), f'a/entry-{index}'.encode())
                            for index in range(48)]
                control = len(commands)
                commands.append(('h', 0 if budget is None else budget + 1, 1024, b'unused'))
                commands += [('q', 1, 1283 * (index + 1), f'a/entry-{index}'.encode())
                             for index in range(48)]
                commands += [('r', 2, index + 10000, f'a/after-{index}'.encode()) for index in range(8)]
                commands += [('h', 0, 2**64 - 1, b'unused'),
                             ('b', 0, 2048, b'unused'), ('h', 0, 2048, b'unused')]
                corpus = ''.join(f'{op} {dev} {ino} {name.hex()}\n' for op, dev, ino, name in commands).encode()
                outputs = []
                for name in ['oracle', 'table']:
                    command = [str(root / name), mode]
                    if os.environ.get('RBOX_TABLE_VALGRIND') == '1':
                        command = ['valgrind', '--leak-check=full', '--show-leak-kinds=all',
                                   '--track-fds=yes', '--errors-for-leak-kinds=definite,indirect',
                                   '--error-exitcode=99'] + command
                    result = subprocess.run(command, cwd=root, input=corpus,
                                            capture_output=True, timeout=30)
                    assert result.returncode == 0, (mode, budget, name, result.stderr)
                    if os.environ.get('RBOX_TABLE_VALGRIND') == '1':
                        print(result.stderr.decode(errors='replace'))
                    outputs.append(result.stdout.splitlines())
                assert len(outputs[0]) == len(commands)
                for index, (expected, actual) in enumerate(zip(*outputs, strict=True)):
                    assert expected == actual, (mode, budget, index, commands[index], expected, actual)
                failures += int(outputs[0][control].split()[0] == b'0')
                assert outputs[0][-3].split()[0] == b'0', 'oversized request did not fail'
                assert outputs[0][-2].split()[0] == b'0', 'bucket allocation did not fail'
                assert outputs[0][-1].split()[0] == b'1', 'successful resize did not recover'
                passed += 1
                states += len(commands)
        assert failures >= 12, failures
        print(f'GNU cp table memory: {passed} scenarios, {states} matching states, '
              f'{failures} controlled node failures, {passed} bucket failures, '
              f'{passed} oversized requests')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
