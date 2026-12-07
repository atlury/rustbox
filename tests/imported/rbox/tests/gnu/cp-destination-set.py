#!/usr/bin/env python3
"""Compare cp's source, destination and copied-inode tables with pinned GNU."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import hashlib
import stat
import subprocess
import sys
import tempfile

C_ORACLE = r'''
#include <config.h>
#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <string.h>
#include "hash.h"
#include "hashcode-file.h"
#include "file-set.h"
#include "hash.c"
#include "cp-hash.c"
int main(int argc, char **argv) {
  Hash_hasher hasher = argc > 1 && strcmp(argv[1], "source") == 0 ? triple_hash_no_name : triple_hash;
  bool copied = argc > 1 && strcmp(argv[1], "copied") == 0;
  Hash_table *table;
  if (copied) { hash_init(); table = src_to_dest; }
  else table = hash_initialize(61, NULL, hasher, triple_compare, triple_free);
  char op, hex[1024], name[512];
  uint64_t dev, ino;
  while (scanf(" %c %" SCNu64 " %" SCNu64 " %1023s", &op, &dev, &ino, hex) == 4) {
    size_t length = 0;
    for (size_t i = 0; hex[i]; i += 2) {
      unsigned byte;
      if (sscanf(hex + i, "%2x", &byte) != 1) return 2;
      name[length++] = byte;
    }
    name[length] = 0;
    struct stat st = {0}; st.st_dev = dev; st.st_ino = ino;
    bool seen = copied ? src_to_dest_lookup(ino, dev) != NULL : seen_file(table, name, &st);
    if (op == 'r') {
      if (copied) { if ((remember_copied(name, ino, dev) != NULL) != seen) return 3; }
      else record_file(table, name, &st);
    }
    if (op == 'd' && copied) forget_created(ino, dev);
    uint64_t digest = 0;
    for (void *p = hash_get_first(table); p; p = hash_get_next(table, p)) {
      struct F_triple *file = p;
      struct Src_to_dest *mapping = p;
      digest = digest * 131 + (copied ? mapping->st_dev : file->st_dev);
      digest = digest * 131 + (copied ? mapping->st_ino : file->st_ino);
      unsigned char *name = (unsigned char *)(copied ? mapping->name : file->name);
      for (unsigned char *s = name; *s; s++) digest = digest * 131 + *s;
      digest *= 131;
    }
    size_t free_nodes = 0;
    for (struct hash_entry *p = table->free_entry_list; p; p = p->next) free_nodes++;
    printf("%d %zu %zu %zu %zu %" PRIu64 "\n", seen, hash_get_n_buckets(table),
           hash_get_n_buckets_used(table), hash_get_n_entries(table), free_nodes, digest);
  }
  hash_free(table);
}
'''

RUST_PREFIX = r'''
#![allow(dead_code, non_camel_case_types)]
extern crate alloc;
extern crate self as libc;
type c_char = core::ffi::c_char;
struct stat { st_dev: u64, st_ino: u64 }
mod sys {
    pub static ERROR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    pub fn errno() -> i32 { ERROR.load(std::sync::atomic::Ordering::Relaxed) }
}
mod io {
    pub fn stat_zeroed() -> crate::stat { crate::stat { st_dev: 0, st_ino: 0 } }
    pub fn lstat(name: &[u8], st: &mut crate::stat) -> i32 {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        match std::fs::symlink_metadata(std::ffi::OsStr::from_bytes(name)) {
            Ok(metadata) => { st.st_dev = metadata.dev(); st.st_ino = metadata.ino(); 0 }
            Err(error) => {
                crate::sys::ERROR.store(error.raw_os_error().unwrap_or(5), std::sync::atomic::Ordering::Relaxed);
                -1
            }
        }
    }
}
mod source_set {
'''

RUST_SUFFIX = r'''
pub(super) fn state(table: &FileSet) -> (usize, usize, usize, usize, u64) {
    let mut count = 0;
    let mut digest = 0_u64;
    for bucket in 0..table.buckets.len() {
        for entry in table.entries(bucket) {
            count += 1;
            digest = digest.wrapping_mul(131).wrapping_add(entry.device);
            digest = digest.wrapping_mul(131).wrapping_add(entry.inode);
            for &byte in &entry.name { digest = digest.wrapping_mul(131).wrapping_add(byte as u64); }
            digest = digest.wrapping_mul(131);
        }
    }
    let mut free = table.free;
    let mut free_count = 0;
    while let Some(index) = free {
        assert!(table.nodes[index].entry.is_none());
        free_count += 1;
        assert!(free_count <= table.nodes.len());
        free = table.nodes[index].next;
    }
    assert_eq!(table.nodes.len(), count - table.used + free_count);
    (table.buckets.len(), table.used, count, free_count, digest)
}
}
fn main() {
    use std::io::{self, BufRead};
    let mode = std::env::args().nth(1).unwrap();
    let copied = mode == "copied";
    let mut table = match mode.as_str() {
        "source" => file_set::FileSet::source(),
        "copied" => file_set::FileSet::copied(),
        _ => file_set::FileSet::destination(),
    }.unwrap();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let st = stat { st_dev: fields[1].parse().unwrap(), st_ino: fields[2].parse().unwrap() };
        let name: Vec<_> = fields[3].as_bytes().chunks_exact(2).map(|pair|
            u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap()).collect();
        let key = (st.st_dev, st.st_ino);
        let seen = if copied { table.src_to_dest_lookup(&key).is_some() }
            else { table.seen(&name, &st).unwrap_or_else(|_| panic!("lookup")) };
        if fields[0] == "r" {
            if copied { assert_eq!(table.remember_copied(&name, key).unwrap().is_some(), seen); }
            else { table.record(&name, &st).unwrap_or_else(|_| panic!("record")); }
        }
        if fields[0] == "d" && copied { table.forget_created(&key); }
        let (buckets, used, count, free, digest) = file_set::state(&table);
        println!("{} {buckets} {used} {count} {free} {digest}", u8::from(seen));
    }
}
'''


def bulk_copy(command, options, count, existing, repeated):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-destination-bulk-') as work:
        root = Path(work)
        (root / 'src').mkdir()
        (root / 'out').mkdir()
        names = []
        for index in range(count):
            name = os.fsdecode(f'file-{index:04d}-'.encode() + bytes([0x80 + index % 128]))
            names.append(name)
            path = root / 'src' / name
            path.write_bytes(f'payload {index}\n'.encode())
            path.chmod(0o640)
            if existing:
                (root / 'out' / name).write_bytes(b'old destination\n')
        operands = ['src/' + name for name in names]
        if repeated:
            operands += operands[:4]
        result = subprocess.run(command + options + operands + ['out'], cwd=root,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C'},
                                capture_output=True, timeout=30)
        snapshot = sorted((os.fsencode(path.name), stat.S_IMODE(path.stat().st_mode), path.read_bytes())
                          for path in (root / 'out').iterdir())
        return result.returncode, result.stdout, result.stderr, snapshot


def main():
    source = Path(os.environ.get('RBOX_GNU_SOURCE', '/opt/src/coreutils-9.11'))
    build = Path(os.environ.get('RBOX_GNU_BUILD', '/opt/build/coreutils-9.11'))
    repo = Path(__file__).resolve().parents[2]
    pins = {
        'hash.c': '5a072eb53e25a176c4871f7e30a8361f8cd1a8db81ae72615220cdd2a279ab50',
        'hashcode-named-file.c': '57ede2bedbd7f77830e107796f8708857cf8cd1815019e2aa0b93a59c89e0d66',
        'hashcode-file-inode.c': '4a3603857d93159d36ed42cf761df6d332eecf2726d5d9350dc9730357754e28',
        'hashcode-string2.c': '06d72ea7eaf0269e205c6872f75760fcde148e8087ab3c4bc3289d3c6ad87e0d',
        'file-set.c': 'e663f24deb9dfa208e0431c84c65433da364a37581e77dc64a2edeffa6379998',
        'next-prime.c': '86215ef0899af6835ff18ac73bb0208529ac49a0f270677e6eba1f383087037f',
        'same.c': 'e02237c144ff9653f866a058afbb0ed10ba52729942f833d24e6eaca1c6ca4d8',
    }
    for name, expected in pins.items():
        assert hashlib.sha256((source / 'lib' / name).read_bytes()).hexdigest() == expected, name
    assert hashlib.sha256((source / 'src/cp-hash.c').read_bytes()).hexdigest() == \
        '3355bfa1b4ca4aa07832d4d89178d656604295791dd28b113926b4eee0832557'
    commands = []
    for index in range(2048):
        name = f'file-{index:04d}-'.encode() + bytes([0x80 + index % 128])
        dev, ino = index % 3 + 1, index + 17
        commands.append(('r', dev, ino, name))
        if index % 7 == 0:
            commands.extend([('r', dev, ino, name), ('q', dev + 4, ino, name),
                             ('q', dev, ino + 9999, name), ('r', dev, ino, b'other-' + name)])
    for index in range(256):
        # Repeated names with changed identities, plus equivalent records.
        name = b'same-name'
        commands.extend([('r', 9, index + 1, name), ('r', 9, index + 1, name)])
    for index in range(64):
        name = f'file-{index}'.encode()
        for op, parent in [('r', b'a/'), ('r', b'a/./'), ('q', b'a//'),
                           ('q', b'alias/'), ('q', b'alias/./'), ('r', b'b/')]:
            commands.append((op, 17, index + 6000, parent + name))
    copied_commands = [('r', index + 20, 7, f'collision-{index}'.encode()) for index in range(64)]
    for index in [0, 63, 31, 1]:
        for op in ['d', 'q', 'r']:
            copied_commands.append((op, index + 20, 7, f'reinserted-{index}'.encode()))
    # Retain multiple freed nodes before reinsertion, exercising a nontrivial
    # free list rather than only immediate single-node remove/reinsert pairs.
    for op, indices in [('d', range(16, 48)), ('q', range(16, 48)),
                        ('r', reversed(range(16, 48)))]:
        for index in indices:
            copied_commands.append((op, index + 20, 7, f'pooled-{index}'.encode()))
    copied_commands += commands
    for index in range(512):
        dev, ino = index % 3 + 1, index + 17
        for op, name in [('d', b'unused'), ('q', b'unused'), ('d', b'unused'),
                         ('r', b'replacement'), ('r', b'keep-first'), ('q', b'unused')]:
            copied_commands.append((op, dev, ino, name))
    with tempfile.TemporaryDirectory(prefix='rbox-cp-destination-set-') as work:
        root = Path(work)
        (root / 'oracle.c').write_text(C_ORACLE)
        (root / 'a').mkdir()
        (root / 'b').mkdir()
        (root / 'alias').symlink_to('a')
        names = (repo / 'src/applets/file/cp/source_set.rs').read_text()
        code = (repo / 'src/applets/file/cp/file_set.rs').read_text()
        (root / 'table.rs').write_text(RUST_PREFIX + names + '\n}\nmod file_set {\n' + code + RUST_SUFFIX)
        subprocess.run(['cc', '-O2', '-I' + str(build / 'lib'), '-I' + str(source / 'lib'),
                        '-I' + str(build), '-I' + str(build / 'src'),
                        '-I' + str(source / 'src'), str(root / 'oracle.c'),
                        *[str(source / 'lib' / name) for name in pins if name != 'hash.c'],
                        str(build / 'lib/libcoreutils.a'), '-o', str(root / 'oracle')],
                       check=True, capture_output=True, timeout=60)
        subprocess.run(['rustc', '--edition=2021', '-O', str(root / 'table.rs'),
                        '-o', str(root / 'table')], check=True, capture_output=True, timeout=60)
        for mode in ['source', 'destination', 'copied']:
            selected = copied_commands if mode == 'copied' else commands
            corpus = ''.join(f'{op} {dev} {ino} {name.hex()}\n' for op, dev, ino, name in selected).encode()
            output = []
            for name in ['oracle', 'table']:
                command = [str(root / name), mode]
                if os.environ.get('RBOX_TABLE_VALGRIND') == '1':
                    command = ['valgrind', '--leak-check=full', '--show-leak-kinds=all', '--track-fds=yes',
                               '--errors-for-leak-kinds=definite,indirect', '--error-exitcode=99'] + command
                result = subprocess.run(command, input=corpus, cwd=root, capture_output=True, timeout=60)
                assert result.returncode == 0, (name, mode, result.returncode, result.stderr)
                if os.environ.get('RBOX_TABLE_VALGRIND') == '1':
                    print(result.stderr.decode(errors='replace'))
                output.append(result.stdout.splitlines())
            assert len(output[0]) == len(selected)
            for index, (expected, actual) in enumerate(zip(*output, strict=True)):
                assert expected == actual, (mode, index, selected[index], expected, actual)
            free_counts = [int(line.split()[4]) for line in output[0]]
            reuse_steps = sum(after < before for before, after in zip(free_counts, free_counts[1:]))
            # Only copied-inode mode removes entries. Source/destination
            # growth can consume its entire free list within one operation.
            if mode == 'copied':
                assert max(free_counts) >= 32, (mode, 'free-list batch not exercised')
                assert reuse_steps >= 32, (mode, 'node reuse batch not exercised')
            print(f'GNU cp {mode} table: {len(selected)} matching lookup/insertion/order/free-list states')
            print(f'Free-list peak: {max(free_counts)}; decreases: {reuse_steps}')
            print('Final state:', output[0][-1].decode())
    candidate = str(Path(os.environ.get('RBOX_PATH', 'target/release/rbox')).resolve())
    oracle = str(Path(os.environ.get('RBOX_GNU_PREFIX', '/opt/gnu/coreutils-9.11')) / 'bin/cp')
    passed = 0
    for count in [8, 80, 256]:
        for existing in [False, True]:
            for repeated in [False, True]:
                for options in [[], ['-v'], ['-av'], ['-Lv'], ['-vf'],
                                ['-v', '--remove-destination'], ['-vb'], ['-v', '--backup=numbered']]:
                    expected = bulk_copy([oracle], options, count, existing, repeated)
                    actual = bulk_copy([candidate, 'cp'], options, count, existing, repeated)
                    assert actual == expected, (count, existing, repeated, options, expected[:3], actual[:3])
                    passed += 1
    print(f'GNU cp destination bulk copies: {passed} pass, 0 fail')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as error:
        if error.stderr:
            print(error.stderr.decode(errors='replace'), file=sys.stderr)
        raise
