#!/usr/bin/env python3
"""Check fatal table-memory errors in an isolated, instrumented cp/mv build."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def replace_once(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


def instrument(code):
    code += r'''
// Test-project-only hooks; none are compiled into the production applet.
fn memory_failure(stage: &[u8], name: &[u8]) -> bool {
    let selected = crate::io::getenv(b"RBOX_TABLE_MEMORY_CASE");
    selected == Some(stage) || (stage == b"remember"
        && selected == Some(b"remember-leaf".as_slice()) && name.ends_with(b"/a"))
}
'''
    code = replace_once(code, '    fn new(mode: HashMode, initial: usize) -> Result<Self, Error> {',
                        '''    fn new(mode: HashMode, initial: usize) -> Result<Self, Error> {
        if memory_failure(match mode { HashMode::Source => b"source-init",
            HashMode::Destination => b"destination-init", HashMode::Copied => b"copied-init" }, b"") {
            return Err(Error::Memory);
        }''')
    code = replace_once(code, '        // file-set.c prepares owned data before hash_insert tests duplicates.',
                        '''        if memory_failure(if matches!(self.mode, HashMode::Source) {
            b"source-record" } else { b"destination-record" }, name) { return Err(Error::Memory); }
        // file-set.c prepares owned data before hash_insert tests duplicates.''')
    return replace_once(code, '        // cp-hash.c allocates the proposed data even for an existing key.',
                        '''        if memory_failure(b"remember", name) { return Err(Error::Memory); }
        // cp-hash.c allocates the proposed data even for an existing key.''')


def run(binary, stage, applet, recursive=False, backup=False):
    with tempfile.TemporaryDirectory(prefix='rbox-cp-memory-fixture-') as work, \
            tempfile.TemporaryDirectory(prefix='rbox-cp-memory-cross-', dir='/dev/shm') as cross:
        root = Path(work)
        (root / 'a').write_bytes(b'first data\n')
        os.link(root / 'a', root / 'b')
        (root / 'out').mkdir()
        destination = 'out'
        options = ['-av'] if applet == 'cp' else ['-v']
        sources = ['a', 'b']
        if recursive:
            (root / 'tree').mkdir()
            os.link(root / 'a', root / 'tree/a')
            sources = ['tree', 'b']
        if applet == 'mv':
            assert root.stat().st_dev != Path(cross).stat().st_dev
            destination = cross
        if backup:
            options.append('-b')
            target = Path(destination) if applet == 'mv' else root / destination
            (target / 'a').write_bytes(b'old destination\n')
        command = [str(binary), applet, *options, *sources, destination]
        memory = os.environ.get('RBOX_TABLE_VALGRIND') == '1'
        if memory:
            command = ['valgrind', '--log-file=' + str(root / 'memory.log'),
                       '--leak-check=full', '--track-fds=yes', '--error-exitcode=99',
                       '--errors-for-leak-kinds=definite,indirect'] + command
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=20,
                                env={**os.environ, 'LC_ALL': 'C', 'LANGUAGE': 'C',
                                     'RBOX_TABLE_MEMORY_CASE': stage})
        report = (root / 'memory.log').read_text() if memory else ''
        assert result.returncode == 1, (applet, stage, recursive, result, report)
        assert result.stderr == f'{applet}: memory exhausted\n'.encode(), result
        output = Path(destination) if applet == 'mv' else root / destination
        names = sorted(str(p.relative_to(output)) for p in output.rglob('*'))
        if stage in ['destination-record', 'remember-leaf']:
            expected = ['tree', 'tree/a'] if recursive else ['a']
            if backup:
                expected.append('a~')
                expected.sort()
                assert (output / 'a~').read_bytes() == b'old destination\n'
            assert names == expected, (applet, stage, names)
            assert (output / ('tree/a' if recursive else 'a')).read_bytes() == b'first data\n'
            assert result.stdout, 'pending verbose output was not flushed'
        else:
            assert names == [], (stage, names)
            assert not result.stdout, result.stdout
        assert (root / 'a').read_bytes() == b'first data\n'
        assert (root / 'b').read_bytes() == b'first data\n', 'later operand was processed'
        if memory:
            assert 'ERROR SUMMARY: 0 errors' in report, report
            assert 'in use at exit: 0 bytes in 0 blocks' in report, report
            expected_descriptors = ('FILE DESCRIPTORS: 0 open (0 inherited)' if applet == 'cp'
                                    else 'FILE DESCRIPTORS: 3 open (3 inherited)')
            assert expected_descriptors in report, report


def main():
    repo = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix='rbox-cp-memory-project-') as work:
        root = Path(work)
        archive = root / 'source.tar'
        with archive.open('wb') as out:
            subprocess.run(['git', 'archive', 'HEAD'], cwd=repo, stdout=out, check=True)
        project = root / 'project'
        project.mkdir()
        with tarfile.open(archive) as source:
            source.extractall(project, filter='data')
        # Overlay current work so this checks the pending implementation too.
        for name in ['src/applets/file/cp.rs', 'src/applets/file/cp/file_set.rs',
                     'src/applets/file/cp/source_set.rs', 'src/applets/file/mv.rs']:
            shutil.copyfile(repo / name, project / name)
        table = project / 'src/applets/file/cp/file_set.rs'
        table.write_text(instrument(table.read_text()))
        target = repo / 'target/cp-memory-injected'
        result = subprocess.run(['cargo', 'build', '--offline', '--release', '--no-default-features',
                                 '--features', 'alloc,cp,mv', '--target-dir', str(target)],
                                cwd=project, capture_output=True, timeout=180)
        assert result.returncode == 0, result.stderr.decode(errors='replace')
        binary = target / 'release/rbox'
        cases = [('cp', stage, False, False) for stage in ['copied-init', 'destination-init', 'source-init',
                 'source-record', 'destination-record', 'remember', 'remember-leaf']]
        # Plain remember fails before any directory is created. A leaf failure
        # must stop traversal and subsequent command-line operands immediately.
        cases[5] = ('cp', 'remember', True, False)
        cases += [('cp', 'remember-leaf', True, False), ('mv', 'copied-init', False, False),
                  ('mv', 'remember-leaf', False, False), ('cp', 'remember-leaf', False, True),
                  ('mv', 'remember-leaf', False, True)]
        for applet, stage, recursive, backup in cases:
            run(binary, stage, applet, recursive, backup)
        print(f'Rbox cp/mv memory errors: {len(cases)} pass, 0 fail')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
