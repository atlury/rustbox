"""Restore the new qualification sources from two local Rustbox revisions."""
from pathlib import Path
import hashlib, shutil, subprocess, sys, tempfile

if not __debug__:
    sys.exit('assertions required')
folder = Path(sys.argv[2]).resolve()
if sys.argv[1] in ('--prepare', '--update'):
    def git(*args):
        return subprocess.check_output(['git', *args])
    update = sys.argv[1] == '--update'
    base, tip = ('1bba2037', '06245e84') if update else ('87f8f261', '1bba2037')
    paths = ['tests/toolchain', 'tests/module-tools', 'tests/rootfs']
    args = ['--no-renames', '--diff-filter=AM' if update else '--diff-filter=A', base, tip, '--', *paths]
    folder.mkdir()
    (folder/'add.patch').write_bytes(git('diff', '--no-ext-diff', '--no-textconv', *args))
    names = git('diff', '--name-only', *args).decode().splitlines()
    assert len(names) == (29 if update else 58)
    if update:
        changes = git('diff', '--name-only', '--no-renames', '--diff-filter=M',
                      base, tip, '--', *paths).decode().splitlines()
        assert len(changes) == 16
        for name in changes:
            old = folder/'before'/name
            old.parent.mkdir(parents=True, exist_ok=True)
            old.write_bytes(git('show', base+':'+name))
            old.chmod(int(git('ls-tree', base, '--', name).split()[0], 8) & 0o777)
    with (folder/'files').open('w') as f:
        for name in sorted(names):
            mode = git('ls-tree', tip, '--', name).decode().split()[0]
            assert mode in ('100644','100755')
            print(mode, hashlib.sha256(git('show', tip+':'+name)).hexdigest(), name, file=f)
    sys.exit(0)

def snapshot(root):
    return [f'{p.stat().st_mode:o} {hashlib.sha256(p.read_bytes()).hexdigest()} {p.relative_to(root)}'
            for p in sorted(root.rglob('*'),key=str) if p.is_file()]

expected = (folder/'files').read_text().splitlines()
patch = (folder/'add.patch').read_bytes()
before = folder/'before'
assert len(expected) == (29 if before.is_dir() else 58)
for tool in ['/usr/bin/patch', Path(sys.argv[1]).absolute()]:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        if before.is_dir():
            shutil.copytree(before, root, dirs_exist_ok=True)
        original = snapshot(root)
        assert len(original) == (16 if before.is_dir() else 0)
        def apply(*opts):
            p = subprocess.run([tool,'-s','-p1',*opts],cwd=root,input=patch,
                               env=dict(LC_ALL='C',PATH='/usr/bin:/bin'),timeout=60,capture_output=True)
            assert p.returncode == 0, (tool,opts,p.stdout[:300],p.stderr[:300])
        def identities():
            return {p.relative_to(root): (p.lstat().st_ino, p.lstat().st_mtime_ns)
                    for p in root.rglob('*')}
        untouched = identities()
        apply('--dry-run')
        assert snapshot(root) == original and identities() == untouched
        apply()
        rows = snapshot(root)
        assert rows == expected, (tool,len(rows),sorted(set(rows)^set(expected))[:3])
        apply('-R')
        assert snapshot(root) == original
        print(tool,f'matched {len(rows)} Git file hashes and modes plus dry run and reverse')
        if isinstance(tool,Path):
            Path(sys.argv[3]).write_text('\n'.join(rows)+'\n')
