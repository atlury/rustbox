"""Restore the new qualification sources from two local Rustbox revisions."""
from pathlib import Path
import hashlib, os, subprocess, sys, tempfile

if not __debug__:
    sys.exit('assertions required')
folder = Path(sys.argv[2]).resolve()
if sys.argv[1] == '--prepare':
    def git(*args):
        return subprocess.check_output(['git', *args])
    base, tip = '87f8f261', '1bba2037'
    paths = ['tests/toolchain', 'tests/module-tools', 'tests/rootfs']
    args = ['--no-renames', '--diff-filter=A', base, tip, '--', *paths]
    folder.mkdir()
    (folder/'add.patch').write_bytes(git('diff', '--no-ext-diff', '--no-textconv', *args))
    names = git('diff', '--name-only', *args).decode().splitlines()
    assert len(names) == 58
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
assert len(expected) == 58
for tool in ['/usr/bin/patch', Path(sys.argv[1]).absolute()]:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        def apply(*opts):
            p = subprocess.run([tool,'-s','-p1',*opts],cwd=root,input=patch,
                               env=dict(LC_ALL='C',PATH='/usr/bin:/bin'),timeout=60,capture_output=True)
            assert p.returncode == 0, (tool,opts,p.stdout[:300],p.stderr[:300])
        apply('--dry-run')
        assert not list(root.iterdir())
        apply()
        rows = snapshot(root)
        assert rows == expected, (tool,len(rows),sorted(set(rows)^set(expected))[:3])
        apply('-R')
        assert snapshot(root) == []
        print(tool,'matched 58 Git file hashes and modes plus dry run and reverse')
        if isinstance(tool,Path):
            Path(sys.argv[3]).write_text('\n'.join(rows)+'\n')
