"""Compare regular Git mode changes and whole-tree failure preservation."""
from pathlib import Path
import os, stat, subprocess, sys, tempfile

if not __debug__:
    sys.exit("assertions required")
rb = Path(sys.argv[1]).absolute()
gnu = Path("/usr/bin/patch")

def invoke(tool, data, *args, status=0):
    p = subprocess.run([tool, "-s", "-p1", *args], input=data, capture_output=True,
                       timeout=20, env=dict(PATH="/usr/bin:/bin", LC_ALL="C"))
    assert p.returncode == status, (tool, args, p.returncode, p.stdout, p.stderr)

def snapshot(identity=False):
    return {p.name: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode),
                     p.stat().st_ino if identity else 0) for p in Path('.').iterdir()}

mode = b"diff --git a/start b/start\nold mode 100644\nnew mode 100755\n"
body = (b"diff --git a/script b/script\nold mode 100755\nnew mode 100644\n"
        b"--- a/script\n+++ b/script\n@@ -1 +1 @@\n-old\n+new\n")
add = (b"diff --git a/make-it b/make-it\nnew file mode 100755\n"
       b"--- /dev/null\n+++ b/make-it\n@@ -0,0 +1 @@\n+added\n")
delete = (b"diff --git a/obsolete b/obsolete\ndeleted file mode 100755\n"
          b"--- a/obsolete\n+++ /dev/null\n@@ -1 +0,0 @@\n-removed\n")

def apply(tool, data):
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)
        for name, text, bits in [('start', 'keep', 0o644), ('script', 'old', 0o755),
                                 ('obsolete', 'removed', 0o755)]:
            Path(name).write_text(text+'\n')
            Path(name).chmod(bits)
        before = snapshot(True)
        invoke(tool, data, '--dry-run')
        assert snapshot(True) == before
        begin = snapshot()
        invoke(tool, data)
        changed = snapshot()
        assert begin != changed
        invoke(tool, data, '-R')
        assert snapshot() == begin, (tool, data, snapshot(), begin)
        return changed

for mask in [0o022, 0o077]:
    os.umask(mask)
    for patch in (mode, body, add, delete, mode+body+add+delete, add+mode+delete+body):
        assert apply(gnu, patch) == apply(rb, patch), patch
print('12 GNU comparisons of dry run, publication and reversal passed')

with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    Path('start').write_text('keep\n')
    Path('start').chmod(0o644)
    saved = snapshot(True)
    for bad in (add.replace(b'100755',b'120000'), add.replace(b'100755',b'106755'),
                add.replace(b'b/make-it', b'b/other',1), add.replace(b'+++ b/make-it',b'+++ b/different'),
                add.replace(b'new file', b'deleted file'), mode, mode.split(b'new mode')[0]):
        invoke(rb, mode+bad, status=2)
        assert snapshot(True) == saved
    invoke(rb, mode+delete.replace(b'obsolete',b'start'),status=2)
    assert snapshot(True) == saved
    assert not list(Path('.').glob('.rustbox-*'))
    print('8 invalid batches preserved contents, permissions and file identities')

def tree(tool):
    with tempfile.TemporaryDirectory() as temp:
        os.chdir(temp)
        Path('keep').mkdir()
        Path('start').write_text('unchanged\n')
        nested = [b'outer/a/file', b'outer/a/again', b'outer/b/file', b'keep/new/file']
        patch = b''.join(add.replace(b'make-it', name) for name in nested)
        if tool == rb:
            original = Path("start").stat()
            bad = body.replace(b'script', b'start')
            invoke(rb, patch+bad, status=1)
            assert Path("start").stat().st_ino == original.st_ino
            assert Path("start").read_bytes() == b'unchanged\n'
            invoke(rb, patch+add.replace(b'make-it', b'outer/a'), status=2)
            invoke(rb, patch+add.replace(b'make-it', b'start/new'), status=2)
        invoke(tool, patch, "--dry-run")
        assert set(Path('.').rglob('*')) == {Path('keep'), Path('start')}
        invoke(tool, patch)
        result = {str(p): (p.stat().st_mode, p.read_bytes() if p.is_file() else None)
                  for p in Path('.').rglob('*')}
        invoke(tool, patch, '-R')
        assert not any(Path(os.fsdecode(n)).exists() for n in nested)
        return result

for mask in [0o022, 0o077]:
    os.umask(mask)
    assert tree(gnu) == tree(rb)
print("nested and shared directory creation, dry runs, reversal and failed batches passed")
