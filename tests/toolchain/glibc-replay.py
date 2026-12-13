"""Replay both generators independently on the actual glibc 2.39 build inputs."""
import os, subprocess, sys, tempfile
from pathlib import Path

if not __debug__:
    sys.exit("assertions required")
ref, src, obj = [Path(p).resolve() for p in sys.argv[1:]]
os.chdir(src)

def gawk(script, *args, data=b''):
    run = subprocess.run([ref, '-f', 'scripts/'+script+'.awk', *args], input=data,
                         capture_output=True, check=True, timeout=60,
                         env=dict(PATH='/usr/bin:/bin', LC_ALL='C'))
    assert not run.stderr, run.stderr
    return run.stdout

def words(path, name):
    lines = path.read_text().replace('\\\n', ' ').splitlines()
    values = [line.split('=', 1)[1].split() for line in lines if line.startswith(name+' =')]
    assert len(values) == 1 and values[0]
    return values[0]

config = obj / 'config.make'
dirs = words(src/'Makeconfig', 'all-subdirs')
sysdirs = words(config, 'config-sysdirs')
inputs = [Path(d)/'Subdirs' for d in sysdirs] + sorted(Path(d)/'Depend' for d in dirs)
order = gawk('gen-sorted', '-v', 'subdirs='+' '.join(dirs), '-v', 'srcpfx=',
             *(p for p in inputs if p.is_file()))
assert order == (obj/'sysd-sorted').read_bytes()
print('sysd-sorted matched including dependency rules')
data = (obj/'Versions.v').read_bytes()
assert gawk('versionlist', data=data) == (obj/'Versions.def').read_bytes()
with tempfile.TemporaryDirectory() as temp:
    result = gawk('versions', '-v', 'buildroot='+temp+'/', '-v', 'defsfile='+str(obj/'Versions.all'),
                  '-v', 'move_if_change=/bin/bash scripts/move-if-change', data=data)
    assert result == (obj/'sysd-versions').read_bytes().split(b'\n',1)[1]
    files = list(Path(temp).iterdir())
    assert len(files) == 22
    for p in files:
        assert p.read_bytes() == (obj/p.name).read_bytes(), p.name
    print('Versions.def, version assignments and 22 generated files matched')
