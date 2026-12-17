"""Linux guest. Force a real partial write and verify the caller's failure contract."""
import os, resource, signal, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path

stage = Path(sys.argv[1]).resolve(strict=True)
if not __debug__ or sys.platform != 'linux' or stage not in (Path('/full/usr/bin'), Path('/compact/usr/bin')):
    sys.exit('requires the disposable qualification guest with assertions')


def limit():
    resource.setrlimit(resource.RLIMIT_FSIZE, (4096,4096))
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def run(cmd, data=b'', limited=False):
    name, *args = cmd.split()
    p = subprocess.run([stage/name,*args],input=data,capture_output=True,timeout=25,
                       preexec_fn=limit if limited else None)
    if limited:
        assert p.returncode > 0 and (b'File too large' in p.stderr or b'errno 27' in p.stderr), (cmd,p.returncode,p.stderr)
    else:
        assert p.returncode == 0, (cmd,p.returncode,p.stderr)
    return p.stdout


def replace(cmd, dst, data=b''):
    def snapshot():
        return {p.name:(p.lstat().st_ino,p.read_bytes()) for p in Path('.').iterdir()}
    before = snapshot()
    run(cmd,data,True)
    assert snapshot() == before, cmd
    run(cmd,data)
    assert dst.stat().st_size > 4096, cmd


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    src, dst = Path('input'), Path('dst')
    data = bytes(range(256))*256
    src.write_bytes(b'b\na\n'*4096)
    dst.write_bytes(b'old')
    replace('sort -o dst input',dst)
    assert dst.read_bytes()==b'a\n'*4096+b'b\n'*4096
    replace('sed -i s/b/c/ dst',dst)
    assert dst.read_bytes()==b'a\n'*4096+b'c\n'*4096
    replace('patch dst',dst,b'--- dst\n+++ dst\n@@ -1 +1 @@\n-a\n+first\n')
    assert dst.read_bytes()==b'first\n'+b'a\n'*4095+b'c\n'*4096
    src.write_bytes(data)
    replace('tar -cf dst input',dst)
    with tarfile.open(dst) as archive:
        assert archive.extractfile('input').read()==data
    for cmd in ('strip -o dst /bin/bash','objcopy /bin/bash dst'):
        replace(cmd,dst)
        assert dst.read_bytes()[:6] == Path('/bin/bash').read_bytes()[:6]
    for tool,ext in [('gzip','gz'),('bzip2','bz2'),('lz4','lz4'),('xz','xz'),('zstd','zst')]:
        packed = Path('dst.'+ext)
        packed.write_bytes(run(tool+' -c', data))
        dst.write_bytes(b'old')
        replace(f'{tool} -d -f {packed}',dst)
        assert dst.read_bytes()==data
        packed.unlink(missing_ok=True)
    # A new archive must not leave a partial file behind.
    src.write_bytes(os.urandom(32768))
    replace('zip out.zip input',Path('out.zip'))
    with zipfile.ZipFile('out.zip') as archive:
        assert archive.read('input')==src.read_bytes()
    # Live streams can expose a prefix. Require error status and exact bytes.
    for cmd in ('tee dst','dd of=dst'):
        for limited in (True,False):
            out = run(cmd,data,limited)
            assert out == (data if cmd.startswith('tee') else b'')
            assert dst.read_bytes() == (data[:4096] if limited else data)
print('Write failures and successful controls passed',stage)
