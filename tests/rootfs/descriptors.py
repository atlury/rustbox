"""Only inspect the test process's own file descriptors."""
from pathlib import Path
from subprocess import PIPE,run
from tempfile import TemporaryDirectory
import os,sys
exe=Path(sys.argv[1]).resolve()/'lsof'
pid=str(os.getpid())
def result(*args,code=0):
    p=run([exe,*args],stdout=PIPE,stderr=PIPE,timeout=10)
    assert p.returncode==code,(p.args,p.returncode,p.stderr)
    return p.stdout
with TemporaryDirectory(dir='.') as work:
    live=Path(work)/'two words'
    gone=Path(work)/'line\nbreak'
    with live.open('w+') as a,gone.open('w+') as b:
        gone.unlink()
        r,w=os.pipe()
        try:
            os.write(w,b'untouched')
            fds=sorted([a.fileno(),b.fileno(),r,w])
            keys=','.join(map(str,reversed(fds)))
            names={fd:os.readlink(os.fsencode(f'/proc/self/fd/{fd}')) for fd in fds}
            args=['-np',pid,'-aPd',keys]
            raw=b'p'+pid.encode()+b'\0\n'+b''.join(b'f%d\0n'%fd+name+b'\0\n' for fd,name in names.items())
            assert result(*args,'-F','pfn0')==raw
            assert result(*args,'-F0')==raw
            assert result(*args,'-Fpfn')==raw.replace(b'\0\n',b'\0').replace(b'\n',b'?').replace(b'\0',b'\n')
            table=result(*args).splitlines()
            assert table[0]==b'PID FD NAME' and len(table)==len(fds)+1
            for row,(fd,name) in zip(table[1:],names.items()):
                assert row.split(b' ',2)==[pid.encode(),str(fd).encode(),name.replace(b'\n',b'?')]
            assert result(*args,'-Fp')==pid.encode().join([b'p',b'\n'])
            os.set_blocking(r,False)
            assert os.read(r,20)==b'untouched'
            assert not result('-p',pid,'-ad','999999',code=1)
            assert not result('-p','2147483647',code=1)
        finally:
            os.close(r)
            os.close(w)
print('7 descriptor selections, deleted file, embedded newline and unread pipe passed')
