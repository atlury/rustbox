"""Check observable run counts independently of the two terminal renderers."""
import os,sys,time
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import PIPE,run

root=Path(sys.argv[1]).resolve()
ref=Path(sys.argv[2]).resolve()
def launch(base,*args):
    return run([base/'watch','-tn0.1',*args],env=dict(os.environ,TERM='xterm',LC_ALL='C'),
               stdout=PIPE,stderr=PIPE,timeout=12)
with TemporaryDirectory(dir='.') as work:
    os.chdir(work)
    for flag,n in [('-g',2),('-q1',2),('-q2',3)]:
        for program in [ref,root]:
            script='echo x >> n; '+('wc -l < n' if flag=='-g' else 'echo constant')
            start=time.monotonic()
            p=launch(program,flag,script)
            assert p.returncode==0 and Path('n').read_bytes()==b'x\n'*n,(p.args,p.returncode,p.stderr)
            assert time.monotonic()-start>=.08*(n-1)
            Path('n').unlink()
    p=launch(root,'-xq1',sys.executable,'-c','import os;os.write(1,b"ok ");os.write(2,b"err\\n")')
    assert p.returncode==0 and p.stdout==b'ok err\n'*2,p
    p=launch(root,'-e','exit 23')
    assert p.returncode==23,p
    p=launch(root,'-eq1',':')
    assert p.returncode==0 and not p.stdout,p
    p=launch(root,'-xq1','/usr/bin/printf','%s','a b $c')
    assert p.returncode==0 and p.stdout==b'a b $c'*2,p
    p=launch(root,'-xq1',sys.executable,'-c','print("z"*(1<<20))')
    assert p.returncode!=0 and not p.stdout,p.returncode
    # The same capture path serves M4. Preserve its shell status and stdout.
    p=run([root/'m4'],input=b"esyscmd(\x60printf worked; exit 7') sysval\n",stdout=PIPE,stderr=PIPE,timeout=10)
    assert p.returncode==0 and p.stdout==b'worked 7\n',p
print('3 watch run-count comparisons, 5 capture and error checks and M4 esyscmd passed')
