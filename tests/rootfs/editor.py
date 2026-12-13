"""Record GNU ed results once and replay status, stdout and edits on both targets."""
from pathlib import Path
import json, os, select, subprocess as sp, sys, tempfile

if not __debug__:sys.exit("assertions required")
tool=Path(sys.argv[1]).absolute()
ref=Path(sys.argv[2]).resolve()
record=sys.argv[3:]==['--record']
initial=b'one\ntwo two\nthree\n'
cases=[
    b',n\n$=\n1p\n\nq\n', b'1d\nwq\n',b'2,3d\n.p\nwq\n',b'1,2j\np\nwq\n',
    b'1i\nbefore\n.\n$a\nafter\n.\n,p\nwq\n', b'0a\nzero\n.\nwq\n',
    b'2,3c\nnew\nmid\n.\nwq\n', b'1,3s/o/O/gp\nwq\n', b'2s/two/X/2p\nwq\n',
    b',s/\\([a-z]*\\) \\1/double: \\1/\n,p\nwq\n', b',s/^/!/\nw\n1d\nwq\n',
    b'1d\nu\n,p\nwq\n', b',d\nwq\n', b'1d\nQ\n', b'1d\nq\n', b'=\n.=\nq\n',
    b'2a\n\n.\n1,3p\nwq\n',b'1,2s|two|&!|g\nwq\n',b'2d\nu\nu\nwq\n',
]
fixtures=[(initial,c) for c in cases]+[(None,b'a\nhello\n.\nwq\n'),(b'',b'=\na\none\n.\nwq\n'),
    (b'\xff\n\n',b'1p\n2c\n\xfe\n.\nwq\n'),(b'x'*9000+b'\n',b'1s/x$/end/\nwq\n')]
def run(cmd):
    return sp.run([tool,'-s',name],input=cmd,capture_output=True,timeout=5)
with tempfile.TemporaryDirectory() as d:
    name=os.fsencode(d)+b'/sample-\xff'
    f=Path(os.fsdecode(name))
    results=[]
    for data,cmd in fixtures:
        if data is None:f.unlink(missing_ok=True)
        else:f.write_bytes(data)
        r=run(cmd)
        assert f.exists(),(cmd,r)
        row=[r.returncode,r.stdout.hex(),f.read_bytes().hex()]
        if record:assert r.returncode==int(cmd==b'1d\nq\n'),(cmd,r)
        results.append(row)
    if record:
        ref.write_text(json.dumps(results))
        print(len(results),'GNU ed sessions recorded')
        sys.exit()
    expected=json.loads(ref.read_text())
    assert len(expected)==len(results)
    for i,row in enumerate(results):
        assert row==expected[i],(fixtures[i][1],str(row)[:200],str(expected[i])[:200])
    print(len(results),'GNU ed sessions matched')
    f.write_bytes(initial)
    f.chmod(0o640)
    assert run(b'1d\nwq\n').returncode==0 and f.stat().st_mode&0o777==0o640
    f.write_bytes(b'ab\ncd')
    assert run(b'1s/a/b/\nwq\n').returncode==0 and f.read_bytes()==b'bb\ncd'
    f.write_bytes(initial)
    invalid=[b'0d',b'4p',b'1s/absent/a/',b'2,1d',b'2,3w',b'w another',b'1s/o/x/;d',b'u',b'1c\nunfinished']
    for cmd in invalid:
        r=run(cmd+b'\nwq\n')
        assert r.returncode==1 and f.read_bytes()==initial,(cmd,r)
    alt=Path(d)/'alias'
    alt.symlink_to(f)
    assert sp.run([tool,'-s',alt],input=b'1d\nwq\n',capture_output=True).returncode==1
    alt.unlink()
    os.link(f,alt)
    assert run(b'1d\nwq\n').returncode==1 and f.read_bytes()==initial
    alt.unlink()
    for rename in [True,False]:
        f.write_bytes(initial)
        with sp.Popen([tool,'-s',name],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE) as p:
            p.stdin.write(b'1p\n')
            p.stdin.flush()
            assert select.select([p.stdout],[],[],5)[0] and p.stdout.readline()==b'one\n'
            if rename:f.unlink()
            f.write_bytes(b'changed\n')
            p.communicate(b'1d\nwq\n',timeout=5)
            assert p.returncode==1 and f.read_bytes()==b'changed\n'
    assert list(Path(d).iterdir())==[f]
    print('mode, incomplete last line, 9 invalid edits, 2 link refusals and 2 concurrent changes passed')
    with Path(sys.argv[3]).open('w') as trace:
        for a in range(1,5):
            for b in range(a,5):
                for op in ['c','d']:
                    for end in ['wq','Q','u\nwq']:
                        f.write_bytes(b'a\nb\nc\nd\n')
                        text='x\ny\n.\n' if op=='c' else ''
                        r=run(f'{a},{b}{op}\n{text}{end}\n'.encode())
                        assert r.returncode==0 and not r.stdout,(a,b,op,end,r)
                        trace.write(f'{a} {b} {op} {end[0]} {f.read_bytes().hex()}\n')
