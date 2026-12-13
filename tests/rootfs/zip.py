"""Cross-read Info-ZIP and Python archives and verify Rustbox writes independently."""
import io,os,subprocess as sp,sys,tempfile,zipfile as z
from pathlib import Path
if not __debug__:sys.exit("assertions required")
if sys.argv[1]=='--reference':
    fixture=Path(sys.argv[2]).resolve()
    fixture.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        os.chdir(td)
        Path('input/nested').mkdir(parents=True)
        Path('input/test').write_bytes(b'abc')
        Path('input/test').chmod(0o755)
        Path('input/empty').touch()
        Path('input/nested/sample').write_bytes(b'Rustbox\n')
        sp.run(['zip','-qr','reference.zip','input'],check=True)
        (fixture/'reference.zip').write_bytes(Path('reference.zip').read_bytes())
        (fixture/'names.txt').write_bytes(sp.check_output(['unzip','-Z1','reference.zip']))
    sys.exit()
bin,fixture,out=[Path(p).resolve() for p in sys.argv[1:]]
def run(prog,*args,fail=False,data=b''):
    p=sp.run([bin/prog,*args],input=data,capture_output=True,timeout=20)
    assert (p.returncode==1 if fail else p.returncode==0),(prog,args,p.returncode,p.stderr)
    return p.stdout
un=lambda *a,**kw:run('unzip',*a,**kw)
samples={'empty':b'','bin':bytes(range(256))*1453,'sub/café':b'more\n','exec':b'echo ok\n'}
def check(where):
    for name,data in samples.items():
        assert Path(where,name).read_bytes()==data,name
    assert Path(where,'exec').stat().st_mode&0o111
with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    info=fixture/'reference.zip'
    names=(fixture/'names.txt').read_bytes()
    assert run('zipinfo','-1',info)==un('-Z1',info)==names
    assert un('-p',info,'*/sample')==b'Rustbox\n'
    un('-tq',info)
    un('-q',info)
    assert Path('input/test').stat().st_mode&0o111
    assert Path('input/nested/sample').read_bytes()==b'Rustbox\n'
    print("Info-ZIP listing, selective stdout, integrity, mode and extraction passed")
    Path('d/sub').mkdir(parents=True)
    for name,payload in samples.items():Path('d',name).write_bytes(payload)
    Path('d/exec').chmod(0o755)
    for level in ['-qr','-qr0']:
        name=level[1:]
        path=Path(name+'.zip')
        run('zip',level,name,'d/')
        with z.ZipFile(path) as f:
            assert f.testzip() is None
            assert set(f.namelist())=={'d/','d/sub/'}|{'d/'+n for n in samples}
            for n,b in samples.items():assert f.read('d/'+n)==b,n
            assert f.getinfo('d/bin').compress_type==(0 if '0' in level else 8)
        before=path.read_bytes()
        run('zip',level,path,'d',fail=True)
        assert path.read_bytes()==before
        un('-t',path)
        Path(name).mkdir()
        un('-q',path,'-d',name)
        check(name+'/d')
        (out/path).write_bytes(before)
        with z.ZipFile('py.zip','w',compression=z.ZIP_STORED if '0' in level else z.ZIP_DEFLATED) as f:
            for n in samples:f.write(Path('d',n),n)
        un('-t','py.zip')
        assert un('-p','-','bin',data=Path('py.zip').read_bytes())==samples['bin']
        un('-qo','py.zip')
        check('.')
        un('py.zip',fail=True)
    # Incompressible data at codec block boundaries, checked in both directions.
    import random
    gen=random.Random(20261213)
    patterns={str(n):gen.randbytes(n) for n in (0,1,7,511,16383,16384,16385,32768,65535,65536,65537,262143)}
    with z.ZipFile('vary.zip','w',compression=z.ZIP_DEFLATED) as f:
        for n,b in patterns.items():
            f.writestr(n,b)
            Path(n).write_bytes(b)
    assert un('-p','vary.zip')==b''.join(patterns.values())
    run('zip','-q','new.zip',*patterns)
    with z.ZipFile('new.zip') as f:
        assert {n:f.read(n) for n in f.namelist()}==patterns
    print('12 DEFLATE boundary lengths in both directions passed')
    buf=run('zip' ,'-q','-','d/bin')
    assert z.ZipFile(io.BytesIO(buf)).read('d/bin')==samples['bin']
    print("stored and DEFLATE read/write, recursion, stdin/stdout, overwrite policy and mode passed")
    target=Path('saved')
    target.write_bytes(b'original')
    with z.ZipFile('bad.zip','w') as f:f.writestr('saved',b'payload')
    raw=Path('bad.zip').read_bytes()
    for damaged in [raw.replace(b'payload',b'PAYLOAD'),raw[:-4],raw.replace(b'saved',b'other',1)]:
        un('-t','-',data=damaged,fail=True)
        un('-o','-',data=damaged,fail=True)
        assert target.read_bytes()==b'original' and not Path('other').exists()
    assert not list(Path('.').glob('*.~*~'))
    print('3 damaged archives refused with prior file unchanged')
