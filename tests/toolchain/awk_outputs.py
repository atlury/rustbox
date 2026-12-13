"""Independent glibc map, header, implicit dependency and publication checks."""
import itertools, os, subprocess as sp, sys, tempfile, select
from pathlib import Path
if not __debug__:sys.exit('assertions required')
tool,ref,src,trace=[Path(p).resolve() for p in sys.argv[1:]]
env=dict(LC_ALL='C',PATH='/usr/bin:/bin')
def run(awk,args,data=b'',status=0):
    p=sp.run([awk,*args],input=data,capture_output=True,env=env,timeout=90)
    assert p.returncode==status and (status or not p.stderr),(args[-3:],p.returncode,p.stderr[:400])
    return p.stdout
with tempfile.TemporaryDirectory() as temp:
    os.chdir(temp)
    (Path('scripts')).symlink_to(src/'scripts')
    out=Path('files')
    out.mkdir()
    defs=src/'Versions.all'
    data=(src/'Versions.v').read_bytes()
    args=['-v','defsfile='+str(defs),'-v','buildroot=files/','-v','move_if_change=/bin/bash scripts/move-if-change','-f','scripts/versions.awk']
    expected=run(ref,args,data)
    files={p:p.read_bytes() for p in out.iterdir()}
    assert len(files)==22 and all(files.values())
    for p in files:p.unlink()
    opts=['--input',defs]
    for p in files:opts.extend(['--generate',p])
    actual=run(tool,opts+args,data)
    assert actual==expected,(actual,expected)
    assert set(out.iterdir())==set(files)
    for p,b in files.items():
        got=p.read_bytes()
        if got!=b:
            i=next((i for i,(x,y) in enumerate(zip(got,b)) if x!=y),min(len(got),len(b)))
            raise AssertionError((p,i,got[max(0,i-28):i+60],b[max(0,i-28):i+60]))
    print('22 glibc generated files and version map assignments matched GNU Awk')
    before=[(p.stat().st_ino,p.stat().st_mtime_ns) for p in files]
    assert run(tool,opts+args,data)==expected
    assert [(p.stat().st_ino,p.stat().st_mtime_ns) for p in files]==before
    print('unchanged files retained their inodes and timestamps')
    Path('sysdeps/demo').mkdir(parents=True)
    Path('sysdeps/demo/Subdirs').write_text('math\nnptl\ninhibit skip\n')
    Path('math').mkdir()
    Path('math/Depend').write_text('nptl\n')
    Path('nptl').mkdir()
    args=['-f','scripts/gen-sorted.awk','-v','subdirs=elf skip stdio','sysdeps/demo/Subdirs']
    expected=run(ref,args)
    actual=run(tool,['--build-root','.',*args])
    assert actual==expected and b'stdio nptl math elf' in actual,(actual,expected)
    print('implicit Depend read, absent Depend and subdirectory order matched')
    p=Path('output')
    p.write_bytes(b'old')
    opts=['--generate','output']
    for prog,status in [('print 3 > "other"',2),('print 2 > "output";exit 7',7),('print 4 > "output";system("true")',2),
                        ('print 1 | "sort > other"',2),('print 1 > "outputT"',2)]:
        run(tool,[*opts,'BEGIN{'+prog+'}'],status=status)
        assert p.read_bytes()==b'old' and not Path('other').exists()
    assert run(tool,[*opts,'BEGIN{print "ready";getline; print $0 > "output"}'],b'new\n')==b'ready\n'
    assert p.read_bytes()==b'new\n'
    with sp.Popen([tool,*opts,'BEGIN{print "ready";getline; print $0 > "output"}'],env=env,
                  stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE) as c:
        assert select.select([c.stdout],[],[],5)[0] and c.stdout.readline()==b'ready\n'
        p.write_bytes(b'changed')
        c.communicate(b'late\n',timeout=5)
        assert c.returncode!=0 and p.read_bytes()==b'changed'
    assert not list(Path('.').glob('.rustbox-*'))
    print('five rejected generations, normal update and concurrent change passed')
    opts.extend(['--generate','second'])
    second=Path('second')
    second.symlink_to(p)
    both='BEGIN{print 1 > "output";print 2 > "second"}'
    run(tool,[*opts,both],status=2)
    assert second.is_symlink() and p.read_bytes()==b'changed'
    second.unlink()
    run(tool,['--generate',p,'--generate','./output',both],status=2)
    assert p.read_bytes()==b'changed'
    assert run(tool,['--input',p,'BEGIN{getline x < "output";print ARGC,x}'])==b'1 changed\n'
    assert run(tool,['--build-root','.','BEGIN{print system("test -f output"),system("test -d output")}'])==b'0 1\n'
    print('invalid second entry, duplicate alias, named input and file type checks passed')

    def snapshot(path):
        if not path.exists():return '-',None
        st=path.stat()
        return path.read_text(),(st.st_dev,st.st_ino,st.st_mtime_ns)
    def observation(path,before):
        value,identity=snapshot(path)
        return value+('=' if identity==before else '+')
    run(tool,['--generate',p,'--generate','outputT','BEGIN{print 1 > "outputT"}'],status=2)
    assert not Path('outputT').exists()
    assert run(tool,[*opts,'BEGIN{print 1 > "output";getline x < "output";close("output");print 2 > "output";print x}'])==b'1\n'
    assert p.read_bytes()==b'2\n'
    print('temporary name collision and simultaneous read/write close checks passed')
    paths=[p,second]
    with trace.open('w') as f:
        for initial in itertools.product([None,'old','new'],repeat=2):
            for writes in itertools.product([None,'','new'],repeat=2):
                for code in [0,7]:
                    for path,value in zip(paths,initial):
                        path.unlink(missing_ok=True)
                        if value is not None:path.write_text(value)
                    ids=[snapshot(path)[1] for path in paths]
                    prog=''.join(f'printf "%s","{v}" > "{path}";' for path,v in zip(paths,writes) if v is not None)
                    child=sp.run([tool,*opts,'BEGIN{'+prog+f'exit {code}'+'}'],env=env,capture_output=True,timeout=5)
                    assert not child.stderr and not child.stdout,(prog,child.stderr)
                    print(child.returncode,*(observation(path,i) for path,i in zip(paths,ids)),file=f)
    assert not list(Path('.').glob('.rustbox-*'))
