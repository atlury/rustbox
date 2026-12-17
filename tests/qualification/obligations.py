"""Linux guest checks for archived tests that skip execution or ignore the result."""
import os, select, subprocess, sys, tempfile, time
from pathlib import Path

stage = Path(sys.argv[1]).resolve(strict=True)
if not __debug__ or sys.platform != 'linux' or stage not in (Path('/full/usr/bin'), Path('/compact/usr/bin')):
    sys.exit('requires the disposable qualification guest with assertions')
env = dict(PATH=str(stage), LC_ALL='C', TZ='UTC0')
count = 0


def run(cmd, data=b'', rc=0, out=b'', err=False, **kw):
    global count
    args = cmd.split() if isinstance(cmd,str) else cmd
    p = subprocess.run([stage/args[0],*args[1:]],input=data,capture_output=True,timeout=6,env=env,**kw)
    assert p.returncode==rc and bool(p.stderr)==bool(err) and (out is None or p.stdout==out), (args,p)
    if isinstance(err, bytes):
        assert err in p.stderr, (args, p.stderr)
    count += 1
    return p.stdout


def publication():
    import resource, signal

    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

    src, root = Path('input'), Path('other')
    data = b'new'*8192
    src.write_bytes(data)
    root.mkdir()
    subprocess.run(['/bin/busybox','mount','-t','tmpfs','tmpfs',root],check=True)
    try:
        assert src.stat().st_dev != root.stat().st_dev
        for tool in ('install', 'install -s', 'mv', 'cp', 'cp --remove-destination'):
            for option in ('', '-b', '--backup=numbered'):
                for kind in ('missing', 'file', 'symlink'):
                    with tempfile.TemporaryDirectory(dir=root) as td:
                        d = Path(td)
                        dst, old = d/'dst', d/'old'
                        old.write_bytes(b'old')
                        if kind == 'file':
                            os.link(old,dst)
                        elif kind == 'symlink':
                            dst.symlink_to('old')
                        before = {f.name:f.lstat().st_ino for f in d.iterdir()}
                        refusal = tool == 'cp' and kind == 'symlink'
                        error = b'Invalid Magic Bytes' if '-s' in tool else b'File too large'
                        run([*tool.split(),*option.split(),src,dst],rc=1,
                            err=b'refusing destination symlink' if refusal else error,
                            preexec_fn=None if '-s' in tool else limit)
                        assert before == {f.name:f.lstat().st_ino for f in d.iterdir()}, (tool, option, kind)
                        assert src.read_bytes()==data and old.read_bytes()==b'old'
        dst = root/'dst'
        dst.write_bytes(b'old')
        os.link(dst, root/'peer')
        run(['cp','-b',src,dst],rc=1,err=b'File too large',preexec_fn=limit)
        assert dst.samefile(root/'peer') and dst.read_bytes()==b'old'
        assert not (root/'dst~').exists() and src.read_bytes()==data
        # Allow creation but deny ownership changes to the unprivileged child.
        os.chmod(".",0o711)
        root.chmod(0o777)
        run(['install','-b','-o','1',src,dst],rc=1,err=b'cannot set installation metadata',user=65534,group=65534,extra_groups=[])
        os.chmod(".",0o700)
        assert dst.samefile(root/'peer') and dst.read_bytes()==b'old'
        assert sorted(p.name for p in root.iterdir())==['dst','peer']
        (root/'peer').unlink()
        os.link(dst,root/'alias')
        dst.chmod(0o600)
        run(['cp',src,dst])
        assert dst.read_bytes()==data and dst.stat().st_mode & 0o777 == 0o600
        assert (root/'alias').read_bytes()==b'old' and not (root/'alias').samefile(dst)
        dst.unlink()
        for target in ('alias','missing'):
            dst.symlink_to(target)
            for flag in ([],['-f'],['-b']):
                run(['cp',*flag,src,dst],rc=1,err=b'refusing destination symlink')
                assert os.readlink(dst)==target and not (root/'dst~').exists()
            run(['cp','--remove-destination',src,dst])
            assert not dst.is_symlink() and dst.read_bytes()==data
            assert (root/'alias').read_bytes()==b'old' and not (root/'missing').exists()
            dst.unlink()
        (root/'alias').rename(dst)
        run(['cp','--reflink=always',src,dst],rc=1,err=b'failed to clone')
        assert dst.read_bytes()==b'old' and not any(p.name.startswith('.rb-') for p in root.iterdir())
        run(['cp',src,'absent'],rc=1,err=b'File too large',preexec_fn=limit)
        assert not Path('absent').exists()
        tree = Path('copies')
        tree.mkdir()
        os.link(src,tree/'a')
        os.link(src,tree/'b')
        run(['cp','-a',tree,root])
        a,b = root/tree/'a',root/tree/'b'
        assert a.samefile(b) and a.read_bytes()==data
        run(['cp','-R',tree,root],rc=1,err=b'File too large',preexec_fn=limit)
        assert a.samefile(b) and b.read_bytes()==data and sorted(x.name for x in a.parent.iterdir())==['a','b']
        a.unlink()
        b.unlink()
        a.parent.rmdir()
        run(['mv','-n',src,dst])
        assert src.read_bytes()==data and dst.read_bytes()==b'old'
        run(['install','-bm','0640',src,dst])
        assert dst.read_bytes()==data and dst.stat().st_mode & 0o7777 == 0o640
        assert (root/'dst~').read_bytes()==b'old'
        os.link(src,'alias')
        run(['mv',src,'alias',root])
        assert not src.exists() and not Path('alias').exists()
        assert (root/'alias').samefile(root/src) and (root/src).read_bytes()==data
        assert sorted(p.name for p in root.iterdir()) == ['alias','dst','dst~','input']
    finally:
        subprocess.run(['/bin/busybox','umount',root],check=True)


def follow():
    path = Path('stream')
    path.write_bytes(b'x'*65536+b'\nlast\n')
    p = subprocess.Popen([stage/'tail','-fn1',path],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    def expect(data):
        assert select.select([p.stdout],[],[],5)[0], p.poll()
        assert os.read(p.stdout.fileno(),4096)==data
    try:
        expect(b'last\n')
        original = path.rename('old')
        path.write_bytes(b'replacement\n')
        with original.open('ab') as f:
            f.write(b'append')
        expect(b'append')
        original.write_bytes(b'new\n')
        expect(b'new\n')
    finally:
        p.terminate()
        left,err = p.communicate(timeout=5)
    assert p.returncode==-15 and not left and err==b'tail: file truncated\n', (left,err)
    for args in ('-n0 missing','-c0 missing','-f','-f -','-f stream old','-f -n +1 old','-f pipe'):
        run('tail '+args,rc=1,err=True)
    run('head -f stream',rc=1,err=True)
    run('tail -n0 stream')
    run('tail -c0 stream')


def identity(f):
    s = f.lstat()
    return s.st_uid,s.st_gid


def ownership():
    folder = Path('tree')
    folder.mkdir()
    f,g,link = folder/'a',folder/'b',Path('sym')
    f.write_bytes(b'a')
    g.write_bytes(b'b')
    link.symlink_to(f)
    for cmd,new in [('chown',(0,42)),('chgrp',(41,0))]:
        for args,targets in [('root tree/a tree/b',[f,g]),('-h root sym',[link]),
                             ('0 tree/a',[f]),('-R root tree',[folder,f,g])]:
            for target in (folder,f,g,link):
                os.chown(target,41,42,follow_symlinks=False)
            run(cmd+' '+args)
            for target in (folder,f,g,link):
                assert identity(target)==(new if target in targets else (41,42)), (cmd,args,target,identity(target))
    os.chown(f,41,42)
    run('chown :root tree/a')
    assert identity(f)==(41,0)
    run('chown root:root tree/a')
    assert identity(f)==(0,0) and f.read_bytes()==b'a' and g.read_bytes()==b'b'
    run('unlink tree/a tree/b',rc=1,err=True)
    assert f.read_bytes()==b'a' and g.read_bytes()==b'b'
    run("rm -i tree/a",b"y\n",rc=1,err=True)
    assert f.read_bytes()==b"a"
    os.chown(folder,0,0)
    for answer in (b'',b'n\n',b'y\n'):
        run('rm -i tree/a',answer,err=True)
        assert f.exists()==(answer!=b'y\n') and g.read_bytes()==b'b'
    Path('empty').mkdir()
    run('rm -d empty')
    assert not Path('empty').exists()
    before = g.stat().st_mtime_ns
    run(['touch','-d','2023-01-15 12:00:00','tree/b'],rc=1,err=True)
    assert g.stat().st_mtime_ns==before
    os.chown(g,0,0)
    run(['touch','-d','2023-01-15 12:00:00','tree/b'])
    assert g.stat().st_mtime==1673784000 and g.read_bytes()==b'b'


def processes():
    with subprocess.Popen(['/bin/sleep','60'],preexec_fn=lambda: os.setresuid(0,3022,3022),start_new_session=True) as task:
        try:
            pid = str(task.pid)
            for selector in ('-u 3022','--user=3022','-u 3022 -u 3022'):
                run('ps '+selector+' -o pid=,euid=',out=(pid+' 3022\n').encode())
            for selector in ('-u root','-u 0','-u root,3022','-u root -p '+pid):
                rows = run('ps '+selector+' -o pid=,uid=',out=None).splitlines()
                assert b'1 0' in rows and ((pid+' 3022').encode() in rows)==('3022' in selector or '-p' in selector)
                assert len(rows)==len(set(rows))
            for value in ('nonexistent-user','root,','root,,3022'):
                run('ps -u '+value,rc=1,err=True)
            run('kill -s 0 '+pid)
            run('kill -0 1')
            run('kill -s 0 $$',rc=1,err=True)
            for n,args in enumerate(('-p '+pid,'-p '+pid,'-g '+pid),10):
                run('renice '+('-n ' if n==11 else '')+str(n)+' '+args,out=None)
                assert os.getpriority(os.PRIO_PROCESS,task.pid)==n
        finally:
            task.terminate()
    with subprocess.Popen(['/bin/sleep','60'],user=3022,group=3022) as task:
        try:
            run('renice 14 -u 3022',out=None)
            assert os.getpriority(os.PRIO_PROCESS,task.pid)==14
        finally:
            task.terminate()
    run('nice -n -5 true')
    run('nohup echo test',out=b'test\n')
    run('xargs -p echo',b'unconfirmed\n',rc=1,err=True)
    start = time.monotonic()
    run('sleep 0.1')
    assert time.monotonic()-start>=.095


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    os.mkfifo('pipe')
    publication()
    follow()
    ownership()
    processes()
    run('id root',out=b'uid=0(root) gid=0(root) groups=0(root)\n')
    run('who am i')
    run('who -m')
    run('logname',rc=1,err=True)
    run('tty',rc=1,out=b'not a tty\n')
    run('tty -s',rc=1)
    master,slave = os.openpty()
    try:
        run('tty',stdin=slave,data=None,out=os.ttyname(slave).encode()+b'\n')
        run('tty -s',stdin=slave,data=None)
    finally:
        os.close(slave)
        os.close(master)
print('OBLIGATIONS',count,'and descriptor follow passed')
