"""Check pinned host ID and resolver files in a disposable Linux guest."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
import errno, fcntl, os, signal, subprocess, time
import boundary

routes = ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')


@contextmanager
def pinned(cmd,env,path,fault=None):
    # O_PATH does not break a Linux write lease. Reopening for read does.
    old = signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGIO})
    try:
        with boundary.deadline(cmd) as stack:
            file = stack.enter_context(path.open('r+b'))
            fcntl.fcntl(file,fcntl.F_SETLEASE,fcntl.F_WRLCK)
            task = stack.enter_context(subprocess.Popen(cmd,env=env,preexec_fn=fault,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
            stack.callback(task.kill)
            if not signal.sigtimedwait({signal.SIGIO},4):
                raise TimeoutError(('missing lease break',cmd,task.poll()))
            yield file,task
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK,old)


def change(cmd,env,path,size):
    with pinned(cmd,env,path) as (file,task):
        if size<4:
            os.ftruncate(file.fileno(),size)
            want = (1,b'',b'hostid: truncated /etc/hostid\n')
        else:
            new = path.with_suffix('.new')
            new.write_bytes(b'WXYZ')
            new.replace(path)
            peer = subprocess.run(cmd,env=env,capture_output=True,timeout=4)
            assert (peer.returncode,peer.stdout,peer.stderr)==(0,b'5a595857\n',b'')
            want = (0,b'64636261\n',b'')
        file.close()
        out,err = task.communicate()
        got = task.returncode,out,err
        return got==want and path.read_bytes()==(b'abcd'[:size] if size<4 else b'WXYZ'),got


def check(stage,workspace,snapshot,record,env):
    path = Path('/etc/hostid')
    assert not path.exists() and not path.is_symlink()
    with workspace(),open('/dev/full','wb') as full:
        before = snapshot()
        for i,prefix in enumerate(routes):
            cmd = (str(stage)+'/'+prefix+'hostid').split()
            cmd[0] = Path(cmd[0])
            print('HOSTID',os.uname().machine,stage.parts[1],i,cmd[0].name,sha256(cmd[0].read_bytes()).hexdigest())
            def result(label,ok,detail):
                record('hostid',f'{i}-{label}',ok and snapshot()==before,detail)
            for size in range(5):
                path.write_bytes(b'abcd')
                result('replace' if size==4 else f'truncate-{size}',*change(cmd,env,path,size))
            def test(label,args,out=b'',err=b'',sink=False,data=b'abcd'):
                path.write_bytes(data)
                p = subprocess.run(cmd+args,env=env,timeout=5,stderr=subprocess.PIPE,
                                   stdout=full if sink else subprocess.PIPE)
                got = p.returncode,p.stdout or b'',p.stderr
                result(label,got==(int(bool(err)),out,err) and path.read_bytes()==data,got)
            test('zeros',[],b'00000000\n',data=bytes(4))
            test('ones',[],b'ffffffff\n',data=b'\xff'*4)
            test('end',['--'],b'64636261\n')
            test('extra',['--','--help'],err=b'hostid: extra operand\n')
            test('invalid',['-x'],err=b'unknown short option\n')
            test('unknown',['--bad'],err=b'unknown long option\n')
            test('attached',['--version=x'],err=b'unexpected option argument\n')
            for flag,out in [('help',b"hostid\nPrint the machine's numeric identifier in hexadecimal.\n"),
                             ('version',b'Rustbox 0.1.0\n')]:
                test(flag,['--'+flag[:2],'extra'],out)
                test(flag+'-sink',['--'+flag],err=b'write: Linux errno 28\n',sink=True)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,b'',env,1,True,order)
                result(order,ok==[0,b'64636261\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
                ok,bad = boundary.paired(cmd+['x'],b'',env,2,True,order)
                result('diagnostic-'+order,ok==[1,b'',b'hostid: extra operand\n'] and bad==[1,b'',b''],(ok,bad))
            partial = boundary.partial(cmd,b'',env,1,b'64636261\n')
            result('prefix',partial==(True,1,b'',b'write: Linux errno 27\n',b'6') and path.read_bytes()==b'abcd',partial)
            path.unlink()


def fifo_readers(cmd,path,env):
    # A nonblocking writer can open only after an unexpected reader arrives.
    # Release any such reader, including a lookup subprocess, and fail the case.
    opened = 0
    with boundary.deadline(cmd) as owned:
        p = owned.enter_context(subprocess.Popen(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        owned.callback(p.kill)
        while p.poll() is None:
            try:
                os.close(os.open(path,os.O_WRONLY|os.O_NONBLOCK))
                opened += 1
            except OSError as e:
                if e.errno!=errno.ENXIO:
                    raise
            time.sleep(.005)
        out,err = p.communicate()
        return ('unexpected FIFO reader',opened) if opened else (p.returncode,out,err)


def replace_table(cmd,env,path,fault,twice):
    # The first read still hits the regular inode. A new opener sees the FIFO.
    new = path.with_suffix('.new')
    os.mkfifo(new)
    replacement = new.stat().st_ino
    with pinned(cmd,env,path,fault) as (file,task):
        new.replace(path)
        # A download can hold the output directory lock while resolving.
        # Start its peer now but release the lease before waiting for either.
        with subprocess.Popen(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            file.close()
            try:
                out,err = p.communicate()
                peer = p.returncode,out,err
            finally:
                p.kill()
        out,err = task.communicate()
        got = task.returncode,out,err
    fifo = f'expected regular file: {path}\n'.encode()
    read = f'read {path}: Linux errno 5\n'.encode()
    # A and AAAA use separate dig processes, each with its own pin.
    tail = fifo+b'host lookup failed\n' if twice else b''
    intact = path.is_fifo() and path.stat().st_ino==replacement
    return intact and peer==(1,b'',fifo+tail) and got==(1,b'',read+tail),(got,peer)


def tables(stage,workspace,snapshot,record,env):
    """All readers must distinguish an absent table from a failed read."""
    from standard_cli import fail_call
    arch = os.uname().machine
    db = Path('/var/run/utmp')
    db.parent.mkdir(exist_ok=True,parents=True)
    hosts,conf = Path('/etc/hosts'),Path('/etc/resolv.conf')
    assert not any(os.path.lexists(p) for p in (db,hosts,conf,Path('/etc/hostid')))
    row = bytearray(400 if arch=='aarch64' else 384)
    row[0] = 7
    row[44:48] = b'tess'
    row[76:87] = b'box.invalid'
    db.write_bytes(row)
    args = {'hostid':[], 'who':['--lookup'], 'pinky':['--lookup','-w'],
            'curl':['-o','out','http://box.invalid/'], 'wget':['-O','out','http://box.invalid/'],
            'dig':['box.invalid'], 'host':['box.invalid'], 'nslookup':['box.invalid']}
    def fault():
        fail_call(63 if arch=='aarch64' else 0,read_size=8192)
    with workspace():
        Path('out').write_bytes(b'unchanged')
        before = snapshot()
        for path,names in ((hosts,'hostid who pinky curl wget'),(conf,'hostid who pinky dig host nslookup curl wget')):
            data = b'192.0.2.71 box.invalid\n' if path==hosts else b'nameserver 127.0.0.1\n'
            for case in ('read','fifo','replace'):
                for name in names.split():
                    twice = path==conf and name in ('curl','wget')
                    for i,prefix in enumerate(routes):
                        cmd = (str(stage)+'/'+prefix+name).split()+args[name]
                        if case=='fifo':
                            os.mkfifo(path)
                        else:
                            path.write_bytes(data)
                        inode = path.stat().st_ino
                        if case=='replace':
                            ok,got = replace_table(cmd,env,path,fault,twice)
                        else:
                            if case=='fifo':
                                got = fifo_readers(cmd,path,env)
                                err = f'expected regular file: {path}\n'.encode()
                                intact = path.is_fifo()
                            else:
                                p = subprocess.run(cmd,env=env,capture_output=True,timeout=6,preexec_fn=fault)
                                got = p.returncode,p.stdout,p.stderr
                                err = f'read {path}: Linux errno 5\n'.encode()
                                intact = path.read_bytes()==data
                            if twice:
                                err = err*2+b'host lookup failed\n'
                            ok = intact and path.stat().st_ino==inode and got==(1,b'',err)
                        ok = ok and db.read_bytes()==row and snapshot()==before
                        record(name,f'{i}-{path.name}-{case}',ok,got)
                        path.unlink()
    db.unlink()


def addresses(stage):
    """Run inside the existing loopback DNS fixture in an isolated guest."""
    import socket
    prior = os.uname().nodename
    hosts,conf = Path('/etc/hosts'),Path('/etc/resolv.conf')
    assert not any(os.path.lexists(p) for p in (hosts,conf,Path('/etc/hostid')))
    try:
        def check(label,name,out):
            socket.sethostname(name)
            for i,prefix in enumerate(routes):
                cmd = (str(stage)+'/'+prefix+'hostid').split()
                p = subprocess.run(cmd,capture_output=True,timeout=6)
                assert (p.returncode,p.stdout,p.stderr)==(0,out,b''),(cmd,label,p)
                print('ADDRESS',i,label,'pass')
        # A literal bypasses both tables. A local alias bypasses the resolver.
        os.mkfifo(hosts)
        os.mkfifo(conf)
        check('literal','192.0.2.71',b'00c04702\n')
        hosts.unlink()
        hosts.write_bytes(b'::1 box\n192.0.2.71 first BOX\n192.0.2.72 box\n')
        check('local','box',b'00c04702\n')
        hosts.unlink()
        conf.unlink()
        check('missing','www.test',b'00c01302\n')
        conf.write_bytes(b'search test\nnameserver 127.0.0.2\nnameserver 127.0.0.1\n')
        check('retry','www',b'00c01302\n')
        check('tcp','tcp.test',b'00c01302\n')
    finally:
        hosts.unlink(missing_ok=True)
        conf.unlink(missing_ok=True)
        socket.sethostname(prior)
