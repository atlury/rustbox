"""Observe the pinned host ID file between the size check and the first read."""
from hashlib import sha256
from pathlib import Path
import fcntl, os, signal, subprocess
import boundary


def change(cmd,env,path,size):
    # O_PATH does not break a Linux write lease. Reopening for read does.
    old = signal.pthread_sigmask(signal.SIG_BLOCK,{signal.SIGIO})
    try:
        with boundary.deadline(cmd) as stack:
            file = stack.enter_context(path.open('r+b'))
            fcntl.fcntl(file,fcntl.F_SETLEASE,fcntl.F_WRLCK)
            task = stack.enter_context(subprocess.Popen(cmd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
            stack.callback(task.kill)
            if not signal.sigtimedwait({signal.SIGIO},4):
                raise TimeoutError(('missing lease break',cmd,task.poll()))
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
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK,old)


def check(stage,workspace,snapshot,record,env):
    path = Path('/etc/hostid')
    assert not path.exists() and not path.is_symlink()
    with workspace(),open('/dev/full','wb') as full:
        before = snapshot()
        for i,prefix in enumerate(('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')):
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
