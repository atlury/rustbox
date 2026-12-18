"""Account lookup and terminal fallback for logname in the disposable Linux sweep guest."""
from contextlib import ExitStack
from pathlib import Path
import hashlib, os, resource, signal, subprocess, tempfile, termios
import boundary
from standard_cli import fail_call


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    size = {'aarch64':400,'x86_64':384}[arch]
    db = Path('/var/run/utmp')
    db.parent.mkdir(parents=True,exist_ok=True)
    if os.path.lexists(db):
        raise ValueError('requires an unused guest session database')
    with workspace(), ExitStack() as stack:
        files()
        master,slave = os.openpty()
        stack.callback(os.close,master)
        stack.callback(os.close,slave)
        settings = termios.tcgetattr(slave)
        line = os.fsencode(os.ttyname(slave)).removeprefix(b'/dev/')
        if not 0<len(line)<=32:
            raise ValueError(line)
        full = stack.enter_context(open('/dev/full','wb'))
        before = snapshot()

        def row(name=b'tess',kind=7,tty=line):
            block = bytearray(size)
            block[:2] = kind.to_bytes(2,'little')
            block[8:8+len(tty)] = tty
            block[44:44+len(name)] = name
            return bytes(block)

        def unchanged():
            return snapshot()==before and termios.tcgetattr(slave)==settings

        missing = b'logname: no login name\n'
        short = b'truncated utmp record\n'
        routes = (['logname'],['rustbox-env','logname'],['rustbox-primitives','logname'],
                  ['rustbox-primitives','rustbox-env','logname'])
        for i,route in enumerate(routes):
            exe = stage/route[0]
            cmd = [exe,*route[1:]]
            print('LOGNAME',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())

            def test(label,data,output=b'',error=b'',args=(),**opts):
                with ExitStack() as owned:
                    if data is not None:
                        with db.open('xb') as f:
                            owned.callback(db.unlink)
                            f.write(data)
                        inode = db.stat().st_ino
                    p = subprocess.run([*cmd,*args],env=env,timeout=5,stdin=opts.pop('stdin',slave),
                                       stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                    got = p.returncode,p.stdout or b'',p.stderr
                    intact = (not db.exists() if data is None else
                              db.stat().st_ino==inode and db.read_bytes()==data)
                    want = int(bool(error)),output,error
                    record('logname',f'{i}-{label}',got==want and intact and unchanged(),(got,want))

            def report(label,ok,detail):
                record('logname',f'{i}-{label}',ok and not db.exists() and unchanged(),detail)
            boundary.session_options(cmd,env,test,report,b'logname\nPrint the login name of this session.\n',full)
            test('extra',None,error=b'logname: extra operand\n',args=['--','--help'])
            test('marker',row(),b'tess\n',args=['--'])
            test('missing',None,error=b'pin input: Linux errno 2\n')
            test('no-terminal',row(),error=missing,stdin=subprocess.DEVNULL)
            test('empty',b'',error=missing)
            test('inactive',row(kind=8),error=missing)
            test('unnamed',row(b''),error=missing)
            test('padding',row(b' '*32),error=missing)
            test('skip-padding',row(b' \t')+row(b'amy'),b'amy\n')
            test('other',row(tty=b'other'),error=missing)
            test('match',row(),b'tess\n')
            test('end',row(tty=b'other')+row(kind=6)+row(b'')+row(b'last'),b'last\n')
            test('first',row()+row(b'second'),b'tess\n')
            test('width',row(b'x'*32),b'x'*32+b'\n')
            test('bytes',row(b'a\xff\0tail'),b'a\xff\n')
            test('partial',row()[:-1],error=short)
            test('late',row()+b'x',error=short)
            test('read',row()+b'x',error=b'read: Linux errno 5\n',
                 preexec_fn=lambda:fail_call(63 if arch=='aarch64' else 0,read_size=size-1))
            test('sink',row(),error=b'write: Linux errno 28\n',stdout=full)

            def limit():
                signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                resource.setrlimit(resource.RLIMIT_FSIZE,(4,4))

            with tempfile.TemporaryFile() as prefix:
                test('newline',row(),error=b'write: Linux errno 27\n',stdout=prefix,preexec_fn=limit)
                prefix.seek(0)
                if prefix.read()!=b'tess':
                    raise ValueError('lost username before failed newline')

            with ExitStack() as owned:
                db.write_bytes(row())
                owned.callback(db.unlink)
                ok,detail = boundary.pinned_replacement(cmd,env,db,row(b'peer'),b'tess\n',b'peer\n',stdin=slave)
                record('logname',f'{i}-session-replace',ok and unchanged(),detail)

            for label in ('replace','disconnect'):
                with boundary.deadline(cmd) as held:
                    with db.open('xb') as f:
                        held.callback(db.unlink)
                        f.write(row())
                    reader,writer,pad = boundary.filled(held)
                    task = held.enter_context(subprocess.Popen(cmd,stdin=slave,stdout=writer,stderr=subprocess.PIPE,
                                                               env=env,restore_signals=False))
                    held.callback(task.kill)
                    writer.close()
                    boundary.stalled(task,'logname',1)
                    # Publish a new file only after the first reader finished scanning.
                    with tempfile.NamedTemporaryFile(dir=db.parent,delete=False) as replacement:
                        replacement.write(row(b'next'))
                    os.replace(replacement.name,db)
                    peer = subprocess.run(cmd,env=env,stdin=slave,capture_output=True,timeout=4)
                    if label=='replace':
                        data = boundary.drain(reader,pad)
                        want = 0,b'tess\n',b''
                    else:
                        reader.close()
                        data = b''
                        want = 1,b'',b'write: Linux errno 32\n'
                    _,err = task.communicate(timeout=4)
                    got = task.returncode,data,err
                    other = peer.returncode,peer.stdout,peer.stderr
                    ok = got==want and other==(0,b'next\n',b'') and db.read_bytes()==row(b'next')
                    record('logname',f'{i}-{label}',ok and unchanged(),(got,want,other))

        # Use an ordinary fixture file for the audit ID. Keep live per-process
        # fd links for reopening the pins. Never write to the kernel login ID.
        fixture = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        real = fixture/'real'
        real.mkdir()
        fake = fixture/'proc'
        (fake/'self').mkdir(parents=True)
        (fake/'self/fd').symlink_to(real/'self/fd')
        def mount(*args):
            subprocess.run(['/bin/busybox','mount',*args],check=True)
            stack.callback(subprocess.run,['/bin/busybox','umount',args[-1]],check=True)
        mount('-t','proc','proc',real)
        mount('-o','bind',fake,'/proc')
        uid = fake/'self/loginuid'
        accounts = Path('/etc/passwd')
        stack.callback(accounts.write_bytes,accounts.read_bytes())
        table = b'first:x:42:0:::\nnext:x:42:0:::\nother:x:43:0:::\n'
        db.write_bytes(row())
        stack.callback(db.unlink)
        def fail_read(*sizes):
            for count in sizes:
                fail_call(63 if arch=='aarch64' else 0,read_size=count)

        for i,route in enumerate(routes):
            cmd = [stage/route[0],*route[1:]]
            def result(label,ok,detail):
                record('logname',f'{i}-{label}',ok and unchanged() and db.read_bytes()==row(),detail)
            def lookup(label,data,out=b'',err=b'',fault=None,users=table,sink=False,stdin=slave):
                uid.unlink(missing_ok=True)
                if data is not None:
                    uid.write_bytes(data)
                if users is None:
                    accounts.unlink(missing_ok=True)
                else:
                    accounts.write_bytes(users)
                p = subprocess.run(cmd,env=env,stdin=stdin,timeout=5,preexec_fn=fault,
                                   stdout=full if sink else subprocess.PIPE,stderr=subprocess.PIPE)
                got = p.returncode,p.stdout or b'',p.stderr
                intact = (not uid.exists() if data is None else uid.read_bytes()==data)
                intact &= not accounts.exists() if users is None else accounts.read_bytes()==users
                result(label,got==(int(bool(err)),out,err) and intact,got)
            lookup('absent-id',None,b'tess\n')
            lookup('unset-id',b'4294967295',b'tess\n')
            lookup('id',b'42',b'first\n')
            lookup('no-tty',b'42\n',b'first\n',stdin=subprocess.DEVNULL)
            lookup('limit',b'42'+b' '*30,b'first\n')
            lookup('zero',b'0',b'root\n',users=b'root:x:0:0:::\n')
            lookup('overflow',b'4294967296',err=b'logname: invalid loginuid\n')
            lookup('pin-error',b'42',err=b'pin loginuid: Linux errno 5\n',
                   fault=lambda:fail_call(56 if arch=='aarch64' else 2))
            lookup('skip',b'42',b'first\n',users=b'#comment\n\nskip:x:8:0:::\n'+table)
            lookup('refill',b'42',b'first\n',users=b'#'+b'x'*65531+b'\n'+table)
            lookup('account-missing',b'42',err=b'pin input: Linux errno 2\n',users=None)
            lookup('unused-account',b'4294967295\n',b'tess\n',users=None)
            lookup('max-id',b'4294967294',b'last\n',users=b'last:x:4294967294:0:::')
            lookup('unknown-id',b'44',err=missing)
            lookup('bad-id',b'42x',err=b'logname: invalid loginuid\n')
            lookup('empty-id',b'',err=b'logname: invalid loginuid\n')
            lookup('long-id',b'42'+b' '*31,err=b'read loginuid: Linux errno 27\n')
            lookup('id-read',b'42',err=b'read loginuid: Linux errno 5\n',fault=lambda:fail_read(32,8192))
            lookup('account-read',b'42',err=b'read: Linux errno 5\n',fault=lambda:fail_read(65536))
            lookup('account-sink',b'42',err=b'write: Linux errno 28\n',sink=True)
            for path,label in ((uid,'id'),(accounts,'account'),(db,'session')):
                uid.write_bytes(b'4294967295' if path==db else b'42')
                original = path.read_bytes()
                path.unlink()
                os.mkfifo(path)
                got = boundary.fifo_readers(cmd,path,env,stdin=slave)
                ok = path.is_fifo() and got==(1,b'',b'logname: expected a regular file\n')
                path.unlink()
                path.write_bytes(original)
                result(label+'-fifo',ok,got)
            uid.write_bytes(b'42')
            for path,label,new in ((uid,'id',b'43'),(accounts,'account',table.replace(b'first',b'other'))):
                result(label+'-replace',*boundary.pinned_replacement(cmd,env,path,new,b'first\n',b'other\n'))
                uid.write_bytes(b'42')
