"""Terminal fallback for logname in the disposable Linux sweep guest."""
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
        for i,route in enumerate((['logname'],['rustbox-env','logname'],['rustbox-primitives','logname'],
                                  ['rustbox-primitives','rustbox-env','logname'])):
            exe = stage/route[0]
            cmd = [exe,*route[1:]]
            print('LOGNAME',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())

            def test(label,data,output=b'',error=b'',**opts):
                with ExitStack() as owned:
                    if data is not None:
                        with db.open('xb') as f:
                            owned.callback(db.unlink)
                            f.write(data)
                        inode = db.stat().st_ino
                    p = subprocess.run(cmd,env=env,timeout=5,stdin=opts.pop('stdin',slave),
                                       stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                    got = p.returncode,p.stdout or b'',p.stderr
                    intact = (not db.exists() if data is None else
                              db.stat().st_ino==inode and db.read_bytes()==data)
                    want = int(bool(error)),output,error
                    record('logname',f'{i}-{label}',got==want and intact and unchanged(),(got,want))

            test('missing',None,error=b'pin input: Linux errno 2\n')
            test('no-terminal',row(),error=missing,stdin=subprocess.DEVNULL)
            test('empty',b'',error=missing)
            test('inactive',row(kind=8),error=missing)
            test('unnamed',row(b''),error=missing)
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
