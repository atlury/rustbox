"""Check native session records against independently packed Linux fixtures."""
from datetime import datetime,timedelta
from hashlib import sha256
from pathlib import Path
import os,struct,subprocess,tempfile,time
import boundary
from standard_cli import fail_call


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    arm = arch=='aarch64'
    layout = struct.Struct('<h2xi32s4s32s256shh'+('qqq16s24x' if arm else 'iii16s20x'))
    assert layout.size==(400 if arm else 384)
    def row(sec,frac=1,pid=17,user=b'ana',address=bytes((127,0,0,1))):
        return layout.pack(7,pid,b'pts/56',b'p056',user,b'node',3,4,123,sec,frac,address)
    def line(sec,frac=1,pid=17,user='ana',address='127.0.0.1'):
        instant = datetime(1970,1,1)+timedelta(seconds=sec)
        return (f'[7] [{pid:05d}] [p056] [{user:8}] [pts/56      ] [node                ] '
                f'[{address:15}] [{instant.isoformat()},{frac:06}+00:00]\n').encode()
    seconds = [-2147483648,-1,0,951782400,2147483647]
    if arm:
        seconds += [-2208988801,2147483648,4107542400]
    data = b''.join(row(s) for s in seconds)
    expected = b''.join(line(s) for s in seconds)
    special = row(-1,999999,-25,b'\x1f ~\x7f\xff\0tail',bytes.fromhex('20010db8000000000000000000000001'))
    shown = line(-1,999999,-25,'? ~??','2001:db8::1')
    short = b'truncated utmp record\n'
    usage = b'utmpdump [FILE]\nPrint native Linux utmp records in UTC. Default input is stdin.\n'
    with workspace(),open('/dev/full','wb') as full:
        files()
        path = Path('-sessions')
        path.write_bytes(data)
        os.link(path,'copy')
        before = snapshot()
        for i,cmd in enumerate(([stage/'utmpdump'],[stage/'rustbox-primitives','utmpdump'])):
            print('UTMPDUMP',arch,stage.parts[1],i,cmd[0].name,sha256(cmd[0].resolve().read_bytes()).hexdigest())
            def report(label,ok,detail):
                record('utmpdump',f'{i}-{label}',ok and snapshot()==before,detail)
            def test(label,data=None,out=b'',error=b'',args=(),**opts):
                p = subprocess.run([*cmd,*args],env=env,input=data or b'',timeout=5,stderr=subprocess.PIPE,
                                   stdout=opts.pop('stdout',subprocess.PIPE),**opts)
                got = p.returncode,p.stdout or b'',p.stderr
                want = int(bool(error)),out,error
                report(label,got==want,(got,want))
            boundary.session_options(cmd,env,test,report,usage,full)
            test('empty')
            test('stdin',data,expected)
            test('dash',special,shown,args=['-'])
            test('full-fields',row(0,user=b'a'*32),line(0,user='a'*32))
            test('named',special,expected,args=['--',path])
            test('unused',special,args=['/dev/null'])
            test('missing',error=b'pin input: Linux errno 2\n',args=['absent'])
            test('directory',error=b'expected a regular file, FIFO or null device\n',args=['dir'])
            test('extra',error=b'expected one utmp file\n',args=['none','two'])
            with open('copy','ab') as sink:
                test('same',error=b'input file is output file\n',args=['--',path],stdout=sink)
            test('short',data[:-1],expected[:-len(line(seconds[-1]))],short)
            test('prefix',special[:1],error=short)
            test('stat',special,error=b'fstat: Linux errno 5\n',
                 preexec_fn=lambda:fail_call(80 if arm else 5))
            test('read',special,error=b'read: Linux errno 5\n',
                 preexec_fn=lambda:fail_call(63 if arm else 0,read_size=layout.size))
            got = boundary.partial(cmd,special,env,1,shown)
            report('partial',got==(True,1,b'',b'write: Linux errno 27\n',b'['),got)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,special,env,1,True,order)
                report('data-'+order,ok==[0,shown,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
            with tempfile.TemporaryDirectory() as tmp:
                named = Path(tmp)/'sessions'
                named.write_bytes(data)
                ok,detail = boundary.pinned_replacement([*cmd,named],env,named,special,expected,shown)
                report('replace',ok,detail)
            # A complete line must be available even while filling the next record.
            for label in ('resume','truncate'):
                with boundary.deadline(cmd) as stack:
                    read,write = boundary.pipe(stack)
                    task = stack.enter_context(subprocess.Popen(cmd,env=env,stdin=read,
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                    stack.callback(task.kill)
                    read.close()
                    write.write(special+special[:19])
                    if task.stdout.readline()!=shown:
                        raise ValueError('missing completed line')
                    while not boundary.waiting(task.pid,'63' if arm else '0',0):
                        if task.poll() is not None:
                            raise ValueError(task.returncode)
                        time.sleep(.001)
                    peer = subprocess.run(cmd,env=env,input=data,capture_output=True,timeout=4)
                    if label=='resume':
                        write.write(special[19:])
                    write.close()
                    rest = task.stdout.read(),task.stderr.read(),task.wait()
                    want = (shown,b'',0) if label=='resume' else (b'',short,1)
                    other = peer.returncode,peer.stdout,peer.stderr
                    report(label,rest==want and other==(0,expected,b''),(rest,want,other))
