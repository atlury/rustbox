"""Compare live uptime with CLOCK_BOOTTIME and explicit archives with BOOT_TIME."""
from pathlib import Path
from contextlib import ExitStack
import hashlib,os,re,stat,struct,subprocess,time
import boundary
from standard_cli import fail_call


averages = re.compile(rb'\d+\.\d{2}, \d+\.\d{2}, \d+\.\d{2}\n')


def output(now,up,users=0):
    stamp = time.strftime('%H:%M:%S',time.gmtime(now))
    age = '???? days ??:??'
    if up>=0:
        days,remainder = divmod(up,86400)
        day = (f'{days} day'+('s' if days!=1 else '')+', ') if days else ''
        age = day+f'{remainder//3600:2}:{remainder//60%60:02}'
    return f' {stamp}  up {age},  {users} user'.encode() + (b'' if users==1 else b's')


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    arm = arch=='aarch64'
    def boot(sec):
        buf = bytearray(400 if arm else 384)
        struct.pack_into('<h',buf,0,2)
        struct.pack_into('<q' if arm else '<i',buf,344 if arm else 340,sec)
        return bytes(buf)
    db = Path('/var/run/utmp')
    db.parent.mkdir(parents=True,exist_ok=True)
    if os.path.lexists(db):
        raise ValueError('requires an unused session database')
    mode = stage.parts[1]
    fixture = Path('/clock-'+mode)
    print('CLOCK',arch,mode,hashlib.sha256(fixture.read_bytes()).hexdigest())
    with workspace(),open('/dev/full','wb') as full:
        files()
        last_boot = int(time.time())-90000
        user = bytearray(len(boot(0)))
        user[0] = 7
        user[44:47] = b'amy'
        Path('-').write_bytes(boot(1)+user+boot(last_boot))
        Path('short').write_bytes(user+b'x')
        before = snapshot()
        for i,route in enumerate((['uptime'],['rustbox-env','uptime'],['rustbox-primitives','uptime'],
                                  ['rustbox-primitives','rustbox-env','uptime'])):
            exe = stage/route[0]
            print('UPTIME',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())
            def test(label,seconds,explicit,tail=b''):
                data = (boot(seconds) if seconds else b'')+tail
                with db.open('xb') as f:
                    f.write(data)
                try:
                    idx = db.stat().st_ino
                    def clocks():
                        return int(time.time()),int(time.clock_gettime(time.CLOCK_BOOTTIME))
                    t0,u0 = clocks()
                    p = subprocess.run([exe,*route[1:],*([db] if explicit else [])],env=env,timeout=6,
                                       stdin=subprocess.DEVNULL,capture_output=True)
                    t1,u1 = clocks()
                    intact = idx==db.stat().st_ino and db.read_bytes()==data
                finally:
                    db.unlink()
                if not (0<=t1-t0<=7 and 0<=u1-u0<=7):
                    raise ValueError('unstable guest clock')
                values = {output(now,now-seconds if explicit else up)
                          for now in range(t0,t1+1) for up in range(u0,u1+1)}
                err = b"uptime: couldn't get boot time\n" if explicit and seconds>t1 else b''
                got = p.returncode,p.stdout,p.stderr
                prefix,_,load = p.stdout.partition(b',  load average: ')
                valid = averages.fullmatch(load)
                ok = p.returncode==int(bool(err)) and p.stderr==err and prefix in values and bool(valid)
                record('uptime',f'{i}-{label}',ok and intact and snapshot()==before,(got,values,err))
            now = int(time.time())
            if not 200000<now<2147397247:
                raise ValueError('guest clock outside common ABI range')
            test('empty',0,False)
            for kind,stamp in [('stale',now-176400),('future',now+86400)]:
                test(kind,stamp,False)
                test('archive-'+kind,stamp,True)

            test('archive-negative',now-176400,True,boot(-1))
            test('archive-zero',now-176400,True,boot(0))

            cmd = [exe,*route[1:]]
            def report(label,ok,detail):
                record('uptime',f'{i}-{label}',ok and not os.path.lexists(db) and snapshot()==before,detail)
            usage = b'uptime [FILE]\nPrint the time, uptime, active sessions and load averages.\n'
            run = boundary.session_command(cmd,env,report,usage,full)
            run('extra',args=['a','b'],error=b'uptime: extra operand\n')
            run('missing',args=[db],error=b'pin login database: Linux errno 2\n')
            run('directory',args=['dir'],error=b'expected a regular file, FIFO or null device\n')
            run('short',args=['short'],error=b'truncated utmp record\n')
            run('read',args=['short'],error=b'read: Linux errno 5\n',
                preexec_fn=lambda:fail_call(63 if arm else 0,read_size=len(user)-1))
            run('unknown-sink',args=['/dev/null'],stdout=full,error=b'write: Linux errno 28\n')
            archive = cmd+['--','-']
            got = boundary.partial(archive,b'',env,1,output(now,now-last_boot,1))
            report('partial',got==(True,1,b'',b'write: Linux errno 27\n',b' '),got)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                start = int(time.time())
                peer,bad = boundary.paired(archive,b'',env,1,True,order)
                end = int(time.time())
                prefix,_,load = peer[1].partition(b',  load average: ')
                ok = (0<=end-start<=10 and peer[0]==0 and not peer[2] and
                      any(prefix==output(t,t-last_boot,1) for t in range(start,end+1)) and
                      averages.fullmatch(load) and
                      bad==[1,b'',f'write: Linux errno {n}\n'.encode()])
                report('data-'+order,ok,(peer,bad))

            with ExitStack() as stack:
                load = boundary.private_proc(stack)/'loadavg'
                load_cases(load,cmd,env,arch,i,record,snapshot,before)
                clock_cases(fixture,cmd,env,load,db,boot,full,report)


def load_cases(load,cmd,env,arch,i,record,snapshot,before):
    valid = b'0.00 1.50 23.45 2/3 14\n'

    def test(label,data,error=b'',fault=None,*,size=None):
        if data is None:
            os.mkfifo(load)
        else:
            load.write_bytes(data)
            if size is not None:
                os.truncate(load,size)
        try:
            initial = load.stat()
            if data is None:
                got = boundary.fifo_readers(cmd,load,env,subprocess.DEVNULL)
                intact = stat.S_ISFIFO(load.stat().st_mode)
            else:
                p = subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=15 if size else 5,preexec_fn=fault)
                got = p.returncode,p.stdout,p.stderr
                if size is None:
                    intact = load.read_bytes()==data
                else:
                    with load.open('rb') as f:
                        intact = f.read(len(data))==data and load.stat().st_size==size
            if error:
                ok = got==(1,b'',error)
            else:
                ok = got[0]==0 and got[2]==b'' and got[1].endswith(b',  0 users,  load average: 0.00, 1.50, 23.45\n')
            final = load.stat()
            intact &= initial.st_ino==final.st_ino and initial.st_ctime_ns==final.st_ctime_ns
            record('uptime',f'{i}-load-{label}',ok and intact and snapshot()==before,got)
        finally:
            load.unlink()
    test('valid',valid)
    # Cross successive 8192-byte reads in the integer and fraction loops.
    split = b'\r\n\t\f'+b'0'*8192+b' 1.5'+b'0'*8192+b'\t23.45'+b'9'*8192
    test('split',split)
    test('limit',valid,size=128<<20)
    test('excess',valid,b'read /proc/loadavg: Linux errno 27\n',size=(128<<20)+1)
    test('read',valid,b'read /proc/loadavg: Linux errno 5\n',
         lambda:fail_call(63 if arch=='aarch64' else 0,read_size=8192))
    test('fifo',None,b'expected regular file: /proc/loadavg\n')
    for name,data in [('short',b'1.20 0.80\n'),('junk',b'1.00 0.00 3.50oops\n'),('joined',b'1.00 0.50.20\n'),('dot',b'1. 0 2\n'),
                      ('empty',b''),('overflow',b'42949672.96 2 3\n'),('tail',split+b'x'),
                      ('multiply',b'4294967300 1 2'),('add',b'1 4294967296 2'),('scale',b'1 2 42949673')]:
        test(name,data,b'uptime: invalid /proc/loadavg\n')

    test('stat',valid,b'fstat: Linux errno 5\n',lambda:fail_call(80 if arch=='aarch64' else 5))
    fresh = b'9.99 1 0.029 1/2 14\n'
    for label in ('replace','replace-fifo'):
        load.write_bytes(valid)
        with boundary.pinned(cmd,env,load) as (file,task):
            replacement = load.with_suffix('.new')
            fifo = label=='replace-fifo'
            if fifo:
                os.mkfifo(replacement)
            else:
                replacement.write_bytes(fresh)
            inode = replacement.stat().st_ino
            replacement.replace(load)
            if fifo:
                peer = boundary.fifo_readers(cmd,load,env,subprocess.DEVNULL)
                ok = peer==(1,b'',b'expected regular file: /proc/loadavg\n') and stat.S_ISFIFO(load.stat().st_mode)
            else:
                p = subprocess.run(cmd,env=env,capture_output=True,timeout=4)
                peer = p.returncode,p.stdout,p.stderr
                ok = (p.returncode==0 and not p.stderr and load.read_bytes()==fresh and
                      p.stdout.endswith(b'load average: 9.99, 1.00, 0.02\n'))
            file.close()
            out,err = task.communicate()
            ok &= (task.returncode==0 and not err and load.stat().st_ino==inode and
                   out.endswith(b'load average: 0.00, 1.50, 23.45\n'))
            record('uptime',f'{i}-load-{label}',ok and snapshot()==before,(task.returncode,out,err,peer))
        load.unlink()


def clock_cases(fixture,cmd,env,load,db,boot,full,report):
    # This separate binary uses the same release libraries and argv[0].
    # Wall time is one second before 2000 UTC. A live record must neither
    # replace the boot clock nor conceal failure of that clock.
    now = 946684799
    averages = b'0.019 4.1 42949672.95 2/3 14\n'
    load.write_bytes(averages)
    data = boot(now-86400)
    with db.open('xb') as f:
        f.write(data)
    try:
        inode = db.stat().st_ino
        def case(label,selector,seconds=None,*,named=False,tz='UTC0',shift=0,sink=False):
            p = subprocess.run([*cmd,*([db] if named else [])],executable=fixture,
                    env=dict(env,TEST_CLOCK=selector,TZ=tz),stdin=subprocess.DEVNULL,
                    stdout=full if sink else subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
            got = p.returncode,p.stdout or b'',p.stderr
            if seconds is None:
                want = 1,b'',b'uptime: clock: Linux errno 5\n'
            elif sink:
                want = 1,b'',b'write: Linux errno 28\n'
            else:
                line = output(now+shift,seconds)+b',  load average: 0.01, 4.10, 42949672.95\n'
                want = int(seconds<0),line,b"uptime: couldn't get boot time\n" if seconds<0 else b''
            intact = db.stat().st_ino==inode and db.read_bytes()==data and load.read_bytes()==averages
            results.append(('clock-'+label,got==want and intact,(got,want)))
        results = []
        case('wall','w')
        case('named-wall','w',named=True)
        case('boot','b',-1)
        case('boot-write','b',-1,sink=True)
        case('zero','0',0)
        case('minute','1',86399,tz='UTC-5:30',shift=19800)
        case('day','2',86400,tz='UTC+8',shift=-28800)
        case('maximum','3',2**63-1)
        case('named','a',86400,named=True)
    finally:
        db.unlink()
    for result in results:
        report(*result)
