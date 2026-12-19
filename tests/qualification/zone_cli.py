"""Exercise implicit time inputs in an offline guest with a private /etc."""
from pathlib import Path
import hashlib,os,struct,subprocess,time
import boundary


def zone(offset):
    # A single fixed offset with no transitions.
    return b'TZif'+bytes(16)+struct.pack('>6IiBB',0,0,0,0,1,4,offset,0,0)+b'TST\0'


def first_dst():
    # RFC 9636 §3.2. Type zero is daylight time here. A search for the
    # first standard type would select the post-transition offset instead.
    return (b'TZif'+bytes(16)+struct.pack('>6IiBiBBiBB',0,0,0,1,2,8,
            2147483647,1,-10800,1,0,7200,0,4)+b'DST\0STD\0')


def tzif_cases():
    # A v2 file with no transitions uses the footer for every timestamp.
    block = b'TZif2'+zone(7200)[5:]
    yield 'first',first_dst(),3
    yield 'footer',block*2+b'\nTST6\n',6
    yield 'no-footer',block*2+b'\n\n',-2
    # January 1 at -04:00 standard time is December 31 at 21:00 UTC.
    block = b'TZif3'+zone(-3600)[5:]
    yield 'year',block*2+b'\nTST1TDT-1,J1/-4,J160\n',-1


def check_zone(name,cmd,local,fixture,hours,controlled):
    def run(args,env,**kw):
        p = subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=5,**kw)
        return p.returncode,p.stdout,p.stderr
    start = int(time.time())
    if name=='touch':
        path = Path('stamp')
        got = run([*cmd[:-4],'-t','200001010000',path],local)
        try:
            ok = got==(0,b'',b'') and path.read_bytes()==b'' and path.stat().st_mtime_ns==(946684800+3600*hours)*10**9
            return ok,(got,path.stat().st_mtime_ns if path.exists() else None)
        finally:
            path.unlink(missing_ok=True)
    if name=='uptime' and controlled:
        got = run(cmd,dict(local,TEST_CLOCK='0'),executable=fixture)
        return got[0]==0 and got[1].startswith(b' 00:59:59  up ') and not got[2],got
    if name in ('cal','ncal'):
        # The test clock is one second before January 2000 UTC.
        want = run([*cmd[:-2],str(12 if hours>0 else 1),str(1999 if hours>0 else 2000)],dict(local,TZ='UTC0'))
        got = run(cmd[:-2],dict(local,TEST_CLOCK='0'),executable=fixture)
    else:
        got = run(cmd,local)
        if name=='uptime':
            end = int(time.time())
            stamps = tuple(time.strftime(' %H:%M:%S  up ',time.gmtime(t-3600*hours)).encode() for t in range(start,end+1))
            return 0<=end-start<=5 and got[0]==0 and not got[2] and got[1].startswith(stamps),got
        if name=='date':
            want = 0,time.strftime('%H:%M\n',time.gmtime(946684800-3600*hours)).encode(),b''
        else:
            want = run(cmd,dict(local,TZ=f'TST{hours}'))
    return got==want and got[0]==0 and not got[2],(got,want)


def session():
    arm = os.uname().machine=='aarch64'
    row = bytearray(400 if arm else 384)
    row[0] = 7
    row[8:12] = b'tty9'
    row[44:47] = b'amy'
    struct.pack_into('<q' if arm else '<i',row,344 if arm else 340,946684800)
    return row


def check(stage,workspace,files,snapshot,record,env):
    tz = Path('/etc/localtime')
    local = {k:v for k,v in env.items() if k!='TZ'}
    db = Path('/var/run/utmp')
    db.parent.mkdir(parents=True,exist_ok=True)
    fixture = Path('/clock-'+stage.parts[1])
    print('CLOCK',os.uname().machine,stage.parts[1],hashlib.sha256(fixture.read_bytes()).hexdigest())
    with workspace(), boundary.input_fixture(tz) as inode, boundary.input_fixture(db,session()) as user:
        files()
        os.utime('src',(946684800,946684800))
        before = snapshot()
        for group,requests in [
            ('env',['who','uptime','pinky','find src -daystart -printf %TY','date -d @946684800 +%H:%M']),
            ('fs',['stat -c %y src','ls -l src','dir -l src','vdir -l src','du --time src',
                   'touch -c -d 2000-01-01 nonexistent']),
            ('text',['pr src']),('', ['cal 1 2000','ncal 1 2000'])]:
            routes = ['', 'rustbox-primitives ']
            if group:
                routes += ['rustbox-'+group+' ', 'rustbox-primitives rustbox-'+group+' ']
            for request in requests:
                name,*args = request.split()
                for i,prefix in enumerate(routes):
                    entry,*rest = (prefix+name).split()
                    exe = stage/entry
                    cmd = [exe,*rest,*args]
                    print('ZONES',os.uname().machine,stage.parts[1],name,i,entry,
                          hashlib.sha256(exe.resolve().read_bytes()).hexdigest())
                    def report(label,ok,detail):
                        record(name,f'{i}-{label}',ok and snapshot()==before,detail)
                    start = int(time.time())
                    got = boundary.fifo_readers(cmd,tz,local,subprocess.DEVNULL)
                    end = int(time.time())
                    if name=='uptime':
                        utc = [time.strftime(' %H:%M:%S  up ',time.gmtime(t)).encode() for t in range(start,end+1)]
                        valid = got[0]==0 and got[2]==b'' and got[1].startswith(tuple(utc))
                    else:
                        p = subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
                        valid = (p.returncode,p.stderr)==(0,b'') and got==(0,p.stdout,b'')
                    report('localtime',valid and tz.is_fifo() and tz.stat().st_ino==inode,got)
                    # Invalid POSIX zone specifications follow the UTC fallback.
                    for label,spec in [('hour','TST25:01'),('minute','TST0:2147483647'),('second','TST0:00:60')]:
                        start = int(time.time())
                        result = subprocess.run(cmd,env=dict(env,TZ=spec),stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
                        end = int(time.time())
                        if name=='uptime':
                            utc = tuple(time.strftime(' %H:%M:%S  up ',time.gmtime(t)).encode() for t in range(start,end+1))
                            ok = result.returncode==0 and not result.stderr and result.stdout.startswith(utc)
                        else:
                            ok = (result.returncode,result.stdout,result.stderr)==(0,p.stdout,b'')
                        report(label,ok and db.stat().st_ino==user and db.read_bytes()==session(),result)
                    for label,data,hours in tzif_cases():
                        with boundary.input_fixture(tz,data) as current:
                            ok,detail = check_zone(name,cmd,local,fixture,hours,label=='year')
                            ok &= tz.stat().st_ino==current and tz.read_bytes()==data
                        report(label,ok and tz.is_fifo() and tz.stat().st_ino==inode and
                               db.stat().st_ino==user and db.read_bytes()==session(),detail)
                    if name!='date':
                        continue
                    for label,spec,want in [
                            ('east','TST-24:59:59',b'2000-01-02_00:59:59'),
                            ('west','TST24:59:59',b'1999-12-30_23:00:01'),
                            ('rules','TST-1TDT-2,M3.2.0/167:59:59,M11.1.0/-167:59:59',b'2000-01-01_01:00:00'),
                            ('dst','TST-1TDT25,M3.2.0,M11.1.0',b'2000-01-01_00:00:00'),
                            ('start','TST-1TDT-2,M3.2.0/168,M11.1.0',b'2000-01-01_00:00:00'),
                            ('end','TST-1TDT-2,M3.2.0,M11.1.0/-168',b'2000-01-01_00:00:00'),
                            ('seconds','TST-1:01:2147483647',b'2000-01-01_00:00:00')]:
                        result = subprocess.run([*cmd[:-1],'+%Y-%m-%d_%H:%M:%S'],env=dict(env,TZ=spec),
                                                stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
                        report(label,(result.returncode,result.stdout,result.stderr)==(0,want+b'\n',b''),result)
                    # Express each change relative to January 1, 2000 UTC.
                    for label,spec,hour,enter in [
                            ('early','STD0DST,J1/-2,J160',-2,True),
                            ('late','STD0DST,J365/26,J160',2,True),
                            ('finish','STD0DST,J160,J1/0',-1,False)]:
                        for delta in (-1,0,1):
                            t = 946684800+hour*3600+delta
                            offset = 3600 if (delta>=0)==enter else 0
                            want = time.strftime('%Y-%m-%d_%H:%M:%S\n',time.gmtime(t+offset)).encode()
                            result = subprocess.run([*cmd[:-2],f'@{t}','+%Y-%m-%d_%H:%M:%S'],
                                         env=dict(env,TZ=spec),capture_output=True,timeout=5)
                            ok = (result.returncode,result.stdout,result.stderr)==(0,want,b'')
                            report(f'{label}-{delta}',ok,(result,want))
                    named = Path('/usr/share/zoneinfo/Review')
                    named.parent.mkdir(parents=True,exist_ok=True)
                    with boundary.input_fixture(named,first_dst()) as key:
                        for label,delta in [('before',-1),('at',0),('after',1)]:
                            t = 2147483647+delta
                            stamp = time.gmtime(t+(-10800 if delta<0 else 7200))
                            want = time.strftime('%Y-%m-%d_%H:%M:%S\n',stamp).encode()
                            result = subprocess.run([*cmd[:-2],f'@{t}','+%Y-%m-%d_%H:%M:%S'],
                                         env=dict(env,TZ=':Review'),capture_output=True,timeout=5)
                            ok = (result.returncode,result.stdout,result.stderr)==(0,want,b'')
                            report(label,ok and named.stat().st_ino==key and named.read_bytes()==first_dst(),(result,want))
                    locale = Path('/usr/lib/locale/locale-archive')
                    locale.parent.mkdir(parents=True,exist_ok=True)
                    with boundary.input_fixture(locale) as key:
                        result = boundary.fifo_readers([*cmd[:-1],'+%p'],locale,dict(env,LC_ALL='en_US.UTF-8'),subprocess.DEVNULL)
                        report('locale',result==(0,b'AM\n',b'') and locale.is_fifo() and locale.stat().st_ino==key,result)
                    # A deliberate batch input still accepts a FIFO.
                    with boundary.deadline(cmd) as held:
                        task = held.enter_context(subprocess.Popen([exe,*rest,'-f',tz,'+%H:%M'],env=env,
                                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                        held.callback(task.kill)
                        with tz.open('wb') as writer:
                            writer.write(b'@946684800\n')
                        out = task.communicate()
                        report('batch',task.returncode==0 and out==(b'00:00\n',b'') and tz.stat().st_ino==inode,out)
                    tz.unlink()
                    tz.write_bytes(zone(19800))
                    ok,detail = boundary.pinned_replacement(cmd,local,tz,zone(-21600),b'05:30\n',b'18:00\n')
                    report('replace',ok,detail)
                    tz.unlink()
                    os.mkfifo(tz)
                    inode = tz.stat().st_ino
