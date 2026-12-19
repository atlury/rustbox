"""Exercise implicit time inputs in an offline guest with a private /etc."""
from pathlib import Path
import hashlib,os,struct,subprocess,time
import boundary


def zone(offset):
    # A single fixed offset with no transitions.
    return b'TZif'+bytes(16)+struct.pack('>6IiBB',0,0,0,0,1,4,offset,0,0)+b'TST\0'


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
