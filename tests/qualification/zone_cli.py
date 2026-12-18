"""Exercise implicit time inputs in an offline guest with a private /etc."""
from contextlib import contextmanager
from pathlib import Path
import hashlib,os,struct,subprocess,time
import boundary


@contextmanager
def fixture(path):
    saved = path.with_name(path.name+'.saved')
    if os.path.lexists(saved):
        raise ValueError(saved)
    if os.path.lexists(path):
        path.rename(saved)
    try:
        os.mkfifo(path)
        yield path.stat().st_ino
    finally:
        path.unlink(missing_ok=True)
        if os.path.lexists(saved):
            saved.rename(path)


def zone(offset):
    # A single fixed offset with no transitions.
    return b'TZif'+bytes(16)+struct.pack('>6IiBB',0,0,0,0,1,4,offset,0,0)+b'TST\0'


def check(stage,workspace,files,snapshot,record,env):
    tz = Path('/etc/localtime')
    local = {k:v for k,v in env.items() if k!='TZ'}
    with workspace(), fixture(tz) as inode:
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
                    if name!='date':
                        continue
                    locale = Path('/usr/lib/locale/locale-archive')
                    locale.parent.mkdir(parents=True,exist_ok=True)
                    with fixture(locale) as key:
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
