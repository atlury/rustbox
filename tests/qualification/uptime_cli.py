"""Compare live uptime with CLOCK_BOOTTIME and explicit archives with BOOT_TIME."""
from pathlib import Path
import hashlib,os,re,struct,subprocess,time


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
    with workspace():
        files()
        before = snapshot()
        for i,route in enumerate((['uptime'],['rustbox-env','uptime'],['rustbox-primitives','uptime'],
                                  ['rustbox-primitives','rustbox-env','uptime'])):
            exe = stage/route[0]
            print('UPTIME',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())
            def test(label,seconds,explicit):
                data = boot(seconds) if seconds else b''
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
                def output(now,up):
                    stamp = time.strftime('%H:%M:%S',time.gmtime(now))
                    age = '???? days ??:??'
                    if up>=0:
                        days,remainder = divmod(up,86400)
                        day = (f'{days} day'+('s' if days!=1 else '')+', ') if days else ''
                        age = day+f'{remainder//3600:2}:{remainder//60%60:02}'
                    return f' {stamp}  up {age},  0 users'.encode()
                values = {output(now,now-seconds if explicit else up)
                          for now in range(t0,t1+1) for up in range(u0,u1+1)}
                err = b"uptime: couldn't get boot time\n" if explicit and seconds>t1 else b''
                got = p.returncode,p.stdout,p.stderr
                prefix,_,load = p.stdout.partition(b',  load average: ')
                valid = re.fullmatch(rb'\d+\.\d{2}, \d+\.\d{2}, \d+\.\d{2}\n',load)
                ok = p.returncode==int(bool(err)) and p.stderr==err and prefix in values and bool(valid)
                record('uptime',f'{i}-{label}',ok and intact and snapshot()==before,(got,values,err))
            now = int(time.time())
            if not 200000<now<2147397247:
                raise ValueError('guest clock outside common ABI range')
            test('empty',0,False)
            for kind,stamp in [('stale',now-176400),('future',now+86400)]:
                test(kind,stamp,False)
                test('archive-'+kind,stamp,True)
