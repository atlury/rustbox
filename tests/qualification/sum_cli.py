"""BSD and System V sums on named inputs and standard streams."""
import hashlib, os, subprocess, zlib
from pathlib import Path
from hashlib import sha256
import boundary
from standard_cli import fail_call


def line(data,sysv,name=b''):
    if sysv:
        # System V keeps the low 32 bits before adding end-around carries.
        n = sum(data) % 2**32
        value = (n-1)%65535+1 if n else 0
        fields = f'{value} {(len(data)+511)//512}'
    else:
        value = 0
        for byte in data:
            half,bit = divmod(value,2)
            value = (half+32768*bit+byte)%65536
        fields = f'{value:05} {(len(data)+1023)//1024:5}'
    return fields.encode()+(b' '+name if name else b'')+b'\n'


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    sample = bytes(range(256))*32+b'\xff'
    with workspace():
        files()
        Path('-s').write_bytes(sample)
        before = snapshot()
        for i,prefix in enumerate(([],['rustbox-hash'],['rustbox-primitives'],['rustbox-primitives','rustbox-hash'])):
            cmd = [*prefix,'sum']
            cmd[0] = stage/cmd[0]
            print('SUM',arch,stage.parts[1],i,cmd[0].name,sha256(cmd[0].read_bytes()).hexdigest())

            def test(label,args=(),data=b'',out=b'',err=b'',**opts):
                p = subprocess.run([*cmd,*args],input=data,env=env,timeout=12,capture_output=True,**opts)
                got = p.returncode,p.stdout,p.stderr
                want = int(bool(err)),out,err
                record('sum',f'{i}-{label}',got==want and before==snapshot(),(got,want))

            test('default',data=sample,out=line(sample,False))
            test('stop',['--','-s'],out=line(sample,False,b'-s'))
            test('order',['src','-rs','-sr'],out=line(b'new',False,b'src'))
            test('sysv',['--sysv','src'],out=line(b'new',True,b'src'))
            test('prefix',['--sy','sym'],out=line(b'old',True,b'sym'))
            test('invalid',['-x'],err=b'unknown short option\n')
            test('attached',['--sysv=yes'],err=b'unexpected option argument\n')
            test('help',['--help','-x'],out=b'Usage: sum [-r | -s | --sysv] [FILE]...\n')
            test('version',['--version'],out=b'Rustbox 0.1.0\n')
            for flag in ('r','s'):
                sysv = flag=='s'
                args = ['-'+flag]
                for size in (0,1,257,511,512,513,1023,1024,1025,8191,8192,8193):
                    data = b'\xff'*size if size==257 else sample[:size]
                    test(flag+str(size),args,data,line(data,sysv))
                test(flag+'-stdin',args+['-','src','-'],sample,line(sample,sysv,b'-')+
                     line(b'new',sysv,b'src')+line(b'',sysv,b'-'))
                test(flag+'-missing',args+['absent','dir','src'],out=line(b'new',sysv,b'src'),
                     err=b'sum: absent: pin input: Linux errno 2\nsum: dir: expected a regular file, FIFO or null device\n')
                def fail_read():
                    fail_call(63 if arch=='aarch64' else 0,read_size=8192)
                test(flag+'-read',args+['src','dst'],err=b'sum: src: read: Linux errno 5\nsum: dst: read: Linux errno 5\n',
                     preexec_fn=fail_read)
                ref = line(b'new',sysv)
                for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    ok,bad = boundary.paired(cmd+args,b'new',env,1,True,order)
                    good = ok==[0,ref,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()]
                    record('sum',f'{i}-{flag}-{order}',good and snapshot()==before,(ok,bad))
                result = boundary.partial(cmd+args,b'new',env,1,ref)
                want = True,1,b'',b'write: Linux errno 27\n',ref[:1]
                record('sum',f'{i}-{flag}-prefix',result==want and snapshot()==before,result)
                other = [*prefix,'cksum','-a','sysv' if sysv else 'bsd']
                other[0] = stage/other[0]
                p = subprocess.run(other,input=sample,capture_output=True,env=env,timeout=6)
                got = p.returncode,p.stdout,p.stderr
                record('sum',f'{i}-{flag}-cksum',got==(0,line(sample,sysv),b'') and snapshot()==before,got)
                with boundary.deadline(cmd) as owned:
                    reader,writer = boundary.pipe(owned)
                    os.set_blocking(reader.fileno(),False)
                    writer.write(b'one')
                    p = subprocess.run([*cmd,*args,'-','src'],env=env,stdin=reader,capture_output=True,timeout=5)
                    got = p.returncode,p.stdout,p.stderr
                    want = 1,line(b'new',sysv,b'src'),b'sum: -: read: Linux errno 11\n'
                    record('sum',f'{i}-{flag}-late',got==want and before==snapshot(),got)

            # The other counting loop feeds both CRCs and the SHA-2 implementations.
            for alg in ('crc','crc32b','sha224','sha256','sha384','sha512'):
                if alg=='crc':
                    crc = 0
                    for byte in sample+len(sample).to_bytes(2,'little'):
                        crc ^= byte << 24
                        for _ in range(8):
                            crc = ((crc << 1) & 0xffffffff) ^ (0x04c11db7 if crc >> 31 else 0)
                    output = f'{crc ^ 0xffffffff} {len(sample)}'
                elif alg=='crc32b':
                    output = f'{zlib.crc32(sample)} {len(sample)}'
                else:
                    digest = hashlib.new(alg,sample).hexdigest()
                    output = f'{alg.upper()} (-) = {digest}'
                calls = [(alg,['cksum','-a',alg],output)]
                if alg.startswith('sha'):
                    calls.extend([(alg+'sum',[alg+'sum'],digest+'  -'),
                                  ('sha2-'+alg[3:],['cksum','-a','sha2','-l',alg[3:]],output)])
                for label,argv,expected in calls:
                    other = prefix+argv
                    other[0] = stage/other[0]
                    p = subprocess.run(other,input=sample,capture_output=True,env=env,timeout=6)
                    got = p.returncode,p.stdout,p.stderr
                    good = got==(0,expected.encode()+b'\n',b'') and snapshot()==before
                    record('sum',f'{i}-{label}',good,got)
            with open('/dev/full','wb') as full:
                p = subprocess.run([*cmd,'absent','src'],env=env,timeout=5,stdout=subprocess.PIPE,stderr=full)
                record('sum',f'{i}-diagnostic',p.returncode==1 and not p.stdout and before==snapshot(),p)
                for opt in ('help','version'):
                    p = subprocess.run([*cmd,'--'+opt],env=env,timeout=5,stdout=full,stderr=subprocess.PIPE)
                    good = p.returncode==1 and p.stderr==b'write: Linux errno 28\n'
                    record('sum',f'{i}-{opt}-sink',good and before==snapshot(),p)
            for label in ('resume','disconnect'):
                good,detail = boundary.replace_input(cmd,env,label,['src'],b'old',
                    line(b'new',False,b'src')+line(b'old',False,b'later'),line(b'new',False,b'later'))
                record('sum',f'{i}-{label}',good and snapshot()==before,detail)
            if not i:
                data = b'\xff'*(2**32//255+2)
                test('wrap',['--sysv'],data,line(data,True))
