"""Check response to a complete input group before the producer closes."""
from pathlib import Path
import array, fcntl, hashlib, os, subprocess, termios, time
import boundary

# ASCII Z85 test word, RFC 4648 groups, and byte/bit values.
VECTORS = (
    ('base32',b'fooba',b'MZXW6YTB'),
    ('base64',b'foo',b'Zm9v'),
    ('base32hex',b'fooba',b'CPNMUOJ1'),
    ('base64url',b'\xfb\xff\xff',b'-___'),
    ('base16',b'\xe1',b'E1'),
    ('base2msbf',b'\x81',b'10000001'),
    ('base2lsbf',b'\x03',b'11000000'),
    ('z85',bytes.fromhex('864fd26f'),b'Hello'),
)


def awaiting_input(job,writer):
    read = '63' if os.uname().machine=='aarch64' else '0'
    remaining = array.array('i',[0])
    while job.poll() is None:
        fcntl.ioctl(writer,termios.FIONREAD,remaining,True)
        if remaining[0]==0 and boundary.waiting(job.pid,read,0):
            return
        time.sleep(.001)
    raise ValueError(('unexpected exit before EOF',job.returncode,job.args))


def exchange(cmd,raw,expected,env,*,whole=False):
    with boundary.deadline(cmd) as stack:
        source,writer = boundary.pipe(stack)
        writer.write(raw[:1] if whole else raw)
        job = stack.enter_context(subprocess.Popen(cmd,env=env,stdin=source,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0))
        stack.callback(job.kill)
        source.close()
        os.set_blocking(job.stdout.fileno(),False)
        observed = []
        parts = (b'',raw[1:]) if whole else (b'',raw[:1],raw[1:])
        for part in parts:
            if part:
                writer.write(part)
            awaiting_input(job,writer)
            observed.append(job.stdout.read() or b'')
        writer.close()
        os.set_blocking(job.stdout.fileno(),True)
        out,err = job.communicate()
        if whole:
            return (observed==[b'',b''] and out==expected and not (job.returncode or err),
                    (observed,job.returncode,out,err))
        want = [expected,b'',expected] if len(raw)>1 else [expected,expected,b'']
        return observed==want and not (job.returncode or out or err),(observed,job.returncode,out,err)


def check(stage,workspace,files,snapshot,record,env):
    for entry in ('base32','base64','basenc','rustbox-encode','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('RADIX',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace():
        files()
        before = snapshot()
        for name in ('base32','base64','basenc'):
            for index,route in enumerate(([],['rustbox-encode'],['rustbox-primitives'],['rustbox-primitives','rustbox-encode'])):
                cmd = [*route,name]
                cmd[0] = stage/cmd[0]
                for fmt,plain,encoded in VECTORS:
                    if name!='basenc' and fmt!=name:
                        continue
                    flags = ['--'+fmt] if name=='basenc' else []
                    for op,opts,data,want in [('encode',['-w0'],plain,encoded),('decode',['-d'],encoded,plain)]:
                        ok,detail = exchange([*cmd,*flags,*opts],data,want,env)
                        record(name,f'{index}-{fmt}-{op}',ok and before==snapshot(),detail)
                if name=='basenc':
                    raw,packed = b'hello world',b'StV1DL6CwTryKyV'
                    for op,flag,data,want in [('encode','-w0',raw,packed),('decode','-d',packed,raw)]:
                        ok,detail = exchange([*cmd,'--base58',flag],data,want,env,whole=True)
                        record(name,f'{index}-base58-{op}',ok and before==snapshot(),detail)


def encode(fmt,data):
    import base64
    if fmt=='base16':
        return data.hex().upper().encode()
    if fmt=='base32':
        return base64.b32encode(data)
    if fmt=='base32hex':
        return base64.b32hexencode(data)
    if fmt in ('base64','base64url'):
        return (base64.b64encode if fmt=='base64' else base64.urlsafe_b64encode)(data)
    if fmt in ('base2msbf','base2lsbf'):
        stride = 1 if fmt=='base2msbf' else -1
        return ''.join(f'{b:08b}'[::stride] for b in data).encode()
    if fmt=='z85':
        digits = b'0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#'
        assert len(data)%4==0
        return bytes(into for i in range(0,len(data),4)
                     for value in [int.from_bytes(data[i:i+4],'big')]
                     for into in (digits[(value//85**k)%85] for k in range(4,-1,-1)))
    assert fmt=='base58'
    alphabet = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = int.from_bytes(data,'big')
    result = bytearray()
    while n:
        n,digit = divmod(n,58)
        result.append(alphabet[digit])
    return b'1'*(len(data)-len(data.lstrip(b'\0')))+result[::-1]


def vectors(stage,workspace,files,snapshot,record,env):
    def wrapped(data,width):
        return b''.join(data[i:i+width]+b'\n' for i in range(0,len(data),width))

    with workspace():
        files()
        for name in ('base32','base64','basenc'):
            for fmt,_,_ in (*VECTORS,('base58',b'',b'')):
                if name!='basenc' and fmt!=name:
                    continue
                flags = ['--'+fmt] if name=='basenc' else []
                raw = bytes(range(256)) + bytes(4)
                packed = encode(fmt,raw)
                Path('plain').write_bytes(raw)
                Path('encoded').write_bytes(packed)
                before = snapshot()

                def run(label,opts,data=b'',out=b'',error='',full=False):
                    with open('/dev/full','wb') as sink:
                        p = subprocess.run([stage/name,*flags,*opts],input=data,env=env,timeout=15,
                                           stdout=sink if full else subprocess.PIPE,stderr=subprocess.PIPE)
                    diag = (name+': '+error+'\n').encode() if error else b''
                    actual = p.stdout or b''
                    ok = (p.returncode==int(bool(error)) and actual==out and p.stderr==diag and snapshot()==before)
                    record(name,fmt+'-'+label,ok,(p.returncode,len(actual),actual[:32],p.stderr))

                run('empty',[])
                run('empty-decode',['--decode'])
                run('default',[],raw,wrapped(packed,76))
                run('named',['-w0','--','plain'],out=packed)
                run('width',['--wrap=7','-'],raw,wrapped(packed,7))
                run('decode',['-d','encoded'],out=raw)
                run('ignore',['-di'],b'\xff'+packed[:3]+b'\n\xff'+packed[3:],raw)
                run('invalid',['-d'],b'\xff',error='invalid input')
                run('full',['-w0'],raw,error='write: Linux errno 28',full=True)
                run('decode-full',['-d'],packed,error='write: Linux errno 28',full=True)
                if fmt!='base58':
                    large = bytes(range(256))*121
                    reference = encode(fmt,large)
                    run('multi',['-w71'],large,wrapped(reference,71))
                    run('multi-decode',['-d'],reference,large)
                if fmt=='z85':
                    for n in (1,2,3):
                        run('tail'+str(n),['-w0'],raw+bytes(n),packed,
                            'invalid input (length must be multiple of 4 characters)')
                    run('overflow',['-d'],b'#####',error='invalid input')
                if fmt=='base64url':
                    for mark in (b'+',b'/'):
                        run('foreign'+str(mark[0]),['-d'],b'-___'+mark,b'\xfb\xff\xff','invalid input')
                        run('skip'+str(mark[0]),['-di'],b'-'+mark+b'___',b'\xfb\xff\xff')
                if fmt=='base58':
                    size = 4<<20
                    for label,opts,b,other in [('source',['-w0'],b'\0',b'1'),('digits',['-d'],b'1',b'\0')]:
                        run(label+'-limit',opts,b*size,other*size)
                        run(label+'-over',opts,b*(size+1),error='input too large')
