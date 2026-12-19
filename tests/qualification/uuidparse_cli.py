"""Exercise uuidparse with column, time, input identity and delivery checks."""
from datetime import datetime,timedelta
from pathlib import Path
import hashlib,os,resource,signal,subprocess
import boundary,radix_cli,standard_cli


def aliases(cmd,index,snapshot,record,env):
    def limit():
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(4096,4096))
    data = b'550e8400-e29b-41d4-a716-446655440000\n'
    src = Path('src')
    link = Path('link')
    if not link.exists():
        src.write_bytes(data)
        os.link(src,link)
    for tag,target,args,want in (
            ('heading',src,[],None),
            ('raw',link,['-rn','-o','UUID'],None),
            ('type',link,['-noTYPE'],None),
            ('operand',link,['-noTYPE',data[:-1]],b'random\n'),
            ('version',src,['--version'],b'Rustbox 0.1.0\n')):
        src.write_bytes(data)
        before = snapshot()
        with src.open('rb') as reader,target.open('ab') as output:
            p = subprocess.run([*cmd,*args],stdin=reader,stdout=output,stderr=subprocess.PIPE,
                               env=env,timeout=5,preexec_fn=limit)
            got = p.returncode,p.stderr,reader.tell()
        if want is None:
            ok = got==(1,b'input file is output file\n',0) and snapshot()==before
        else:
            ok = got==(0,b'',0) and src.read_bytes()==data+want and src.samefile(link)
        record('uuidparse',f'{index}-alias-{tag}',ok,(got,src.stat().st_size,src.read_bytes()[:64]))


def clocks():
    # Encode known instants as UUIDs. Gregorian cycles keep the largest
    # version 7 timestamp within the range of Python's datetime.
    for version in (1,6,7):
        epoch = datetime(1970,1,1) if version==7 else datetime(1582,10,15)
        maximum = (1<<(48 if version==7 else 60))-1
        unix = (datetime(1970,1,1)-epoch).days*86400*10**7
        for ticks in sorted({0,1,9,10,maximum,unix-1,unix,unix+1,0x123456789abc}):
            if ticks<0:
                continue
            if version==7:
                prefix = f'{ticks:012x}7abc'
            elif version==6:
                prefix = f'{ticks>>12:012x}6{ticks&4095:03x}'
            else:
                prefix = f'{ticks&0xffffffff:08x}{(ticks>>32)&65535:04x}1{ticks>>48:03x}'
            identifier = f'{prefix[:8]}-{prefix[8:12]}-{prefix[12:]}-8000-000000000000'
            us = ticks*1000 if version==7 else ticks//10
            cycles,rest = divmod(us,146097*86400*10**6)
            t = epoch+timedelta(microseconds=rest)
            stamp = f'{t.year+cycles*400:04d}-{t:%m-%d %H:%M:%S,%f}+00:00'
            yield identifier.encode(),stamp.encode()


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    sample = b'550E8400-E29B-41D4-A716-446655440000'
    help_text = b'uuidparse [-rn] [-o UUID,VARIANT,TYPE,TIME] [UUID...]\n'
    with workspace(),open('/dev/full','wb') as full:
        for index,cmd in enumerate(([stage/'uuidparse'],[stage/'rustbox-primitives','uuidparse'])):
            print('UUIDPARSE',arch,stage.parts[1],index,cmd[0].name,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            aliases(cmd,index,snapshot,record,env)
            before = snapshot()
            def result(label,ok,detail):
                record('uuidparse',f'{index}-{label}',ok and snapshot()==before,detail)
            def test(label,args=(),data=b'',out=b'',err=b'',stdout=subprocess.PIPE,**opts):
                p = subprocess.run([*cmd,*args],input=data,env=env,timeout=8,stdout=stdout,
                                   stderr=subprocess.PIPE,**opts)
                got = p.returncode,p.stdout or b'',p.stderr
                result(label,got==(int(bool(err)),out,err),got)
            test('empty',out=b'UUID'.ljust(37)+b'VARIANT'.ljust(10)+b'TYPE'.ljust(11)+b'TIME\n')
            test('aligned',['-n',sample],out=sample+b' '+b'DCE'.ljust(10)+b'random'.ljust(11)+b'\n')
            test('raw',['--raw',sample,'bad'],out=b'UUID VARIANT TYPE TIME\n'+sample+
                 b' DCE random \nbad invalid invalid invalid\n')
            test('repeat',['-nnoTYPE','--out=uuid,UUID','-rr',sample],out=sample+b' '+sample+b'\n')
            test('end',['--noh','-o','UUID','--','-x'],out=b'-x\n')
            test('split',['-noTYPE'],b' '*(65536-9)+sample+b'\tbad\r\n'+sample,b'random\ninvalid\nrandom\n')
            ids,times = zip(*clocks())
            test('times',['-noTIME',*ids],out=b'\n'.join(times)+b'\n')
            kinds = ('unknown time-based DCE name-based random sha1-based time-v6 time-v7 vendor'.split()
                     + ['unknown']*7)
            ids = [sample[:14]+f'{n:X}'.encode()+sample[15:] for n in range(16)]
            test('types',['-noTYPE',*ids],out=('\n'.join(kinds)+'\n').encode())
            ids = [sample[:19]+f'{n:02x}'.encode()+sample[21:] for n in range(256)]
            test('variants',['-noVARIANT'],b' '.join(ids),b'NCS\n'*128+b'DCE\n'*64+b'Microsoft\n'*32+b'other\n'*32)
            invalid = [sample[:i]+b'!'+sample[i+1:] for i in range(36)]+[sample[:-1],sample+b'0']
            test('invalid',['-noTIME',*invalid],out=b'invalid\n'*len(invalid))
            test('help',['--h','-q'],out=help_text)
            test('version',['--v','--help'],out=b'Rustbox 0.1.0\n')
            for tag,args,error in [('column',['-o','TYPE,'],'unknown UUID column'),
                                   ('missing',['-o'],'missing option argument'),
                                   ('flag',['--raw=1'],'unexpected option argument'),
                                   ('short',['-q'],'unknown short option'),
                                   ('long',['--unknown'],'unknown long option')]:
                test(tag,args,err=error.encode()+b'\n')
            test('stat',data=sample,err=b'fstat: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(80 if arch=='aarch64' else 5))
            test('header-full',err=b'write: Linux errno 28\n',stdout=full)
            test('read',['-n'],sample,err=b'read: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(63 if arch=='aarch64' else 0,read_size=65536))
            test('reserved',['-rnoVARIANT,TYPE,TIME'],b' '.join(ids),
                 b'NCS  \n'*128+b'DCE random \n'*64+b'Microsoft  \n'*32+b'other  \n'*32)
            test('padding',['--output','time,Type,VARIANT,uuid',sample,b'bad'],
                 out=b'TIME'.ljust(33)+b'TYPE'.ljust(11)+b'VARIANT'.ljust(10)+b'UUID\n'+
                 b' '*33+b'random'.ljust(11)+b'DCE'.ljust(10)+sample+b'\n'+
                 b'invalid'.ljust(33)+b'invalid'.ljust(11)+b'invalid'.ljust(10)+b'bad\n')
            test('whitespace',['-noUUID'],b'\n \t a\x0cb\rc\x0bd\xff \n\nend',b'a\nb\nc\x0bd\xff\nend\n')
            test('operand-order',[sample,'-rnoTYPE','-','--','-n'],data=b'ignored',
                 out=b'random\ninvalid\ninvalid\n')
            for name in ('help','version'):
                test(name+'-sink',['--'+name],stdout=full,err=b'write: Linux errno 28\n')
            test('operand-sink',['-n',sample,'bad'],stdout=full,err=b'write: Linux errno 28\n')
            run = cmd+['-noTYPE']
            result('stream',*radix_cli.exchange(run,sample+b'\n',b'random\n',env))
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(run,sample,env,1,True,order)
                result(order,good==[0,b'random\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            prefix = boundary.partial(run,sample,env,1,b'random\n')
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',b'r'),prefix)
