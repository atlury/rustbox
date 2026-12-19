"""Check both UUID generation routes against independent byte and time oracles."""
from pathlib import Path
import hashlib,os,re,subprocess,time
import boundary,standard_cli


def named(version,namespace,name):
    digest = hashlib.md5 if version==3 else hashlib.sha1
    h = digest(bytes.fromhex(namespace.replace('-',''))+name).hexdigest()
    variant = '89ab'[int(h[16],16)%4]
    return f'{h[:8]}-{h[8:12]}-{version}{h[13:16]}-{variant}{h[17:20]}-{h[20:32]}\n'.encode()


def generated(out,version,total,lo,hi):
    lines = out.splitlines(keepends=True)
    if len(lines)!=total:
        return False
    for line in lines:
        if not re.fullmatch(rb'[0-9a-f]{8}-[0-9a-f]{4}-[1467][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n',line):
            return False
        s = line.replace(b'-',b'')
        if int(s[12:13])!=version:
            return False
        if version==4:
            continue
        if version==7:
            stamp,unit = int(s[:12],16),10**6
        else:
            if int(s[20:22],16)%2==0:
                return False
            ticks = s[13:16]+s[8:12]+s[:8] if version==1 else s[:12]+s[13:16]
            stamp,unit = int(ticks,16)-122192928000000000,100
        if not lo//unit<=stamp<=hi//unit:
            return False
    return True


def check(stage,workspace,snapshot,record,env):
    arch,mode = os.uname().machine,stage.parts[1]
    fixture = Path('/clock-'+mode)
    entropy = 278 if arch=='aarch64' else 318
    print('CLOCK',arch,mode,hashlib.sha256(fixture.read_bytes()).hexdigest())
    help_text = b'uuidgen [-C COUNT] [-r|-t|-6|-7|{-m|-s} -n NAMESPACE -N NAME [-x]]\n'
    with workspace(),open('/dev/full','wb') as full:
        before = snapshot()
        for i,cmd in enumerate(([stage/'uuidgen'],[stage/'rustbox-primitives','uuidgen'])):
            print('UUIDGEN',arch,mode,i,cmd[0].name,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(tag,ok,detail):
                record('uuidgen',f'{i}-{tag}',ok and snapshot()==before,detail)
            def test(tag,args=(),out=b'',*,count=1,err=b'',fault=None,clock=None,instant=None,sink=False):
                options = {} if clock is None else dict(executable=fixture)
                runenv = env if clock is None else dict(env,TEST_CLOCK=clock)
                hook = None if fault is None else lambda: standard_cli.fail_call(entropy,error=fault)
                lo = time.time_ns()
                proc = subprocess.run([*cmd,*args],input=b'',stdout=full if sink else subprocess.PIPE,
                                      stderr=subprocess.PIPE,timeout=8,preexec_fn=hook,env=runenv,**options)
                hi = time.time_ns()
                if instant is not None:
                    lo = hi = instant
                data = proc.stdout or b''
                ok = generated(data,out,count,lo,hi) if isinstance(out,int) else data==out
                result(tag,ok and (proc.returncode,proc.stderr)==(int(bool(err)),err),(proc.returncode,data,proc.stderr))
            test('default',out=4)
            test('random',['--random','-C+3','--'],4,count=3)
            test('repeat',['-C1','--count=2','-r'],4,count=2)
            for version,flag in ((1,'time'),(6,'time-v6'),(7,'time-v7')):
                args = ['--'+flag,'-C2']
                test(flag,args,version,count=2)
                test(flag+'-entropy',args,err=b'entropy unavailable\n',fault=5)
                test(flag+'-fixed',args,version,count=2,clock='0',instant=946684799999999999)
                if version==7:
                    selectors,base,unit,width = 'EFGH',0,1000000,48
                else:
                    selectors,base,unit,width = 'ABCD',-12219292800000000000,100,60
                for label,selector,ticks in zip(('before','first','last','after'),selectors,
                                                (-1,0,(1<<width)-1,1<<width),strict=True):
                    tag = flag+'-'+label
                    if 0<=ticks<1<<width:
                        test(tag,args,version,count=2,clock=selector,instant=base+ticks*unit)
                    else:
                        test(tag,args,err=b'clock outside UUID range\n',clock=selector)
                test(flag+'-clock',args,err=b'clock unavailable\n',clock='w')
            test('random-clock',['-r'],4,clock='w')
            for tag,code in [('io',5),('zero',0),('again',11)]:
                test(tag,['--count=18446744073709551615'],err=b'entropy unavailable\n',fault=code,sink=True)
            for v,flag in ((3,'md5'),(5,'sha1')):
                for kind,low in (('dns','10'),('url','11'),('oid','12'),('x500','14')):
                    ns = '6ba7b8'+low+'-9dad-11d1-80b4-00c04fd430c8'
                    args = ['--'+flag,'--namespace=@'+kind,'--name=example.org','-C2']
                    test(flag+'-'+kind,args,named(v,ns,b'example.org')*2,fault=5)
                ns = '550E8400-E29B-41D4-A716-446655440000'
                args = ['-'+flag[0],'-n',ns]
                for tag,name in (('empty',b''),('bytes',b'\xff\x01'),('long',b'x'*8193)):
                    test(flag+'-'+tag,[*args,'-N',name],named(v,ns,name))
                test(flag+'-hex',[*args,'-xN00fF'],named(v,ns,b'\x00\xff'))
                test(flag+'-clock',[*args,'-Nx'],named(v,ns,b'x'),clock='w',fault=5)
            for tag,args,error in (
                    ('operand',['--','-r'],'expected one UUID mode'),('mixed',['-rt'],'expected one UUID mode'),
                    ('duplicate',['-66'],'expected one UUID mode'),('namespace',['-m','-n','bad'],'expected UUID namespace'),
                    ('missing-name',['-s','-n@dns'],'expected name'),('unused',['-7','-xx'],'expected -m or -s'),
                    ('odd',['-mx','-n@dns','-Na'],'invalid hex name'),('bad',['-sx','-n@url','-N0z'],'invalid hex name'),
                    ('empty-count',['-C',''],'expected a positive number'),('count',['-C0'],'expected a positive number'),
                    ('overflow',['-C18446744073709551616'],'expected a positive number'),
                    ('value',['--count'],'missing option argument'),('option',['-q'],'unknown short option')):
                test(tag,args,err=error.encode()+b'\n',fault=5)
            for flag,out in (('help',help_text),('version',b'Rustbox 0.1.0\n')):
                test(flag,['--'+flag,'-q'],out,fault=5)
                test(flag+'-sink',['--'+flag],err=b'write: Linux errno 28\n',sink=True)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(cmd,b'',env,1,True,order)
                valid = good[0]==0 and not good[2] and generated(good[1],4,1,0,0)
                result('random-'+order,valid and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            prefix = boundary.partial(cmd,b'',env,1,b'00')
            result('random-prefix',prefix[:4]==(True,1,b'',b'write: Linux errno 27\n'),prefix)
            args = ['-m','-n@dns','-Nx','-C2']
            expect = named(3,'6ba7b810-9dad-11d1-80b4-00c04fd430c8',b'x')*2
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(cmd+args,b'',env,1,True,order)
                result(order,good==[0,expect,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            prefix = boundary.partial(cmd+args,b'',env,1,expect)
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',expect[:1]),prefix)
