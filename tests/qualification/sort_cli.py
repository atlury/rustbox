"""A merge has one stdin stream, even when several operands refer to it."""
from pathlib import Path
import hashlib,os,subprocess
import boundary,records_cli,standard_cli


def check(stage,workspace,snapshot,record,env):
    with workspace():
        Path('empty').touch()
        Path('other').write_bytes(b'a\nz\n')
        for i,prefix in enumerate(('', 'rustbox-text ', 'rustbox-primitives ', 'rustbox-primitives rustbox-text ')):
            exe,*args = (prefix+'sort').split()
            cmd = [stage/exe,*args]
            print('SORT',os.uname().machine,stage.parts[1],i,exe,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def report(tag,ok,detail):
                record('sort',f'{i}-{tag}',ok and snapshot()==before,detail)
            def test(tag,options,source,want,error=b'',**kwargs):
                with source.open('rb') as reader:
                    p = subprocess.run([*cmd,*options],env=env,stdin=reader,stderr=subprocess.PIPE,
                                       stdout=kwargs.pop('stdout',subprocess.PIPE),timeout=8,**kwargs)
                    pos = reader.tell()
                ok = (p.returncode==(2 if error else 0) and (p.stdout or b'')==want and p.stderr==error
                      and pos==(0 if error else source.stat().st_size))
                report(tag,ok,(p.returncode,p.stderr,pos,list(map(len,(p.stdout or b'').split(b'\0' if tag=='nul' else b'\n')))[:8]))
            src = Path('source')
            for tag,size,sep in [('lf',65536,b'\n'),('nul',65536,b'\0'),('large',1<<20,b'\n')]:
                data = sep.join((b'a',b'b'*size,b'c'))
                src.write_bytes(data)
                before = snapshot()
                test(tag,['-zm' if tag=='nul' else '-m','-','-'],src,data+sep)
            data = b'a\n'+b'b'*65536+b'\nc\n'
            src.write_bytes(data)
            before = snapshot()
            test('mixed',['--merge','-','other','-'],src,b'a\n'+data+b'z\n')
            test('many',['-m','-']+['empty']*30+['-'],src,data)
            test('scratch',['-m','-']+['empty']*32+['-'],src,data)
            test('one',['-m','-'],src,data)
            test('ordinary',['-','-'],src,data)
            test('check',['-c','-','-'],src,b'',b'sort: check requires one input\n')
            test('names',['-m','other','other','-'],src,b'a\na\n'+data+b'z\nz\n')
            src.write_bytes(b'a x\na y\n')
            before = snapshot()
            test('stable',['-ms','-k1,1','-','other','-'],src,b'a x\na y\na\nz\n')
            test('read',['-m','-','-'],src,b'',b'read: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(63 if os.uname().machine=='aarch64' else 0,read_size=65536))
            with src.open('ab') as out:
                test('alias',['-m','-','-'],src,b'',b'input file is output file\n',stdout=out)
            got = records_cli.terminal(cmd+['-m','-','-'],b'1',env)
            report('terminal',got==(0,b'1\n',b'',b'2\n'),got)
            order_checks(cmd,env,report)


def order_checks(cmd,env,report):
    disorder = b'sort: input is not in order\n'
    conflict = b'sort: check conflicts with merge or output\n'
    def test(tag,flags,data=b'',status=0,error=b'',**options):
        p = subprocess.run([*cmd,*flags.split()],env=env,input=data,capture_output=True,timeout=8,**options)
        got = p.returncode,p.stdout,p.stderr
        report('order-'+tag,got==(status,b'',error),got)
    test('empty','-c')
    test('single','--check',b'a')
    test('equal','-c',b'a\na\na')
    test('later','-c',b'a\nc\nb\n',1,disorder)
    test('quiet','-C',b'a\nc\nb\n',1)
    test('silent','--check=silent',b'b\na',1)
    test('unique','-cu',b'a\na',1,disorder)
    test('reverse','-cr',b'c\nb\na')
    test('nul','-zc',b'a\0c\0b',1,disorder)
    test('numeric','-cn',b'-23\n0\n2\n10')
    test('version','-cV',b'v2\nv10')
    test('key','-cs -k2,2n',b'y 1\nx 1\nz 2')
    test('key-unique','-cu -k2,2n',b'y 1\nx 1',1,disorder)
    test('merge','-mc absent',status=2,error=conflict)
    test('output','-c -o other absent',status=2,error=conflict)
    test('missing','-C absent',status=2,error=b'pin input: Linux errno 2\n')
    test('read','-C',b'a\n',2,b'read: Linux errno 5\n',
         preexec_fn=lambda: standard_cli.fail_call(63 if os.uname().machine=='aarch64' else 0,read_size=65536))
    for schedule in boundary.schedules(True):
        good,bad = boundary.paired(cmd+['-c'],b'b\na\n',env,2,True,schedule)
        report('order-'+schedule,good==[1,b'',disorder] and bad==[2,b'',b''],(good,bad))
    # Leave the writer open. Disorder ends the scan. Ordered input needs a refill.
    for tag,data,rc,error in [('early',b'b\na\n',1,disorder),('late',b'a\nb\n',2,b'read: Linux errno 11\n')]:
        with boundary.deadline(cmd) as stack:
            source,writer = boundary.pipe(stack)
            writer.write(data)
            if tag=='late':
                os.set_blocking(source.fileno(),False)
            p = subprocess.run(cmd+['-c'],env=env,stdin=source,capture_output=True,timeout=5)
            got = p.returncode,p.stdout,p.stderr
            report('order-'+tag,got==(rc,b'',error),got)
    path = Path('pinned')
    with boundary.input_fixture(path,b'a\nb\n'):
        args = cmd+['-c','--',str(path)]
        with boundary.pinned(args,env,path) as (lease,task):
            Path('later').write_bytes(b'b\na\n')
            Path('later').replace(path)
            peer = subprocess.run(args,env=env,capture_output=True,timeout=5)
            lease.close()
            streams = task.communicate()
            got = task.returncode,*streams,peer.returncode,peer.stdout,peer.stderr,path.read_bytes()
    report('order-replace',got==(0,b'',b'',1,b'',disorder,b'b\na\n'),got)
