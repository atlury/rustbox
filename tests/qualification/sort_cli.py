"""A merge has one stdin stream, even when several operands refer to it."""
from pathlib import Path
import hashlib,os,stat,subprocess
import boundary,radix_cli,records_cli,standard_cli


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
            scratch_checks(cmd,env,report,snapshot)
            byte_order(cmd,env,report)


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


def scratch_checks(cmd,env,report,snapshot):
    # Each 500-byte record plus the 24-byte arena entry fills the minimum
    # budget. More than 32**2 runs requires both directions of scratch I/O.
    rows = [f'{i%17:02} {i:04}'.encode().ljust(500,b'x') for i in range(1057)]
    data = b'\n'.join(rows)
    grouped = sorted(rows,key=lambda row: row[:2])
    flags = ['-S512b','-k1,1','-T','.']
    def test(tag,opts,source,want,err=b'',fault=None):
        p = subprocess.run([*cmd,*opts],env=env,input=source,capture_output=True,timeout=25,preexec_fn=fault)
        ok = p.returncode==(2 if err else 0) and p.stdout==want and p.stderr==err
        report('scratch-'+tag,ok,(p.returncode,p.stderr,len(p.stdout),p.stdout[:60]))
    test('stable',flags+['-s'],data,b'\n'.join(grouped)+b'\n')
    rows = rows[:35]
    data = b'\n'.join(rows)
    test('unique',flags+['--unique'],data,b'\n'.join(rows[:17])+b'\n')
    test('reverse',flags+['-srz'],b'\0'.join(rows),b'\0'.join(sorted(rows,key=lambda r:r[:2],reverse=True))+b'\0')
    test('inline',['-T','missing','-S512b'],rows[0],rows[0]+b'\n')
    test('spill',['-T','missing','-S512b'],data,b'',b'pin directory: Linux errno 2\n')
    for n in (32,33,65):
        test('merge-'+str(n),['-m']+['other']*n,b'',b'a\n'*n+b'z\n'*n)
    arm = os.uname().machine=='aarch64'
    for tag,nr in [('read',67 if arm else 17),('write',68 if arm else 18)]:
        err = f'{tag} sort scratch: Linux errno 5\n'.encode()
        def fault():
            standard_cli.fail_call(nr)
        test(tag,flags,data,b'',err,fault)
        with boundary.input_fixture(Path('old'),b'keep'):
            before = snapshot()
            p = subprocess.run([*cmd,*flags,'-o','old'],env=env,input=data,capture_output=True,timeout=25,preexec_fn=fault)
            got = p.returncode,p.stdout,p.stderr
            ok = got==(2,b'',err) and before==snapshot()
        report('scratch-file-'+tag,ok,got)

    # Both sorts have spilled before either receives EOF.
    with boundary.deadline(cmd) as stack:
        jobs = []
        identities = set()
        for row in rows[:2]:
            task = stack.enter_context(subprocess.Popen(cmd+flags,env=env,stdin=subprocess.PIPE,
                                                        stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0))
            stack.callback(task.kill)
            source = (row+b'\n')*2
            task.stdin.write(source)
            radix_cli.awaiting_input(task,task.stdin)
            files = [fd.stat() for fd in Path(f'/proc/{task.pid}/fd').iterdir()]
            private = {(s.st_dev,s.st_ino) for s in files if stat.S_ISREG(s.st_mode) and not s.st_nlink}
            jobs.append((task,source,len(private)))
            identities.update(private)
        ok = len(identities)==4
        for task,want,n in jobs:
            got = task.communicate()
            ok = ok and n==2 and task.returncode==0 and got==(want,b'')
    report('scratch-pair',ok,(len(identities),[(j.returncode,n) for j,_,n in jobs]))


def byte_order(cmd,env,report):
    # Every byte, collisions under filtering and padding, and differences
    # just before and after the eighth transformed byte.
    for mask in range(32):
        flags = ''.join(c for i,c in enumerate('bdfir') if mask & (1<<i))
        sep = b'\0' if mask%3==1 else b'\n'
        rows = [bytes([i]) for i in reversed(range(256)) if i!=sep[0]]
        rows += [b'',b' ',b'\t',b'A',b'a',b'  a',b'!a',b'\tA',b'AB',b'A\tC',b'\x80ab']
        for size in (7,8,9):
            rows.extend(b'a'*size+end for end in (b'B',b'A',b'!',b''))
        if sep==b'\n':
            rows += [b'x\0\0',b'x\0',b'x',b'x\0a',b'\0\0']
        def keep(b):
            if 'd' in flags:
                return bytes([b]).isalnum() or b in b' \t'
            return 'i' not in flags or 32<=b<=126
        delete = bytes(b for b in range(256) if not keep(b))
        def key(row):
            s = row.lstrip(b' \t') if 'b' in flags else row
            s = s.translate(None,delete)
            return s.upper() if 'f' in flags else s
        for mode in ('','s','u'):
            want = sorted(rows,key=key if mode else lambda row:(key(row),row),reverse='r' in flags)
            if mode=='u':
                want = [r for i,r in enumerate(want) if i==0 or key(want[i-1])!=key(r)]
            options = flags+mode+('z' if sep==b'\0' else '')
            args = cmd+(['-'+options] if options else [])+(['-S512b'] if mode else [])
            p = subprocess.run(args,env=env,input=sep.join(rows)+sep,capture_output=True,timeout=10)
            ok = p.returncode==0 and p.stdout==sep.join(want)+sep and not p.stderr
            report(f'bytes-{mask}-{mode or "raw"}',ok,(options,p.returncode,p.stderr,p.stdout[:80]))
