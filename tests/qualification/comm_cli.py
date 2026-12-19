"""Validate comm's argument precedence and two-way record merge."""
from collections import Counter
from pathlib import Path
import hashlib,os,subprocess
import boundary,radix_cli,standard_cli


def expected(left,right,mask,delimiter,sep,total):
    # Compute multiplicities independently, without a pair of moving cursors.
    a,b = Counter(left),Counter(right)
    rows = []
    counts = [0,0,0]
    for line in sorted(a.keys()|b.keys()):
        shared = min(a[line],b[line])
        for i,n in ((2,shared),(0,a[line]-shared),(1,b[line]-shared)):
            counts[i] += n
            if not mask & (1<<i):
                tabs = sum(not mask & (1<<j) for j in range(i))
                rows.extend([sep*tabs+line+delimiter]*n)
    if total:
        rows.append(sep.join([str(n).encode() for n in counts]+[b'total'])+delimiter)
    return b''.join(rows)


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    left = [b'',b'a',b'a',b'b',b'd',b'\xff']
    right = [b'a',b'b',b'b',b'c',b'\x80']
    with workspace(),open('/dev/full','wb') as full:
        for tag,delimiter in [('lf',b'\n'),('nul',b'\0')]:
            Path(tag+'1').write_bytes(delimiter.join(left))
            Path(tag+'2').write_bytes(delimiter.join(right)+delimiter)
        Path('-a').write_bytes(b'a\nb\n')
        os.link('-a','alias')
        Path('bad').write_bytes(b'z\na\n')
        Path('dir').mkdir()
        Path('empty').touch()
        os.mkfifo('pipe')
        before = snapshot()
        conflict = ['--output-delimiter=,','--output-delimiter=;']
        for i,prefix in enumerate(('', 'rustbox-text ', 'rustbox-primitives ', 'rustbox-primitives rustbox-text ')):
            exe,*args = (prefix+'comm').split()
            cmd = [stage/exe,*args]
            print('COMM',arch,stage.parts[1],i,exe,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(label,ok,detail):
                record('comm',f'{i}-{label}',ok and snapshot()==before,detail)
            for label,files in [('fifo-first',['pipe','empty']),('fifo-second',['empty','pipe']),
                                ('missing-first',['absent','empty']),('missing-second',['empty','absent']),
                                ('conflict',['empty','empty'])]:
                got = boundary.fifo_readers([*cmd,*conflict,*files],'pipe',env,subprocess.DEVNULL)
                result(label,got==(1,b'',b'comm: multiple output delimiters\n'),got)
            usage = b'comm [-123z] [--check-order|--nocheck-order] [--output-delimiter=STR] [--total] FILE1 FILE2\n'
            test = boundary.session_command(cmd,env,result,usage,full)
            for tag,files in [('none',[]),('one',['empty']),('extra',['empty']*3)]:
                test(tag,error=b'comm: expected two inputs\n',args=files)
            test('missing-value',error=b'missing option argument\n',args=['--output-delimiter'])
            for tag,delimiter,args in [('lf',b'\n',[]),('nul',b'\0',['--zero-terminated'])]:
                for mask in range(8):
                    flags = ['-'+str(i+1) for i in range(3) if mask & (1<<i)]
                    for total in (0,1):
                        opts = ['--total','--output-delimiter=::'] if total else []
                        want = expected(left,right,mask,delimiter,b'::' if total else b'\t',total)
                        test(f'{tag}-{mask}-{total}',out=want,args=args+flags+opts+[tag+'1',tag+'2'])
            test('same',out=b'\t\ta\n\t\tb\n',args=['--','-a','alias'])
            test('empty-sep',out=b'\0\0a\n\0\0b\n',args=['--output-delimiter=','alias','alias'])
            test('repeat',out=b'..a\n..b\n',args=['--out=.','alias','--output-delimiter=.','alias'])
            test('shared',b'a\na\nb\nc',b'\t\ta\nb\n\tc\n',args=['-','-'])
            test('split',b'x'*65537,b'\t'+b'x'*65537+b'\n',args=['empty','-'])
            test('zero',b'\na\0b\n',b'\na\0b\n\0',args=['-zz','-','empty'])
            test('silent',b'a\nb',b'0\t0\t2\ttotal\n',args=['-1123','--tot','-','alias'])
            test('suppressed',out=b'a\nb\n',args=['-12','alias','alias'])
            for side,files in [(1,['bad','empty']),(2,['empty','bad'])]:
                message = f'comm: file {side} is not in sorted order\n'.encode()
                lead = b'\t'*(side-1)
                row = lead+b'z\n'
                test(f'order-{side}',out=row+lead+b'a\n',error=message+b'comm: input is not in sorted order\n',args=files)
                test(f'strict-{side}',out=row,error=message,args=['--nocheck-order','--check-order','--total',*files])
                test(f'ignore-{side}',out=row+lead+b'a\n',args=['--check-order','--nocheck-order',*files])
            test('paired-order',out=b'\t\tz\n\t\ta\n',args=['bad','bad'])
            test('paired-strict',out=b'\t\tz\n',error=b'comm: file 1 is not in sorted order\n',
                 args=['--check-order','bad','bad'])
            test('missing',error=b'pin input: Linux errno 2\n',args=['alias','absent'])
            test('directory',error=b'expected a regular file, FIFO or null device\n',args=['dir','alias'])
            with open('-a','ab') as target:
                test('alias',error=b'input file is output file\n',args=['empty','alias'],stdout=target)
            stream = [*cmd,'-','empty']
            test('read',b'abc',error=b'read: Linux errno 5\n',args=['-','empty'],
                 preexec_fn=lambda: standard_cli.fail_call(63 if arch=='aarch64' else 0,read_size=65536))
            result('stream',*radix_cli.exchange(stream,b'ab\n',b'ab\n',env))
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(stream,b'ab\n',env,1,True,order)
                result('data-'+order,good==[0,b'ab\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            for label,argv,want in [('prefix',stream,b'ab\n'),('total',[*cmd,'-123','--total','-','empty'],b'1\t0\t0\ttotal\n')]:
                got = boundary.partial(argv,b'ab\n',env,1,want)
                result(label,got==(True,1,b'',b'write: Linux errno 27\n',want[:1]),got)
            with boundary.input_fixture(Path('replace'),b'a\n'):
                ok,detail = boundary.pinned_replacement([*cmd,'empty','replace'],env,Path('replace'),b'b\n',b'\ta\n',b'\tb\n')
            result('replace',ok,detail)
