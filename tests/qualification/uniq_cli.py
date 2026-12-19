"""Check adjacent runs independently of the two-buffer implementation."""
from itertools import groupby
from pathlib import Path
import hashlib,os,subprocess
import boundary,radix_cli,standard_cli


def expected(records,flags,method,delimiter):
    # This table uses -i so the bytes of equal members can differ.
    groups = [list(items) for _,items in groupby(records,bytes.lower)]
    rows = []
    for run in groups:
        n = len(run)
        if 'D' in flags or 'g' in flags:
            if 'D' in flags and n==1:
                continue
            if method in ('both','prepend') or method=='separate' and rows:
                rows.append(b'')
            rows.extend(run[:-1] if 'u' in flags else run)
            if method=='append':
                rows.append(b'')
        elif not ('d' in flags and n==1 or 'u' in flags and n>1):
            prefix = f'{n:7} '.encode() if 'c' in flags else b''
            rows.append(prefix+run[0])
    if groups and method=='both':
        rows.append(b'')
    return b''.join(row+delimiter for row in rows)


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    arm = arch=='aarch64'
    usage = b'uniq [-cdiuzD] [-f FIELDS] [-s CHARS] [-w CHARS] [--group[=METHOD]] [INPUT [OUTPUT]]\n'
    records = [b'',b'',b'X',b'x',b'X',b'Y',b'X',b'\xff',b'\xff']
    with workspace(),open('/dev/full','wb') as full:
        Path('-a').write_bytes(b'x\nx\ny')
        Path('dir').mkdir()
        os.link('-a','link')
        before = snapshot()
        for i,prefix in enumerate(('', 'rustbox-text ', 'rustbox-primitives ', 'rustbox-primitives rustbox-text ')):
            exe,*args = (prefix+'uniq').split()
            cmd = [stage/exe,*args]
            print('UNIQ',arch,stage.parts[1],i,exe,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(tag,ok,detail):
                record('uniq',f'{i}-{tag}',ok and snapshot()==before,detail)
            test = boundary.session_command(cmd,env,result,usage,full)
            for tag,delim,mode in [('lf',b'\n',[]),('nul',b'\0',['--zero-terminated'])]:
                data = delim.join(records)
                for flags in ('','c','d','u','cd','cu','du','cdu','D','Dd','Du','Ddu'):
                    test(tag+'-'+(flags or 'default'),data,expected(records,flags,'none',delim),args=mode+['-i'+flags])
                for flag,opts,methods in [('D','--all-repeated',('none','separate','prepend')),
                                          ('g','--group',('prepend','append','separate','both'))]:
                    for method in methods:
                        test(tag+'-'+flag+'-'+method,data,expected(records,flag,method,delim),
                             args=mode+['--ignore-case',opts+'='+method])
            for mode in ['-cD','-c','-d','-u','-D']:
                opts = ['-cD'] if mode=='-cD' else [mode,'--group']
                test('conflict'+mode,error=b'uniq: incompatible group options\n',args=opts)
            test('extra',error=b'uniq: too many operands\n',args=['x','y','z'])
            test('method',error=b'uniq: unknown group method\n',args=['--all-repeated=both'])
            test('empty',args=['--group=both'])
            test('stdin',b'a\na\nb',b'a\nb\n',args=['-'])
            test('name',out=b'x\ny\n',args=['--','-a'])
            test('split',b'x'*65536+b'\n'+b'x'*65536,b'x'*65536+b'\n')
            test('embedded',b'a\nb\0a\nb',b'a\nb\0',args=['-z'])
            test('fields',b'  a\tb\nc\tb\nd b',b'  a\tb\nd b\n',args=['--skip-fields=1'])
            test('bytes',b'\xc3\xa9a\n\xc3\xa9b\nX',b'\xc3\xa9a\nX\n',args=['-s1','-w1'])
            test('zero',b'a\nb',b'      2 a\n',args=['--count','--check-chars=0'])
            test('repeat',b'a1\na2\nb2',b'a1\nb2\n',args=['--skip-chars=1','-s0','--check-ch=1'])
            test('long',b'a\na\nb',b'a\n',args=['--rep'])
            test('unique',b'a\na\nb',b'b\n',args=['--unique'])
            test('field-lf',b'a\nb\0x\nb\0z b',b'a\nb\0z b\0',args=['-zf1'])
            test('combined',b'a Foo\nb foo\nc bar',b'a Foo\n',args=['-idf1','-s1','-w2'])
            test('rotate',b'a1\na2\na3\na4\nb',b'a1\na2\na3\n',args=['-Duw1'])
            test('empty-width',error=b'uniq: invalid field or character count\n',args=['--check-chars='])
            for flag in 'fsw':
                test('bad-'+flag,error=b'uniq: invalid field or character count\n',args=['-'+flag,'-1'])
                test('missing-'+flag,error=b'missing option argument\n',args=['-'+flag])
                test('saturated-'+flag,b'a\nb',b'a\nb\n' if flag=='w' else b'a\n',args=['-'+flag+'9'*40])
            test('missing',error=b'pin input: Linux errno 2\n',args=['absent'])
            test('directory',error=b'expected a regular file, FIFO or null device\n',args=['dir'])
            with open('-a','ab') as target:
                test('alias',error=b'input file is output file\n',args=['link'],stdout=target)
            test('hardlink',b'abc',error=b'cannot atomically replace this output inode\n',args=['-','link'])
            test('read',b'ab',error=b'read: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(63 if arm else 0,read_size=65536))
            test('delimiter',b'ab\n',b'ab',b'write: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(64 if arm else 1,read_size=1))
            result('stream',*radix_cli.exchange([*cmd,'-D'],b'a\na\n',b'a\na\n',env))
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(cmd,b'ab\nab\n',env,1,True,order)
                result('data-'+order,good==[0,b'ab\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            got = boundary.partial(cmd,b'ab\n',env,1,b'ab\n')
            result('prefix',got==(True,1,b'',b'write: Linux errno 27\n',b'a'),got)
            with boundary.input_fixture(Path('replace'),b'a\na'):
                ok,detail = boundary.pinned_replacement([*cmd,'replace'],env,Path('replace'),b'b\nb',b'a\n',b'b\n')
            result('replace',ok,detail)
            for label,nr,desc in [('read',63 if arm else 0,'read'),('write',64 if arm else 1,'write'),
                                  ('mode',52 if arm else 91,'set sort output mode'),
                                  ('close',57 if arm else 3,'close temporary output'),
                                  ('publish',38 if arm else 264,'publish output')]:
                with boundary.input_fixture(Path('old'),b'original'):
                    saved = snapshot()
                    p = subprocess.run([*cmd,'link','old'],env=env,capture_output=True,timeout=5,
                                       preexec_fn=lambda: standard_cli.fail_call(nr,read_size={'read':65536,'write':1}.get(label)))
                    got = p.returncode,p.stdout,p.stderr
                    ok = saved==snapshot() and got==(1,b'',f'{desc}: Linux errno 5\n'.encode())
                result('file-'+label,ok,got)
            with boundary.input_fixture(Path('same'),b'x\nx\ny') as inode:
                Path('same').chmod(0o640)
                p = subprocess.run([*cmd,'same','same'],env=env,capture_output=True,timeout=5)
                got = p.returncode,p.stdout,p.stderr,Path('same').read_bytes()
                after = Path('same').stat()
                changed = after.st_ino!=inode and after.st_mode & 0o777==0o640
            result('in-place',changed and got==(0,b'',b'',b'x\ny\n'),got)
            p = subprocess.run([*cmd,'-','new'],input=b'a\na\nb',env=env,capture_output=True,timeout=5,umask=0o027)
            new = Path('new')
            got = p.returncode,p.stdout,p.stderr,new.read_bytes(),new.stat().st_mode & 0o777
            new.unlink()
            result('create',got==(0,b'',b'',b'a\nb\n',0o640),got)
