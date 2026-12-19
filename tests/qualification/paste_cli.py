"""Exercise serial and interleaved paste by installed entry point."""
import hashlib,os
from pathlib import Path
import boundary,radix_cli,standard_cli


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    with workspace(),open('/dev/full','wb') as full:
        for name,data in [('a',b'a\nb\nc'),('empty',b''),('-b',b'1\n2\n'),('nul',b'1\n2\0\0')]:
            Path(name).write_bytes(data)
        Path('dir').mkdir()
        os.link('a','alias')
        before = snapshot()
        for i,prefix in enumerate(('', 'rustbox-text ', 'rustbox-primitives ', 'rustbox-primitives rustbox-text ')):
            exe,*args = (prefix+'paste').split()
            cmd = [stage/exe,*args]
            print('PASTE',arch,stage.parts[1],i,exe,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(label,ok,detail):
                record('paste',f'{i}-{label}',ok and snapshot()==before,detail)
            test = boundary.session_command(cmd,env,result,b'paste [-sz] [-d LIST] [FILE...]\n',full)
            test('missing-list',error=b'missing option argument\n',args=['-d'])
            test('trailing',error=b'paste: trailing backslash\n',args=['-d','a\\'])
            test('empty')
            test('empty-serial',out=b'\n\n',args=['-s','empty','empty'])
            test('stdin',b'\na\nb',b'\na\nb\n')
            test('empty-fields',out=b'\ta\t1\n\tb\t2\n\tc\t\n',args=['--','empty','a','-b'])
            test('serial',out=b'a,b:c\n1,2\n',args=['--serial','--delimiters=,:','--','a','-b'])
            test('shared',b'1\n2\n3\n',b'1,a:2\n3,b:\n,c:\n',args=['-d,:','-','a','-'])
            test('repeat',b'1\n2\n3\n',b'1,2\n3,\n',args=['-d!','--del=,','-','-'])
            test('zero',b'a\0b\0c',b'1\n2\ta\0\tb\0\tc\0',args=['--zero-terminated','nul','-'])
            test('both',b'x\0y',b'1\n2;\0x;y\0',args=['-sszzd;','nul','-'])
            test('no-seps',b'1\n2\n3',b'123\n',args=['-sd',''])
            test('escapes',b'a\n'*11,b'aa\x08a\x0ca\na\ra\ta\x0ba\\a?a a\n',
                 args=['-sd',r'\0\b\f\n\r\t\v\\\? '])
            test('cycle',out=b'a\ta\ta\ta\nb\tb\tb\tb\nc\tc\tc\tc\n',args=['a']*4)
            test('absent-seps',out=b'aa:aa:a\nbb:bb:b\ncc:cc:c\n',
                 args=['-d',r'\0:',*['a']*5])
            test('bytes',b'\xff\0\nc',b'\xff\0\tc\n',args=['-','-'])
            data = b'x'*65536+b'\n'+b'Y'*65537
            test('split',data,data.replace(b'\n',b':')+b'\n',args=['-sd:'])
            missing = b'pin input: Linux errno 2\n'
            test('missing',error=missing,args=['a','missing'])
            test('skip',out=b'a\tb\tc\n\n',error=b'paste: missing: '+missing,args=['-s','a','missing','empty'])
            test('directory',error=b'expected a regular file, FIFO or null device\n',args=['dir'])
            with open('a','ab') as target:
                test('alias',error=b'input file is output file\n',args=['alias'],stdout=target)
            for tag,flags in [('parallel',[]),('serial',['-s'])]:
                test(tag+'-read',b'abc',error=b'read: Linux errno 5\n',args=flags,
                     preexec_fn=lambda: standard_cli.fail_call(63 if arch=='aarch64' else 0,read_size=65536))
                for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    good,bad = boundary.paired(cmd+flags,b'ab\n',env,1,True,order)
                    result(tag+'-'+order,good==[0,b'ab\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
                want = b'ab\tcd\n' if flags else b'ab\ncd\n'
                got = boundary.partial(cmd+flags,b'ab\ncd',env,1,want)
                result(tag+'-prefix',got==(True,1,b'',b'write: Linux errno 27\n',b'a'),got)
                expected = b'a\tb\tc\nold\n' if flags else b'a\told\nb\t\nc\t\n'
                for order in ('resume','disconnect'):
                    result(tag+'-'+order,*boundary.replace_input(cmd,env,order,flags+['a'],b'old',expected,b'new\n'))
            for tag,line in [('final-lf',b'a'),('separator',b'a\nb')]:
                got = boundary.partial(cmd+['-s'],line,env,1,b'a\n' if tag=='final-lf' else b'a\tb\n')
                result(tag,got==(True,1,b'',b'write: Linux errno 27\n',b'a'),got)
            test('serial-late',out=b'a\tb\tc\n',error=b'paste: dir: expected a regular file, FIFO or null device\n',
                 args=['-s','a','dir'])
            test('serial-reset',out=b'a,b:c\na,b:c\n',args=['-sd,:;','a','a'])
            test('parallel-reset',out=b'a,a\nb,b\nc,c\n',args=['-d,:','a','a'])
            result('stream',*radix_cli.exchange(cmd,b'ab\n',b'ab\n',env))
