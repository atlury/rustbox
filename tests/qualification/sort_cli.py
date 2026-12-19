"""A merge has one stdin stream, even when several operands refer to it."""
from pathlib import Path
import hashlib,os,subprocess
import records_cli,standard_cli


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
