"""Compare rev with byte and Unicode scalar reversal in disposable guests."""
from hashlib import sha256
from pathlib import Path
import os, subprocess
import boundary
from radix_cli import exchange
from standard_cli import fail_call


def reverse(data,delimiter,utf8):
    def line(b):
        if not utf8:
            return b[::-1]
        return b.decode('utf8','surrogateescape')[::-1].encode('utf8','surrogateescape')
    return delimiter.join(map(line,data.split(delimiter)))


def check(stage,workspace,snapshot,record,env):
    utf = dict(env,LC_ALL='C.UTF-8')
    pairs = b''.join(bytes((a,b,32)) for a in range(256) for b in range(256))
    wide = 'Aéឃ🐦é'.encode()
    sample = pairs+wide+b'\n\n\x00\x00\xed\xa0\x80\xf4\x90\x80\x80\xe2\x82'
    # Split at LF, so U+0000 is an ordinary character in the first record.
    scalars = ''.join(chr(n) for n in range(0x110000) if not 0xd800<=n<=0xdfff)
    expected = '\n'.join(part[::-1] for part in scalars.split('\n')).encode()
    scalars = scalars.encode()
    arch = os.uname().machine
    with workspace(),open('/dev/full','wb') as full:
        Path('-f').write_bytes(b'left')
        Path('src').write_bytes(b'ab\n')
        Path('dir').mkdir()
        os.link('src','alias')
        Path('nul').write_bytes(b'x\ny\0z')
        before = snapshot()
        for i,cmd in enumerate(([stage/'rev'],[stage/'rustbox-primitives','rev'])):
            print('REV',arch,stage.parts[1],i,cmd[0].name,sha256(cmd[0].read_bytes()).hexdigest())
            def result(label,ok,detail):
                record('rev',f'{i}-{label}',ok and snapshot()==before,detail)
            def test(label,args=(),data=b'',out=b'',err=b'',locale=env,**opts):
                p = subprocess.run([*cmd,*args],input=data,env=locale,timeout=10,
                                   stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                got = p.returncode,p.stdout or b'',p.stderr
                result(label,got==(int(bool(err)),out,err),got)
            test('empty')
            test('files',['--','-f','-','src','-'],b'xyz',b'tfelzyxba\n')
            for flag in ('help','version'):
                text = b'rev [-0] [FILE...]\n' if flag=='help' else b'Rustbox 0.1.0\n'
                test(flag,['--'+flag,'missing'],out=text)
                test(flag+'-sink',['--'+flag],err=b'write: Linux errno 28\n',stdout=full)
            test('invalid',['-q'],err=b'unknown short option\n')
            test('unknown',['--bad'],err=b'unknown long option\n')
            test('attached',['--zero=yes'],err=b'unexpected option argument\n')
            test('prefix-flag',['nul','--z'],out=b'y\nx\0z')
            test('priority-flag',['-00','--ver','--help'],out=b'Rustbox 0.1.0\n')
            test('help-first',['--h','-q'],out=b'rev [-0] [FILE...]\n')
            missing = b'pin input: Linux errno 2\n'
            test('missing',['absent','src'],err=missing)
            test('later',['src','absent','src'],out=b'ba\n',err=missing)
            test('directory',['dir'],err=b'expected a regular file, FIFO or null device\n')
            with open('src','ab') as target:
                test('same',['src'],err=b'input file is output file\n',stdout=target)
                test('alias',['alias'],err=b'input file is output file\n',stdout=target)
            for tag,args in [('lf',[]),('zero',['-0']),('long',['--zero']),('repeat',['-00'])]:
                for mode,locale in [('bytes',env),('utf8',utf)]:
                    test(tag+'-'+mode,args,sample,reverse(sample,b'\0' if args else b'\n',mode=='utf8'),locale=locale)
            test('scalars',data=scalars,out=expected,locale=utf)
            for k in (1,2,3):
                data = b'a'*(65536-k)+'🐦'.encode()+b'b\n'
                test('split'+str(k),data=data,out=reverse(data,b'\n',True),locale=utf)
            test('ctype',data=wide,out=reverse(wide,b'\n',True),locale=dict(env,LC_ALL='',LC_CTYPE='en_US.utf8',LANG='C'))
            test('lang',data=wide,out=reverse(wide,b'\n',True),locale=dict(PATH=env['PATH'],LANG='C.UTF-8'))
            test('priority',data=wide,out=wide[::-1],locale=dict(env,LC_CTYPE='C.UTF-8'))
            for tag,mode in [('absent',None),('posix','POSIX'),('latin','fr_FR.ISO-8859-1'),('other','no-such-locale')]:
                locale = dict(PATH=env['PATH'])
                if mode:
                    locale['LC_ALL'] = mode
                test(tag,data=wide,out=wide[::-1],locale=locale)
            test('mixed',data=wide,out=reverse(wide,b'\n',True),locale=dict(env,LC_ALL='ja_JP.uTf-8'))
            for tag,args,delim in [('line',[],b'\n'),('nul',['-0'],b'\0')]:
                data = '🐦a'.encode()+delim
                result('stream-'+tag,*exchange(cmd+args,data,reverse(data,delim,True),utf))
            test('read',data=wide,err=b'read: Linux errno 5\n',
                 preexec_fn=lambda: fail_call(63 if arch=='aarch64' else 0,read_size=65536))
            with boundary.deadline(cmd) as held:
                reader,writer = boundary.pipe(held)
                os.set_blocking(reader.fileno(),False)
                writer.write(b'ab\ncd')
                p = subprocess.run(cmd,env=env,stdin=reader,capture_output=True,timeout=6)
                result('late',(p.returncode,p.stdout,p.stderr)==(1,b'ba\n',b'read: Linux errno 11\n'),p)
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,b'ab\n',env,1,True,order)
                result(order,ok==[0,b'ba\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(ok,bad))
                ok,bad = boundary.paired(cmd+['-q'],b'',env,2,True,order)
                result('diagnostic-'+order,ok==[1,b'',b'unknown short option\n'] and bad==[1,b'',b''],(ok,bad))
            prefix = boundary.partial(cmd,b'ab\n',env,1,b'ba\n')
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',b'b'),prefix)
            for label in ('resume','disconnect'):
                ok,detail = boundary.replace_input(cmd,env,label,['src'],b'old',b'ba\ndlo',b'wen')
                result(label,ok,detail)
