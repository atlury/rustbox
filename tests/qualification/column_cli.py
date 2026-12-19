"""Require the 32 MiB bound on the padded bytes of each column output row."""
from pathlib import Path
import hashlib,os,subprocess,tempfile
import boundary,radix_cli,standard_cli


def limits(cmd,result,env):
    # Every full group occupies 4096 bytes in the table and 32768 in plain mode.
    # Compare bounded chunks, without holding another expanded row in memory.
    size = 32 << 20
    error = b'padded column row exceeds 32 MiB\n'
    def test(tag,args,src,want,unit=b'',**extra):
        with tempfile.TemporaryFile() as output:
            p = subprocess.run([*cmd,*args],input=src,env=dict(env,**extra),stdout=output,
                               stderr=subprocess.PIPE,timeout=40)
            got = p.returncode,p.stderr,output.tell()
            if want is None:
                ok = got==(1,error,0)
            else:
                ok = got==(0,b'',size+1)
                if ok:
                    output.seek(0)
                    ok = output.read(len(want))==want
                    for _ in range((size-len(want))//len(unit)):
                        if output.read(len(unit))!=unit:
                            ok = False
                            break
                    ok = ok and output.read()==b'\n'
            result(tag,ok,got)
    test('table-fit',['-ts:', '-o','.'*4095],b'a:'*8192+b'\n',b'',b'a'+b'.'*4095)
    test('table-over',['-ts:', '-o','.'*4096],b':'*8192+b'z\n',None)
    # A sparse, unterminated record hits each independent input charge.
    with tempfile.TemporaryFile() as src:
        for tag,n in [('row-limit',size-31),('field-limit',size-32)]:
            src.truncate(n)
            src.seek(0)
            p = subprocess.run([*cmd,'-NH'],stdin=src,capture_output=True,env=env,timeout=40)
            got = p.returncode,p.stdout,p.stderr
            result(tag,got==(1,b'',b'column table exceeds 32 MiB\n'),got)
    width = str(size+32768)
    src = b'a'*32767+b'\n'+b'b\n'*1023
    test('plain-fit',['-e','-c',width],src+b'\n',b'a'*32767+b' ',b'b'+b' '*32767)
    test('plain-over',['-c',width],src+b'z\n',None)
    test('rows-over',['-x'],src+b'z\n',None,COLUMNS=width)


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    with workspace(),open('/dev/full','wb') as full:
        Path('src').write_bytes(b'a\nbb')
        os.link('src','link')
        Path('-f').write_bytes(b'c')
        Path('dir').mkdir()
        before = snapshot()
        for i,cmd in enumerate(([stage/'column'],[stage/'rustbox-primitives','column'])):
            print('COLUMN',arch,stage.parts[1],i,cmd[0].name,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(tag,ok,detail):
                record('column',f'{i}-{tag}',ok and snapshot()==before,detail)
            limits(cmd,result,env)
            def test(tag,args=(),data=b'',out=b'',err=b'',locale=env,**opts):
                p = subprocess.run([*cmd,*args],env=locale,input=data,timeout=10,
                                   stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                got = p.returncode,p.stdout or b'',p.stderr
                result(tag,got==(int(bool(err)),out,err),got)
            test('preserve',['-NH','-s:', '-o','.'*4096],b':'*8192+b'z\n',b'H\n',
                 b'padded column row exceeds 32 MiB\n')
            test('empty')
            data = b'a\nbb\nc\nd\ne'
            test('down',['-c16'],data,b'a       d\nbb      e\nc\n')
            test('across',['--fillrows','--output-width=16'],data,b'a       bb\nc       d\ne\n')
            test('files',['-c1','--','src','-','-f'],b'm\n',b'a\nbb\nm\nc\n')
            test('environment',data=data,out=b'a\nbb\nc\nd\ne\n',locale=dict(env,COLUMNS='1'))
            test('bad-environment',data=b'a\nb',out=b'a       b\n',locale=dict(env,COLUMNS='0'))
            test('keep',['--keep-empty-lines','-c1'],b'aaa\n\n \nx',b'aaa\n\n \nx\n')
            test('space',['--table'],b'  a  b\nlong\tx y\n \n',b'a     b\nlong  x  y\n')
            test('fields',['-te','--separator=:,','--output-separator=|'],b':x,\na::z\n\n',b' |x|\na| |z\n\n')
            test('header',['--table-columns=A,B','-s:', '-o:'],b'wide:x\ny',b'A   :B\nwide:x\ny\n')
            test('repeat',['-tt','-o:', '-o=','-s:', '-s,'],b'a,x\nabc,y',b'a  =x\nabc=y\n')
            test('split',['-c1'],b'x'*65537,b'x'*65537+b'\n')
            test('utf8',['-t'], '界 x\na y'.encode(),'界  x\na   y\n'.encode(),locale=dict(env,LC_ALL='C.UTF-8'))
            test('malformed',['-t'],b'\xff z\nab w',b'\xff   z\nab  w\n',locale=dict(env,LC_ALL='C.UTF-8'))
            test('ragged',['-tex','-c1'],b' \na b c\nlong\nx y\n',b'\na     b  c\nlong\nx     y\n')
            test('empty-separator',['-ts','', '-o','!'],b'a b\nc d',b'a b\nc d\n')
            test('no-table',['-s:', '-o!','-c1'],b'a:b\nc:d',b'a:b\nc:d\n')
            test('abbreviation',['--fillr','--output-w=16'],data,b'a       bb\nc       d\ne\n')
            test('precedence',['-c1','-c18446744073709551615'],b'a\nb',b'a       b\n',locale=dict(env,COLUMNS='1'))
            test('header-only',['-NA,B','-o',''],out=b'AB\n')
            test('late-failure',['src','dir'],err=b'expected a regular file, FIFO or null device\n')
            test('invalid',['-q'],err=b'unknown short option\n')
            test('missing-width',['-c'],err=b'missing option argument\n')
            test('zero',['-c0'],err=b'expected a positive number\n')
            test('overflow',['-c18446744073709551616'],err=b'expected a positive number\n')
            for key,out in [('help',b'column [-t [-s SEPS] [-o SEP] [-N HEADERS]] [-c WIDTH] [-xe] [FILE...]\n'),
                            ('version',b'Rustbox 0.1.0\n')]:
                test(key,['--'+key,'-q'],out=out)
                test(key+'-sink',['--'+key],err=b'write: Linux errno 28\n',stdout=full)
            test('missing',['-NH','src','absent'],err=b'pin input: Linux errno 2\n')
            test('directory',['dir'],err=b'expected a regular file, FIFO or null device\n')
            with open('src','ab') as output:
                test('alias',['-NH','link'],stdout=output,err=b'input file is output file\n')
            test('read',['-NH'],b'abc',err=b'read: Linux errno 5\n',
                 preexec_fn=lambda: standard_cli.fail_call(63 if arch=='aarch64' else 0,read_size=65536))
            result('eof',*radix_cli.exchange(cmd,b'a\nb\n',b'a       b\n',env,whole=True))
            result('replace',*replace(cmd,env))
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                good,bad = boundary.paired(cmd,b'ab\n',env,1,True,order)
                result(order,good==[0,b'ab\n',b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()],(good,bad))
            prefix = boundary.partial(cmd,b'ab\ncd',env,1,b'ab      cd\n')
            result('prefix',prefix==(True,1,b'',b'write: Linux errno 27\n',b'a'),prefix)


def replace(cmd,env):
    with boundary.deadline(cmd) as stack:
        later = Path('later')
        later.write_bytes(b'old')
        stack.callback(later.unlink)
        reader,writer = boundary.pipe(stack)
        task = stack.enter_context(subprocess.Popen([*cmd,'-','later'],env=env,stdin=reader,
                                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        stack.callback(task.kill)
        reader.close()
        radix_cli.awaiting_input(task,writer)
        Path('replacement').write_bytes(b'new')
        os.replace('replacement',later)
        peer = subprocess.run([*cmd,later],env=env,capture_output=True,timeout=5)
        writer.close()
        out,err = task.communicate()
        got = task.returncode,out,err,peer.returncode,peer.stdout,peer.stderr
        return got==(0,b'old\n',b'',0,b'new\n',b''),got
