"""Independent byte-path oracle and installed basename/dirname contracts."""
import itertools
import re

usage = {
    'basename': b'basename [-z] NAME [SUFFIX]\nbasename [-az] [-s SUFFIX] NAME...\n',
    'dirname': b'dirname [-z] NAME...\n',
}
version = b'Rustbox 0.1.0\n'


def component(name,path,suffix=b''):
    # The last maximal non-slash run determines both boundaries. Dot
    # components and repeated interior slashes have no special meaning.
    parts = list(re.finditer(b'[^/]+',path))
    if name=='dirname':
        if len(parts)>1:
            return path[:parts[-2].end()]
        return b'/' if path.startswith(b'/') else b'.'
    if not parts:
        return path[:1]
    leaf = parts[-1].group()
    return leaf.removesuffix(suffix) or leaf


def batches(name):
    # Include all non-NUL byte values, all slash patterns of length <= 6
    # over four symbols, and operands that cannot be filesystem pathnames.
    words = [bytes(word) for n in range(7) for word in itertools.product(b'/a.\xff',repeat=n)]
    words += [b'-',b'--',b'--help',b'-z',b'..//x/./y.z///',bytes(range(1,256)),
              b'/'*8193,b'Z'*8193,b'a/'*4097+b'leaf/']
    for zero in (False,True):
        ending = b'\0' if zero else b'\n'
        for suffix in ([None,b'',b'.',b'a',b'aa',b'/',b'\xff',b'.z'] if name=='basename' else [None]):
            flags = ['--zero'] if zero else []
            if name=='basename':
                flags += ['--multiple'] if suffix is None else [b'--suffix='+suffix]
            expected = b''.join(component(name,p,suffix or b'')+ending for p in words)
            yield [*flags,'--',*words],expected


def cases(name):
    yield 'help',['--help'],usage[name]
    yield 'version',['--version'],version
    yield 'single',['//alpha//beta/'],b'beta\n' if name=='basename' else b'//alpha\n'
    yield 'zero',['-z','--','--help'],b'--help\0' if name=='basename' else b'.\0'
    if name=='basename':
        yield 'suffix',['dir/a.rs/','.rs'],b'a\n'
        yield 'multiple',['-a','a/b','//','x/'],b'b\n/\nx\n'
        yield 'attached',['-azs.rs','a.rs','.rs','abc.rs/'],b'a\0.rs\0abc\0'
        yield 'repeated',['-s','.rs','--s=.c','a.c','b.rs'],b'a\nb.rs\n'
        yield 'literal',['a-z','-z'],b'a\n'
    else:
        yield 'multiple',['//x///b','a/b','//'],b'//x\na\n/\n'
        yield 'interspersed',['a/b','--z','/x/'],b'a\0/\0'


def errors(name):
    yield [],'missing path operand'
    yield ['--'],'missing path operand'
    yield ['-x'],'unknown short option'
    yield ['--bad'],'unknown long option'
    yield ['--zero=y'],'unexpected option argument'
    if name=='basename':
        yield ['a','b','c'],'extra basename operand'
        yield ['-azs'],'missing option argument'
        yield ['--suffix'],'missing option argument'
        yield ['--suffix','--help'],'missing path operand'
    else:
        yield ['a','-a'],'unknown short option'
        yield ['a','--suffix=x'],'unknown long option'


def exercise(stage,workspace,files,snapshot,run,record,env):
    import boundary
    for name in usage:
        with workspace():
            files()
            before = snapshot()
            for i,(args,expected) in enumerate(batches(name)):
                p = run([name,*args])
                record(name,'batch'+str(i),(p.returncode,p.stdout,p.stderr)==(0,expected,b'')
                       and snapshot()==before,(p.returncode,p.stdout[:100],p.stderr))
            for i,(args,error) in enumerate(errors(name)):
                p = run([name,*args])
                record(name,'invalid'+str(i),(p.returncode,p.stdout,p.stderr)==(1,b'',(error+'\n').encode())
                       and snapshot()==before,(args,p.returncode,p.stdout,p.stderr))
            for label,args,expected in cases(name):
                for order,errno in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    control,failed = boundary.paired([stage/name,*args],b'',env,1,True,order)
                    valid = (control==[0,expected,b''] and
                             failed==[1,b'',f'write: Linux errno {errno}\n'.encode()])
                    record(name,'lexical-'+label+'-'+order,valid and snapshot()==before,(control,failed))
                result = boundary.partial([stage/name,*args],b'',env,1,expected)
                record(name,'lexical-'+label+'-limit',
                       result==(True,1,b'',b'write: Linux errno 27\n',expected[:1]) and snapshot()==before,result)


def labels(name):
    return ({'route-direct','route-rustbox-primitives','route-rustbox-fs','route-rustbox-primitives-rustbox-fs',
             'long-names','short-bytes','rejected-writes'}
            | {'batch'+str(i) for i in range(16 if name=='basename' else 2)}
            | {'invalid'+str(i) for i,_ in enumerate(errors(name))}
            | {'lexical-'+k+'-'+order for k,_,_ in cases(name)
               for order in ('pair','close-first','drain-first','nonblock','limit')})


def spellings(name):
    base = name=='basename'
    one = b'x.rs' if base else b'dir'
    words = ['zero','help','version']+(['suffix','multiple'] if base else [])
    for word in words:
        for n in range(1,len(word)+1):
            flag = '--'+word[:n]
            if word=='help':
                yield [flag,'-x'],usage[name],b''
            elif word=='version':
                yield [flag,'--help'],version,b''
            elif word=='zero':
                yield [flag,'dir/x.rs'],one+b'\0',b''
            elif word=='multiple':
                yield [flag,'x.rs','.rs'],b'x.rs\n.rs\n',b''
            else:
                yield [flag,'--help','x--help'],b'x\n',b''
                yield [flag+'=.rs','x.rs','.rs'],b'x\n.rs\n',b''
            if word!='suffix':
                yield [flag+'=','x'],b'',b'unexpected option argument\n'
        yield ['--'+word+'x','x'],b'',b'unknown long option\n'
    yield ['--=','x'],b'',b'unknown long option\n'
    yield ['--','-z','--help'],b'-z\n' if base else b'.\n.\n',b''
    yield ['-','--version'],b'-\n' if base else version,b''
    if base:
        yield ['--suffix==x','p=x'],b'p\n',b''
        yield ['-s','--','p--'],b'p\n',b''
        yield ['-zs-az','a-az','-az'],b'a\0-az\0',b''
        yield ['-a','a','--version'],b'a\n--version\n',b''
        yield ['--suffix=.rs','-s.c','a.rs','b.c'],b'a.rs\nb\n',b''


def grammar(stage,workspace,files,snapshot,record,env):
    import boundary
    import os
    import subprocess
    for name in usage:
        with workspace():
            files()
            before = snapshot()
            r,w = os.pipe()
            with os.fdopen(r,'rb') as reader, os.fdopen(w,'wb'):
                def check(args,out,err=b'',prefix=()):
                    cmd = [*prefix,name,*args]
                    p = subprocess.run([stage/cmd[0],*cmd[1:]],env=env,stdin=reader,
                                       capture_output=True,timeout=8)
                    if (p.returncode,p.stdout,p.stderr)!=(int(bool(err)),out,err):
                        raise ValueError((cmd,p.returncode,p.stdout,p.stderr,out,err))

                for prefix in ([],['rustbox-primitives'],['rustbox-fs'],['rustbox-primitives','rustbox-fs']):
                    for _,args,expected in cases(name):
                        check(args,expected,prefix=prefix)
                    for args,error in errors(name):
                        check(args,b'',(error+'\n').encode(),prefix)
                    record(name,'route-'+'-'.join(prefix or ['direct']),snapshot()==before,prefix)
                for args,out,err in spellings(name):
                    check(args,out,err)
                record(name,'long-names',snapshot()==before,name)

                # Every possible byte after a short flag. Here '-' is part
                # of a bundle, so it cannot be the end-of-options token.
                for b in range(1,256):
                    flag = b'-z'+bytes([b])
                    if b==ord('z') or name=='basename' and b==ord('a'):
                        check([flag,'d/x'],b'x\0' if name=='basename' else b'd\0')
                    elif name=='basename' and b==ord('s'):
                        check([flag,'a','xa'],b'x\0')
                    else:
                        check([flag,'d/x'],b'',b'unknown short option\n')
                record(name,'short-bytes',snapshot()==before,name)

            for args,error in errors(name):
                message = (error+'\n').encode()
                cmd = [stage/name,*args]
                for order in boundary.schedules(True):
                    good,bad = boundary.paired(cmd,b'',env,2,True,order)
                    if good!=[1,b'',message] or bad!=[1,b'',b''] or snapshot()!=before:
                        raise ValueError((cmd,order,good,bad))
                result = boundary.partial(cmd,b'',env,2,message)
                if result!=(True,1,b'',b'',message[:1]) or snapshot()!=before:
                    raise ValueError((cmd,result))
            record(name,'rejected-writes',True,name)
            print('GRAMMAR',name,255,len(list(spellings(name))),len(list(errors(name))))
