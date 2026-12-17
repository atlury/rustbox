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
    return ({'batch'+str(i) for i in range(16 if name=='basename' else 2)}
            | {'invalid'+str(i) for i,_ in enumerate(errors(name))}
            | {'lexical-'+k+'-'+order for k,_,_ in cases(name)
               for order in ('pair','close-first','drain-first','nonblock','limit')})
