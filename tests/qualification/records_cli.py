"""An EOF on a canonical terminal must finish the current record reader."""
from pathlib import Path
import hashlib,os,subprocess,termios


def cases():
    for cmd in ('paste','paste -s','uniq','sort','sort -m','shuf','fmt','cut -f1',
                'comm -23 - empty','join - one'):
        yield cmd,b'1',b'1\n'
    yield 'numfmt',b'1',b'1'
    yield 'paste - -',b'1',b'1\t\n'
    yield 'paste - two',b'',b'\ta\n\tb\n'
    yield 'paste -z',b'1',b'1\0'
    yield 'nl -n ln -w1 -s:',b'1',b'1:1\n'
    yield 'csplit -s - 2',b'a\nb',b''
    yield 'dircolors -b -',b'DIR 01',b"LS_COLORS='di=01:';\nexport LS_COLORS\n"
    yield 'rev',b'12',b'21'
    yield 'column',b'1',b'1\n'
    yield 'xxd -rp',b'31',b'1'
    yield 'paste -s - -',b'1',b'1\n2\n'
    yield 'rev',b'12\n',b'21\n'
    yield 'uuidparse -noTYPE',b'550e8400-e29b-41d4-a716-446655440000',b'random\n'
    for method in ('md5','blake2b','sha1','sha224','sha256','sha384','sha512'):
        name = 'b2' if method=='blake2b' else method
        digest = hashlib.new(method,b'').hexdigest().encode()
        yield name+'sum -c',digest+b'  empty',b'empty: OK\n'
        if method=='md5':
            yield 'cksum -a md5 -c',b'MD5 (empty) = '+digest,b'empty: OK\n'


def terminal(cmd,data,env):
    master,slave = os.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] = (attrs[3] | termios.ICANON) & ~termios.ECHO
        attrs[6][termios.VEOF] = b'\x04'
        termios.tcsetattr(slave,termios.TCSANOW,attrs)
        # Flush a final fragment, then return zero. Queue a distinct next
        # request and EOFs so even a broken reader finishes without a timeout.
        payload = data + (b'\x04' if data and not data.endswith(b'\n') else b'') + b'\x042\n\x04\x04'
        assert os.write(master,payload)==len(payload)
        p = subprocess.run(cmd,stdin=slave,env=env,capture_output=True,timeout=8)
        os.set_blocking(slave,False)
        try:
            rest = os.read(slave,16)
        except BlockingIOError:
            rest = None
        return p.returncode,p.stdout,p.stderr,rest
    finally:
        os.close(master)
        os.close(slave)


def check(stage,workspace,snapshot,record,env):
    with workspace():
        Path('empty').touch()
        Path('one').write_bytes(b'1\n')
        Path('two').write_bytes(b'a\nb\n')
        before = snapshot()
        print('RECORDS',os.uname().machine,stage.parts[1],
              hashlib.sha256((stage/'rustbox-primitives').read_bytes()).hexdigest())
        for i,(command,data,out) in enumerate(cases()):
            name,*args = command.split()
            family = ('fs' if name=='dircolors' else 'hash' if name.endswith('sum') else 'text')
            group = 'rustbox-'+family
            prefixes = [[],['rustbox-primitives']]
            if name not in ('rev','column','xxd','uuidparse'):
                prefixes.extend([[group],['rustbox-primitives',group]])
            for j,prefix in enumerate(prefixes):
                exe,*argv = [*prefix,name,*args]
                got = terminal([stage/exe,*argv],data,env)
                rest = b'' if command=='paste -s - -' else b'2\n'
                ok = got==(0,out,b'',rest)
                if name=='csplit':
                    for filename,want in [('xx00',b'a\n'),('xx01',b'b')]:
                        f = Path(filename)
                        ok = ok and f.exists() and f.read_bytes()==want
                        f.unlink(missing_ok=True)
                record(name,f'{i}-{j}',ok and snapshot()==before,got)
