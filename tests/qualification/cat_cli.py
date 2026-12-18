"""Concatenation, line boundaries and failed streams in the Linux guest."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import os, subprocess
import boundary
from standard_cli import fail_call


def render(data,flags):
    # Split the concatenated input into lines independently of read boundaries.
    opts = set(flags)
    ends = bool(opts & set('AeE'))
    tabs = bool(opts & set('AtT'))
    visible = bool(opts & set('Aevt'))
    lines = data.split(b'\n')
    out = bytearray()
    number = 0
    blank = False
    for i,line in enumerate(lines):
        lf = i+1<len(lines)
        if not line and (not lf or blank and 's' in opts):
            continue
        blank = not line
        if 'b' in opts and not blank or 'b' not in opts and 'n' in opts:
            number += 1
            out.extend(b'%6d\t'%number)
        for j,ch in enumerate(line):
            if visible and (ch!=9 or tabs):
                if ch>=128:
                    out.extend(b'M-')
                    ch -= 128
                if ch<32 or ch==127:
                    out.append(94)
                    ch ^= 64
            elif ch==9 and tabs:
                out.extend(b'^I')
                continue
            elif ch==13 and lf and ends and j+1==len(line):
                out.extend(b'^M')
                continue
            out.append(ch)
        if lf:
            out.extend(b'$\n' if ends else b'\n')
    return bytes(out)


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    sample = b'\n\nx\r\n\n\n'+bytes(range(256))+b'\n\r'
    with workspace():
        files()
        Path('left').write_bytes(sample[:4])
        Path('right').write_bytes(sample[4:])
        Path('-n').write_bytes(b'-n')
        before = snapshot()
        for i,route in enumerate(('cat','rustbox-text cat','rustbox-primitives cat',
                                  'rustbox-primitives rustbox-text cat')):
            exe,*args = route.split()
            cmd = [stage/exe,*args]
            print('CAT',arch,stage.parts[1],i,exe,sha256(cmd[0].read_bytes()).hexdigest())

            def test(label,args=(),data=b'',out=b'',err=b'',**opts):
                p = subprocess.run([*cmd,*args],input=data,env=env,timeout=8,
                                   stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                got = p.returncode,p.stdout or b'',p.stderr
                want = int(bool(err)),out,err
                record('cat',f'{i}-{label}',got==want and before==snapshot(),(got,want))

            # Direct invocation covers every subset. Other routes cover all
            # effective combinations after -b precedence and flag expansion.
            bundles = (product(*[('',c) for c in 'AbeEnstTuv']) if not i else
                       product(('','n','b'),('','s'),('','E'),('','T'),('','v')))
            for j,parts in enumerate(bundles):
                flags = ''.join(parts)
                test(str(j),([f'-{flags}'] if flags else [])+['left','right'],out=render(sample,flags))
            for flag,key in zip('AbEnsTv','show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting'.split(),strict=True):
                test(key,['--'+key],sample,render(sample,flag))
            test('empty')
            test('dash',['-','src','-'],sample,sample+b'new')
            test('stop',['--','-n'],out=b'-n')
            test('long-prefix',['--number-n'],sample,render(sample,'b'))
            test('order',['left','-nb','-bn','right'],out=render(sample,'b'))
            test('short',['-x'],err=b'unknown short option\n')
            test('ambiguous',['--show'],err=b'ambiguous long option\n')
            test('attached',['--number=1'],err=b'unexpected option argument\n')
            test('unknown',['--bad'],err=b'unknown long option\n')
            test('version',['--version'],out=b'Rustbox 0.1.0\n')
            test('help',['--help'],out=b'cat [-AbeEnstTuv] [FILE...]\n')
            with open('/dev/full','wb') as full:
                for flag in ('--help','--version'):
                    test(flag[2:]+'-sink',[flag,'-x'],stdout=full,err=b'write: Linux errno 28\n')
            for tail,name in [(b'\n','lf'),(b'z','byte'),(b'','eof')]:
                body = b'a'*65535+b'\r'+tail
                test(name,['-E'],body,render(body,'E'))
            test('missing',['-E','left','absent','right'],out=render(sample,'E'),
                 err=b'cat: absent: pin input: Linux errno 2\n')
            test('directory',['dir','src'],out=b'new',err=b'cat: dir: expected a regular file, FIFO or null device\n')
            with open('alias','ab') as target:
                test('same',['dst'],err=b'cat: dst: input file is output file\n',stdout=target)

            def fail_read():
                fail_call(63 if arch=='aarch64' else 0,read_size=65536)

            test('read',['src','dst'],err=b'cat: src: read: Linux errno 5\ncat: dst: read: Linux errno 5\n',
                 preexec_fn=fail_read)
            for label,flags in [('plain',[]),('visible',['-A']),('pending',['-E'])]:
                data = b'\r' if label=='pending' else sample
                expected = render(data,'' if not flags else flags[0])
                for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    ok,bad = boundary.paired(cmd+flags,data,env,1,True,order)
                    good = ok==[0,expected,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()]
                    record('cat',f'{i}-{label}-{order}',good and snapshot()==before,(ok,bad))
                if len(expected)>1:
                    result = boundary.partial(cmd+flags,data,env,1,expected)
                    good = result==(True,1,b'',b'write: Linux errno 27\n',expected[:1])
                    record('cat',f'{i}-{label}-prefix',good and snapshot()==before,result)

            # A diagnostic failure stops the scan before the next operand.
            with open('/dev/full','wb') as full:
                p = subprocess.run([*cmd,'absent','src'],env=env,timeout=5,stdout=subprocess.PIPE,stderr=full)
                record('cat',f'{i}-diagnostic',p.returncode==1 and not p.stdout and snapshot()==before,p.stdout)
            with boundary.deadline(cmd) as owned:
                reader,writer = boundary.pipe(owned)
                os.set_blocking(reader.fileno(),False)
                writer.write(b'x\r')
                p = subprocess.run([*cmd,'-E','-','src'],env=env,stdin=reader,capture_output=True,timeout=5)
                got = p.returncode,p.stdout,p.stderr
                want = 1,b'x\rnew',b'cat: -: read: Linux errno 11\n'
                record('cat',f'{i}-late',got==want and snapshot()==before,got)

            for label in ('resume','disconnect'):
                with boundary.deadline(cmd) as owned:
                    later = Path('later')
                    later.write_bytes(b'\ntail')
                    owned.callback(later.unlink)
                    reader,writer,pad = boundary.filled(owned)
                    task = owned.enter_context(subprocess.Popen([*cmd,'-nE','left',later],env=env,
                        stdout=writer,stderr=subprocess.PIPE,restore_signals=False))
                    owned.callback(task.kill)
                    writer.close()
                    boundary.stalled(task,'cat',1)
                    Path('replacement').write_bytes(b'new')
                    os.replace('replacement',later)
                    peer = subprocess.run([*cmd,later],capture_output=True,env=env,timeout=4)
                    if label=='resume':
                        body = boundary.drain(reader,pad)
                        want = 0,render(sample[:4]+b'\ntail','nE'),b''
                    else:
                        reader.close()
                        body = b''
                        want = 1,b'',b'write: Linux errno 32\n'
                    _,err = task.communicate(timeout=4)
                    got = task.returncode,body,err
                    good = (peer.returncode,peer.stdout,peer.stderr)==(0,b'new',b'') and later.read_bytes()==b'new'
                record('cat',f'{i}-{label}',got==want and good and snapshot()==before,(got,want,peer))

        # Digest of the sequence b'%6d\t\n' % n for n from 1 to 1,000,001.
        p = subprocess.run([stage/'cat','-n'],input=b'\n'*1000001,capture_output=True,env=env,timeout=20)
        digest = sha256(p.stdout).hexdigest()
        good = not p.stderr and p.returncode==0 and digest=='2bbf9eaf3b8dafbe5f0c280db9bb21a1658d4216d30a2605a533d5d2b4ac9cfa'
        record('cat','carry',good and snapshot()==before,(p.returncode,digest,p.stderr))
