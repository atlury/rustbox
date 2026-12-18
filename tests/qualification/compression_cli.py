"""Independent decode fixtures and publication checks for the installed aliases."""
from pathlib import Path
import bz2, gzip, hashlib, lzma, os, resource, signal, subprocess, time
import boundary

RAW = b'one\0two\xff\n'
# Freeze the outputs of Python gzip.compress(RAW,mtime=0), bz2.compress(RAW)
# and lzma.compress(RAW). The LZ4 and Zstandard frames use a single stored block.
VECTORS = {
    '.gz': ('gzip gunzip zcat', bytes.fromhex(
        '1f8b08000000000002ffcbcf4b652829cfffcf05004bcdfcb309000000')),
    '.bz2': ('bzip2 bunzip2 bzcat', bytes.fromhex(
        '425a6839314159265359ee2b6f320000024180c010020184800000a000221a327a8430230721c3f177245385090ee2b6f320')),
    '.xz': ('xz unxz xzcat', bytes.fromhex(
        'fd377a585a000004e6d6b4460200210116000000742fe5a30100086f6e650074776fff0a00000000dde3736c28daeeb8000121096c18c5d51fb6f37d010000000004595a')),
    '.lz4': ('lz4 lz4c unlz4 lz4cat', bytes.fromhex('04224d18604082')
             + (0x80000000 | len(RAW)).to_bytes(4,'little') + RAW + bytes(4)),
    '.zst': ('zstd unzstd zstdcat', bytes.fromhex('28b52ffd20') + bytes([len(RAW)])
             + ((len(RAW)<<3)|1).to_bytes(3,'little') + RAW),
}
EMPTY = {
    '.gz': gzip.compress(b'',mtime=0), '.bz2': bz2.compress(b''), '.xz': lzma.compress(b''),
    '.lz4': bytes.fromhex('04224d1860408200000000'), '.zst': bytes.fromhex('28b52ffd2000010000'),
}
ALIASES = {name: suffix for suffix,(names,_) in VECTORS.items() for name in names.split()}
WRAPPERS = ('rustbox-archive','rustbox-compress')
ENCODERS = ('gzip','bzip2','xz','lz4','lz4c','zstd')


def small_file():
    signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE,(1,1))


def check(stage,workspace,files,snapshot,record,env):
    for name in (*ALIASES,*WRAPPERS):
        binary = (stage/name).resolve(strict=True)
        print('CODEC',os.uname().machine,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    for name,suffix in ALIASES.items():
        packed = VECTORS[suffix][1]
        src = 'dst'+suffix
        decode = ['-d'] if name in ENCODERS else []
        stdout = decode+([] if name.endswith('cat') else ['-c'])
        for entry in (name,*WRAPPERS):
            cmd = [stage/entry]+([] if name==entry else [name])

            def result(label,ok,detail):
                record(entry,label if name==entry else name+'-'+label,ok,detail)

            with workspace():
                files()
                Path(src).write_bytes(packed)
                before = snapshot()

                def run(label,args,data=b'',out=b'',error='',status=0,limit=None,**kw):
                    settings = env if limit is None else dict(env,RUSTBOX_MAX_ITEM_BYTES=str(limit))
                    p = subprocess.run([*cmd,*args],input=data,env=settings,timeout=6,
                                       stdout=kw.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**kw)
                    diag = (name+': '+error+'\n').encode() if error else b''
                    actual = (p.returncode,p.stdout or b'',p.stderr)
                    result(label,actual==(status,out,diag) and snapshot()==before,actual)

                run('stdin',stdout,packed,RAW)
                run('stream',stdout+['--rm',src],out=RAW)
                run('verify',['-t',src])
                reason = 'truncated Zstandard stream' if suffix=='.zst' else 'decode: UnexpectedEnd'
                run('truncated',['--test'],packed[:-1],error='-: '+reason,status=1)
                run('long',['--decompress','--to-stdout','--',src],out=RAW)
                run('test-stdin',['--test'],packed)
                run('two',['-t',src,src])
                run('zero',stdout+[src],error=src+': item size limit exceeded',
                    status=2 if suffix=='.bz2' else 1,limit=0)
                run('verify-force',['--test','--compress','--rm',src])
                run('conflict',['-t','-o','dst',src],error='conflicting output operands',status=1)
                run('exact',stdout+[src],out=RAW,limit=len(RAW))
                run('short',stdout+[src],error=src+': item size limit exceeded',
                    status=2 if suffix=='.bz2' else 1,limit=len(RAW)-1)
                with open('/dev/full','wb') as full:
                    run('full',stdout+[src],error=src+': write: Linux errno 28',status=1,stdout=full)
                for order in ('drain','close','epipe'):
                    with boundary.deadline((cmd,order)) as stack:
                        reader,writer,pad = boundary.filled(stack)
                        child = stack.enter_context(subprocess.Popen([*cmd,*stdout,src],env=env,
                            stdin=subprocess.DEVNULL,stdout=writer,stderr=subprocess.PIPE,
                            restore_signals=order!='epipe'))
                        stack.callback(child.kill)
                        writer.close()
                        boundary.stalled(child,name,1)
                        run(order+'-peer',['--test',src])
                        if order!='drain':
                            reader.close()
                            want = ((-signal.SIGPIPE,b'',b'') if order=='close' else
                                    (1,b'',f'{name}: {src}: write: Linux errno 32\n'.encode()))
                            data = b''
                        else:
                            data = boundary.drain(reader,pad)
                            want = (0,RAW,b'')
                        _,err = child.communicate()
                        actual = (child.returncode,data,err)
                        result(order,actual==want and snapshot()==before,actual)
                if name.endswith('cat'):
                    run('cat-output',['-o','dst',src],error='conflicting output operands',status=1)
                    continue
                run('file-limit',decode+['-f','--rm',src],error=src+': dst: write: Linux errno 27',
                    status=1,preexec_fn=small_file)
                Path(src).write_bytes(packed[:-1])
                before = snapshot()
                run('file-truncated',decode+['-f','--rm',src],error=src+': dst: '+reason,status=1)
                Path(src).write_bytes(packed)
                os.link(src,'second')
                before = snapshot()
                run('linked',decode+['-f','--rm',src],error=src+': will not remove a link',status=1)

            # Hold one staged writer at its first read. Let a peer publish a
            # different stream before the first writer gets any data.
            with workspace(), boundary.deadline(cmd) as stack:
                files()
                before = snapshot()
                output = [*cmd,*decode,'-o','new']
                first = stack.enter_context(subprocess.Popen(output,env=env,stdin=subprocess.PIPE,
                                                             stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                stack.callback(first.kill)
                read = '63' if os.uname().machine=='aarch64' else '0'
                while first.poll() is None and not boundary.waiting(first.pid,read,0):
                    time.sleep(.001)
                held = snapshot()
                temp = held.pop('new.~1~',None)
                ready = held==before and temp is not None and temp[-1]==b'' and temp[2]&0o777==0o600
                peer = subprocess.run(output,input=EMPTY[suffix],env=env,capture_output=True,timeout=6)
                published = snapshot()
                expected = dict(before,**{'new.~1~':temp})
                new = published.get('new')
                ok = (ready and not (peer.returncode or peer.stdout or peer.stderr) and new is not None
                      and new[-1]==b'' and new[0]!=temp[0] and published==dict(expected,new=new))
                result('publish-peer',ok,(peer.returncode,peer.stdout,peer.stderr,ready,new))
                out,err = first.communicate(packed)
                ok = (ok and first.returncode==1 and not out and err==f'{name}: -: new: Linux errno 17\n'.encode()
                      and snapshot()==dict(before,new=new))
                result('publish-late',ok,(first.returncode,out,err))
            for label,flags,keep in [('default',[],suffix in ('.lz4','.zst')),
                                     ('keep',['--rm','-k'],True),('remove',['--keep','--rm'],False)]:
                with workspace():
                    files()
                    Path(src).write_bytes(packed)
                    Path(src).chmod(0o640)
                    os.utime(src,(123456,123456))
                    before = snapshot()
                    with open('dst','rb') as old:
                        p = subprocess.run([*cmd,*decode,'--force',*flags,src],input=b'',
                                           capture_output=True,env=env,timeout=6)
                        after = snapshot()
                        expected = before.copy()
                        if not keep:
                            del expected[src]
                        inode,_,*rest = before['alias']
                        expected['alias'] = (inode,1,*rest)
                        new = after.get('dst',(None,))[0]
                        expected['dst'] = (new,1,*before[src][2:-1],RAW)
                        ok = (p.returncode==0 and not p.stdout and not p.stderr and old.read()==b'old'
                              and new not in (inode,before[src][0]) and after==expected)
                        result(label,ok,(p.returncode,p.stdout,p.stderr,after.get('dst'),src in after))
