"""Reproduce a directory-lock cycle while a downstream reader waits for EOF."""
from pathlib import Path
import fcntl,hashlib,os,resource,signal,subprocess,time
import boundary


def blocked_lock(pid,flock):
    try:
        call = Path(f'/proc/{pid}/syscall').read_text().split()
    except (FileNotFoundError,ProcessLookupError):
        return False
    return call[:1]==[flock] and int(call[2],16)==fcntl.LOCK_EX


def check(stage,workspace,snapshot,record,env):
    arch = os.uname().machine
    read,flock = ('63','32') if arch=='aarch64' else ('0','73')
    pipe = subprocess.PIPE
    for index,prefix in enumerate(('', 'rustbox-text ', 'rustbox-primitives ', 'rustbox-primitives rustbox-text ')):
        def command(name):
            exe,*args = (prefix+name).split()
            return [stage/exe,*args]
        for up in ('uniq','sort'):
            cmd = command(up)
            print('STREAM',arch,stage.parts[1],index,up,cmd[0].name,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            status = 2 if up=='sort' else 1
            want = b'a\nb\nb\n' if up=='sort' else b'b\na\n'
            for down in ('uniq','sort'):
                with workspace(),boundary.deadline(cmd) as stack:
                    Path('source').write_bytes(b'b\nb\na\n')
                    Path('first').write_bytes(b'original')
                    Path('last').write_bytes(b'keep')
                    before = snapshot()
                    # Keep only the upstream process holding the write end after spawn.
                    args = ['-','last'] if down=='uniq' else ['-o','last','-']
                    sink = stack.enter_context(subprocess.Popen(command(down)+args,env=env,stdin=pipe,stdout=pipe,stderr=pipe))
                    stack.callback(sink.kill)
                    while sink.poll() is None and not boundary.waiting(sink.pid,read,0):
                        time.sleep(.001)
                    if sink.poll() is not None:
                        raise RuntimeError((down,sink.communicate()))
                    args = ['source','first'] if up=='uniq' else ['-o','first','source']
                    peer = stack.enter_context(subprocess.Popen(cmd+args,env=env,stdin=subprocess.DEVNULL,
                                                                stdout=sink.stdin,stderr=pipe))
                    stack.callback(peer.kill)
                    sink.stdin.close()
                    sink.stdin = None
                    stuck = False
                    while peer.poll() is None:
                        if blocked_lock(peer.pid,flock) and boundary.waiting(sink.pid,read,0):
                            stuck = True
                            peer.kill()
                            break
                        time.sleep(.001)
                    _,error = peer.communicate()
                    out,diag = sink.communicate()
                    after = snapshot()
                    saved = after.pop('last')
                    before.pop('last')
                    ok = (not stuck and peer.returncode==status and error==b'lock output directory: Linux errno 11\n'
                          and (sink.returncode,out,diag)==(0,b'',b'') and saved[-1]==b'' and before==after)
                    detail = stuck,peer.returncode,error,sink.returncode,out,diag,saved[-1],before==after
                    record(up,f'{index}-{down}',ok,detail)
                    retry = subprocess.run(cmd+args,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=4)
                    result = retry.returncode,retry.stdout,retry.stderr
                    after = snapshot()
                    new = after.pop('first')
                    before.pop('first')
                    before['last'] = saved
                    record(up,f'{index}-{down}-retry',result==(0,b'',b'') and new[-1]==want and after==before,
                           (result,new[-1],after==before))
        merge_aliases(command('sort'),index,workspace,snapshot,record,env)
        publication(stage,index,prefix,workspace,snapshot,record,env)


def publication(stage,index,prefix,workspace,snapshot,record,env):
    import socket,standard_cli
    def mode():
        standard_cli.fail_call(52 if os.uname().machine=='aarch64' else 91)
    def test(name,args,data=b'old',server=None):
        route = prefix.replace('rustbox-text','rustbox-env') if server else prefix
        exe,*rest = (route+name).split()
        cmd = [stage/exe,*rest,*args]
        with workspace(),boundary.deadline(cmd) as stack:
            Path('out').write_bytes(data)
            before = snapshot()
            directory = name=='split'
            p = stack.enter_context(subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                                    stderr=subprocess.PIPE,env=env,preexec_fn=None if directory else mode))
            stack.callback(p.kill)
            if server:
                with server.accept()[0] as conn:
                    request = b''
                    while b'\r\n\r\n' not in request:
                        part = conn.recv(4096)
                        if not part:
                            raise RuntimeError(request)
                        request += part
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nnew')
            streams = p.communicate()
            error = b'split: pin directory: Linux errno 2\n' if directory else b'set output mode: Linux errno 5\n'
            same = snapshot()==before
            record(name,f'{index}-publish',same and streams==(b'',error) and p.returncode==(2 if name=='sort' else 1),
                   (same,p.returncode,streams))
    test('sort',['-o','out','-'])
    test('split',['out','missing/x'])
    if index in (0,2):
        # Single group ext superblock in a private regular file.
        image = bytearray(65536)
        for offset,value in [(4,64),(20,1),(32,8192),(36,8192),(56,0x1ef53),(76,1),(104,1)]:
            image[1024+offset:1028+offset] = value.to_bytes(4,'little')
        test('e2label',['out','new'],image)
    for name,flag in [('curl','-o'),('wget','-O')]:
        with socket.socket() as server:
            server.bind(('127.0.0.1',0))
            server.listen()
            test(name,[flag,'out',f'http://127.0.0.1:{server.getsockname()[1]}/'],server=server)


def merge_aliases(cmd,index,workspace,snapshot,record,env):
    # Two full output buffers fit one input refill. Bound a broken self-append.
    def limit():
        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE,(196608,196608))
    for tag,args in [('stdin',['-m']),('link',['--merge','alias']),('second',['-m','empty','-']),
                     ('nul',['-zm','src']),('wide',['-m']+['empty']*32+['src']),
                     ('ordinary',['src']),('named',['-m','-o','src','src']),('separate',['-m','src'])]:
        with workspace():
            delim = b'\0' if tag=='nul' else b'\n'
            data = b'a'*32767+delim+b'b'*32767+delim
            src = Path('src')
            src.write_bytes(data)
            Path('empty').touch()
            if tag=='link':
                os.link(src,'alias')
            target = Path('out') if tag=='separate' else src
            target.touch()
            before = snapshot()
            with src.open('rb') as reader,target.open('ab') as sink:
                p = subprocess.run(cmd+args,stdin=reader,stdout=sink,stderr=subprocess.PIPE,
                                   env=env,timeout=8,preexec_fn=limit)
                got = p.returncode,p.stderr,reader.tell()
            after = snapshot()
            if tag in ('ordinary','named','separate'):
                saved,now = before.pop(str(target)),after.pop(str(target))
                ok = (got==(0,b'',0) and now[-1]==(data*2 if tag=='ordinary' else data)
                      and (now[0]!=saved[0])==(tag=='named') and now[1:5]==saved[1:5])
            else:
                ok = got==(2,b'input file is output file\n',0)
            record('sort',f'{index}-merge-{tag}',ok and before==after,(got,src.stat().st_size,before==after))
