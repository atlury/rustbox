"""Reproduce a directory-lock cycle while a downstream reader waits for EOF."""
from pathlib import Path
import fcntl,hashlib,os,subprocess,time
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
