"""Observe command and descendant exit independently of timeout's stderr."""
import fcntl, hashlib, os, pty, select, signal, subprocess, sys, termios, time
from pathlib import Path
from boundary import deadline, drain, filled, waiting

term = b"timeout: sending signal TERM to command '/bin/sh'\n"
kill = term.replace(b'TERM',b'KILL')


def observe(stack,pid):
    fd = os.pidfd_open(pid)
    stack.callback(os.close,fd)
    poll = select.poll()
    poll.register(fd,select.POLLIN)
    def cleanup():
        if not poll.poll(0):
            try:
                signal.pidfd_send_signal(fd,signal.SIGKILL)
            except ProcessLookupError:
                pass
    stack.callback(cleanup)
    return fd,poll


def delivery(cmd,env,foreground,action,sink):
    flags = ['-f'] if foreground else []
    flags += {'term':[], 'grace':['-k','.05'], 'kill':['-s','KILL']}[action]
    notice = {'term':term, 'grace':term+kill, 'kill':kill}[action]
    status = 124 if action=='term' else 137 if foreground else -signal.SIGKILL
    # The direct child holds a read open. A background child distinguishes
    # group delivery from a signal sent only to the shell.
    script = "trap '' TERM; " if action=='grace' else ''
    script += '/bin/busybox sleep 60 </dev/null >/dev/null 2>&1 & echo $$ $!; read line'
    args = [*cmd,'-v',*flags,'60','/bin/sh','-c',script]
    with deadline(args) as stack:
        reader,writer,pad = filled(stack)
        if sink=='nonblock':
            os.set_blocking(writer.fileno(),False)
        task = stack.enter_context(subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                                    stderr=writer,env=env,restore_signals=False))
        stack.callback(task.kill)
        writer.close()
        direct,descendant = map(int,task.stdout.readline().split())
        _,child = observe(stack,direct)
        _,peer = observe(stack,descendant)
        if sink=='disconnect':
            reader.close()
        task.send_signal(signal.SIGALRM)
        # Never service the diagnostic stream until after the exit check.
        exited = bool(child.poll(1000))
        scope = not peer.poll(0) if foreground else bool(peer.poll(1000 if exited else 0))
        if sink=='nonblock':
            # Group KILL can leave the reporter running after the monitor
            # exits. Keep the pipe full until the last writer closes it.
            closed = select.poll()
            closed.register(reader,select.POLLHUP)
            if not any(mask & select.POLLHUP for _,mask in closed.poll()):
                raise RuntimeError('missing diagnostic pipe hangup')
        err = b'' if reader.closed else drain(reader,pad)
        got = task.wait(),task.stdout.read(),err,exited,scope
        return got==(status,b'',notice if sink=='drain' else b'',True,True),got


def failed_writer(cmd,env):
    # Only the new implementation has a reporter. Wait for the monitor
    # to finish setup and identify the writer by excluding the known child.
    args = [*cmd,'-v','-f','-k','.05','60','/bin/sh','-c',"trap '' TERM; echo $$; read line"]
    with deadline(args) as stack:
        task = stack.enter_context(subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                                    stderr=subprocess.PIPE,env=env))
        stack.callback(task.kill)
        direct = int(task.stdout.readline())
        _,child = observe(stack,direct)
        nr = '137' if os.uname().machine=='aarch64' else '128'
        while not waiting(task.pid,nr):
            if task.poll() is not None:
                raise RuntimeError(('monitor exited',task.returncode))
            time.sleep(.001)
        path = Path(f'/proc/{task.pid}/task/{task.pid}/children')
        writers = set(map(int,path.read_text().split()))-{direct}
        if len(writers)!=1:
            return False,('expected a writer',writers)
        fd,worker = observe(stack,writers.pop())
        signal.pidfd_send_signal(fd,signal.SIGKILL)
        if not worker.poll(1000):
            raise RuntimeError('writer did not exit')
        task.send_signal(signal.SIGALRM)
        exited = bool(child.poll(1000))
        got = task.wait(),task.stdout.read(),task.stderr.read(),exited
        return got==(137,b'',b'',True),got


def terminal():
    os.setsid()
    fcntl.ioctl(0,termios.TIOCSCTTY,0)


def check(stage,workspace,files,snapshot,record,env):
    for name in ('timeout','rustbox-env','rustbox-primitives'):
        binary = (stage/name).resolve(strict=True)
        print('TIMER',os.uname().machine,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace():
        files()
        before = snapshot()
        for i,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            cmd = [*route,'timeout']
            cmd[0] = stage/cmd[0]

            def result(label,ok,detail):
                record('timeout',str(i)+'-'+label,ok and snapshot()==before,detail)

            for mode in ('foreground','group'):
                for action,sink in [('term','drain'),('grace','drain'),('kill','drain'),
                                    ('grace','disconnect'),('grace','nonblock')]:
                    result('-'.join((mode,action,sink)),*delivery(cmd,env,mode=='foreground',action,sink))

            result('writer',*failed_writer(cmd,env))
            timed = subprocess.run([*cmd,'-v','-p','.15','/bin/busybox','sleep','60'],
                                   env=env,capture_output=True,timeout=5)
            observed = timed.returncode,timed.stdout,timed.stderr
            result('expiry',observed==(143,b'',term.replace(b'/bin/sh',b'/bin/busybox')),observed)

            def run(label,args,out,**opts):
                p = subprocess.run([*cmd,'-v','-k','.05','2',*args],env=env,capture_output=True,timeout=5,**opts)
                got = p.returncode,p.stdout,p.stderr
                result(label,got==(0,out,b''),got)

            run('session',[sys.executable,'-c','import os; os.setsid(); print("session")'],b'session\n')
            master,slave = pty.openpty()
            try:
                os.write(master,b'terminal\n')
                run('tty',['/bin/sh','-c','read s; echo "$s"'],b'terminal\n',stdin=slave,preexec_fn=terminal)
            finally:
                os.close(slave)
                os.close(master)
