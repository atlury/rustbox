"""Exact terminal command bytes, error prefixes and peer schedules."""
from contextlib import ExitStack
import fcntl, hashlib, os, resource, select, signal, struct, subprocess, tempfile, termios
import tty as terminal
import boundary
from standard_cli import fail_stdin_ioctl


# TCGETS includes the line discipline and two unused control bytes.
attributes = struct.Struct('=4IB19s')


def state(fd):
    return attributes.unpack(fcntl.ioctl(fd,termios.TCGETS,bytes(attributes.size)))


def sane(prior):
    i,o,c,l,line,cc = prior
    # Linux input flags cleared by sane: IUTF8 IXOFF IXANY IUCLC IGNCR INLCR IGNBRK.
    i = (i & ~0o55301) | termios.BRKINT | termios.ICRNL | termios.IMAXBEL
    o = (o & ~0xffff) | termios.OPOST | termios.ONLCR
    if not c & 0x100f0000:
        c |= (c & 0x100f) << 16  # implicit input speed follows output
    # Clear EXTPROC FLUSHO ECHOPRT TOSTOP NOFLSH ECHONL XCASE.
    # Set IEXTEN ECHOKE ECHOCTL ECHOK ECHOE ECHO ICANON ISIG.
    l = (l & ~0x115c4) | 0x8a3b
    defaults = bytes([3,28,127,21,4,0,1,0,17,19,26,0,18,15,23,22,0])
    return i,o,c|termios.CREAD,l,line,defaults+cc[17:]


settings = ('dec cooked -raw raw -cooked decctlq -decctlq cbreak -cbreak tabs -tabs crt ek '
            'lcase -lcase LCASE -LCASE nl -nl evenp -evenp parity -parity oddp -oddp '
            'pass8 -pass8 litout -litout').split()


def combinations(cmd,tty,env,full,result):
    window = struct.Struct('=4H')
    start = (24,80,640,480)
    original = state(tty)
    geometry = fcntl.ioctl(tty,termios.TIOCGWINSZ,bytes(window.size))
    chars = bytes(range(90,109))
    control = termios.CS8 | termios.CREAD | termios.B38400
    speed = control | (termios.B38400 << 16)

    def run(label,args,flags=(0,0,0),changed=(),cc=None,dimensions=start,out=b'',error=b'',fault=None,sink=False,extra=0,baud=control):
        def pack(bits,c,keys):
            return bits[0],bits[1],c,bits[2],0,keys
        initial = pack(flags,baud,chars)
        fcntl.ioctl(tty,termios.TCSETS,attributes.pack(*initial))
        fcntl.ioctl(tty,termios.TIOCSWINSZ,window.pack(*start))
        try:
            if state(tty)!=initial:
                raise ValueError('unexpected initial mode')
            p = subprocess.run(cmd+args,stdin=tty,stdout=full if sink else subprocess.PIPE,stderr=subprocess.PIPE,
                               env=env,timeout=5,preexec_fn=fail_stdin_ioctl(fault) if fault else None)
            actual = (p.returncode,p.stdout or b'',p.stderr,state(tty),
                      window.unpack(fcntl.ioctl(tty,termios.TIOCGWINSZ,bytes(window.size))))
        finally:
            fcntl.ioctl(tty,termios.TCSETS,attributes.pack(*original))
            fcntl.ioctl(tty,termios.TIOCSWINSZ,geometry)
        want = pack(changed,speed|extra,cc or chars) if changed else initial
        result(label,actual,(int(bool(error)),out,error,want,dimensions))

    # Expand the advertised combinations independently of the mode tables.
    dec = bytearray(chars)
    dec[0],dec[2],dec[3] = 3,127,21
    run('dec',['dec'],(0x800,1,0),(0,1,0xa10),bytes(dec))
    cooked = bytearray(chars)
    cooked[4],cooked[11] = 4,0
    raw = bytearray(chars)
    raw[5],raw[6] = 0,1
    for token in ('cooked','-raw'):
        run(token,[token],changed=(0x526,1,3),cc=bytes(cooked))
    for token in ('raw','-cooked'):
        run(token,[token],(0x7fff,5,15),(0x4000,4,8),bytes(raw))
    run('decctlq',['decctlq'],(0x800,0,0),(0,0,0))
    run('-decctlq',['-decctlq'],changed=(0x800,0,0))
    run('cbreak',['cbreak'],(0,0,10),(0,0,8))
    run('-cbreak',['-cbreak'],changed=(0,0,2))
    run('tabs',['tabs'],(0,0x1801,0),(0,1,0))
    run('-tabs',['-tabs'],changed=(0,0x1800,0))
    run('crt',['crt'],changed=(0,0,0xa10))
    run('ek',['ek'],changed=(0,0,0),cc=chars[:2]+bytes([127,21])+chars[4:])
    for token in ('lcase','LCASE'):
        run(token,[token],changed=(0x200,2,4))
        run('-'+token,['-'+token],(0x201,3,5),(1,1,1))
    run('nl',['nl'],(0x101,5,0),(1,1,0))
    run('-nl',['-nl'],(0xc1,0x29,0),(0x101,5,0))

    # A Linux PTY forces CS8 without PARENB but retains the other edits.
    invalid = b"stty: 'standard input': Invalid argument\n"
    for token in ('evenp','parity','oddp'):
        run(token,[token],changed=(0,0,0),error=invalid,extra=termios.PARODD if token=='oddp' else 0)
        run('-'+token,['-'+token],changed=(0,0,0))
    run('pass8',['pass8'],(0x21,1,0),(1,1,0))
    run('-pass8',['-pass8'],changed=(0x20,0,0),error=invalid)
    run('litout',['litout'],(0x21,1,0),(1,0,0))
    run('-litout',['-litout'],changed=(0x20,1,0),error=invalid)
    run('order',['intr','^A','dec','eof','^B','cooked','erase','^D'],changed=(0x526,1,0xa13),
        cc=bytes([3,91,4,21,4])+chars[5:11]+bytes([0])+chars[12:])
    run('sizes',['size','rows','33','size','cols','70','size','rows','0','columns','65535','size'],
        dimensions=(0,65535,640,480),out=b'24 80\n33 80\n33 70\n0 65535\n')
    run('queries',['size','speed','size'],out=b'24 80\n38400\n24 80\n')
    io = b"stty: 'standard input': Input/output error\n"
    full_display = (
        b'speed 38400 baud; rows 24; columns 80; line = 0;\n'
        b'intr = Z; quit = [; erase = \\; kill = ]; eof = ^; eol = e; eol2 = j; swtch = a;\n'
        b'start = b; stop = c; susp = d; rprnt = f; werase = h; lnext = i; discard = g;\n'
        b'min = 96; time = 95;\n'
        b'-parenb -parodd -cmspar cs8 -hupcl -cstopb cread -clocal -crtscts\n'
        b'-ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr -icrnl -ixon -ixoff\n'
        b'-iuclc -ixany -imaxbel -iutf8\n'
        b'-opost -olcuc -ocrnl -onlcr -onocr -onlret -ofill -ofdel nl0 cr0 tab0 bs0 vt0\nff0\n'
        b'-isig -icanon -iexten -echo -echoe -echok -echonl -noflsh -xcase -tostop\n'
        b'-echoprt -echoctl -echoke -flusho -extproc\n')
    no_space = b'stty: write error: No space left on device\n'
    for token,reply in [('size',b'24 80\n'),('speed',b'38400\n'),('-a',full_display),('--all',full_display)]:
        run(token,[token],out=reply)
        run(token+'-read',[token],error=io,fault=termios.TCGETS)
        run(token+'-output',[token],error=no_space,sink=True)
    run('split-speed',['speed'],baud=control|(termios.B115200 << 16),out=b'115200 38400\n')
    for label,args in [('size',['size']),('mixed',['speed','echo','size']),('all',['--all']),('a',['-a'])]:
        run('fail-'+label,args,error=io,fault=termios.TIOCGWINSZ)
    for token in settings:
        run(token+'-read',[token],error=io,fault=termios.TCGETS)
    batch = ['rows','32','echo','size']
    run('fail-window',batch,error=io,fault=termios.TIOCSWINSZ)
    run('fail-mode',batch,error=io,fault=termios.TCSETSW,dimensions=(32,80,640,480))
    run('fail-output',batch,changed=(0,0,8),dimensions=(32,80,640,480),
        error=no_space,sink=True)


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    clear = b'\x1b[H\x1b[2J'
    usage = b'clear [-x] | reset\n'
    invalid = b'unsupported terminal option\n'
    with workspace(), ExitStack() as stack:
        files()
        before = snapshot()
        idle,_ = boundary.pipe(stack)
        full = stack.enter_context(open('/dev/full','wb'))
        master,tty = os.openpty()
        stack.callback(os.close,master)
        stack.callback(os.close,tty)
        original = termios.tcgetattr(tty)
        for i,route in enumerate((['clear'],['rustbox-primitives','clear'],
                                  ['reset'],['rustbox-primitives','reset'],
                                  ['stty'],['rustbox-env','stty'],['rustbox-primitives','stty'],
                                  ['rustbox-primitives','rustbox-env','stty'])):
            exe = stage/route[0]
            cmd = [exe,*route[1:]]
            name = route[-1]
            print('TERMINAL',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())

            def result(label,got,want):
                ok = got==want and before==snapshot() and original==termios.tcgetattr(tty)
                record('terminal',f'{i}-{label}',ok,(got,want))

            def modes(reply):
                tests = [('read',termios.TCGETS),('set',termios.TCSETSW),('locked',None),('sane',None)]
                if name=='reset':
                    tests.insert(0,('probe',termios.TIOCGWINSZ))
                    tests.append(('sane-failed-write',None))
                else:
                    tests.append(('sane-high',None))
                for label,request in tests:
                    initial = state(tty)
                    # Start from opposite flag settings and nondefault characters.
                    high = label in ('sane-high','sane-failed-write')
                    altered = attributes.pack(0xffff*high,0xffff*high,initial[2]|termios.CLOCAL,
                                              0x1ffff*high,0,bytes(range(90,109)))
                    fcntl.ioctl(tty,termios.TCSETS,altered)
                    try:
                        prior = state(tty)
                        if label=='locked':
                            # Linux TIOCSLCKTRMIOS silently preserves ECHO during TCSETSW.
                            fcntl.ioctl(tty,0x5457,attributes.pack(0,0,0,termios.ECHO,0,bytes(19)))
                        p = subprocess.run(cmd,env=env,timeout=5,stdin=tty,stderr=subprocess.PIPE,
                                           stdout=full if label=='sane-failed-write' else subprocess.PIPE,
                                           preexec_fn=fail_stdin_ioctl(request) if request else None)
                        after = state(tty)
                    finally:
                        if label=='locked':
                            fcntl.ioctl(tty,0x5457,bytes(attributes.size))
                        fcntl.ioctl(tty,termios.TCSETS,attributes.pack(*initial))
                    if label=='locked':
                        partial = list(sane(prior))
                        partial[3] &= ~termios.ECHO
                        result(label,(p.returncode,p.stdout,p.stderr,after),
                               (1,b'',b"stty: 'standard input': Invalid argument\n",tuple(partial)))
                    elif request:
                        error = (b'reset: standard input: Linux errno 5\n' if label=='probe' else
                                 b"stty: 'standard input': Input/output error\n")
                        result(label,(p.returncode,p.stdout,p.stderr,after),(1,b'',error,prior))
                    else:
                        want = (0,reply,b'') if label!='sane-failed-write' else (1,b'',b'write: Linux errno 28\n')
                        result(label,(p.returncode,p.stdout or b'',p.stderr,after),(*want,sane(prior)))

                for refused in ([False,True] if name=='reset' else [True]):
                    blocked_update(cmd,reply,refused)

            def blocked_update(command,reply,refused,prefix=''):
                query = name=='stty' and not refused
                for close in (False,True):
                    action = '' if query else ('refused-' if refused else 'restored-')
                    label = prefix+action+('close' if close else 'drain')
                    with boundary.deadline((command,label)) as held:
                        initial = state(tty)
                        held.callback(fcntl.ioctl,tty,termios.TCSETS,attributes.pack(*initial))
                        terminal.setraw(tty)
                        prior = state(tty)
                        reader,writer,pad = boundary.filled(held)
                        task = held.enter_context(subprocess.Popen(command,env=env,stdin=tty,restore_signals=False,
                            stdout=subprocess.PIPE if refused else writer,
                            stderr=writer if refused else subprocess.PIPE,
                            preexec_fn=fail_stdin_ioctl(termios.TCSETSW) if refused else None))
                        held.callback(task.kill)
                        writer.close()
                        boundary.stalled(task,name,2 if refused else 1)
                        blocked = state(tty)
                        # A later successful update must survive either outcome of the first write.
                        peer = subprocess.run([stage/'stty','sane' if refused or query else '-echo'],env=env,
                                              stdin=tty,capture_output=True,timeout=4,check=True)
                        expected = list(sane(prior))
                        if not refused and not query:
                            expected[3] &= ~termios.ECHO
                        changed = state(tty)
                        if task.poll() is not None or peer.stdout or peer.stderr:
                            raise ValueError((command,label,peer))
                        if close:
                            reader.close()
                        data = b'' if close else boundary.drain(reader,pad)
                        out,err = task.communicate()
                        got = blocked,changed,state(tty),task.returncode,data,out or b'',err or b''
                    message = b"stty: 'standard input': Input/output error\n" if refused else reply
                    diag = b'write: Linux errno 32\n' if close and not refused else b''
                    if query and close:
                        diag = b'stty: write error: Broken pipe\n'
                    result(label,got,(prior if refused or query else sane(prior),tuple(expected),tuple(expected),
                                      int(refused or close),b'' if close else message,b'',diag))

            if name=='stty':
                combinations(cmd,tty,env,full,result)
                for token in settings:
                    blocked_update(cmd+[token],b'',True,token+'-')
                blocked_update(cmd+['size'],b'0 0\n',False,'size-')
                blocked_update(cmd+['speed'],b'38400\n',False,'speed-')
                cmd.append('sane')
                p = subprocess.run(cmd,stdin=idle,env=env,capture_output=True,timeout=5)
                result('pipe',(p.returncode,p.stdout,p.stderr),
                       (1,b'',b"stty: 'standard input': Inappropriate ioctl for device\n"))
                modes(b'')
                continue

            def run(label,args,want,**opts):
                p = subprocess.run(cmd+args,env=env,timeout=5,stdin=opts.pop('stdin',idle),
                                   stdout=opts.pop('stdout',subprocess.PIPE),
                                   stderr=opts.pop('stderr',subprocess.PIPE),**opts)
                result(label,(p.returncode,p.stdout or b'',p.stderr or b''),want)

            default = clear+b'\x1b[3J' if name=='clear' else b'\x1bc'
            actions = [('default',[],default),('help',['--help'],usage)]
            if name=='clear':
                actions.append(('short',['-x'],clear))
            else:
                run('short',['-x'],(1,b'',invalid))
            for label,args in [('empty',['']),('dash',['--']),('operand',['file']),('long',['--version']),
                               ('abbrev',['--hel']),('upper',['-X']),('byte',[b'-\xff']),('twice',['-x','-x']),
                               ('extra',['--help','-x']),('after',['-x','--help']),('many',['-x']*4096)]:
                run(label,args,(1,b'',invalid),stdin=tty)
            run('diagnostic',['bad'],(1,b'',b''),stderr=full)
            run('both',[],(1,b'',b''),stdout=full,stderr=full)

            def limited(label,args,expected,diagnostic=False):
                for count in range(len(expected)):
                    def limit():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
                    with tempfile.TemporaryFile() as sink:
                        streams = {'stderr':sink} if diagnostic else {'stdout':sink}
                        error = b'' if diagnostic else b'write: Linux errno 27\n'
                        run(f'{label}-{count}',args,(1,b'',error),preexec_fn=limit,**streams)
                        sink.seek(0)
                        if sink.read()!=expected[:count]:
                            raise ValueError(('wrong prefix',cmd,label,count))

            for label,args,expected in actions:
                run(label,args,(0,expected,b''))
                run(label+'-full',args,(1,b'',b'write: Linux errno 28\n'),stdout=full)
                limited(label,args,expected)
                with boundary.deadline((cmd,label,'pty')):
                    terminal.setraw(tty)
                    try:
                        raw = termios.tcgetattr(tty)
                        p = subprocess.run(cmd+args,env=env,stdin=idle,stdout=tty,stderr=subprocess.PIPE,timeout=5)
                        data = b''
                        while len(data)<len(expected) and select.select([master],[],[],2)[0]:
                            block = os.read(master,4096)
                            if not block:
                                break
                            data += block
                        same = termios.tcgetattr(tty)==raw
                    finally:
                        termios.tcsetattr(tty,termios.TCSANOW,original)
                    result(label+'-pty',(p.returncode,data,p.stderr,same),(0,expected,b'',True))
                if label!='default' or name=='clear':
                    run(label+'-tty',args,(0,expected,b''),stdin=tty)

            limited('invalid',['bad'],invalid,True)
            if name=='reset':
                modes(default)

            for label,args,expected in actions+[('invalid',['bad'],invalid)]:
                fd = 2 if label=='invalid' else 1
                for order in ('drain','close','nonblock','signal'):
                    with boundary.deadline((cmd,label,order)) as held:
                        reader,writer,pad = boundary.filled(held)
                        if order=='nonblock':
                            os.set_blocking(writer.fileno(),False)
                        task = held.enter_context(subprocess.Popen(cmd+args,env=env,stdin=idle,
                                    stdout=writer if fd==1 else subprocess.PIPE,
                                    stderr=writer if fd==2 else subprocess.PIPE,restore_signals=order=='signal'))
                        held.callback(task.kill)
                        writer.close()
                        if order=='nonblock':
                            task.wait(timeout=4)
                        else:
                            boundary.stalled(task,name,fd)
                            other = [] if label=='help' else ['--help']
                            peer = subprocess.run(cmd+other,env=env,stdin=idle,capture_output=True,timeout=4)
                            if (peer.returncode,peer.stdout,peer.stderr,task.poll())!=(0,default if not other else usage,b'',None):
                                raise ValueError(('peer',peer))
                        if order in ('signal','close'):
                            reader.close()
                        data = b'' if reader.closed else boundary.drain(reader,pad)
                        out,err = task.communicate(timeout=4)
                        got = task.returncode,data,out if fd==2 else err
                        want = {'drain':(int(fd==2),expected,b''),'signal':(-signal.SIGPIPE,b'',b''),
                                'close':(1,b'',b'write: Linux errno 32\n' if fd==1 else b''),
                                'nonblock':(1,b'',b'write: Linux errno 11\n' if fd==1 else b'')}[order]
                        result(label+'-'+order,got,want)

            # Both complete replies fit in PIPE_BUF. Observe two blocked writes
            # before allowing either caller to put bytes into the shared pipe.
            with boundary.deadline((cmd,'shared')) as held:
                reader,writer,pad = boundary.filled(held)
                jobs = []
                for args in ([],['--help']):
                    task = held.enter_context(subprocess.Popen(cmd+args,env=env,stdin=idle,
                                                               stdout=writer,stderr=subprocess.PIPE))
                    held.callback(task.kill)
                    jobs.append(task)
                writer.close()
                for task in jobs:
                    boundary.stalled(task,name,1)
                data = boundary.drain(reader,pad)
                statuses = [(task.wait(),task.stderr.read()) for task in jobs]
                result('shared',(data in (default+usage,usage+default),statuses),(True,[(0,b''),(0,b'')]))
