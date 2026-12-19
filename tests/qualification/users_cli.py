"""Live and named session databases in the disposable Linux guest."""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import errno, fcntl, hashlib, os, re, resource, signal, struct, subprocess, tempfile, termios, time
import boundary
from standard_cli import fail_call


def who_reports(test,row,db,full):
    # Put the records in file order, including ignored types and a blank user.
    def process(kind,pid,line):
        block = bytearray(row(b'ignored',kind,pid,line))
        block[40:44] = b'xy42'
        struct.pack_into('<hh',block,332,-1,17)
        return block
    user = bytearray(row(b'amy',line=b'pts/zz'))
    user[76:84] = b'server:0'
    records = (row(kind=0)+row(kind=2)+row(kind=1,pid=ord('N')*256+ord('3'))+
               row(kind=4)+row(kind=3)+process(5,51,b'init')+process(6,61,b'tty1')+
               row(b' ')+user+process(8,81,b'tty2')+row(kind=9))
    # Fixed column widths for the selected layout. No device exists for pts/zz.
    boot = b'         system boot  Jan  1 00:00\n'
    change = b'         clock change Jan  1 00:00\n'
    level = b'         run-level 3  Jan  1 00:00'+b' '*19+b'last=S\n'
    init = b'         init         Jan  1 00:00'+b' '*16+b'51 id=xy42\n'
    login = b'LOGIN    tty1         Jan  1 00:00'+b' '*16+b'61 id=xy42\n'
    dead = b'         tty2         Jan  1 00:00'+b' '*16+b'81 id=xy42  term=-1 exit=17\n'
    short = b'amy      pts/zz       Jan  1 00:00 (server:0)\n'
    active = b'amy      pts/zz       Jan  1 00:00   ?'+b' '*13+b'0 (server:0)\n'
    marked = b'amy      ? '+short[9:]
    header = b'NAME       LINE         TIME         IDLE          PID COMMENT  EXIT\n'
    entire = (b'  '+boot+b'  '+level+b'  '+change+b'  '+init+b'LOGIN  '+login[5:]+
              b'amy      ? '+active[9:]+b'  '+dead)
    for label,args,want in (
        ('short','--short',short),('message','--message',marked),('mesg','--mesg',marked),
        ('writable','--writable',marked),('state','-T',marked),('write','-w',marked),
        ('short-heading','-sH',b'NAME     LINE         TIME         COMMENT\n'+short),
        ('boot','--boot',boot),('time','--time',change),('runlevel','--runlevel',level),
        ('process','--process',b'         init         Jan  1 00:00'+b' '*9+b'51 id=xy42\n'),('login','--login',login),
        ('dead','--dead',dead),('users','--users',active),('all','--all',entire),
        ('bundle','-dlp',init+login+dead),('short-dead','-sd',dead),
        ('heading','--heading --all',header+entire),('all-short','-asH',header+entire)):
        test('rows-'+label,records,want,args=[*args.split(),db])
    test('rows-tail',records+b'x',error=b'truncated utmp record\n',args=['-aH',db])
    test('rows-sink',records,error=b'write: Linux errno 28\n',args=['-aH',db],stdout=full)
    # Widths are minima in bytes. A full field need not end with NUL.
    name,line,host = b'\xff'*32,b'x'*32,b'y'*252+b':0.1'
    wide = bytearray(row(name,pid=-2147483648,line=line))
    wide[76:332] = host
    base = name+b' '+line+b' Jan  1 00:00'
    test('rows-wide',wide,base+b' ('+host+b')\n',args=['-s',db])
    test('rows-signed',wide,base+b'   ?    -2147483648 ('+host+b')\n',args=['-u',db])
    test('rows-no-idle',wide,base+b' ('+host+b')\n',args=['-su',db])
    hidden = bytearray(row(b'pat\0extra',line=b'abc\0tail'))
    hidden[76:84] = b':0\0extra'
    test('rows-nul',hidden,b'pat      abc          Jan  1 00:00 (:0)\n',args=[db])
    padded = process(5,2147483647,b'init')
    padded[40:44] = b'a\t  '
    test('rows-trim',padded,b'         init         Jan  1 00:00 2147483647 id=a\t\n',args=['-p',db])
    return records,header+entire


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    size = {'aarch64':400,'x86_64':384}[arch]
    fixture = Path('/clock-'+stage.parts[1])
    print('CLOCK',arch,stage.parts[1],hashlib.sha256(fixture.read_bytes()).hexdigest())
    db = Path('/var/run/utmp')
    db.parent.mkdir(parents=True,exist_ok=True)
    if os.path.lexists(db):
        raise ValueError('requires an unused guest session database')

    def row(name=b'tess',kind=7,pid=0,line=b'',sec=0):
        if len(name)>32 or len(line)>32:
            raise ValueError(name)
        block = bytearray(size)
        block[:2] = kind.to_bytes(2,'little')
        block[4:8] = pid.to_bytes(4,'little',signed=True)
        block[8:8+len(line)] = line
        block[44:44+len(name)] = name
        start,width = (344,8) if size==400 else (340,4)
        block[start:start+width] = sec.to_bytes(width,'little',signed=True)
        return bytes(block)

    def buffered(stream):
        return int.from_bytes(fcntl.ioctl(stream,termios.FIONREAD,bytes(4)),'little')

    sessions = (row(b'zed  ')+row(b'amy')+row(b'former',8)+row(b'')+row(b'amy')+
                row(b'gone',pid=2147483647)+row(b'live',pid=os.getpid())+row(b'era',pid=-1))
    short = b'truncated utmp record\n'
    with workspace(), ExitStack() as stack, open('/dev/full','wb') as full:
        master,slave = os.openpty()
        stack.callback(os.close,master)
        stack.callback(os.close,slave)
        terminal = os.fsencode(os.ttyname(slave)).removeprefix(b'/dev/')
        files()
        Path('-old').write_bytes(sessions)
        Path('-').write_bytes(row(b'literal'))
        Path('archive').write_bytes(row(b'next'))
        before = snapshot()
        for i,route in enumerate((['users'],['rustbox-env','users'],['rustbox-primitives','users'],
                                  ['rustbox-primitives','rustbox-env','users'])):
            exe = stage/route[0]
            cmd = [exe,*route[1:]]
            print('USERS',arch,stage.parts[1],i,exe.name,hashlib.sha256(exe.resolve().read_bytes()).hexdigest())

            def test(label,data,output=b'',error=b'',args=(),command=cmd,**opts):
                with ExitStack() as owned:
                    if data is not None:
                        with db.open('xb') as f:
                            owned.callback(db.unlink)
                            f.write(data)
                        inode = db.stat().st_ino
                    p = subprocess.run([*command,*args],env=opts.pop('env',env),timeout=5,stdin=opts.pop('stdin',subprocess.DEVNULL),
                                       stdout=opts.pop('stdout',subprocess.PIPE),stderr=subprocess.PIPE,**opts)
                    got = p.returncode,p.stdout or b'',p.stderr
                    intact = (not db.exists() if data is None else
                              db.stat().st_ino==inode and db.read_bytes()==data)
                    want = int(bool(error)),output,error
                    matches = output.fullmatch(got[1]) if isinstance(output,re.Pattern) else got[1]==output
                    ok = got[0]==want[0] and got[2]==error and bool(matches)
                    record('users',f'{i}-{label}',ok and intact and snapshot()==before,(got,want))

            def report(label,ok,detail):
                record('users',f'{i}-{label}',ok and not db.exists() and snapshot()==before,detail)
            usage = b'users [FILE]\nPrint sorted login names, once per active session.\n'
            boundary.session_options(cmd,env,test,report,usage,full)
            test('marker',row(),b'tess\n',args=['--'])
            test('literal',None,b'literal\n',args=['-'])
            test('missing',None)
            test('named-missing',None,error=b'pin login database: Linux errno 2\n',args=[db])
            test('extra',None,error=b'users: extra operand\n',args=['archive','archive'])
            test('directory',None,error=b'expected a regular file, FIFO or null device\n',args=['dir'])
            test('empty',b'')
            test('inactive',row(kind=6)+row(b'')+row(kind=8))
            test('live',sessions,b'amy amy era live zed\n')
            test('explicit',sessions,b'amy amy era gone live zed\n',args=[db])
            test('dash',None,b'amy amy era gone live zed\n',args=['--','-old'])
            test('bytes',row(b'\xff')+row(b'a\0tail')+row(b'A')+row(b'x'*32),b'A a '+b'x'*32+b' \xff\n')
            # The first entry would be printable. An inconclusive probe
            # for the next one must fail before publishing any result.
            def probe(error=errno.EIO):
                fail_call({'aarch64':129,'x86_64':62}[arch],error=error)
            mixed = row(b'amy')+row(b'gone',pid=2147483647)
            def invoke(name):
                return [*cmd[:-1],name] if i else [stage/name]

            def implicit(label,request,path,out):
                name,*args = request.split()
                with boundary.input_fixture(path) as inode:
                    got = boundary.fifo_readers([*invoke(name),*args],path,env,subprocess.DEVNULL)
                    ok = path.is_fifo() and path.stat().st_ino==inode
                report(label,ok and got==(0,out,b''),got)

            passwd,group = Path('/etc/passwd'),Path('/etc/group')
            implicit('passwd-short','pinky -f',passwd,b'')
            unknown = b'Login name: '+b'amy'.ljust(28)+b'In real life:  ???\n'
            implicit('passwd-long','pinky -lbhp amy',passwd,unknown)
            with boundary.input_fixture(passwd,b'amy:x:7:8:First:/home/amy:/bin/sh\n'):
                replacement = b'amy:x:7:8:Second:/home/amy:/bin/sh\n'
                header = b'Login name: '+b'amy'.ljust(28)+b'In real life:  '
                ok,got = boundary.pinned_replacement([*invoke('pinky'),'-lbhp','amy'],env,passwd,replacement,
                        header+b'First\n\n',header+b'Second\n\n',stdin=subprocess.DEVNULL)
            report('passwd-replace',ok,got)
            implicit('tty-group','who -T',group,b'')
            implicit('count-group','who -q',group,b'\n# users=0\n')
            with ExitStack() as held:
                stat = boundary.private_proc(held)/'stat'
                implicit('count-stat','who -q',stat,b'\n# users=0\n')
                implicit('boot-stat','who -b',stat,b'')
                stat.write_bytes(b'cpu 1 2 3\nbtime 946684800\n')
                test('boot-regular',None,b'         system boot  Jan  1 00:00\n',command=invoke('who'),args=['-b'])
            # Explicit session input can still be a FIFO at an implicit path.
            with boundary.input_fixture(group) as inode, boundary.deadline(cmd) as held:
                task = held.enter_context(subprocess.Popen([*cmd,group],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                held.callback(task.kill)
                with group.open('wb') as w:
                    w.write(row(b'peer'))
                got = task.communicate()
                ok = task.returncode==0 and got==(b'peer\n',b'') and group.stat().st_ino==inode
            report('explicit-group',ok,got)

            expected = (1,b'',b'expected regular login database\n')
            # A default session database cannot rely on an external FIFO writer.
            for request in ('users','who','who -q','who -m','who am i','uptime','pinky'):
                app,*args = request.split()
                os.mkfifo(db)
                try:
                    inode = db.stat().st_ino
                    got = boundary.fifo_readers([*invoke(app),*args],db,env)
                    ok = db.is_fifo() and db.stat().st_ino==inode
                finally:
                    db.unlink()
                report(request.replace(' ','-')+'-fifo',ok and got==expected,got)

            who = invoke('who')
            def who_test(label,*args,**opts):
                test('who-'+label,*args,command=who,**opts)
            def who_report(label,ok,detail):
                report('who-'+label,ok,detail)
            boundary.session_options(who,env,who_test,who_report,
                b'who [OPTION]... [FILE | am i]\nDisplay login and system records.\n',full,help_prefix='hel')
            who_test('ambiguous',None,args=['--h'],error=b'ambiguous long option\n')
            who_test('attached-count',None,args=['--count=1'],error=b'unexpected option argument\n')
            who_test('extra',b'x',args=['-q','am','i','file'],error=b'who: extra operand\n')
            for label,args in (('two-files',['archive','-old']),('bad-am',['am','guest']),('bad-i',['other','i'])):
                test(label,b'x',args=['--',*args],error=b'who: extra operand\n',command=who)
            rows = row(b'wrong',line=b'other/'+terminal)+row(b'amy',line=terminal)
            listing = b'amy      '+terminal.ljust(12)+b' Jan  1 00:00\n'
            test('mine',rows,listing,args=['-m'],command=who,stdin=slave)
            test('am-i',rows,listing,args=['am','i'],command=who,stdin=slave)
            test('mine-count',rows,b'amy\n# users=1\n',args=['-mq'],command=who,stdin=slave)
            test('mine-no-tty',rows,args=['-m'],command=who)
            test('mine-read',rows+b'x',error=short,args=['-m'],command=who,stdin=slave)

            # Only an idle column needs the current time. Record timestamps
            # and session counts must still work if CLOCK_REALTIME fails.
            def clock(label,data,output=b'',*,args=(),command=who,**opts):
                test('clock-'+label,data,output,args=args,command=command,env=dict(env,TEST_CLOCK='w'),
                     executable=fixture,**opts)
            person = row(b'amy',line=b'pts/zz')
            names = b'amy\n# users=1\n'
            clock('quick',person,names,args=['-q'])
            clock('named',mixed,b'amy gone\n# users=2\n',args=['--count',db])
            clock('all',person,names,args=['-qaH'])
            clock('mine',rows,names,args=['-mq'],stdin=slave)
            clock('late',person+b'x',args=['-q'],error=short)
            clock('sink',person,args=['-q'],stdout=full,error=b'write: Linux errno 28\n')
            clock('plain',person,b'amy      pts/zz       Jan  1 00:00\n')
            clock('short',person,b'amy      pts/zz       Jan  1 00:00\n',args=['-su'])
            clock('boot',row(kind=2),b'         system boot  Jan  1 00:00\n',args=['-b',db])
            clock('idle',person,args=['-u'],error=b'cannot read clock\n')
            clock('pinky',person,b'amy      ?pts/zz   Jan  1 00:00\n',args=['-fq'],command=invoke('pinky'))
            clock('pinky-idle',person,args=['-f'],command=invoke('pinky'),error=b'cannot read clock\n')

            blank = row(b' '*32)+row(b'  ')+row(b'\t\r\n\f')
            padding = blank+row(b'amy')+row(b'zed  ')
            test('metadata',row(),error=b'fstat: Linux errno 5\n',
                 preexec_fn=lambda:fail_call(80 if arch=='aarch64' else 5))
            test('padding',padding,b'amy zed\n')
            test('named-padding',padding,b'amy zed\n',args=[db])
            test('padding-probe',row(b' ',pid=os.getpid()),preexec_fn=probe)
            test('who-padding',blank,command=invoke('who'))
            test('count-padding',padding,b'amy zed\n# users=2\n',command=invoke('who'),args=['-q'])
            test('pinky-padding',blank,command=invoke('pinky'),args=['-f'])
            count = re.compile(rb' \d\d:\d\d:\d\d  up [^\n]*,  2 users(?:,  load average: [0-9., ]+)?\n')
            # Signed native seconds are shared by the session readers and utmpdump.
            seconds = [-2147483648,-1,0,2147483647]
            if size==400:
                seconds += [-2208988801,2147483648,4107542400]
            stamps = [time.strftime('%b %e %H:%M',time.gmtime(t)).encode() for t in seconds]
            people = b''.join(row(line=b'pts/zz',sec=t) for t in seconds)
            boots = b''.join(row(b'',kind=2,sec=t) for t in seconds)
            test('who-time',people,b''.join(b'tess     pts/zz       '+t+b'\n' for t in stamps),command=invoke('who'))
            test('who-boot',boots,b''.join(b'         system boot  '+t+b'\n' for t in stamps),
                 command=invoke('who'),args=['-b',db])
            # The minimum signed timestamp must not select an inferred second boot.
            minimum = -(1 << (63 if size==400 else 31))
            stamp = time.strftime('%b %e %H:%M',time.gmtime(minimum % (146097*86400))).encode()
            test('who-minimum',row(b'',kind=2,sec=minimum),b'         system boot  '+stamp+b'\n',
                 command=invoke('who'),args=['-b'])
            test('pinky-time',people,b''.join(b'tess     ?pts/zz   '+t+b'\n' for t in stamps),
                 command=invoke('pinky'),args=['-fq'])
            test('uptime-padding',padding,count,command=invoke('uptime'))
            for name in ('users','who','uptime'):
                test(name+'-probe',mixed,error=b'session probe: Linux errno 5\n',
                     command=invoke(name),preexec_fn=probe)
            test('count-probe',mixed,error=b'session probe: Linux errno 5\n',
                 command=invoke('who'),args=['-q'],preexec_fn=probe)
            test('denied',row(pid=os.getpid()),b'tess\n',preexec_fn=lambda:probe(errno.EPERM))
            test('archive-probe',mixed,b'amy gone\n',args=[db],preexec_fn=probe)
            test('partial',row()[:-1],error=short)
            test('late',sessions+b'x',error=short,args=[db])
            # Only the retry after a one-byte tail requests size-1 bytes.
            # A completed record must survive in streaming output alone.
            def fail_tail():
                fail_call(63 if arch=='aarch64' else 0,read_size=size-1)

            io_error = b'read: Linux errno 5\n'
            for name in ('users','who','uptime','pinky'):
                test(name+'-read',row()+b'x',error=io_error,command=invoke(name),preexec_fn=fail_tail)
            test('count-read',row()+b'x',error=io_error,command=invoke('who'),args=['-q'],preexec_fn=fail_tail)
            quick = [*who,'-q']
            live = b'zed amy amy live era\n# users=5\n'
            archive = b'zed amy amy gone live era\n# users=6\n'
            test('count-live',sessions,live,command=quick)
            test('count-named',sessions,archive,command=quick,args=['--','-old'],preexec_fn=probe)
            who_test('count-empty',None,b'\n# users=0\n',args=['--count'])
            who_test('count-missing',None,args=['-q',db],error=b'pin login database: Linux errno 2\n')
            who_test('count-all',sessions,live,args=['-qaH'])
            who_test('count-aliases',sessions,live,args=['--heading','--all','--co','-qq','--lookup'])
            who_test('count-interspersed',None,b'next\n# users=1\n',args=['archive','--count'])
            who_test('count-dash',None,b'literal\n# users=1\n',args=['-q','-'])
            who_test('count-bytes',row(b'\xff')+row(b'a\0tail')+row(b'b'*32),
                     b'\xff a '+b'b'*32+b'\n# users=3\n',args=['--count'])
            who_test('count-ten',row(b'u')*10,b'u '*9+b'u\n# users=10\n',args=['-q'])
            who_test('count-am-i',rows,names,args=['--count','am','i'],stdin=slave)
            who_test('count-no-tty',rows,b'\n# users=0\n',args=['-qm'])
            who_test('count-mine-named',rows,names,args=['-mq',db],stdin=slave)
            def limited(label,length,data,expected,**opts):
                def limit():
                    signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                    resource.setrlimit(resource.RLIMIT_FSIZE,(length,length))
                with tempfile.TemporaryFile() as prefix:
                    test(label,data,error=b'write: Linux errno 27\n',stdout=prefix,preexec_fn=limit,**opts)
                    prefix.seek(0)
                    if prefix.read()!=expected[:length]:
                        raise ValueError(('wrong prefix before failed output',label))

            for label,length in (('names',1),('total',archive.index(b'\n')),('end',len(archive)-1)):
                limited('count-'+label,length,None,archive,command=quick,args=['--','-old'])
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                peer,bad = boundary.paired([*quick,'--','-old'],b'',env,1,True,order)
                ok = peer==[0,archive,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()]
                report('count-'+order,ok,(peer,bad))
            for label,args,want in (('live',quick,live),('named',quick+[db],archive)):
                with boundary.input_fixture(db,sessions):
                    ok,detail = boundary.pinned_replacement(args,env,db,row(b'peer'),want,b'peer\n# users=1\n')
                report('count-'+label+'-replace',ok,detail)
            records,listing = who_reports(who_test,row,db,full)
            display = [*who,'-aH',db]
            def report_io(prefix,command,data,want,first):
                test(prefix+'read',data+b'x',command=command,error=io_error,preexec_fn=fail_tail)
                host = want.index(b'server:0')
                cuts = [(first,1),('host',host+2),('display',host+7),('newline',want.index(b'\n',host)),
                        ('end',len(want)-1)]
                if want[host+8:host+9]==b')':
                    cuts.append(('suffix',host+8))
                for label,length in cuts:
                    limited(prefix+label,length,data,want,command=command)
                for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                    with boundary.input_fixture(db,data) as inode:
                        peer,bad = boundary.paired(command,b'',env,1,True,order)
                        intact = db.stat().st_ino==inode and db.read_bytes()==data
                    ok = peer==[0,want,b''] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()]
                    report(prefix+order,ok and intact,(peer,bad))

            report_io('rows-',display,records,listing,'header')
            with boundary.input_fixture(db,records):
                header = listing.splitlines(keepends=True)[0]
                ok,detail = boundary.pinned_replacement(display,env,db,row(kind=0),listing,header)
            report('rows-replace',ok,detail)
            pinky = invoke('pinky')
            remote = b'amy      ?pts/zz   ?????  Jan  1 00:00 server:0\n'
            test('pinky-remote',records,remote,command=pinky,args=['-fw'])
            test('pinky-local',records,remote.removesuffix(b' server:0\n')+b'\n',command=pinky,args=['-fi'])
            test('pinky-select',records*2,remote*2,command=pinky,args=['-lfws','other','amy','amy'])
            test('pinky-skip',records,command=pinky,args=['-fw','am'])
            report_io('remote-',pinky+['-fw'],records*2,remote*2,'line')
            with boundary.input_fixture(db,records*2):
                ok,detail = boundary.pinned_replacement(pinky+['-fw'],env,db,row(kind=0),remote*2,b'')
            report('remote-replace',ok,detail)
            if 'rustbox-env' not in route:
                line = (b'[7] [00000] [    ] [tess    ] [            ] [                    ] '
                        b'[0.0.0.0        ] [1970-01-01T00:00:00,000000+00:00]\n')
                dump = invoke('utmpdump')
                test('dump',row(),line,command=dump,args=[db])
                test('dump-short',row()+b'x',line,short,command=dump,args=[db])
                test('dump-read',row()+b'x',line,io_error,command=dump,args=[db],preexec_fn=fail_tail)
                test('dump-write',row()+b'x',error=b'write: Linux errno 28\n',
                     command=dump,args=[db],stdout=full,preexec_fn=fail_tail)
            test('sink',sessions,error=b'write: Linux errno 28\n',stdout=full)
            for label,length in (('space',3),('middle',5),('newline',7)):
                limited(label,length,row(b'zed')+row(b'amy'),b'amy zed\n',args=[db])

            with tempfile.TemporaryDirectory(dir=db.parent) as tmp:
                named = Path(tmp)/'records'
                named.write_bytes(sessions)
                ok,detail = boundary.pinned_replacement([*cmd,named],env,named,row(b'peer'),
                                                        b'amy amy era gone live zed\n',b'peer\n')
                report('named-replace',ok,detail)

            # A peer sees the replacement FIFO while the first reader is
            # stopped by a write lease on the original regular file.
            with ExitStack() as held:
                db.write_bytes(sessions)
                held.callback(db.unlink)
                with boundary.pinned(cmd,env,db) as (file,task):
                    db.unlink()
                    os.mkfifo(db)
                    inode = db.stat().st_ino
                    peer = subprocess.run(cmd,env=env,capture_output=True,timeout=4)
                    intact = file.read()==sessions and task.poll() is None
                    file.close()
                    got = task.communicate(timeout=4)
                    other = peer.returncode,peer.stdout,peer.stderr
                    ok = (intact and task.returncode==0 and got==(b'amy amy era live zed\n',b'')
                          and other==expected and db.is_fifo() and db.stat().st_ino==inode)
                with boundary.deadline(cmd) as stack:
                    task = stack.enter_context(subprocess.Popen([*cmd,db],env=env,
                                               stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                    stack.callback(task.kill)
                    with db.open('wb') as writer:
                        writer.write(row(b'peer'))
                    explicit = task.communicate()
                    named = task.returncode==0 and explicit==(b'peer\n',b'') and db.stat().st_ino==inode
            report('live-replace',ok,(got,other))
            report('named-fifo',named,explicit)

            for label in ('resume','disconnect'):
                with boundary.deadline(cmd) as held:
                    with db.open('xb') as f:
                        held.callback(db.unlink)
                        f.write(sessions)
                    reader,writer,pad = boundary.filled(held)
                    task = held.enter_context(subprocess.Popen(cmd,stdout=writer,stderr=subprocess.PIPE,
                                                               env=env,restore_signals=False))
                    held.callback(task.kill)
                    writer.close()
                    boundary.stalled(task,'users',1)
                    with tempfile.NamedTemporaryFile(dir=db.parent,delete=False) as replacement:
                        replacement.write(row(b'next'))
                    os.replace(replacement.name,db)
                    peer = subprocess.run(cmd,env=env,capture_output=True,timeout=4)
                    if label=='resume':
                        data = boundary.drain(reader,pad)
                        want = 0,b'amy amy era live zed\n',b''
                    else:
                        reader.close()
                        data = b''
                        want = 1,b'',b'write: Linux errno 32\n'
                    _,err = task.communicate(timeout=4)
                    got = task.returncode,data,err
                    other = peer.returncode,peer.stdout,peer.stderr
                    ok = got==want and other==(0,b'next\n',b'') and db.read_bytes()==row(b'next')
                    record('users',f'{i}-{label}',ok and snapshot()==before,(got,want,other))

            readers = (
                ('',cmd,row(b'zed'),b'amy zed\n',b'next\n'),
                ('count-',quick,row(b'zed'),b'zed amy\n# users=2\n',b'next\n# users=1\n'),
                ('boot-', [*who,'--boot'],row(kind=2),b'         system boot  Jan  1 00:00\n',b''),
            )
            for (prefix,reader_cmd,first_row,reply,peer_reply),action in product(readers,('split','truncate')):
                label = prefix+action
                with boundary.deadline(reader_cmd) as held:
                    reader,writer = boundary.pipe(held)
                    first = first_row+row(b'amy')[:57]
                    if writer.write(first)!=len(first):
                        raise ValueError('short fixture write')
                    task = held.enter_context(subprocess.Popen([*reader_cmd,'/proc/self/fd/0'],env=env,stdin=reader,
                                                               stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                    held.callback(task.kill)
                    reader.close()
                    call = '63' if arch=='aarch64' else '0'
                    while buffered(writer) or not boundary.waiting(task.pid,call,0):
                        if task.poll() is not None:
                            raise ValueError((task.returncode,task.communicate()))
                        time.sleep(.001)
                    peer = subprocess.run([*reader_cmd,'archive'],env=env,capture_output=True,timeout=4)
                    if buffered(task.stdout) or buffered(task.stderr) or not boundary.waiting(task.pid,call,0):
                        raise ValueError('reader emitted early or left its wait')
                    if action=='split':
                        if writer.write(row(b'amy')[57:])!=size-57:
                            raise ValueError('short fixture completion')
                        want = 0,reply,b''
                    else:
                        want = 1,b'',short
                    writer.close()
                    out,err = task.communicate(timeout=4)
                    got = task.returncode,out,err
                    other = peer.returncode,peer.stdout,peer.stderr
                    ok = got==want and other==(0,peer_reply,b'')
                    record('users',f'{i}-{label}',ok and snapshot()==before,(got,want,other))


def accounts(stage,workspace,files,snapshot,record,env):
    # Use absent operands so that a lookup cannot change ownership or an ACL.
    calls = ['ls -l missing','dir -l missing','vdir -l missing','getfacl missing',
             'setfacl -m u:42:r-- missing','chacl -l missing','chown 0 missing','chgrp 0 missing',
             'install -o 0 -g 0 missing dst','ginstall -o 0 -g 0 missing dst',
             'chroot --userspec=unknown dir /missing']
    with workspace():
        files()
        before = snapshot()
        for call in calls:
            name,*args = call.split()
            group = 'rustbox-env' if name=='chroot' else 'rustbox-fs'
            for i,route in enumerate(([name],['rustbox-primitives',name],[group,name],['rustbox-primitives',group,name])):
                exe = stage/route[0]
                cmd = [exe,*route[1:],*args]
                print('ACCOUNTS',os.uname().machine,stage.parts[1],name,i,exe.name,
                      hashlib.sha256(exe.resolve().read_bytes()).hexdigest())
                # A special file should act like an unavailable name table.
                ordinary = subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=5)
                expected = ordinary.returncode,ordinary.stdout,ordinary.stderr
                if name=='chroot':
                    valid = expected==(125,b'',b'chroot: invalid user\n')
                else:
                    status = 2 if name in ('ls','dir','vdir') else 1
                    valid = expected[:2]==(status,b'') and b'missing' in expected[2]
                for label in ('passwd','group'):
                    path = Path('/etc')/label
                    original = path.read_bytes(),path.stat().st_ino
                    with boundary.input_fixture(path) as inode:
                        got = boundary.fifo_readers(cmd,path,env,subprocess.DEVNULL)
                        same = path.is_fifo() and path.stat().st_ino==inode
                    record(name,f'{i}-{label}',valid and got==expected and same and snapshot()==before and
                           (path.read_bytes(),path.stat().st_ino)==original,got)
