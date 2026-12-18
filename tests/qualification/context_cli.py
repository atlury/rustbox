"""Check pwd and tty snapshots with a held input and a serviced output."""
from contextlib import ExitStack
from pathlib import Path
import hashlib, os, resource, shutil, signal, subprocess, tempfile, termios
import booleans, boundary, standard_cli

HELP = {
'pwd':b"""Usage: pwd [OPTION]...
Print the full filename of the current working directory.

  -L, --logical
         use PWD from environment, even if it contains symlinks
  -P, --physical
         resolve all symlinks
      --help
         display this help and exit
      --version
         output version information and exit

If no option is specified, -P is assumed.

Your shell may have its own version of pwd, which usually supersedes
the version described here.  Please refer to your shell's documentation
for details about the options it supports.

Report Rustbox pwd issues at https://github.com/atlury/rustbox/issues
""",
'tty':b"""Usage: tty [OPTION]...
Print the file name of the terminal connected to standard input.

  -s, --silent, --quiet
         print nothing, only return an exit status
      --help
         display this help and exit
      --version
         output version information and exit

Report Rustbox tty issues at https://github.com/atlury/rustbox/issues
"""}


def check(stage,workspace,files,snapshot,record,env):
    for entry in ('pwd','tty','rustbox-fs','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('CONTEXT',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace() as root,ExitStack() as stack:
        files()
        Path('view').symlink_to('dir')
        Path('dir/sub').mkdir()
        Path('..hidden').symlink_to('dir')
        os.symlink(b'dir',b'\xff')
        physical = os.fsencode(root+'/dir')
        logical = os.fsencode(root+'/view')
        master,slave = os.openpty()
        stack.callback(os.close,master)
        stack.callback(os.close,slave)
        terminal = os.fsencode(os.ttyname(slave))+b'\n'
        settings = termios.tcgetattr(slave)
        idle,feed = boundary.pipe(stack)
        full = stack.enter_context(open('/dev/full','wb'))
        empty = stack.enter_context(tempfile.TemporaryDirectory())
        shutil.copy(stage/'tty',Path(empty)/'tty')
        for entry in ('rustbox-env','rustbox-primitives'):
            (Path(empty)/entry).symlink_to('tty')
        def without_proc():
            os.chroot(empty)
            os.chdir('/')

        for name,group in [('pwd','rustbox-fs'),('tty','rustbox-env')]:
            version = booleans.information(name,'--version')
            usage,write = 1,1
            if name=='tty':
                usage,write = 2,3
                version = version.replace(b'Jim Meyering',b'David MacKenzie')
            for index,route in enumerate(([],[group],['rustbox-primitives'],['rustbox-primitives',group])):
                cmd = [*route,name]
                cmd[0] = stage/cmd[0]
                context = dict(env,PWD=logical)
                def run(label,args=(),rc=0,out=b'',err=b'',source=idle,stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,environ=context,**kw):
                    before = snapshot()
                    p = subprocess.run([*cmd,*args],env=environ,cwd=physical,stdin=source,stdout=stdout,
                                       stderr=stderr,timeout=6,**kw)
                    result = p.returncode,p.stdout or b'',p.stderr or b''
                    ok = result==(rc,out,err) and before==snapshot() and termios.tcgetattr(slave)==settings
                    record(name,f'{index}-{label}',ok,(args,result,(rc,out,err)))
                for word in (('logical','physical') if name=='pwd' else ('silent','quiet'))+('help','version'):
                    for width in range(1,len(word)+1):
                        arg = '--'+word[:width]
                        data = {'logical':logical+b'\n','physical':physical+b'\n',
                                'help':HELP[name],'version':version}.get(word,b'')
                        label = word+str(width)
                        run(label,[arg],out=data,source=slave)
                        run(label+'-arg',[arg+'=1'],usage,err=standard_cli.error(name,
                            f"option '--{word}' doesn't allow an argument"))
                for flag,reason in [('-x',"invalid option -- 'x'"),('--bad',"unrecognized option '--bad'")]:
                    run('bad'+flag,[flag],usage,err=standard_cli.error(name,reason))
                run('first-info',['--help','--version'],out=HELP[name])
                run('version-first',['--version','--help'],out=version)
                for label,args in [('info',['--help']),('version',['--version']),('data',[])]:
                    run('full-'+label,args,write,source=slave,stdout=full,
                        err=f'{name}: write error: No space left on device\n'.encode())
                run('both',rc=write,source=slave,stdout=full,stderr=full)
                run('diagnostic',['-x'],usage,stderr=full)
                if name=='pwd':
                    for label,args,value in [('default',[],physical),('short',['-L'],logical),
                            ('short-p',['-P'],physical),('last-l',['-P','-L'],logical),
                            ('last-p',['-L','-P'],physical),('bundle',['-LPL'],logical),
                            ('long',['--logical','--physical'],physical),('end',['--'],physical)]:
                        run(label,args,out=value+b'\n')
                    for label,value in [('absent',None),('empty',''),('relative','view'),('wrong',root),
                            ('unknown',root+'/other'),('file',root+'/src'),('dot',root+'/./view'),
                            ('parent',root+'/dir/../view'),('dot-end',root+'/view/.'),
                            ('parent-end',root+'/dir/sub/..'),('long-path','/'+'x'*4096)]:
                        run(label,['-L'],out=physical+b'\n',environ=env if value is None else dict(env,PWD=value))
                    for label,path in [('slashes',logical+b'///'),('bytes',os.fsencode(root)+b'/\xff'),
                                       ('dotted',os.fsencode(root+'/..hidden'))]:
                        run(label,['-L'],out=path+b'\n',environ=dict(env,PWD=path))
                    warning = b'pwd: ignoring non-option arguments\n'
                    run('extra',['operand','-L'],out=logical+b'\n',err=warning)
                    run('literal',['--','-L'],out=physical+b'\n',err=warning)
                    run('posix',out=logical+b'\n',environ=dict(context,POSIXLY_CORRECT='1'))
                    run('stop',['operand','-P'],out=logical+b'\n',err=warning,
                        environ=dict(context,POSIXLY_CORRECT='1'))
                else:
                    fault = dict(source=slave,preexec_fn=standard_cli.fail_stdin_ioctl(termios.TIOCGWINSZ))
                    run('probe',rc=4,err=b'tty: standard input: Input/output error\n',**fault)
                    run('probe-diag',rc=4,stderr=full,**fault)
                    for option in ('-s','--silent','--quiet'):
                        run('probe'+option,[option],4,**fault)
                    run('probe-help',['--help'],out=HELP[name],**fault)
                    run('probe-extra',['src'],2,err=standard_cli.error(name,"extra operand 'src'"),**fault)
                    run('pipe',rc=1,out=b'not a tty\n')
                    with open('src','rb',buffering=0) as regular:
                        run('regular',rc=1,out=b'not a tty\n',source=regular)
                        if regular.tell()!=0:
                            raise ValueError(('consumed input',cmd))
                    run('slave',source=slave,out=terminal)
                    run('short',['-s'],source=slave)
                    run('repeat',['-ss','--quiet','--silent'],source=slave)
                    run('silent-full',['-s'],source=slave,stdout=full,stderr=full)
                    run('notty-full',rc=3,stdout=full,err=b'tty: write error: No space left on device\n')
                    for label,word in [('silent','--silent'),('quiet','--quiet'),('s','-s')]:
                        run(label+'-pipe',[word],1)
                    run('extra',['src','-s'],2,err=standard_cli.error(name,"extra operand 'src'"))
                    run('literal',['--','-s'],2,err=standard_cli.error(name,"extra operand '-s'"))
                    run('end',['-s','--'],source=slave)
                    run('stop',['src','--help'],2,err=standard_cli.error(name,"extra operand 'src'"),
                        environ=dict(context,POSIXLY_CORRECT='1'))
                    saved = cmd[0]
                    cmd[0] = '/'+saved.name
                    run('missing-name',rc=4,source=slave,preexec_fn=without_proc,
                        err=b'tty: ttyname error: No such file or directory\n')
                    run('missing-silent',['-s'],source=slave,preexec_fn=without_proc)
                    run('missing-diag',rc=4,source=slave,preexec_fn=without_proc,stderr=full)
                    cmd[0] = saved

                # Run a second caller after the first enters write. Its directory
                # or terminal must have no effect on the first caller's reply.
                for order in ('drain','close','nonblock'):
                    before = snapshot()
                    with boundary.deadline((cmd,order)) as task:
                        reader,writer,pad = boundary.filled(task)
                        if order=='nonblock':
                            os.set_blocking(writer.fileno(),False)
                        source = slave if name=='tty' else idle
                        job = task.enter_context(subprocess.Popen(cmd,env=context,cwd=physical,stdin=source,
                            stdout=writer,stderr=subprocess.PIPE,restore_signals=False))
                        task.callback(job.kill)
                        writer.close()
                        if order!='nonblock':
                            boundary.stalled(job,name,1)
                            if name=='pwd':
                                os.rename('dir','moved')
                                try:
                                    peer = subprocess.run(cmd+['-L'],env=context,cwd='moved',stdin=idle,
                                                          capture_output=True,timeout=5)
                                    expected = 0,os.fsencode(root+'/moved\n'),b''
                                finally:
                                    os.rename('moved','dir')
                            else:
                                peer = subprocess.run(cmd,env=context,stdin=idle,capture_output=True,timeout=5)
                                expected = 1,b'not a tty\n',b''
                            if (peer.returncode,peer.stdout,peer.stderr)!=expected or job.poll() is not None:
                                raise ValueError((cmd,peer))
                        if order=='close':
                            reader.close()
                        if order=='nonblock':
                            job.wait(timeout=5)
                        data = b'' if reader.closed else boundary.drain(reader,pad)
                        _,err = job.communicate()
                        reason = 'Broken pipe' if order=='close' else 'Resource temporarily unavailable'
                        want = ((0,terminal if name=='tty' else physical+b'\n',b'') if order=='drain'
                                else (write,b'',f'{name}: write error: {reason}\n'.encode()))
                        actual = job.returncode,data,err
                        record(name,f'{index}-{order}',actual==want and before==snapshot(),(actual,want))

                if name=='pwd':
                    # A warning is emitted before resolving PWD. Move the directory
                    # while the warning is blocked, then require a fresh lookup.
                    with boundary.deadline((cmd,'before')) as task:
                        reader,writer,pad = boundary.filled(task)
                        job = task.enter_context(subprocess.Popen([*cmd,'-L','operand'],env=context,
                            cwd=physical,stdin=idle,stderr=writer,stdout=subprocess.PIPE))
                        task.callback(job.kill)
                        writer.close()
                        boundary.stalled(job,name,2)
                        os.rename('dir','moved')
                        try:
                            diag = boundary.drain(reader,pad)
                            data,_ = job.communicate()
                        finally:
                            os.rename('moved','dir')
                        actual = job.returncode,data,diag
                        want = 0,os.fsencode(root+'/moved\n'),warning
                        record(name,f'{index}-before',actual==want and snapshot()==before,actual)
                else:
                    # Service a distinct PTY caller while a named reply is blocked.
                    with boundary.deadline((cmd,'peer')) as task:
                        reader,writer,pad = boundary.filled(task)
                        job = task.enter_context(subprocess.Popen(cmd,env=context,cwd=physical,
                            stdin=slave,stderr=subprocess.PIPE,stdout=writer))
                        task.callback(job.kill)
                        writer.close()
                        boundary.stalled(job,name,1)
                        second,other = os.openpty()
                        task.callback(os.close,second)
                        task.callback(os.close,other)
                        other_name = os.fsencode(os.ttyname(other))+b'\n'
                        peer = subprocess.run(cmd,env=context,stdin=other,capture_output=True,timeout=5)
                        ok = (terminal!=other_name and job.poll() is None and not peer.returncode
                              and peer.stdout==other_name and not peer.stderr)
                        data = boundary.drain(reader,pad)
                        _,diag = job.communicate()
                        actual = job.returncode,data,diag
                        record(name,f'{index}-peer',ok and actual==(0,terminal,b'') and snapshot()==before,actual)
                for count in (0,1):
                    def limit():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
                    with tempfile.TemporaryFile() as output:
                        run('limit'+str(count),rc=write,stdout=output,source=slave,preexec_fn=limit,
                            err=f'{name}: write error: File too large\n'.encode())
                        output.seek(0)
                        if output.read()!=(terminal if name=='tty' else physical+b'\n')[:count]:
                            raise ValueError(('wrong prefix',cmd,count))

        directory_cases(root,stage,idle,record,env)


def directory_cases(root,stage,idle,record,env):
    # Change the child's cwd before exec. The parent retains the fixture
    # directory so the cleanup can use single-component names even over PATH_MAX.
    for arg in ('-P','-L'):
        Path('removed').mkdir()
        def detach():
            os.rmdir(root+'/removed')
        p = subprocess.run([stage/'pwd',arg],env=dict(env,PWD=root+'/removed'),stdin=idle,
                           cwd='removed',preexec_fn=detach,capture_output=True,timeout=6)
        actual = p.returncode,p.stdout,p.stderr
        record('pwd','deleted'+arg,not Path('removed').exists() and
               actual==(1,b'',b'pwd: cannot get current directory: No such file or directory\n'),actual)

    for size in (255,256,511,512,1023,1024,2047,2048,4095,4096):
        parts = []
        left = size-len(os.fsencode(root))
        while left:
            n = min(250,left-1)
            if left-n==2:
                n -= 1
            parts.append('a'*n)
            left -= n+1
        try:
            for part in parts:
                os.mkdir(part)
                os.chdir(part)
            want = os.fsencode(root+'/'+'/'.join(parts))
            assert len(want)==size
            p = subprocess.run([stage/'pwd','-P'],env=env,stdin=idle,capture_output=True,timeout=6)
            actual = p.returncode,p.stdout,p.stderr
            expected = ((0,want+b'\n',b'') if size<4096 else
                        (1,b'',b'pwd: cannot get current directory: File name too long\n'))
            record('pwd','length'+str(size),actual==expected,actual)
        finally:
            for part in reversed(parts):
                os.chdir('..')
                os.rmdir(part)
