"""Selection of Linux flush requests, per-operand errors and diagnostic progress."""
from functools import partial
from pathlib import Path
import hashlib, os, resource, subprocess
import boundary, standard_cli

CALLS = {'aarch64':(81,82,83,267),'x86_64':(162,74,75,306)}
MODES = ('all','file','data','filesystem')


def check(stage,workspace,files,snapshot,record,env):
    cmd = stage/'sync'
    arch = os.uname().machine
    print('SYNC',arch,stage.parts[1],cmd.resolve().name,hashlib.sha256(cmd.read_bytes()).hexdigest())
    calls = dict(zip(MODES,CALLS[arch]))

    def fault(mode):
        return partial(standard_cli.fail_call,calls[mode])

    def error(path,reason='Input/output error'):
        return f"sync: error syncing '{path}': {reason}\n".encode()

    with workspace():
        files()
        os.mkfifo('fifo')
        Path('dangling').symlink_to('missing')
        before = snapshot()

        def run(label,args,err=b'',setup=None,out=b''):
            p = subprocess.run([cmd,*args],env=env,input=b'',capture_output=True,timeout=8,preexec_fn=setup)
            actual = p.returncode,p.stdout,p.stderr
            record('sync',label,actual==(int(bool(err)),out,err) and before==snapshot(),actual)

        for mode,flags in [('all',[]),('file',[]),('data',['-d']),('filesystem',['-f'])]:
            args = [] if mode=='all' else flags+['src']
            run(mode,args)
            for denied in MODES:
                err = b''
                if denied==mode:
                    err = b'sync: Linux errno 5' if mode=='all' else error('src')
                run(mode+'-'+denied,args,err,fault(denied))

        run('all-f-success',['-ff'])
        run('all-f',['--file-system'],b'sync: Linux errno 5',fault('all'))
        run('empty-data',['-dd'],b'sync: --data needs at least one argument\n')
        for i,args in enumerate((['-df'],['-fd','src'],['src','--data','--file-system'])):
            run('conflict'+str(i),args,b'sync: cannot specify both --data and --file-system\n')
        for mode,flags in [('file',[]),('data',['--data']),('filesystem',['--file-system'])]:
            run(mode+'-repeat',['src',*flags,*flags,'src'],error('src')*2,fault(mode))
            run(mode+'-mixed',[*flags,'missing','dir','fifo','sym','dangling','src'],
                error('missing','No such file or directory')+error('dir')+error('fifo','Invalid argument')
                +error('sym')+error('dangling','No such file or directory')+error('src'),fault(mode))
            run(mode+'-links',[*flags,'dst','sym','alias','dir'])
            run(mode+'-partial',[*flags,'missing','src'],error('missing','No such file or directory'))
            run(mode+'-limit',[*flags,'src','dst','src'],
                error('dst','Too many open files')+error('src','Too many open files'),
                lambda: resource.setrlimit(resource.RLIMIT_NOFILE,(5,5)))
        run('bad',['-x'],standard_cli.error('sync',"invalid option -- 'x'"))

        run('unknown',['--bad'],standard_cli.error('sync',"unrecognized option '--bad'"))
        run('double-dash',['--','-d'],error('-d','No such file or directory'))
        run('dash',['-'],error('-','No such file or directory'))
        for word in ('data','file-system','help','version'):
            mode = {'data':'data','file-system':'filesystem'}.get(word)
            for i in range(1,len(word)+1):
                flag = '--'+word[:i]
                if mode:
                    run(word+str(i),[flag,'src'],error('src'),fault(mode))
                else:
                    run(word+str(i),['-df',flag],out=info(word))
                run(word+'-arg'+str(i),[flag+'=1'],
                    standard_cli.error('sync',f"option '--{word}' doesn't allow an argument"))
        for word in ('help','version'):
            standard_cli.pressure([cmd,'--'+word],info(word),env,1)
            record('sync',word+'-pressure',before==snapshot(),word)
        for i,route in enumerate((['rustbox-fs'],['rustbox-primitives'],['rustbox-primitives','rustbox-fs'])):
            for label,args,out,err in [('help',['--help'],info('help'),b''),('version',['--version'],info('version'),b''),
                                       ('data',['-d','src'],b'',error('src'))]:
                p = subprocess.run([stage/route[0],*route[1:],'sync',*args],input=b'',env=env,capture_output=True,
                                   timeout=8,preexec_fn=fault('data'))
                actual = p.returncode,p.stdout,p.stderr
                record('sync',f'route{i}-{label}',actual==(int(bool(err)),out,err) and before==snapshot(),actual)

        reader,feed = os.pipe()
        with os.fdopen(reader,'rb') as empty,os.fdopen(feed,'wb'):
            for i,route in enumerate(([],['rustbox-fs'],['rustbox-primitives'],['rustbox-primitives','rustbox-fs'])):
                invoke = [*route,'sync']
                invoke[0] = stage/invoke[0]
                for word in ('help','version'):
                    standard_cli.check(invoke+['src','--'+word,'-x'],env,empty,info(word))
                standard_cli.check(invoke+['src','--help'],dict(env,POSIXLY_CORRECT='1'),empty,
                                   err=error('--help','No such file or directory'))
                standard_cli.check(invoke+['-d','--','--help'],env,empty,
                                   err=error('--help','No such file or directory'))
                standard_cli.check(invoke+['-x'],env,empty,err=standard_cli.error('sync',"invalid option -- 'x'"))
                for mode,args in [('all',[]),('file',['src']),('data',['-d','src']),('filesystem',['-f','src'])]:
                    standard_cli.check(invoke+args,env,empty)
                    standard_cli.check(invoke+args,env,empty,err=b'sync: Linux errno 5' if not args else error('src'),
                                       preexec_fn=fault(mode))
                record('sync','dispatch'+str(i),before==snapshot(),invoke)
        for label,args,err in [('conflict',['-fd'],b'sync: cannot specify both --data and --file-system\n'),
                               ('missing',['missing'],error('missing','No such file or directory')),
                               ('invalid',['-x'],standard_cli.error('sync',"invalid option -- 'x'"))]:
            standard_cli.pressure([cmd,*args],err,env,2)
            record('sync',label+'-pressure',before==snapshot(),args)
        for mode,flags in [('file',[]),('data',['-d']),('filesystem',['-f'])]:
            for order in ('drain','close'):
                with boundary.deadline((mode,order)) as stack:
                    reader,writer,pad = boundary.filled(stack)
                    job = stack.enter_context(subprocess.Popen([cmd,*flags,'src','missing','dst'],env=env,
                        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=writer,restore_signals=False,
                        preexec_fn=fault(mode)))
                    stack.callback(job.kill)
                    writer.close()
                    boundary.stalled(job,'sync',2)
                    descriptors = sorted(os.listdir(f'/proc/{job.pid}/fd'))
                    # All results must have been collected by this point.
                    # Replace an operand and create the previously missing name.
                    os.replace('src','dst')
                    Path('src').write_bytes(b'new peer')
                    Path('missing').write_bytes(b'present')
                    before = snapshot()
                    peer = subprocess.run([cmd,*flags,'src','dst'],env=env,input=b'',capture_output=True,timeout=5)
                    if order=='close':
                        reader.close()
                        actual = expected = b''
                    else:
                        actual = boundary.drain(reader,pad)
                        expected = error('src')+error('missing','No such file or directory')+error('dst')
                    out,_ = job.communicate()
                    ok = (job.returncode==1 and not out and actual==expected and descriptors==['0','1','2']
                          and not (peer.returncode or peer.stdout or peer.stderr) and snapshot()==before)
                    record('sync',mode+'-'+order,ok,(job.returncode,out,actual,descriptors,peer.returncode))
                    Path('missing').unlink()
                    before = snapshot()


        os.chmod('.',0o755)
        Path('src').chmod(0o222)
        Path('dst').chmod(0)
        before = snapshot()

        def unprivileged():
            os.setgroups([])
            os.setgid(59513)
            os.setuid(59513)

        close = partial(standard_cli.fail_call,57 if arch=='aarch64' else 3)
        for mode,flags in [('file',[]),('data',['-d']),('filesystem',['-f'])]:
            run(mode+'-write-only',[*flags,'src'],setup=unprivileged)
            run(mode+'-denied',[*flags,'dst','src'],error('dst','Permission denied'),unprivileged)
            run(mode+'-close-error',[*flags,'src'],error('src'),close)


def info(word):
    if word=='version':
        import booleans
        return booleans.information('sync','--version').replace(
            b'Jim Meyering.',b'Jim Meyering and Giuseppe Scrivano.')
    return b"""Usage: sync [OPTION] [FILE]...
Synchronize cached writes to persistent storage

If one or more files are specified, sync only them,
or their containing file systems.

  -d, --data             sync only file data, no unneeded metadata
  -f, --file-system      sync the file systems that contain the files
      --help
         display this help and exit
      --version
         output version information and exit

Report Rustbox sync issues at https://github.com/atlury/rustbox/issues
"""
