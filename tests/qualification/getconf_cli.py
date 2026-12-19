"""Configuration queries against the staged Linux commands."""
from pathlib import Path
import hashlib, os, resource, subprocess
import boundary
from standard_cli import fail_call


def replace(cmd,env,close):
    with boundary.deadline(cmd) as owned:
        reader,writer,pad = boundary.filled(owned)
        link = Path('current')
        link.symlink_to('src')
        owned.callback(link.unlink)
        query = [*cmd,'NAME_MAX',link]
        task = owned.enter_context(subprocess.Popen(query,env=env,stdout=writer,stderr=subprocess.PIPE,
                                                   restore_signals=False))
        owned.callback(task.kill)
        writer.close()
        boundary.stalled(task,'getconf',1)
        Path('next').symlink_to('missing')
        os.replace('next',link)
        peer = subprocess.run(query,env=env,capture_output=True,timeout=4)
        boundary.stalled(task,'getconf',1)
        if close:
            reader.close()
            body = b''
        else:
            body = boundary.drain(reader,pad)
        _,error = task.communicate()
        got = task.returncode,body,error,peer.returncode,peer.stdout,peer.stderr
        want = (1,b'',b'write: Linux errno 32\n') if close else (0,b'255\n',b'')
        want += (1,b'',b'getconf: Linux errno 2\n')
        return got==want,(got,want)


def check(stage,workspace,files,snapshot,record,env):
    arch = os.uname().machine
    memory,affinity,prctl = (179,123,167) if arch=='aarch64' else (99,204,157)
    for name in ('getconf','rustbox-env','rustbox-primitives'):
        binary = (stage/name).resolve(strict=True)
        print('GETCONF',arch,stage.parts[1],name,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace(),open('/dev/full','wb') as full:
        files()
        os.mkfifo('pipe')
        before = snapshot()
        cpus = os.sched_getaffinity(0)
        page = os.sysconf('SC_PAGE_SIZE')
        total = int(Path('/proc/meminfo').read_bytes().splitlines()[0].split()[1])*1024//page
        for i,prefix in enumerate(('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')):
            entry,*args = (prefix+'getconf').split()
            cmd = [stage/entry,*args]
            def report(label,ok,detail):
                record('getconf',f'{i}-{label}',ok and before==snapshot(),detail)
            test = boundary.session_command(cmd,env,report,b'Usage: getconf VARIABLE [PATH]\n',full)
            for k,value in [('PATH','/bin:/usr/bin'),('LONG_BIT',64),('PAGE_SIZE',page),('PAGESIZE',page),
                            ('_POSIX_VERSION',200809),('ARG_MAX',131072),('NGROUPS_MAX',32),
                            ('STREAM_MAX','undefined'),('TZNAME_MAX',6),('LOGIN_NAME_MAX',256),
                            ('CLK_TCK',100),('_PHYS_PAGES',total)]:
                test(k,args=[k],out=f'{value}\n'.encode())
            for k,limit,n in [('OPEN_MAX',resource.RLIMIT_NOFILE,32),('CHILD_MAX',resource.RLIMIT_NPROC,123)]:
                test(k,args=[k],out=f'{n}\n'.encode(),preexec_fn=lambda:resource.setrlimit(limit,(n,n)))
            p = subprocess.run([*cmd,'_AVPHYS_PAGES'],env=env,capture_output=True,timeout=4)
            report('_AVPHYS_PAGES',p.returncode==0 and p.stderr==b'' and p.stdout.endswith(b'\n')
                   and p.stdout[:-1].isdigit() and int(p.stdout)<=total,(p.returncode,p.stdout,p.stderr))
            for k in ('_NPROCESSORS_CONF','_NPROCESSORS_ONLN'):
                test(k,args=[k],out=f'{len(cpus)}\n'.encode())
                test(k+'-one',args=[k],out=b'1\n',preexec_fn=lambda:os.sched_setaffinity(0,{min(cpus)}))
                test(k+'-fault',args=[k],error=b'process policy: Linux errno 5\n',preexec_fn=lambda:fail_call(affinity))
            for k in ('_PHYS_PAGES','_AVPHYS_PAGES'):
                test(k+'-fault',args=[k],error=b'getconf: Linux errno 5\n',preexec_fn=lambda:fail_call(memory))
            for k,file,n in [('NAME_MAX','sym',255),('PATH_MAX','dir',4096),('LINK_MAX','src',8),('PIPE_BUF','pipe',4096)]:
                test(k,args=[k,file],out=f'{n}\n'.encode())
            test('absent',args=['NAME_MAX','missing'],error=b'getconf: Linux errno 2\n')
            test('end',args=['--','PAGE_SIZE'],out=f'{page}\n'.encode())
            test('missing',error=b'getconf: expected VARIABLE [PATH]\n')
            test('extra',args=['NAME_MAX','src','dst'],error=b'getconf: expected VARIABLE [PATH]\n')
            test('system',args=['NAME_MAX'],error=b'getconf: expected a system variable\n')
            test('path',args=['LONG_BIT','src'],error=b'getconf: expected a path variable\n')
            test('confine',args=['PATH'],error=b'seccomp: Linux errno 5\n',preexec_fn=lambda:fail_call(prctl,arg1=2))
            test('full',args=['PATH'],stdout=full,error=b'write: Linux errno 28\n')
            partial = boundary.partial(cmd+['LONG_BIT'],b'',env,1,b'64\n')
            report('short',partial==(True,1,b'',b'write: Linux errno 27\n',b'6'),partial)
            for close in (False,True):
                report('close' if close else 'resume',*replace(cmd,env,close))
