"""Independent output and failure contracts for installed true and false."""
import os
import resource
import signal
import subprocess
import tempfile


def information(name, flag):
    if flag=='--version':
        return f"""{name} (Rustbox) 0.1.0
Copyright (C) 2026 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Jim Meyering.
""".encode()
    outcome = {'true':'success','false':'failure'}[name]
    return f"""Usage: {name} [ignored command line arguments]
  or:  {name} OPTION
Exit with a status code indicating {outcome}.

      --help
         display this help and exit
      --version
         output version information and exit

Your shell may have its own version of {name}, which usually supersedes
the version described here.  Please refer to your shell's documentation
for details about the options it supports.

Report Rustbox {name} issues at https://github.com/atlury/rustbox/issues
""".encode()


def exercise(stage, workspace, files, snapshot, record, env):
    # The reader stays open and empty. Any input dependency would stall.
    for name,status in [('true',0),('false',1)]:
        with workspace(), tempfile.TemporaryFile() as sink, open('/dev/full','wb') as full:
            files()
            before = snapshot()
            r,w = os.pipe()
            with os.fdopen(r,'rb') as reader, os.fdopen(w,'wb'):
                def run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,limit=None):
                    def restrict():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
                    return subprocess.run([stage/args[0],*args[1:]],env=env,stdin=reader,timeout=8,
                                          stdout=stdout,stderr=stderr,preexec_fn=restrict if limit is not None else None)

                for prefix in ([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env']):
                    cmd = [*prefix,name]
                    for args in ([],[''],[b'\xff'],['--'],['--hel'],['--version=1'],
                                 ['--help','--version'],['--version','--help'],['--','--help']):
                        p = run([*cmd,*args])
                        if (p.returncode,p.stdout,p.stderr)!=(status,b'',b''):
                            raise ValueError((p.args,p.returncode,p.stdout,p.stderr))
                    for flag in ('--help','--version'):
                        args = [*cmd,flag]
                        p = run(args)
                        if (p.returncode,p.stdout,p.stderr)!=(status,information(name,flag),b''):
                            raise ValueError((p.args,p.returncode,p.stdout,p.stderr))
                        p = run(args,full,full)
                        if p.returncode!=1:
                            raise ValueError((p.args,'lost both writes',p.returncode))
                    record(name,'dispatch-'+'-'.join(prefix or ['direct']),snapshot()==before,cmd)

                for flag in ('--help','--version'):
                    data = information(name,flag)
                    # Exercise every proper prefix and the exact capacity.
                    # Limit only a disposable child. stderr remains a pipe.
                    for n in range(len(data)+1):
                        sink.seek(0)
                        sink.truncate()
                        p = run([name,flag],sink,limit=n)
                        sink.seek(0)
                        err = f'{name}: write error: File too large\n'.encode() if n<len(data) else b''
                        if (p.returncode,sink.read(),p.stderr)!=(1 if err else status,data[:n],err):
                            raise ValueError((p.args,n,p.returncode,p.stderr))
                    record(name,'limits'+flag,snapshot()==before,(name,flag))
                    print('LIMITS',name,flag,len(data)+1)

                    # Full stdout triggers ENOSPC. Interrupt the resulting
                    # diagnostic at every byte, including the final newline.
                    message = f'{name}: write error: No space left on device\n'.encode()
                    for n in range(len(message)+1):
                        sink.seek(0)
                        sink.truncate()
                        p = run([name,flag],full,sink,limit=n)
                        sink.seek(0)
                        if (p.returncode,sink.read())!=(1,message[:n]):
                            raise ValueError((p.args,'diagnostic',n,p.returncode))
                    record(name,'diagnostic'+flag,snapshot()==before,(name,flag))
                    print('DIAGNOSTIC',name,flag,len(message)+1)
