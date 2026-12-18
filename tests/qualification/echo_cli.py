"""Byte-exact echo output, independent process state and bounded sink faults."""
from contextlib import ExitStack
import hashlib, os, resource, signal, subprocess, tempfile
import booleans, boundary

HELP = br"""Usage: echo [SHORT-OPTION]... [STRING]...
  or:  echo LONG-OPTION
Echo the STRING(s) to standard output.

  -n     do not output the trailing newline
  -e     enable interpretation of backslash escapes
  -E     disable interpretation of backslash escapes (default)
      --help
         display this help and exit
      --version
         output version information and exit

If -e is in effect, the following sequences are recognized:

  \\      backslash
  \a      alert (bell)
  \b      backspace
  \c      produce no further output
  \e      escape
  \f      form feed
  \n      new line
  \r      carriage return
  \t      horizontal tab
  \v      vertical tab
  \0NNN   byte with octal value NNN (1 to 3 digits)
  \xHH    byte with hexadecimal value HH (1 to 2 digits)

Your shell may have its own version of echo, which usually supersedes
the version described here.  Please refer to your shell's documentation
for details about the options it supports.

Consider using the printf(1) command instead,
as it avoids problems when outputting option-like strings.

Report Rustbox echo issues at https://github.com/atlury/rustbox/issues
"""
VERSION = booleans.information('echo','--version').replace(b'Jim Meyering',b'Brian Fox and Chet Ramey')


def check(stage,workspace,files,snapshot,record):
    for entry in ('echo','rustbox-text','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('ECHO',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace(),ExitStack() as stack:
        files()
        idle,feed = boundary.pipe(stack)
        full = stack.enter_context(open('/dev/full','wb'))
        before = snapshot()
        for index,route in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
            cmd = [*route,'echo']
            cmd[0] = stage/cmd[0]

            def result(label,ok,detail):
                record('echo',str(index)+'-'+label,ok and before==snapshot(),detail)

            def run(label,args,out=b'',posix=None,status=0,err=b'',**kw):
                env = {} if posix is None else {'POSIXLY_CORRECT':posix}
                p = subprocess.run(cmd+args,env=env,stdin=idle,timeout=10,
                    **{'stdout':subprocess.PIPE,'stderr':subprocess.PIPE,**kw})
                actual = p.returncode,p.stdout or b'',p.stderr or b''
                result(label,actual==(status,out,err),(actual,(status,out,err)))

            run('empty',[],b'\n')
            run('fields',['','x','',''],b' x  \n')
            run('raw',[bytes(range(1,256))],bytes(range(1,256))+b'\n')
            run('literal',[r'\c',r'\x41','-ne'],br'\c \x41 -ne'+b'\n')
            run('n',['-n','x','y'],b'x y')
            run('repeat',['-n','-nn','-enE',r'\t'],br'\t')
            run('toggle',['-nEE','-eneEe',r'\t'],b'\t')
            run('dash',['-','-n'],b'- -n\n')
            run('double',['--','-e',r'\n'],br'-- -e \n'+b'\n')
            run('unknown',['-enx','-n',r'\n'],br'-enx -n \n'+b'\n')
            run('invalid-byte',[b'-n\xff','-e'],b'-n\xff -e\n')
            run('stop-options',['-n','x','-e',r'\t'],br'x -e \t')
            run('controls',['-e',r'\\\a\b\e\f\n\r\t\v'],b'\\\a\b\x1b\f\n\r\t\v\n')
            run('cancel',['-e','one',r'two\cignored','later'],b'one two')
            run('cancel-field',['-e','one',r'\c','later'],b'one ')
            run('escaped-cancel',['-e',r'\\c'],b'\\c\n')
            run('unmatched',['-e',b'\\q\\\xff\\'],b'\\q\\\xff\\\n')
            run('across',['-e',b'\\',r'x41',r'\0','77'],b'\\ x41 \0 77\n')
            run('hex',['-ne',br'\x0z\x41\xAf\xFF0\xG\x'],b'\0zA\xaf\xff0\\xG\\x')
            run('octal',['-ne',br'\0z\07a\077\0101\0377\0400\07777'],b'\0z\x07a?A\xff\0\xff7')
            run('short-octal',['-e',br'\101\78\400\777\8'],b'A\x078\0\xff\\8\n')
            for base,pattern in [('hex',r'\x%02X'),('octal',r'\0%03o')]:
                run(base+'-all',['-en',''.join(pattern%i for i in range(256))],bytes(range(256)))
            run('many',['-n']+['']*8193,b' '*8192)
            run('large',['-e',br'\x41'*30000,b'b'*64000],b'A'*30000+b' '+b'b'*64000+b'\n')
            run('help',['--help'],HELP)
            run('version',['--version'],VERSION)
            run('abbrev',['--hel'],b'--hel\n')
            run('multiple',['--help','--version'],b'--help --version\n')
            run('after-n',['-n','--help'],b'--help')
            run('after-e',['-e','--version'],b'--version\n')
            run('posix-empty',[],b'\n','')
            run('posix-default',[r'\n'],b'\n\n','0')
            run('posix-first',['-e',r'\t'],b'-e \t\n','1')
            run('posix-bundle',['-ne',r'\t'],b'-ne \t\n','')
            run('posix-n',['-n','-E',r'\n'],b'\n','')
            run('posix-help',['--help'],b'--help\n','1')
            run('posix-version',['--version'],b'--version\n','1')
            run('posix-cancel',[r'\c','after'],b'','1')
            for label,args,expected in [('help',['--help'],HELP),('version',['--version'],VERSION),
                    ('line',['alpha','beta'],b'alpha beta\n'),('binary',['-e',r'a\0b\c'],b'a\0b')]:
                run('full-'+label,args,stdout=full,status=1,err=b'echo: write error: No space left on device\n')
                for tag,count in [('zero',0),('one',1),('last',len(expected)-1)]:
                    def limit():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
                    with tempfile.TemporaryFile() as output:
                        run(label+'-'+tag,args,stdout=output,status=1,preexec_fn=limit,
                            err=b'echo: write error: File too large\n')
                        output.seek(0)
                        if output.read()!=expected[:count]:
                            raise ValueError(('wrong prefix',cmd,label,count))
            run('both',['x'],status=1,stdout=full,stderr=full)
            run('quiet',['-n'],stdout=full)
            run('quiet-stop',['-e',r'\c'],stdout=full)
            for order in ('drain','close','nonblock','signal'):
                with boundary.deadline((cmd,order)) as task:
                    reader,writer,pad = boundary.filled(task)
                    if order=='nonblock':
                        os.set_blocking(writer.fileno(),False)
                    job = task.enter_context(subprocess.Popen(cmd+['-ne',r'A\x00B\c'],env={},stdin=idle,
                        stdout=writer,stderr=subprocess.PIPE,restore_signals=order=='signal'))
                    task.callback(job.kill)
                    writer.close()
                    if order=='nonblock':
                        job.wait(timeout=5)
                    else:
                        boundary.stalled(job,'echo',1)
                        peer = subprocess.run(cmd+['-ne',r'\x50'],env={'POSIXLY_CORRECT':'1'},stdin=idle,
                                              capture_output=True,timeout=5)
                        if (peer.returncode,peer.stdout,peer.stderr,job.poll())!=(0,b'-ne P\n',b'',None):
                            raise ValueError(('peer',cmd,peer))
                    if order in ('close','signal'):
                        reader.close()
                    data = b'' if reader.closed else boundary.drain(reader,pad)
                    _,err = job.communicate()
                    expected = {'drain':(0,b'A\0B',b''),'close':(1,b'',b'echo: write error: Broken pipe\n'),
                                'nonblock':(1,b'',b'echo: write error: Resource temporarily unavailable\n'),
                                'signal':(-signal.SIGPIPE,b'',b'')}[order]
                    actual = job.returncode,data,err
                    result(order,actual==expected,(actual,expected))
