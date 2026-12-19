"""Standard information flags, link entry operations and Linux identity queries."""
import os
import subprocess
import booleans

authors = {'link':'Michael Stone','unlink':'Michael Stone','whoami':'Richard Mlynarik',
           'arch':'David MacKenzie and Karel Zak','uname':'David MacKenzie'}
keys = 'snrvmpio'
titles = ['Kernel name','Node name','Kernel release','Kernel version','Machine',
          'Processor','Hardware platform','Operating system']
options = {
    'all':'a','all-labeled':'A','kernel-name':'s','sysname':'s','nodename':'n',
    'kernel-release':'r','release':'r','kernel-version':'v','machine':'m',
    'processor':'p','hardware-platform':'i','operating-system':'o',
}


def info(name,word):
    if word=='version':
        return booleans.information(name,'--version').replace(b'Jim Meyering',authors[name].encode())
    intro = {
        'arch':' [OPTION]...\nPrint machine architecture.',
        'whoami':' [OPTION]...\nPrint the user name associated with the current effective user ID.\nSame as id -un.',
        'link':' FILE1 FILE2\n  or:  link OPTION\nCall the link function to create a link named FILE2 to an existing FILE1.',
        'unlink':' FILE\n  or:  unlink OPTION\nCall the unlink function to remove the specified FILE.',
        'uname':""" [OPTION]...
Print certain system information.  With no OPTION, same as -s.

  -a, --all                print all information, in the following order,
                             except omit -p and -i if unknown
  -A, --all-labeled        print all information, one labeled field per line,
                             except omit -p and -i if unknown
  -s, --kernel-name        print the kernel name
  -n, --nodename           print the network node hostname
  -r, --kernel-release     print the kernel release
  -v, --kernel-version     print the kernel version
  -m, --machine            print the machine hardware name
  -p, --processor          print the processor type (non-portable)
  -i, --hardware-platform  print the hardware platform (non-portable)
  -o, --operating-system   print the operating system""",
    }
    gap = '' if name=='uname' else '\n'
    return f"""Usage: {name}{intro[name]}
{gap}      --help
         display this help and exit
      --version
         output version information and exit

Report Rustbox {name} issues at https://github.com/atlury/rustbox/issues
""".encode()


def identity(flags):
    # Kernel values from the guest Python runtime, in the POSIX field order.
    kernel = os.uname()
    fields = [*kernel,'unknown','unknown','GNU/Linux']
    show_all = 'a' in flags or 'A' in flags
    labels = flags.rfind('A')>flags.rfind('a')
    wanted = 'snrvmo' if show_all else flags or 's'
    parts = [(t+': ' if labels else '')+v for k,t,v in zip(keys,titles,fields) if k in wanted]
    return os.fsencode(('\n' if labels else ' ').join(parts)+'\n')


def error(name,reason):
    return f"{name}: {reason}\nTry '{name} --help' for more information.\n".encode()


def long_options(name):
    words = (list(options) if name=='uname' else [])+['help','version']
    prefixes = {w[:n] for w in words for n in range(1,len(w)+1)}
    for prefix in sorted(prefixes):
        possible = [w for w in words if w.startswith(prefix)]
        flag = '--'+prefix
        if len(possible)>1 and prefix not in words:
            choices = ' '.join("'--"+w+"'" for w in possible)
            yield [flag],b'',error(name,f"option '{flag}' is ambiguous; possibilities: {choices}")
            continue
        word = possible[0] if prefix not in words else prefix
        expected = info(name,word) if word in ('help','version') else identity(options[word])
        yield [flag],expected,b''
        yield [flag+'=1'],b'',error(name,f"option '--{word}' doesn't allow an argument")
    yield ['--bad'],b'',error(name,"unrecognized option '--bad'")
    yield ['-x'],b'',error(name,"invalid option -- 'x'")


def result_cases(name):
    if name=='arch':
        yield 'machine',[],os.fsencode(os.uname().machine)+b'\n'
    elif name=='uname':
        for flags in ['',*keys,'a','A','paAi','Aap','ovmss']:
            yield 'uname-'+(flags or 'default'),['-'+flags] if flags else [],identity(flags)
    elif name=='whoami':
        yield 'effective',[],b'root\n'
    for word in ('help','version'):
        yield word,['--'+word],info(name,word)


def pressure(cmd,expected,env,fd,*,applet=None):
    import boundary
    name = applet or cmd[0].name
    for order,reason in zip(boundary.schedules(True),
                            ('No space left on device','Broken pipe','Broken pipe','Resource temporarily unavailable'),
                            strict=True):
        good,bad = boundary.paired(cmd,b'',env,fd,True,order)
        normal = [0,expected,b''] if fd==1 else [1,b'',expected]
        diag = f'{name}: write error: {reason}\n'.encode() if fd==1 else b''
        if good!=normal or bad!=[1,b'',diag]:
            raise ValueError((cmd,order,good,bad))
    actual = boundary.partial(cmd,b'',env,fd,expected)
    diag = f'{name}: write error: File too large\n'.encode() if fd==1 else b''
    if actual!=(True,1,b'',diag,expected[:1]):
        raise ValueError((cmd,actual))


def check(cmd,env,reader,out=b'',err=b'',**kw):
    p = subprocess.run(cmd,stdin=reader,env=env,capture_output=True,timeout=8,**kw)
    if (p.returncode,p.stdout,p.stderr)!=(int(bool(err)),out,err):
        raise ValueError((cmd,p.returncode,p.stdout[-210:],p.stderr,out[-210:],err))


def failure(name):
    if name=='link':
        return ['src','dst'],b"link: cannot create link 'dst' to 'src': File exists\n"
    if name=='unlink':
        return ['missing'],b"unlink: cannot unlink 'missing': No such file or directory\n"
    return ['src'],error(name,"extra operand 'src'")


def exercise(stage,workspace,files,snapshot,record,env):
    for name in authors:
        with workspace():
            files()
            before = snapshot()
            fd,w = os.pipe()
            with os.fdopen(fd,'rb') as reader, os.fdopen(w,'wb'):
                family = 'rustbox-fs' if name in ('link','unlink') else 'rustbox-env'
                for route in ([],[family],['rustbox-primitives'],['rustbox-primitives',family]):
                    cmd = [*route,name]
                    cmd[0] = stage/cmd[0]
                    for _,args,out in result_cases(name):
                        check(cmd+args,env,reader,out)
                    args,err = failure(name)
                    check(cmd+args,env,reader,err=err)
                    for word in ('help','version'):
                        check(cmd+['src','--'+word,'-x'],env,reader,info(name,word))
                    if name in ('link','unlink'):
                        # Under POSIXLY_CORRECT the first ordinary operand
                        # terminates option parsing. The remaining words
                        # become operands, including information flags.
                        extra = 'dst' if name=='link' else '--help'
                        tail = ['dst'] if name=='link' else []
                        check(cmd+['src','--help',*tail],dict(env,POSIXLY_CORRECT='1'),reader,
                              err=error(name,f"extra operand '{extra}'"))
                    else:
                        check(cmd+['src','--help'],dict(env,POSIXLY_CORRECT='1'),reader,
                              err=error(name,"extra operand 'src'"))
                        check(cmd+['--','--help'],env,reader,err=error(name,"extra operand '--help'"))
                    if snapshot()!=before:
                        raise ValueError((name,route,'unexpected change'))
                record(name,'standard-dispatch',True,name)
                count = 0
                for args,out,err in long_options(name):
                    check([stage/name,*args],env,reader,out,err)
                    count += 1
                record(name,'standard-flags',snapshot()==before,name)
                if name=='uname':
                    for mask in range(256):
                        flags = ''.join(k for i,k in enumerate(keys) if mask & (1<<i))
                        args = ['-'+flags[::-1]] if flags else []
                        check([stage/name,*args],env,reader,identity(flags))
                    record(name,'field-subsets',snapshot()==before,name)
                if name=='whoami':
                    check([stage/name],env,reader,err=b'whoami: cannot find name for user ID 65534\n',
                          user=65534,group=65534,extra_groups=[])
                    record(name,'missing-uid',snapshot()==before,name)
            for key,args,out in result_cases(name):
                pressure([stage/name,*args],out,env,1)
                record(name,'standard-'+key,snapshot()==before,args)
            args,err = failure(name)
            pressure([stage/name,*args],err,env,2)
            record(name,'standard-failure',snapshot()==before,args)
            print('STANDARD',name,count,len(list(result_cases(name)))+1)


def entries(stage,workspace,files,snapshot,record,env):
    import boundary
    for name in ('link','unlink'):
        for route in ([],['rustbox-fs'],['rustbox-primitives'],['rustbox-primitives','rustbox-fs']):
            cmd = [*route,name]
            cmd[0] = stage/cmd[0]
            with workspace():
                files()
                for src,dest,posix in (('src',b'-\xff',False),('sym','--version',False),
                                       ('dst','--help',True)):
                    # Compare the complete tree to one kernel hard-link or
                    # unlink operation, including the link count of every alias.
                    os.link(src,dest,follow_symlinks=False)
                    linked = snapshot()
                    os.unlink(dest)
                    unlinked = snapshot()
                    if name=='link':
                        args = ['dst',dest] if posix else ['--',src,dest]
                        expected = linked
                    else:
                        os.link(src,dest,follow_symlinks=False)
                        args = ['--',dest]
                        expected = unlinked
                    check(cmd+args,dict(env,POSIXLY_CORRECT='1') if posix else env,subprocess.DEVNULL)
                    if snapshot()!=expected:
                        raise ValueError((cmd,args,'wrong entry'))
                    if name=='link':
                        os.unlink(dest)
        record(name,'entry-routes',True,name)
        args,err = failure(name)
        for close in (False,True):
            with workspace(),boundary.deadline((name,close)) as stack:
                files()
                before = snapshot()
                reader,writer,pad = boundary.filled(stack)
                task = stack.enter_context(subprocess.Popen([stage/name,*args],env=env,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=writer,restore_signals=False))
                stack.callback(task.kill)
                writer.close()
                boundary.stalled(task,name,2)
                if snapshot()!=before:
                    raise ValueError((name,'changed on failure'))
                # The failed request would now succeed if it were replayed.
                if name=='link':
                    os.unlink('dst')
                else:
                    os.link('dst','missing')
                expected = snapshot()
                boundary.stalled(task,name,2)
                if close:
                    reader.close()
                elif boundary.drain(reader,pad)!=err:
                    raise ValueError((name,'incorrect diagnostic'))
                rc = task.wait()
                record(name,'entry-'+('close' if close else 'resume'),
                       rc==1 and task.stdout.read()==b'' and snapshot()==expected,rc)


def labels(name):
    required = {'standard-dispatch','standard-flags','standard-failure'}
    required.update('standard-'+key for key,_,_ in result_cases(name))
    if name in ('link','unlink'):
        required.update(('entry-routes','entry-close','entry-resume'))
    if name=='uname':
        required.add('field-subsets')
    if name=='whoami':
        required.add('missing-uid')
    return required


def parent_errors(stage,workspace,files,snapshot,record,env):
    for parent,reason in [('missing','No such file or directory'),('dst','Not a directory')]:
        path = parent+'/item'
        for name,flag in [('link',''),('ln','-T'),('ln','-sT')]:
            for output in (False,True):
                with workspace():
                    files()
                    src,dst = ('src',path) if output else (path,'new')
                    cmd = [stage/name,*([flag] if flag else []),src,dst]
                    expected = snapshot()
                    if name=='link':
                        msg = f"cannot create link '{dst}' to '{src}'"
                    elif flag=='-sT':
                        msg = f"failed to create symbolic link '{dst}'"
                    elif output:
                        msg = f"failed to create hard link '{dst}' => '{src}'"
                    else:
                        msg = f"failed to access '{src}'"
                    err = f'{name}: {msg}: {reason}\n'.encode()
                    # The contents of a symbolic link need not resolve.
                    literal = flag=='-sT' and not output
                    p = subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,env=env,timeout=8)
                    after = snapshot()
                    if literal:
                        intact = os.path.islink(dst) and os.readlink(dst)==src
                        if intact:
                            del after[dst]
                    else:
                        intact = True
                    result = (p.returncode,p.stdout,p.stderr)
                    want = (0,b'',b'') if literal else (1,b'',err)
                    label = 'parent'+flag+('-out-' if output else '-in-')+parent
                    record(name,label,result==want and intact and after==expected,
                           (result,want,intact,after==expected))

    with workspace():
        files()
        expected = snapshot()
        p = subprocess.run([stage/'link','empty/','new'],stdin=subprocess.DEVNULL,
                           capture_output=True,env=env,timeout=8)
        # Either the filesystem or the access policy may reject a directory.
        errors = [b"link: cannot create link 'new' to 'empty/': "+reason+b'\n'
                  for reason in (b'Operation not permitted',b'Permission denied')]
        record('link','parent-directory',p.returncode==1 and not p.stdout and
               p.stderr in errors and snapshot()==expected,(p.returncode,p.stdout,p.stderr))

    import boundary
    for close in (False,True):
        with workspace(),boundary.deadline(('parent',close)) as stack:
            files()
            before = snapshot()
            pipe,writer,pad = boundary.filled(stack)
            task = stack.enter_context(subprocess.Popen([stage/'link','src','missing/new'],env=env,
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=writer,restore_signals=False))
            stack.callback(task.kill)
            writer.close()
            boundary.stalled(task,'link',2)
            intact = before==snapshot()
            os.mkdir('missing')
            expected = snapshot()
            boundary.stalled(task,'link',2)
            if close:
                pipe.close()
            else:
                intact &= boundary.drain(pipe,pad)==(
                    b"link: cannot create link 'missing/new' to 'src': No such file or directory\n")
            rc = task.wait()
            record('link','parent-'+('close' if close else 'resume'),intact and
                   rc==1 and task.stdout.read()==b'' and snapshot()==expected,rc)


def copy_parent_errors(stage,workspace,files,snapshot,record,env):
    import boundary
    for name in ('cp','mv','install','ginstall'):
        applet = 'install' if name=='ginstall' else name
        for parent,reason in [('missing','No such file or directory'),('dst','Not a directory')]:
            path = parent+'/item'
            for output in (False,True):
                src,dst = ('src',path) if output else (path,'new')
                cmd = [stage/name,src,dst]
                label = 'parent-'+('out-' if output else 'in-')+parent
                with workspace():
                    files()
                    before = snapshot()
                    p = subprocess.run(cmd,stdin=subprocess.DEVNULL,capture_output=True,env=env,timeout=8)
                    msg = p.stderr
                    correct = (msg.startswith((applet+': ').encode()) and
                               msg.endswith((': '+reason+'\n').encode()) and
                               ("'"+path+"'").encode() in msg and b'.rb-' not in msg and msg.count(b'\n')==1)
                    record(name,label,correct and p.returncode==1 and not p.stdout and before==snapshot(),
                           (p.returncode,p.stdout,msg,before==snapshot()))
        for close in (False,True):
            with workspace(),boundary.deadline((name,close)) as stack:
                files()
                before = snapshot()
                reader,writer,pad = boundary.filled(stack)
                task = stack.enter_context(subprocess.Popen([stage/name,'src','missing/new'],env=env,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=writer,restore_signals=False))
                stack.callback(task.kill)
                writer.close()
                boundary.stalled(task,name,2)
                intact = before==snapshot()
                os.mkdir('missing')
                with open('missing/new','xb') as f:
                    f.write(b'peer')
                expected = snapshot()
                boundary.stalled(task,name,2)
                if close:
                    reader.close()
                    msg = b''
                else:
                    msg = boundary.drain(reader,pad)
                rc = task.wait()
                label = 'parent-'+('close' if close else 'resume')
                record(name,label+'-state',intact and rc==1 and task.stdout.read()==b'' and snapshot()==expected,rc)
                if not close:
                    record(name,label+'-message',msg.startswith((applet+': ').encode()) and
                           msg.endswith(b': No such file or directory\n') and
                           b"'missing/new'" in msg and b'.rb-' not in msg and msg.count(b'\n')==1,msg)


STAGE_CASES = [('new',b'dir/new',b"'dir/new'"),('existing',b'dir/file',b"'dir/file'"),
               ('linked',b'dst',b"'dst'"),('raw',b'dir/na\xffme',b"'dir/na'$'\\377''me'")]


def stage_intact(dst,before,after):
    # Creating and removing the sibling may advance directory mtime.
    if dst.startswith(b'dir/') and 'dir' in after:
        after['dir'] = (*after['dir'][:5],before['dir'][5],after['dir'][6])
    return before==after


def short_file():
    import resource
    import signal
    signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE,(1,1))


def stage_source(name,other):
    from pathlib import Path
    if name!='mv':
        return Path('src')
    # Require EXDEV independently of any same-mount rename policy.
    src = Path(other)/'input'
    src.write_bytes(b'new')
    if src.stat().st_dev==os.stat('.').st_dev:
        raise ValueError('move test needs a separate filesystem')
    return src


def source_state(src):
    st = src.stat()
    return st.st_ino,st.st_nlink,st.st_mode,st.st_uid,st.st_gid,st.st_mtime_ns,src.read_bytes()


def stage_peer(stage,workspace,files,snapshot,record,env,*,metadata=False):
    """Publish a peer's output while the failed writer is blocked on stderr."""
    import boundary
    from pathlib import Path
    from tempfile import TemporaryDirectory
    names = ('cp','mv') if metadata else ('cp','mv','install','ginstall')
    for name in names:
        args = ['--preserve=timestamps'] if name=='cp' and metadata else []
        prefix = 'metadata-peer-' if metadata else 'stage-peer-'
        prog = 'install' if name=='ginstall' else name
        for close in (False,True):
            with workspace(),TemporaryDirectory(dir='/dev') as other,boundary.deadline((name,close)) as stack:
                files()
                src = stage_source(name,other)
                original = source_state(src)
                os.link('dir/file','survivor')
                before = snapshot()
                reader,writer,pad = boundary.filled(stack)
                task = stack.enter_context(subprocess.Popen([stage/name,*args,src,'dir/file'],env=env,
                    stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=writer,
                    preexec_fn=fail_metadata if metadata else short_file,restore_signals=False))
                stack.callback(task.kill)
                writer.close()
                boundary.stalled(task,name,2)
                pending = snapshot()
                sibling, = set(pending)-set(before)
                data = pending.pop(sibling)[-1]
                intact = (sibling.startswith('dir/.rb-') and data==(b'new' if metadata else b'n')
                          and stage_intact(b'dir/file',before,pending) and source_state(src)==original)
                Path('dir/replacement').write_bytes(b'peer')
                os.replace('dir/replacement','dir/file')
                expected = snapshot()
                del expected[sibling]
                boundary.stalled(task,name,2)
                if close:
                    reader.close()
                    msg = b''
                else:
                    msg = boundary.drain(reader,pad)
                rc = task.wait()
                err = prog.encode()+b": error writing 'dir/file': File too large\n"
                if metadata:
                    err = prog.encode()+b": preserving times for 'dir/file': Input/output error\n"
                after = snapshot()
                intact = (intact and stage_intact(b'dir/file',expected,after) and
                          src.exists() and source_state(src)==original and
                          after['survivor'][-1]==b'keep' and after['dir/file'][-1]==b'peer')
                record(name,prefix+('close' if close else 'drain'),
                       rc==1 and not task.stdout.read() and (close or msg==err) and intact,
                       (rc,msg,data,intact))


def stage_write(stage,workspace,files,snapshot,record,env):
    """Force a short write and EFBIG while an existing output must survive."""
    from tempfile import TemporaryDirectory
    for name in ('cp','mv','install','ginstall'):
        prog = 'install' if name=='ginstall' else name
        for label,dst,quoted in STAGE_CASES:
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                src = stage_source(name,other)
                original = source_state(src)
                before = snapshot()
                p = subprocess.run([stage/name,src,dst],env=env,input=b'',capture_output=True,
                                   timeout=8,preexec_fn=short_file)
                intact = (stage_intact(dst,before,snapshot()) and src.exists()
                          and source_state(src)==original)
                err = prog.encode()+b": error writing "+quoted+b": File too large\n"
                record(name,'stage-write-'+label,p.returncode==1 and not p.stdout and p.stderr==err
                       and intact,(p.returncode,p.stdout,p.stderr,intact))


def stage_clone(stage,workspace,files,snapshot,record,env):
    """The guest initramfs lacks reflinks. Check cleanup and the public operand."""
    for label,dst,quoted in STAGE_CASES:
        with workspace():
            files()
            before = snapshot()
            p = subprocess.run([stage/'cp','--reflink=always','src',dst],env=env,input=b'',
                               capture_output=True,timeout=8)
            after = snapshot()
            intact = stage_intact(dst,before,after)
            err = b"cp: failed to clone "+quoted+b" from 'src': Operation not supported\n"
            record('cp','stage-clone-'+label,p.returncode==1 and not p.stdout and p.stderr==err
                   and intact,(p.returncode,p.stdout,p.stderr,intact))


def stage_open(stage,workspace,files,snapshot,record,env):
    """A failure opening the temporary output must identify the requested file."""
    import resource
    def restrict():
        resource.setrlimit(resource.RLIMIT_NOFILE,(9,9))
    for name in ('cp','mv','install','ginstall'):
        with workspace():
            files()
            before = snapshot()
            p = subprocess.run([stage/name,'src','dir/new'],env=env,input=b'',capture_output=True,
                               timeout=8,preexec_fn=restrict)
            prog = 'install' if name=='ginstall' else name
            action = "cannot move 'src' to" if name=='mv' else 'cannot open output'
            err = f"{prog}: {action} 'dir/new': Too many open files\n".encode()
            record(name,'stage-open',p.returncode==1 and not p.stdout and p.stderr==err
                   and before==snapshot(),(p.returncode,p.stdout,p.stderr,before==snapshot()))


def move_entries(stage,workspace,files,snapshot,record,env,*,batches=False):
    """Track moved directory entries by inode, including non-regular files."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    def call(*args):
        return subprocess.run([stage/'mv',*args],env=env,input=b'',capture_output=True,timeout=8)

    cases = (('tree','empty','exchange','mix','tree-mix') if batches else
             ('fifo','sym','dirsym','dangling','backup','multi'))
    for case in cases:
        with workspace(),TemporaryDirectory(dir='/dev') as other:
            files()
            os.mkfifo('fifo')
            os.symlink('empty','dirsym')
            os.symlink('absent','dangling')
            Path('tree').mkdir()
            Path('tree/file').write_bytes(b'leaf')
            before = snapshot()
            expected = dict(before)
            out = b''
            ext = True
            if case=='backup':
                p = call('-vb','src','dir/file')
                expected['dir/file~'] = expected['dir/file']
                expected['dir/file'] = expected.pop('src')
                out = b"renamed 'src' -> 'dir/file' (backup: 'dir/file~')\n"
            elif case=='exchange':
                p = call('--exchange','src','dir/file')
                expected['src'],expected['dir/file'] = before['dir/file'],before['src']
            elif case=='mix':
                remote = stage_source('mv',other)
                p = call('src',remote,'dir')
                expected['dir/src'] = expected.pop('src')
                ext = not remote.exists() and Path('dir/input').is_file() and Path('dir/input').read_bytes()==b'new'
            else:
                sources = {'multi':['src','dst'],'tree-mix':['src','tree']}.get(case,[case])
                p = call('-v',*sources,'dir')
                for src in sources:
                    expected['dir/'+src] = expected.pop(src)
                    if src in ('tree','empty'):
                        # The new child's '..' adds a link to the target parent.
                        parent = expected['dir']
                        expected['dir'] = (parent[0],parent[1]+1,*parent[2:])
                    if src=='tree':
                        expected['dir/tree/file'] = expected.pop('tree/file')
                    out += f"renamed '{src}' -> 'dir/{src}'\n".encode()
            after = snapshot()
            if case=='mix':
                after.pop('dir/input',None)
            intact = ext and stage_intact(b'dir/',expected,after)
            record('mv','entry-'+case,p.returncode==0 and p.stdout==out and not p.stderr and intact,
                   (p.returncode,p.stdout,p.stderr,intact))

    if batches:
        return
    for flag in ('-v','--no-copy'):
        with workspace(),TemporaryDirectory(dir='/dev') as other:
            files()
            src = stage_source('mv',other)
            original = source_state(src)
            before = snapshot()
            p = call(flag,src,'dir/new')
            after = snapshot()
            if flag=='-v':
                out = f"copied '{src}' -> 'dir/new'\n".encode()
                intact = (not src.exists() and after.pop('dir/new',(None,))[-1]==b'new'
                          and stage_intact(b'dir/new',before,after))
                ok = p.returncode==0 and p.stdout==out and not p.stderr
            else:
                err = f"mv: cannot move '{src}' to 'dir/new': Invalid cross-device link\n".encode()
                intact = src.exists() and source_state(src)==original and after==before
                ok = p.returncode==1 and not p.stdout and p.stderr==err
            record('mv','entry-foreign'+flag,ok and intact,(p.returncode,p.stdout,p.stderr,intact))


def stage_pairs(stage,workspace,files,snapshot,record,env,*,cross_parent=False):
    """Literal outputs, target directories, descriptor pressure and renaming."""
    import boundary
    import resource
    from pathlib import Path
    for name in ('cp','mv','install','ginstall'):
        prog = 'install' if name=='ginstall' else name
        if cross_parent and name!='mv':
            continue

        def call(args,limit=None):
            def restrict():
                resource.setrlimit(resource.RLIMIT_NOFILE,(limit,limit))
            return subprocess.run([stage/name,*args],env=env,input=b'',capture_output=True,
                                  timeout=8,preexec_fn=restrict if limit else None)

        if not cross_parent:
            for limit in (4,5):
                with workspace():
                    files()
                    before = snapshot()
                    p = call(['src','dir/new'],limit)
                    err = f"{prog}: cannot prepare output 'dir/new': Too many open files\n".encode()
                    record(name,'stage-fd-'+str(limit),p.returncode==1 and not p.stdout and p.stderr==err
                           and before==snapshot(),(p.returncode,p.stdout,p.stderr,before==snapshot()))
            with workspace():
                files()
                before = snapshot()
                p = call(['-T','src',b'dir/not\xff/item'])
                err = prog.encode()+b": cannot prepare output 'dir/not'$'\\377''/item': No such file or directory\n"
                record(name,'stage-raw',p.returncode==1 and not p.stdout and p.stderr==err
                       and before==snapshot(),(p.returncode,p.stdout,p.stderr,before==snapshot()))
        sibling = name=='mv' and not cross_parent
        src = 'dir/old' if sibling else 'src'
        cases = {
            'dots':([src,'./dir//./new'],'dir/new'),
            'absolute':(['-T',src,'dir/new'],'dir/new'),
            'symlink':([src,'target/new'],'dir/new'),
        }
        if sibling:
            cases['sibling'] = ([src,'dir/new'],'dir/new')
        else:
            cases['directory'] = (['-t','dir',src],'dir/src')
        if prog=='install':
            cases['leading'] = (['-D',src,'a/b/c'],'a/b/c')
        for case,(args,dst) in cases.items():
            with workspace():
                files()
                os.symlink('dir','target')
                if sibling:
                    os.rename('src',src)
                if name=='mv':
                    os.link(src,'survivor')
                before = snapshot()
                if case=='absolute':
                    args = ['-T',src,str(Path(dst).absolute())]
                p = call(args)
                after = snapshot()
                expected = set(before)|{dst}
                if name=='mv':
                    expected.remove(src)
                if case=='leading':
                    expected.update({'a','a/b'})
                unchanged = all(after.get(k)==before[k] for k in before if k not in ('dir',src))
                source = (after.get('src')==before['src'] if name!='mv'
                          else dst in after and after[dst][0]==before[src][0])
                ok = (not p.returncode and not p.stdout and not p.stderr and set(after)==expected
                      and unchanged and source and after[dst][-1]==b'new' and after['dir'][0]==before['dir'][0])
                record(name,('identity-' if cross_parent else 'stage-')+case,ok,(p.returncode,p.stdout,p.stderr,sorted(after),unchanged,source))

        if cross_parent:
            layouts = [('same','src','new'),('down','src','dir/new'),
                       ('up','dir/file','new'),('across','dir/file','empty/new')]
            for layout,old,new in layouts:
                for flag in ('-v','--no-copy'):
                    with workspace():
                        files()
                        os.link(old,'survivor')
                        # Verify that the kernel can rename this exact pair.
                        os.rename(old,new)
                        os.rename(new,old)
                        before = snapshot()
                        p = call([flag,old,new])
                        after = snapshot()
                        out = f"renamed '{old}' -> '{new}'\n".encode() if flag=='-v' else b''
                        expected = dict(before)
                        expected[new] = expected.pop(old)
                        # Only directory timestamps can change besides the names.
                        for parent in {os.path.dirname(old),os.path.dirname(new)}-{''}:
                            if parent in after:
                                expected[parent] = (*before[parent][:5],after[parent][5],before[parent][6])
                        intact = after==expected
                        record(name,'identity-'+layout+flag,
                               not p.returncode and p.stdout==out and not p.stderr and intact,
                               (p.returncode,p.stdout,p.stderr,intact,after==before))
            continue

        if name not in ('cp','mv'):
            continue
        # The prompt is emitted after both slots have been registered.
        for accept in (True,False):
            with workspace(),boundary.deadline((name,accept)) as stack:
                files()
                task = stack.enter_context(subprocess.Popen([stage/name,'-i','src','dir/file'],env=env,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                stack.callback(task.kill)
                prompt = f"{name}: overwrite 'dir/file'? ".encode()
                if task.stderr.read(len(prompt))!=prompt:
                    raise ValueError((name,'missing prompt'))
                os.rename('dir','saved')
                os.mkdir('dir')
                Path('dir/file').write_bytes(b'peer')
                before = snapshot()
                out,err = task.communicate(b'y\n' if accept else b'n\n')
                after = snapshot()
                if accept:
                    allowed = {'saved','saved/file'}
                    if name=='mv':
                        allowed.add('src')
                    changed = {k for k in before.keys()|after.keys() if before.get(k)!=after.get(k)}
                    intact = (changed<=allowed and after['saved'][0]==before['saved'][0] and
                              after['saved/file'][-1]==b'new' and ('src' in after)==(name=='cp'))
                else:
                    intact = before==after
                record(name,'stage-rebind-'+('accept' if accept else 'decline'),
                       intact and task.returncode==int(not accept) and not out and not err,
                       (intact,task.returncode,out,err,sorted(after)))


def move_rebind(stage,workspace,files,snapshot,record,env,*,mixed=False):
    """Replace a parent at the overwrite prompt, keeping links to both entries."""
    import boundary
    from pathlib import Path
    from tempfile import TemporaryDirectory
    for which,parents in [('source',['empty']),('destination',['dir']),('both',['empty','dir'])]:
        for accept in (True,False):
            with workspace(),boundary.deadline(('mv',which,accept)) as stack:
                files()
                leaf = 'file' if mixed else 'src'
                src = 'empty/'+leaf
                os.rename('src',src)
                os.link(src,'source-link')
                os.link('dir/file','destination-link')
                operands = [src,'dir/file']
                if mixed:
                    remote = stage_source('mv',stack.enter_context(TemporaryDirectory(dir='/dev')))
                    operands = [src,remote,'dir']
                task = stack.enter_context(subprocess.Popen(
                    [stage/'mv','-i',*operands],env=env,
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                stack.callback(task.kill)
                prompt = b"mv: overwrite 'dir/file'? "
                if task.stderr.read(len(prompt))!=prompt:
                    raise ValueError(('mv',which,'missing prompt'))
                for parent in parents:
                    os.rename(parent,'saved-'+parent)
                    os.mkdir(parent)
                    Path(parent,leaf if parent=='empty' else 'file').write_bytes(b'peer')
                    if mixed and parent=='dir':
                        Path(parent,'input').write_bytes(b'peer copy')
                old = 'saved-empty' if 'empty' in parents else 'empty'
                new = 'saved-dir' if 'dir' in parents else 'dir'
                expected = snapshot()
                out,err = task.communicate(b'y\n' if accept else b'n\n')
                after = snapshot()
                copied = True
                if mixed:
                    target = new+'/input'
                    copied = (not remote.exists() and target in after and after.pop(target)[-1]==b'new')
                if accept:
                    expected[new+'/file'] = expected.pop(old+'/'+leaf)
                    link = expected['destination-link']
                    expected['destination-link'] = (link[0],link[1]-1,*link[2:])
                for parent in (old,new):
                    if parent in after and (accept or (mixed and parent==new)):
                        st = expected[parent]
                        expected[parent] = (*st[:5],after[parent][5],st[6])
                changed = sorted(k for k in expected.keys()|after.keys() if expected.get(k)!=after.get(k))
                label = ('mixed-rebind-' if mixed else 'rebind-')+which+('-accept' if accept else '-decline')
                record('mv',label,copied and task.returncode==int(not accept) and not out and not err
                       and not changed,(task.returncode,out,err,changed,copied))


def move_exchange(stage,workspace,files,snapshot,record,env):
    """Both sides are destinations. An exchange never falls back to a copy."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    for case in ('regular','symlink','trees','file-tree','missing','foreign'):
        with workspace(),TemporaryDirectory(dir='/dev') as other:
            files()
            os.link('src','source-link')
            os.link('dir/file','destination-link')
            if case=='symlink':
                os.symlink('missing','dangling')
            if case in ('trees','file-tree'):
                Path('dir/sub').mkdir()
                Path('dir/sub/item').write_bytes(b'child')
            left = {'symlink':'dangling','trees':'empty'}.get(case,'src')
            right = {'trees':'dir/sub','file-tree':'dir/sub','missing':'dir/absent'}.get(case,'dir/file')
            if case=='foreign':
                remote = stage_source('mv',other)
                original = source_state(remote)
                left = str(remote)
            expected = snapshot()
            p = subprocess.run([stage/'mv','-vT','--exchange',left,right],env=env,
                               input=b'',capture_output=True,timeout=8)
            after = snapshot()
            if case in ('missing','foreign'):
                reason = 'No such file or directory' if case=='missing' else 'Invalid cross-device link'
                err = f"mv: cannot exchange '{left}' and '{right}': {reason}\n".encode()
                intact = (expected==after and
                          (case=='missing' or (remote.exists() and source_state(remote)==original)))
                ok = p.returncode==1 and p.stderr==err and not p.stdout
            else:
                expected[left],expected[right] = expected[right],expected[left]
                if case in ('trees','file-tree'):
                    expected[left+'/item'] = expected.pop(right+'/item')
                if case=='file-tree':
                    st = expected['dir']
                    expected['dir'] = (st[0],st[1]-1,*st[2:])
                intact = stage_intact(b'dir/',expected,after)
                out = f"exchanged '{left}' <-> '{right}'\n".encode()
                ok = p.returncode==0 and not p.stderr and p.stdout==out
            record('mv','exchange-'+case,ok and intact,(p.returncode,p.stdout,p.stderr,intact))


def move_peers(stage,workspace,files,snapshot,record,env):
    """A later successful exchange must survive either caller losing stdout."""
    import boundary, signal
    from pathlib import Path
    for order,default in (((0,1),False),((1,0),False),((0,1),True),((1,0),True)):
        for closed in (0,1):
            label = f'exchange-first-{order[0]}-close-{closed}'
            label += '-signal' if default else '-error'
            with workspace(),boundary.deadline(label) as stack:
                files()
                os.link('src','left')
                os.link('dir/file','right')
                expected = snapshot()
                calls = []
                intact = True
                for i in range(2):
                    reader,writer,pad = boundary.filled(stack)
                    task = stack.enter_context(subprocess.Popen(
                        [stage/'mv','-vT','--exchange','src','dir/file'],env=env,
                        stdin=subprocess.DEVNULL,stdout=writer,stderr=subprocess.PIPE,restore_signals=default))
                    stack.callback(task.kill)
                    writer.close()
                    try:
                        boundary.stalled(task,'mv',1)
                    except RuntimeError:
                        if task.poll() is None:
                            raise
                        intact = False
                        break
                    calls.append((task,reader,pad))
                    expected['src'],expected['dir/file'] = expected['dir/file'],expected['src']
                    intact &= stage_intact(b'dir/',expected,snapshot())
                if len(calls)!=2:
                    record('mv',label,False,('exit before verbose write',task.returncode,task.stderr.read()))
                    continue
                os.rename('dir','saved')
                os.mkdir('dir')
                Path('dir/file').write_bytes(b'peer')
                final = snapshot()
                results = []
                for i in order:
                    task,reader,pad = calls[i]
                    boundary.stalled(task,'mv',1)
                    if i==closed:
                        reader.close()
                        msg = b''
                    else:
                        msg = boundary.drain(reader,pad)
                    rc = task.wait()
                    err = task.stderr.read()
                    results.append((i,rc,msg,err))
                    if i==closed and default:
                        intact &= rc==-signal.SIGPIPE and not err
                    elif i==closed:
                        intact &= rc==1 and err==b'mv: write error: Broken pipe\n'
                    else:
                        intact &= rc==0 and not err and msg==b"exchanged 'src' <-> 'dir/file'\n"
                    intact &= final==snapshot()
                record('mv',label,intact,results)


def move_mixed(stage,workspace,files,snapshot,record,env):
    """One input requires a copy. Its sibling must still use a real rename."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    for foreign_first in (False,True):
        for no_copy in (False,True):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                remote = stage_source('mv',other)
                remote.write_bytes(b'foreign')
                original = source_state(remote)
                os.link('src','survivor')
                # Establish rename support independently of the sandbox.
                os.rename('src','dir/src')
                os.rename('dir/src','src')
                expected = snapshot()
                expected['dir/src'] = expected.pop('src')
                sources = [str(remote),'src'] if foreign_first else ['src',str(remote)]
                flags = ['-v','--no-copy'] if no_copy else ['-v']
                p = subprocess.run([stage/'mv',*flags,*sources,'dir'],env=env,
                                   input=b'',capture_output=True,timeout=8)
                after = snapshot()
                renamed = b"renamed 'src' -> 'dir/src'\n"
                if no_copy:
                    out = renamed
                    err = f"mv: cannot move '{remote}' to 'dir/input': Invalid cross-device link\n".encode()
                    intact = remote.exists() and source_state(remote)==original
                else:
                    copied = f"copied '{remote}' -> 'dir/input'\n".encode()
                    out = copied+renamed if foreign_first else renamed+copied
                    err = b''
                    intact = (not remote.exists() and Path('dir/input').is_file() and
                              after.pop('dir/input')[-1]==b'foreign')
                intact = intact and stage_intact(b'dir/',expected,after)
                label = 'mixed-'+('foreign' if foreign_first else 'local')+('-refuse' if no_copy else '-copy')
                record('mv',label,intact and p.returncode==int(no_copy) and p.stdout==out and p.stderr==err,
                       (p.returncode,p.stdout,p.stderr,intact))


def move_mixed_limits(stage,workspace,files,snapshot,record,env):
    """An independent local rename must survive a failed or refused foreign copy."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    for foreign_first in (False,True):
        for case in ('write','tree','tree-refuse'):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                remote = stage_source('mv',other)
                original = source_state(remote)
                tree = case.startswith('tree')
                local = 'empty' if tree else 'src'
                if tree:
                    os.link('src','empty/child')
                else:
                    os.link('src','survivor')
                    os.link('dst','dir/input')
                dest = 'dir/'+local
                os.rename(local,dest)
                expected = snapshot()
                os.rename(dest,local)
                sources = [remote,local] if foreign_first else [local,remote]
                flags = ['--no-copy'] if case=='tree-refuse' else []
                p = subprocess.run([stage/'mv',*flags,*sources,'dir'],env=env,input=b'',
                                   capture_output=True,timeout=8,preexec_fn=None if tree else short_file)
                after = snapshot()
                intact = remote.exists() and source_state(remote)==original
                if case=='tree':
                    err = b''
                    intact = (not remote.exists() and Path('dir/input').is_file() and
                              after.pop('dir/input')[-1]==b'new')
                elif tree:
                    err = f"mv: cannot move '{remote}' to 'dir/input': Invalid cross-device link\n".encode()
                else:
                    err = b"mv: error writing 'dir/input': File too large\n"
                intact = intact and stage_intact(b'dir/',expected,after)
                label = 'limit-'+('foreign-' if foreign_first else 'local-')+case
                record('mv',label,intact and p.returncode==int(bool(err)) and not p.stdout and p.stderr==err,
                       (p.returncode,p.stdout,p.stderr,intact))


def fail_metadata(operation="timestamps"):
    """Make the selected metadata call return EIO throughout this one guest child."""
    numbers = {'aarch64':dict(timestamps=88,ownership=55,mode=52,link_owner=54),
               'x86_64':dict(timestamps=280,ownership=93,mode=91,link_owner=260)}
    nr = numbers[os.uname().machine][operation]
    fail_call(nr)


def fail_stdin_ioctl(request):
    nr = {'aarch64':29,'x86_64':16}[os.uname().machine]
    return lambda: fail_call(nr,request)


def fail_call(nr,stdin_ioctl=None,*,error=None,read_size=None,arg1=None):
    import ctypes as c
    import errno
    import struct
    # Match the syscall and optionally a terminal request or read length.
    # The low words are first on both little-endian guest ABIs.
    fields = [(0,nr)]
    if stdin_ioctl is not None:
        fields.extend([(16,0),(24,stdin_ioctl)])
    if arg1 is not None:
        fields.append((24,arg1))
    if read_size is not None:
        fields.append((32,read_size))
    filters = []
    for i,(offset,value) in enumerate(fields):
        filters.extend([(0x20,0,0,offset),(0x15,0,2*(len(fields)-i)-1,value)])
    filters.extend([(6,0,0,0x50000|(errno.EIO if error is None else error)),(6,0,0,0x7fff0000)])
    buf = c.create_string_buffer(b''.join(struct.pack('@HBBI',*f) for f in filters))
    prog = c.create_string_buffer(struct.pack('@HP',len(filters),c.addressof(buf)))
    libc = c.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0) or libc.prctl(22,2,c.byref(prog),0,0):
        raise OSError(c.get_errno(),'cannot inject syscall failure')


def host_identifier(stage,workspace,record,env):
    """Only a missing or undersized ID may use the address fixture after a file lookup."""
    from pathlib import Path
    arm = os.uname().machine=='aarch64'
    host,hosts = Path('/etc/hostid'),Path('/etc/hosts')
    assert not host.is_symlink() and not hosts.is_symlink() and not host.exists()
    original = hosts.read_bytes() if hosts.exists() else None
    address = b'192.0.2.71 '+os.uname().nodename.encode()+b'\n'
    def read_error(error=None):
        fail_call(63 if arm else 0,read_size=4,error=error)
    def open_error():
        fail_call(56 if arm else 257)
    try:
        hosts.write_bytes(address)
        with workspace():
            for i,prefix in enumerate(('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')):
                cmd = (str(stage)+'/'+prefix+'hostid').split()
                def test(label,data,out,err=b'',fault=None):
                    if data is None:
                        host.unlink(missing_ok=True)
                    else:
                        host.write_bytes(data)
                    p = subprocess.run(cmd,env=env,capture_output=True,timeout=6,preexec_fn=fault)
                    got,want = (p.returncode,p.stdout,p.stderr),(int(bool(err)),out,err)
                    same = host.read_bytes()==data if data is not None else not host.exists()
                    ok = got==want and same and hosts.read_bytes()==address and not os.listdir()
                    record('hostid',f'file-{i}-{label}',ok,(got,want))
                for label,data in [('absent',None),('short',b'abc')]:
                    test(label,data,b'00c04702\n')
                for label,data in [('exact',b'\x78\x56\x34\x12'),('long',b'\xfe\xdc\xba\x98extra')]:
                    test(label,data,b'%08x\n'%int.from_bytes(data[:4],'little'))
                    test(label+'-read',data,b'',b'read: Linux errno 5\n',read_error)
                # The pin and size succeeded, but a concurrent truncation can leave no bytes.
                test('eof',b'abcd',b'',b'hostid: truncated /etc/hostid\n',lambda: read_error(0))
                op = b'pin /etc/hostid' if arm else b'open input'
                test('open',b'abcd',b'',op+b': Linux errno 5\n',open_error)
    finally:
        host.unlink(missing_ok=True)
        if original is None:
            hosts.unlink(missing_ok=True)
        else:
            hosts.write_bytes(original)


def move_metadata_fault(stage,workspace,files,snapshot,record,env,*,operation="timestamps"):
    """A failed metadata request must prevent publishing the staged inode."""
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from functools import partial
    phrases = {'timestamps':b'preserving times for ', 'ownership':b'failed to preserve ownership for ',
               'mode':b'preserving permissions for '}
    prefix = 'metadata-eio-' if operation=='timestamps' else 'metadata-'+operation+'-'
    for name,args in [('mv',[]),('cp',['--preserve='+operation])]:
        for dst,shown in [('new',b"'new'"),('dst',b"'dst'"),('dir/file',b"'dir/file'")]:
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                src = stage_source(name,other)
                alias = src.with_name('other-link')
                os.link(src,alias)
                before = snapshot()
                source = source_state(src)
                task = subprocess.run([stage/name,*args,src,dst],env=env,input=b'',capture_output=True,
                                      timeout=8,preexec_fn=partial(fail_metadata,operation))
                intact = (stage_intact(dst.encode(),before,snapshot()) and src.exists()
                          and source_state(src)==source and alias.exists() and alias.samefile(src))
                msg = name.encode()+b': '+phrases[operation]+shown+b': Input/output error\n'
                record(name,prefix+dst.replace('/','-'),
                       intact and task.returncode==1 and not task.stdout and task.stderr==msg,
                       (task.returncode,task.stdout,task.stderr,intact))

    if operation!='timestamps':
        return

    # Inject the same fault on a pinned link, without touching its referent.
    for dst in ('new','dst'):
        for live in (True,False):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                src = Path(other)/'original'
                os.symlink(Path('src' if live else 'missing').absolute(),src)
                os.chown(src,123,456,follow_symlinks=False)
                def state():
                    st = src.lstat()
                    return (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_uid,st.st_gid,
                            st.st_mtime_ns,os.readlink(src))
                before,source = snapshot(),state()
                task = subprocess.run([stage/'mv',src,dst],env=env,input=b'',capture_output=True,
                                      timeout=8,preexec_fn=fail_metadata)
                intact = snapshot()==before and src.is_symlink() and state()==source
                msg = b"mv: preserving times for '"+dst.encode()+b"': Input/output error\n"
                record('mv','metadata-refused-'+dst+('-live' if live else '-dangling'),
                       intact and task.returncode==1 and not task.stdout and task.stderr==msg,
                       (task.returncode,task.stdout,task.stderr,intact))


def transfer_policy(stage,workspace,files,snapshot,record,env):
    """Observe the child after preparation and inject link ownership faults."""
    import boundary
    from functools import partial
    from pathlib import Path
    from tempfile import TemporaryDirectory

    cases = [('cp',[],'plain',False,0),('cp',['-a'],'archive',False,9),
             ('cp',['--preserve=ownership'],'owner',False,9),
             ('cp',['-a','--no-preserve=ownership'],'reset',False,0),
             ('mv',[],'rename',False,0),('mv',['--no-copy'],'refuse',True,0),
             ('mv',[],'fallback',True,9)]
    for name,args,label,foreign,mask in cases:
        with workspace(),TemporaryDirectory(dir='/dev') as other,boundary.deadline(label) as stack:
            files()
            src = stage_source('mv' if foreign else 'cp',other)
            before,old = snapshot(),source_state(src)
            task = stack.enter_context(subprocess.Popen([stage/name,*args,'-i',src,'dir/file'],env=env,
                                       stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
            stack.callback(task.kill)
            prompt = f"{name}: overwrite 'dir/file'? ".encode()
            if task.stderr.read(len(prompt))!=prompt:
                raise ValueError((name,label,'missing overwrite prompt'))
            status = Path(f'/proc/{task.pid}/status').read_text().splitlines()
            fields = dict(line.split(':',1) for line in status)
            caps = [int(fields[k],16) for k in ('CapEff','CapPrm','CapInh','CapAmb')]
            out,err = task.communicate(b'n\n')
            intact = before==snapshot() and src.exists() and source_state(src)==old
            record(name,'transfer-'+label,
                   intact and task.returncode==1 and not out and not err and caps==[mask,mask,0,0],
                   (task.returncode,caps,out,err,intact))

    def unprivileged():
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)

    for name,args in [('cp',['-a']),('mv',[])]:
        for restricted in (False,True):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                os.chmod('.',0o777)
                os.chmod(other,0o777)
                os.chmod('dst',0o666)
                src = Path(other if name=='mv' else '.')/'original'
                os.symlink(Path('src').absolute(),src)
                os.chown(src,123,456,follow_symlinks=False)
                def link():
                    st = src.lstat()
                    return st.st_dev,st.st_ino,st.st_uid,st.st_gid,st.st_mtime_ns,os.readlink(src)
                old,before = link(),snapshot()
                p = subprocess.run([stage/name,*args,src,'dst'],env=env,input=b'',capture_output=True,
                                   timeout=8,preexec_fn=unprivileged if restricted else partial(fail_metadata,'link_owner'))
                msg = name.encode()+b": failed to preserve ownership for 'dst': "
                msg += b'Operation not permitted\n' if restricted else b'Input/output error\n'
                intact = before==snapshot() and src.is_symlink() and link()==old
                record(name,'link-owner-'+('denied' if restricted else 'eio'),
                       intact and p.returncode==1 and not p.stdout and p.stderr==msg,
                       (p.returncode,p.stdout,p.stderr,intact))


def copy_link_metadata(stage,workspace,files,snapshot,record,env):
    """Check the link itself, its referent and both operand directories."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    cases = [('cp',['-a'],'archive'),('cp',['-P','--preserve=ownership,timestamps'],'preserve'),
             ('mv',[],'cross-mount')]
    for name,flags,label in cases:
        for live in (True,False):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                target = Path('src' if live else 'missing').absolute()
                src = Path(other if name=='mv' else '.')/'original'
                os.symlink(target,src)
                os.chown(src,123,456,follow_symlinks=False)
                os.utime(src,ns=(984321001234567890,984321009876543210),follow_symlinks=False)
                info = src.lstat()
                expected = snapshot()
                p = subprocess.run([stage/name,*flags,src,'result'],input=b'',env=env,
                                   capture_output=True,timeout=8)
                after = snapshot()
                copied = after.pop('result',None)
                metadata = (1,info.st_mode,info.st_uid,info.st_gid,info.st_mtime_ns,str(target))
                intact = after==expected and not list(Path(other).iterdir())
                ok = intact and copied is not None and copied[1:]==metadata
                record(name,'link-meta-'+label+('-live' if live else '-dangling'),
                       ok and p.returncode==0 and not p.stdout and not p.stderr,
                       (p.returncode,intact,copied,p.stdout,p.stderr))


def copy_link_selection(stage,workspace,files,snapshot,record,env):
    """Check the selected command-line link mode independently of the metadata suite."""
    import stat
    cases = [('default',[],True),('physical',['-P'],False),('logical',['-L'],True),
             ('command-line',['-H'],True),('physical-last',['-L','-P'],False),
             ('logical-last',['-P','-L'],True),('archive-last',['-H','-a'],False),
             ('command-line-last',['-a','-H'],True)]
    for label,flags,follow in cases:
        for live in (True,False):
            with workspace():
                files()
                target = 'src' if live else 'missing'
                os.symlink(target,'original')
                before = snapshot()
                p = subprocess.run([stage/'cp',*flags,'original','result'],input=b'',env=env,
                                   capture_output=True,timeout=8)
                after = snapshot()
                copied = after.pop('result',None)
                error = follow and not live
                expected = b"cp: cannot stat 'original': No such file or directory\n" if error else b''
                if error:
                    right = copied is None
                elif follow:
                    right = (copied is not None and stat.S_ISREG(copied[2]) and copied[6]==b'new'
                             and copied[0]!=before['src'][0])
                else:
                    right = (copied is not None and stat.S_ISLNK(copied[2]) and copied[6]==target
                             and copied[0]!=before['original'][0])
                record('cp','link-selection-'+label+('-live' if live else '-dangling'),
                       right and before==after and p.returncode==int(error) and not p.stdout and p.stderr==expected,
                       (p.returncode,before==after,copied,p.stdout,p.stderr))


def copy_link_attributes(stage,workspace,files,snapshot,record,env):
    """Read times before the test itself can change the link access time."""
    from pathlib import Path
    from tempfile import TemporaryDirectory
    cases = [('cp',['-a'],'archive',True,True),
             ('cp',['-P','--preserve=ownership,timestamps'],'both',True,True),
             ('cp',['-P','--preserve=ownership'],'owner',True,False),
             ('cp',['-P','--preserve=timestamps'],'times',False,True),
             ('cp',['-a','--no-preserve=ownership'],'reset-owner',False,True),
             ('cp',['-a','--no-preserve=timestamps'],'reset-times',True,False),
             ('cp',['-P'],'neither',False,False),
             ('mv',[],'cross-mount',True,True)]
    for name,flags,label,ownership,timestamps in cases:
        for live in (True,False):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                files()
                target = Path('src' if live else 'missing').absolute()
                src = Path(other if name=='mv' else '.')/'original'
                os.symlink(target,src)
                os.chown(src,123,456,follow_symlinks=False)
                fixed = (984321001234567890,984321009876543210)
                os.utime(src,ns=fixed,follow_symlinks=False)
                expected = snapshot()
                # snapshot calls readlink. Reset atime before either command.
                os.utime(src,ns=fixed,follow_symlinks=False)
                info = src.lstat()
                p = subprocess.run([stage/name,*flags,src,'result'],input=b'',env=env,
                                   capture_output=True,timeout=8)
                try:
                    st = os.lstat('result')
                    actual = st.st_atime_ns,st.st_mtime_ns
                except FileNotFoundError:
                    actual = None
                after = snapshot()
                copied = after.pop('result',None)
                ids = (info.st_uid,info.st_gid) if ownership else (os.geteuid(),os.getegid())
                intact = after==expected and not list(Path(other).iterdir())
                ok = (intact and copied is not None and copied[1:5]==(1,info.st_mode,*ids)
                      and copied[6]==str(target) and actual is not None
                      and all((got==want)==timestamps for got,want in zip(actual,fixed)))
                record(name,'link-attrs-'+label+('-live' if live else '-dangling'),
                       ok and p.returncode==0 and not p.stdout and not p.stderr,
                       (p.returncode,intact,actual,copied,p.stdout,p.stderr))


def move_tree_batch(stage,workspace,files,snapshot,record,env):
    """Pin a nested tree, then move it beside a separate filesystem operand."""
    import boundary
    from pathlib import Path
    from tempfile import TemporaryDirectory

    def tree():
        files()
        Path('empty/nested').mkdir()
        os.link('src','empty/nested/child')
        os.symlink('missing','empty/dangling')

    for foreign_first in (False,True):
        for write in (True,False):
            with workspace(),TemporaryDirectory(dir='/dev') as other:
                tree()
                remote = stage_source('mv',other)
                if write:
                    original = source_state(remote)
                    os.link('dst','dir/input')
                else:
                    remote.unlink()
                    remote.mkdir()
                    (remote/'data').write_bytes(b'other')
                    os.link(remote/'data',remote/'alias')
                    os.symlink('data',remote/'sym')
                os.rename('empty','dir/empty')
                expected = snapshot()
                os.rename('dir/empty','empty')
                args = [remote,'empty'] if foreign_first else ['empty',remote]
                p = subprocess.run([stage/'mv',*args,'dir'],env=env,input=b'',capture_output=True,
                                   timeout=8,preexec_fn=short_file if write else None)
                after = snapshot()
                if write:
                    intact = remote.exists() and source_state(remote)==original
                    err = b"mv: error writing 'dir/input': File too large\n"
                else:
                    target = Path('dir/input')
                    intact = (not remote.exists() and target.is_dir() and (target/'data').is_file()
                              and (target/'data').read_bytes()==b'other' and (target/'alias').is_file()
                              and (target/'data').samefile(target/'alias') and (target/'data').stat().st_nlink==2
                              and (target/'sym').is_symlink() and os.readlink(target/'sym')=='data')
                    for leaf in ('','/data','/alias','/sym'):
                        after.pop('dir/input'+leaf,None)
                    parent = expected['dir']
                    expected['dir'] = (parent[0],parent[1]+1,*parent[2:])
                    err = b''
                label = 'tree-batch-'+('foreign-' if foreign_first else 'local-')+('write' if write else 'copy')
                intact = intact and stage_intact(b'dir/',expected,after)
                record('mv',label,intact and p.returncode==int(write) and not p.stdout and p.stderr==err,
                       (p.returncode,p.stdout,p.stderr,intact))

    for which,parents in [('source',['in']),('target',['dir']),('both',['in','dir'])]:
        for accept in (True,False):
            label = 'tree-batch-'+which+('-accept' if accept else '-decline')
            with workspace(),TemporaryDirectory(dir='/dev') as other,boundary.deadline(label) as stack:
                tree()
                remote = stage_source('mv',other)
                Path('in').mkdir()
                os.rename('empty','in/tree')
                Path('dir/tree').mkdir()
                task = stack.enter_context(subprocess.Popen(
                    [stage/'mv','-i','in/tree',remote,'dir'],env=env,stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE))
                stack.callback(task.kill)
                prompt = b"mv: overwrite 'dir/tree'? "
                if task.stderr.read(len(prompt))!=prompt:
                    raise ValueError((label,'missing prompt'))
                for parent in parents:
                    os.rename(parent,'saved-'+parent)
                    Path(parent,'tree').mkdir(parents=True)
                    Path(parent,'tree','peer').write_bytes(b'untouched')
                    Path(parent,'input').write_bytes(b'untouched')
                src = 'saved-in' if 'in' in parents else 'in'
                dst = 'saved-dir' if 'dir' in parents else 'dir'
                expected = snapshot()
                if accept:
                    for name in ('tree','tree/nested','tree/nested/child','tree/dangling'):
                        expected[dst+'/'+name] = expected.pop(src+'/'+name)
                    parent = expected[src]
                    expected[src] = (parent[0],parent[1]-1,*parent[2:])
                out,err = task.communicate(b'y\n' if accept else b'n\n')
                after = snapshot()
                copied = (not remote.exists() and Path(dst,'input').is_file()
                          and after.pop(dst+'/input')[-1]==b'new')
                for parent in ([src,dst] if accept else [dst]):
                    if parent in after:
                        st = expected[parent]
                        expected[parent] = (*st[:5],after[parent][5],st[6])
                changed = sorted(k for k in expected.keys()|after.keys() if expected.get(k)!=after.get(k))
                record('mv',label,copied and not changed and task.returncode==int(not accept) and not out and not err,
                       (task.returncode,out,err,changed,copied))
