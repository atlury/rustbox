"""Observable command checks in an offline, disposable Linux guest."""
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import boundary, booleans, json, lexical, standard_cli
import hashlib, os, re, shlex, stat, subprocess, sys, tarfile, time, zipfile

stage = Path(sys.argv[1]).resolve(strict=True)
if sys.platform != 'linux' or stage not in (Path('/full/usr/bin'), Path('/compact/usr/bin')):
    sys.exit('requires the disposable Linux qualification guest')
env = dict(PATH=str(stage), LC_ALL='C', TZ='UTC0', HOME='/tmp')
seen = set()
failed = 0


@contextmanager
def workspace():
    parent = Path.cwd()
    with TemporaryDirectory() as d:
        try:
            os.chdir(d)
            yield d
        finally:
            os.chdir(parent)


def record(name, label, ok, detail):
    global failed
    if (name, label) in seen:
        raise ValueError((name,label))
    seen.add((name,label))
    if not ok:
        failed += 1
    print('EFFECT',name,label,'pass' if ok else 'FAIL', '' if ok else repr(detail)[:220])


def run(cmd, data=b''):
    p = subprocess.run([stage/cmd[0], *cmd[1:]], input=data, capture_output=True,
                       env=env, timeout=6)
    if cmd[0] in ('link','unlink'):
        print('ENTRY',cmd[0],len(cmd)-1,p.returncode,int(bool(p.stderr)))
    return p


def snapshot():
    result = {}
    for f in Path('.').rglob('*'):
        s = f.lstat()
        data = (os.readlink(f) if f.is_symlink() else f.read_bytes() if f.is_file() else None)
        result[str(f)] = (s.st_ino,s.st_nlink,s.st_mode,s.st_uid,s.st_gid,s.st_mtime_ns,data)
    return result


def files():
    Path('src').write_bytes(b'new')
    Path('dst').write_bytes(b'old')
    Path('empty').mkdir()
    Path('dir').mkdir()
    Path('dir/file').write_bytes(b'keep')
    Path('sym').symlink_to('dst')
    os.link('dst','alias')


if sys.argv[2:]==['--getconf-operations']:
    import getconf_cli
    getconf_cli.check(stage,workspace,files,snapshot,record,env)
    print('GETCONF_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--hostname-operations']:
    import hostname_cli
    hostname_cli.check(stage,workspace,files,snapshot,record,env)
    print('HOSTNAME_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--hostid-operations']:
    import hostid_cli
    hostid_cli.check(stage,workspace,snapshot,record,env)
    hostid_cli.tables(stage,workspace,snapshot,record,env)
    subprocess.run([sys.executable,'-u','/dns.py',stage,'--hostid'],check=True,timeout=60)
    print('HOSTID_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--record-eof']:
    import records_cli
    records_cli.check(stage,workspace,snapshot,record,env)
    print('RECORD_EOF',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--uniq-operations']:
    import uniq_cli
    uniq_cli.check(stage,workspace,snapshot,record,env)
    print('UNIQ_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--bare-defaults']:
    import optional_cli
    optional_cli.check(stage,workspace,snapshot,record,env)
    print('BARE_DEFAULTS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--sort-operations']:
    import sort_cli
    sort_cli.check(stage,workspace,snapshot,record,env)
    print('SORT_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--stream-locks']:
    import pipeline
    pipeline.check(stage,workspace,snapshot,record,env)
    print('STREAM_LOCKS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--comm-operations']:
    import comm_cli
    comm_cli.check(stage,workspace,snapshot,record,env)
    print('COMM_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--paste-operations']:
    import paste_cli
    paste_cli.check(stage,workspace,snapshot,record,env)
    print('PASTE_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--column-operations']:
    import column_cli
    column_cli.check(stage,workspace,snapshot,record,env)
    print('COLUMN_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--uuidgen-operations']:
    import uuidgen_cli
    uuidgen_cli.check(stage,workspace,snapshot,record,env)
    print('UUIDGEN_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--uuidparse-operations']:
    import uuidparse_cli
    uuidparse_cli.check(stage,workspace,snapshot,record,env)
    print('UUIDPARSE_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--rev-operations']:
    import rev_cli
    rev_cli.check(stage,workspace,snapshot,record,env)
    print('REV_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--map-slots']:
    import slot_cli
    slot_cli.check(stage,workspace,snapshot,record,env)
    print('SLOT_CASES',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--mcookie-operations']:
    nr = 278 if os.uname().machine=='aarch64' else 318
    def valid(value):
        return re.fullmatch(b'[0-9a-f]{32}\n',value) is not None
    with workspace():
        files()
        before = snapshot()
        for i,cmd in enumerate(([stage/'mcookie'],[stage/'rustbox-primitives','mcookie'])):
            print('MCOOKIE',stage.parts[1],cmd[0].name,hashlib.sha256(cmd[0].read_bytes()).hexdigest())
            def result(tag,ok):
                record('mcookie',f'{i}-{tag}',ok and snapshot()==before,tag)
            def call(tag,args=(),out=None,err=b'',fault=None):
                hook = None if fault is None else lambda: standard_cli.fail_call(nr,error=fault)
                p = subprocess.run([*cmd,*args],env=env,capture_output=True,timeout=6,preexec_fn=hook)
                ok = valid(p.stdout) if out is None else p.stdout==out
                result(tag,ok and (p.returncode,p.stderr)==(int(bool(err)),err))
            call('normal')
            call('end',['--'])
            call('operand',['x'],b'',b'unexpected mcookie argument\n',5)
            call('invalid',['-x'],b'',b'unknown short option\n',5)
            for tag,code in [('io',5),('empty',0),('again',11)]:
                call(tag,(),b'',b'kernel random source unavailable\n',code)
            for flag,out in [('help',b'mcookie\n'),('version',b'Rustbox 0.1.0\n')]:
                call(flag,['--'+flag],out,fault=5)
                with open('/dev/full','wb') as full:
                    p = subprocess.run(cmd+['--'+flag],env=env,timeout=6,stdout=full,stderr=subprocess.PIPE)
                    result(flag+'-sink',(p.returncode,p.stderr)==(1,b'write: Linux errno 28\n'))
            for order,n in zip(boundary.schedules(True),(28,32,32,11),strict=True):
                ok,bad = boundary.paired(cmd,b'',env,1,True,order)
                result(order,ok[0]==0 and valid(ok[1]) and not ok[2] and bad==[1,b'',f'write: Linux errno {n}\n'.encode()])
            result('prefix',boundary.partial(cmd,b'',env,1,b'00')[:4]==(True,1,b'',b'write: Linux errno 27\n'))
    print('MCOOKIE_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--capture-operations']:
    import capture_cli
    capture_cli.check(stage,workspace,snapshot,record,env)
    print('CAPTURE_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--flock-operations']:
    import flock_cli
    flock_cli.check(stage,workspace,files,snapshot,record,env)
    print('LOCK_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--timeout-operations']:
    import timeout_cli
    timeout_cli.check(stage,workspace,files,snapshot,record,env)
    print('TIMER_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--sleep-operations']:
    import sleep_cli
    sleep_cli.check(stage,workspace,files,snapshot,record,env)
    print('PAUSE_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--decimal-operations']:
    import decimal_cli
    decimal_cli.check(stage,workspace,files,snapshot,record,env)
    print('DECIMAL_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--terminal-operations']:
    import terminal_cli
    terminal_cli.check(stage,workspace,files,snapshot,record,env)
    print('TERMINAL_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--cat-operations']:
    import cat_cli
    cat_cli.check(stage,workspace,files,snapshot,record,env)
    print('CAT_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--tsort-operations']:
    import tsort_cli
    tsort_cli.check(stage,workspace,files,snapshot,record,env)
    print('TSORT_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--sum-operations']:
    import sum_cli
    sum_cli.check(stage,workspace,files,snapshot,record,env)
    print('SUM_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--utmpdump-operations']:
    import utmpdump_cli
    utmpdump_cli.check(stage,workspace,files,snapshot,record,env)
    print('UTMPDUMP_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--zone-inputs']:
    import zone_cli
    zone_cli.check(stage,workspace,files,snapshot,record,env)
    print('ZONES_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--uptime-operations']:
    import uptime_cli
    uptime_cli.check(stage,workspace,files,snapshot,record,env)
    print('UPTIME_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--account-inputs']:
    import users_cli
    users_cli.accounts(stage,workspace,files,snapshot,record,env)
    print('ACCOUNT_INPUTS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--users-operations']:
    import users_cli
    users_cli.check(stage,workspace,files,snapshot,record,env)
    print('USERS_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--logname-operations']:
    import logname_cli
    logname_cli.check(stage,workspace,files,snapshot,record,env)
    print('LOGNAME_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--hexfloat-arguments']:
    import hexfloat_cli
    hexfloat_cli.arguments(stage,workspace,files,snapshot,record,env)
    print('HEX_ARG_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--hexfloat-operations']:
    import hexfloat_cli
    hexfloat_cli.check(stage,workspace,files,snapshot,record,env)
    print('HEXFLOAT_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--echo-operations']:
    import echo_cli
    echo_cli.check(stage,workspace,files,snapshot,record)
    print('ECHO_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--nproc-operations']:
    import nproc_cli
    nproc_cli.check(stage,workspace,files,snapshot,record)
    print('NPROC_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--printenv-operations']:
    import printenv_cli
    printenv_cli.check(stage,workspace,files,snapshot,record)
    print('PRINTENV_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--context-operations']:
    import context_cli
    context_cli.check(stage,workspace,files,snapshot,record,env)
    print('CONTEXT_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--codec-options']:
    import radix_cli
    radix_cli.options(stage,workspace,files,snapshot,record,env)
    print('CODEC_OPTIONS',len(seen),failed)
    sys.exit(int(failed!=0))

if sys.argv[2:]==['--radix-operations']:
    import radix_cli
    radix_cli.check(stage,workspace,files,snapshot,record,env)
    radix_cli.vectors(stage,workspace,files,snapshot,record,env)
    print('RADIX_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--yes-operations']:
    import yes_cli
    yes_cli.check(stage,workspace,files,snapshot,record,env)
    print('YES_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--sync-operations']:
    import sync_cli
    sync_cli.check(stage,workspace,files,snapshot,record,env)
    print('SYNC_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--codec-workers']:
    import codec_workers
    codec_workers.check(stage,workspace,files,snapshot,record,env)
    print('CODEC_WORKERS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--compression-operations']:
    import compression_cli
    compression_cli.check(stage,workspace,files,snapshot,record,env)
    print('COMPRESSION_OPERATIONS',len(seen),failed)
    sys.exit(int(failed!=0))


# Check branch resolution before streaming. In the late schedule the
# producer attempts its first write only after the child has exited.
if sys.argv[2:]==['--sed-branch-input']:
    diagnostic = b"sed: can't find label for jump to 'nope'\n"
    for branch in ('b','t','T'):
        for early in (True,False):
            with workspace(),boundary.deadline(branch) as stack:
                files()
                before = snapshot()
                reader,writer = boundary.pipe(stack)
                if early:
                    writer.write(b'x')
                task = stack.enter_context(subprocess.Popen([stage/'sed',branch+'nope'],stdin=reader,
                                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env))
                stack.callback(task.kill)
                if not early:
                    reader.close()
                out,err = task.communicate()
                if early:
                    writer.close()
                    preserved = reader.read()==b'x'
                else:
                    try:
                        writer.write(b'x')
                        preserved = False
                    except BrokenPipeError:
                        preserved = True
                record('sed','undefined-'+branch+('-early' if early else '-late'),
                       (task.returncode,out,err)==(4,b'',diagnostic) and preserved and before==snapshot(),
                       (task.returncode,out,err,preserved))
        script = ('s/x/y/;' if branch=='t' else '')+branch+'ok;d;:ok;p'
        with workspace():
            files()
            before = snapshot()
            p = run(['sed','-n',script],b'x\n')
            record('sed','defined-'+branch,p.returncode==0 and not p.stderr and before==snapshot()
                   and p.stdout==(b'y\n' if branch=='t' else b'x\n'),(p.returncode,p.stdout,p.stderr))
    if len(seen)!=9:
        raise ValueError(('incomplete branch input review',len(seen)))
    print('SED_BRANCH_INPUT',len(seen),failed)
    sys.exit(int(failed!=0))


# Also allow focused runs of the parent checks in disposable guests.
if sys.argv[2:]==['--copy-parents']:
    standard_cli.copy_parent_errors(stage,workspace,files,snapshot,record,env)
    if len(seen)!=28:
        raise ValueError(('incomplete parent review',len(seen)))
    print('COPY_PARENTS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--stage-peer']:
    standard_cli.stage_peer(stage,workspace,files,snapshot,record,env)
    if len(seen)!=8:
        raise ValueError(('incomplete stage peer review',len(seen)))
    print('STAGE_PEER',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--stage-write']:
    standard_cli.stage_write(stage,workspace,files,snapshot,record,env)
    if len(seen)!=16:
        raise ValueError(('incomplete write review',len(seen)))
    print('STAGE_WRITE',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--stage-clone']:
    standard_cli.stage_clone(stage,workspace,files,snapshot,record,env)
    if len(seen)!=4:
        raise ValueError(('incomplete clone review',len(seen)))
    print('STAGE_CLONE',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--stage-open']:
    standard_cli.stage_open(stage,workspace,files,snapshot,record,env)
    if len(seen)!=4:
        raise ValueError(('incomplete stage open review',len(seen)))
    print('STAGE_OPEN',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-metadata-permissions']:
    for operation in ('ownership','mode'):
        standard_cli.move_metadata_fault(stage,workspace,files,snapshot,record,env,operation=operation)
    if len(seen)!=12:
        raise ValueError(('incomplete move permissions review',len(seen)))
    print('MOVE_METADATA_PERMISSIONS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-metadata-peer']:
    standard_cli.stage_peer(stage,workspace,files,snapshot,record,env,metadata=True)
    if len(seen)!=4:
        raise ValueError(('incomplete metadata peer review',len(seen)))
    print('MOVE_METADATA_PEER',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-metadata-fault']:
    standard_cli.move_metadata_fault(stage,workspace,files,snapshot,record,env)
    if len(seen)!=10:
        raise ValueError(('incomplete move metadata fault review',len(seen)))
    print('MOVE_METADATA_FAULT',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--transfer-policy']:
    standard_cli.transfer_policy(stage,workspace,files,snapshot,record,env)
    if len(seen)!=11:
        raise ValueError(('incomplete transfer policy review',len(seen)))
    print('TRANSFER_POLICY',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--copy-link-selection']:
    standard_cli.copy_link_selection(stage,workspace,files,snapshot,record,env)
    if len(seen)!=16:
        raise ValueError(('incomplete link selection review',len(seen)))
    print('COPY_LINK_SELECTION',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--copy-link-attributes']:
    standard_cli.copy_link_attributes(stage,workspace,files,snapshot,record,env)
    if len(seen)!=16:
        raise ValueError(('incomplete link attribute review',len(seen)))
    print('COPY_LINK_ATTRIBUTES',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--copy-link-metadata']:
    standard_cli.copy_link_metadata(stage,workspace,files,snapshot,record,env)
    if len(seen)!=6:
        raise ValueError(('incomplete link metadata review',len(seen)))
    print('COPY_LINK_METADATA',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-tree-batch']:
    standard_cli.move_tree_batch(stage,workspace,files,snapshot,record,env)
    if len(seen)!=10:
        raise ValueError(('incomplete tree batch review',len(seen)))
    print('MOVE_TREE_BATCH',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-mixed-limits']:
    standard_cli.move_mixed_limits(stage,workspace,files,snapshot,record,env)
    if len(seen)!=6:
        raise ValueError(('incomplete mixed move limits',len(seen)))
    print('MOVE_MIXED_LIMITS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-mixed']:
    standard_cli.move_mixed(stage,workspace,files,snapshot,record,env)
    if len(seen)!=4:
        raise ValueError(('incomplete mixed mount review',len(seen)))
    print('MOVE_MIXED',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-peers']:
    standard_cli.move_peers(stage,workspace,files,snapshot,record,env)
    if len(seen)!=8:
        raise ValueError(('incomplete exchange schedules',len(seen)))
    print('MOVE_PEERS',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:]==['--move-exchange']:
    standard_cli.move_exchange(stage,workspace,files,snapshot,record,env)
    if len(seen)!=6:
        raise ValueError(('incomplete exchange review',len(seen)))
    print('MOVE_EXCHANGE',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:] in (['--move-rebind'],['--move-mixed-rebind']):
    standard_cli.move_rebind(stage,workspace,files,snapshot,record,env,mixed=sys.argv[2]=='--move-mixed-rebind')
    if len(seen)!=6:
        raise ValueError(('incomplete parent replacement review',len(seen)))
    print('MOVE_REBIND',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:] in (['--move-entries'],['--move-batches']):
    batches = sys.argv[2]=='--move-batches'
    standard_cli.move_entries(stage,workspace,files,snapshot,record,env,batches=batches)
    if len(seen)!=(5 if batches else 8):
        raise ValueError(('incomplete move review',len(seen)))
    print('MOVE_ENTRIES',len(seen),failed)
    sys.exit(int(failed!=0))


if sys.argv[2:] in (['--stage-pairs'],['--move-identity']):
    cross = sys.argv[2]=='--move-identity'
    standard_cli.stage_pairs(stage,workspace,files,snapshot,record,env,cross_parent=cross)
    if len(seen)!=(12 if cross else 34):
        raise ValueError(('incomplete staging review',len(seen)))
    print('STAGE_PAIRS',len(seen),failed)
    sys.exit(int(failed!=0))


def reject(cmd, label, args):
    with workspace():
        files()
        before = snapshot()
        p = run([cmd,*args])
        after = snapshot()
        changed = [f for f in before.keys()|after.keys() if before.get(f)!=after.get(f)]
        record(cmd,label,p.returncode==1 and p.stderr and not p.stdout and not changed,
               (p.returncode,changed,p.stdout,p.stderr))


# A second operand ending in '/' remains directory-only even when the
# entry changes while the first prompt is awaiting an answer.
for option in ('-i','-di','-ri'):
    for kind in ('file','hardlink','symlink','missing','directory'):
        with workspace(), boundary.deadline(('rm',option,kind)) as stack:
            files()
            cmd = [stage/'rm',option,'src','empty///']
            task = stack.enter_context(subprocess.Popen(
                cmd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE))
            stack.callback(task.kill)
            prompt = b"rm: remove regular file 'src'? "
            first = task.stderr.read(len(prompt))
            if first!=prompt or task.poll() is not None:
                raise RuntimeError((cmd,first))
            if kind!='directory':
                Path('empty').rename('saved')
                if kind=='file':
                    Path('empty').write_bytes(b'keep')
                elif kind=='hardlink':
                    os.link('dst','empty')
                elif kind=='symlink':
                    Path('empty').symlink_to('dir')
            expected = snapshot()
            out,err = task.communicate(b'n\ny\n')
            success = kind=='directory' and option!='-i'
            if success:
                del expected['empty']
                message = b"rm: remove directory 'empty/'? "
            else:
                reason = {'directory':b'Is a directory','missing':b'No such file or directory'}
                message = b"rm: cannot remove 'empty/': "+reason.get(kind,b'Not a directory')+b'\n'
            record('rm','slash'+option+'-'+kind,
                   task.returncode==int(not success) and not out and err==message and snapshot()==expected,
                   (task.returncode,out,err,snapshot()==expected))

# After a directory prompt, removal itself must still require a directory.
for option in ('-di','-ri'):
    with workspace(), boundary.deadline(('rm',option)) as stack:
        files()
        task = stack.enter_context(subprocess.Popen(
            [stage/'rm',option,'empty/'],env=env,stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        stack.callback(task.kill)
        prompt = b"rm: remove directory 'empty/'? "
        if task.stderr.read(len(prompt))!=prompt or task.poll() is not None:
            raise RuntimeError(task.args)
        Path('empty').rename('saved')
        os.link('dst','empty')
        expected = snapshot()
        out,err = task.communicate(b'y\n')
        record('rm','late'+option,task.returncode==1 and not out and
               err==b"rm: cannot remove 'empty/': Not a directory\n" and snapshot()==expected,
               (task.returncode,out,err,snapshot()==expected))

with workspace():
    files()
    expected = snapshot()
    # A successfully prepared slash operand was a directory. Distinguish
    # it from a non-directory that was rejected during preparation.
    for marker,operand,reason in (('dir','empty/','Is a directory'),
                                  ('nonempty','dir///','Is a directory'),
                                  ('file','src/','Not a directory'),
                                  ('link','sym/','Not a directory'),
                                  ('missing','missing/','No such file or directory')):
        p = run(['unlink',operand])
        message = f"unlink: cannot unlink '{operand}': {reason}\n".encode()
        record('unlink','slash-'+marker,(p.returncode,p.stdout,p.stderr)==(1,b'',message)
               and snapshot()==expected,(p.returncode,p.stdout,p.stderr))
    for path in ('sym','empty/'):
        p = run(['find',path,'-delete'])
        del expected[path.rstrip('/')]
        record('find','delete-'+path,p.returncode==0 and not p.stdout and not p.stderr and
               snapshot()==expected,(p.returncode,p.stdout,p.stderr,snapshot()==expected))


for name in 'cp mv ln install ginstall link'.split():
    for suffix in ('/','//','/.','/./.'):
        reject(name,'directory'+suffix,(['-f'] if name=='ln' else [])+['src','dst'+suffix])
    reject(name,'absent-source',['missing','dst'])
for name in 'rm unlink rmdir mkdir mkfifo touch chmod chown chgrp truncate'.split():
    prefix = dict(chmod=['600'],chown=['1'],chgrp=['1'],truncate=['-s','0']).get(name,[])
    for suffix in ('/','/.'):
        reject(name,'directory'+suffix,prefix+['dst'+suffix])
for name in 'rm unlink rmdir'.split():
    reject(name,'nonempty',['dir'])
for name in 'mkdir mkfifo'.split():
    reject(name,'occupied',['dst'])
for name in 'cp mv install ginstall link'.split():
    reject(name,'same-name',['src','src'])
    reject(name,'hardlink',['dst','alias'])


def change(name, args, check, data=b''):
    def valid(p):
        return (p.returncode==0 and not p.stderr and
                (name in ('tee','mktemp') or not p.stdout) and check(p))
    cmd = [name,*args]
    with workspace():
        files()
        p = run(cmd,data)
        record(name,'success',valid(p),(p.returncode,p.stdout,p.stderr))
    if name=='sync':
        return
    # The denied caller must not hold up publication or undo it on exit.
    for close in (False,True):
        with workspace(), boundary.deadline(cmd) as stack:
            files()
            os.chmod('.',0o755)
            before = snapshot()
            reader,writer,pad = boundary.filled(stack)
            denied = stack.enter_context(subprocess.Popen(
                [stage/name,*args],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=writer,
                user=65534,group=65534,extra_groups=[],restore_signals=False))
            stack.callback(denied.kill)
            writer.close()
            denied.stdin.write(data)
            denied.stdin.close()
            boundary.stalled(denied,name,2)
            intact = before==snapshot()
            p = run(cmd,data)
            after = snapshot()
            boundary.stalled(denied,name,2)
            if close:
                reader.close()
                message = b''
            else:
                message = boundary.drain(reader,pad)
            rc,out = denied.wait(),denied.stdout.read()
            reason = any(text in message for text in (b'Permission denied',b'Operation not permitted',b'errno 13'))
            ok = (intact and valid(p) and after==snapshot() and (close or reason)
                  and rc==1 and out==(data if name=='tee' else b''))
            record(name,'denied-close' if close else 'denied-resume',ok,
                   (rc,out,message,p.returncode,p.stdout,p.stderr))


src, dst, result = map(Path, ('src','dst','result'))
def eq(f, content):
    return f.is_file() and f.read_bytes()==content


for name in 'cp mv install ginstall'.split():
    change(name,['src','result'],lambda p: eq(result,b'new') and
           (not src.exists() if name=='mv' else eq(src,b'new')) and eq(dst,b'old'))
for name in 'link ln'.split():
    change(name,['src','result'],lambda p: result.samefile(src) and src.stat().st_nlink==2)
for name in 'unlink rm'.split():
    change(name,['sym'],lambda p: not os.path.lexists('sym') and eq(dst,b'old'))
change("rmdir",["empty"],lambda p: not Path("empty").exists() and Path("dir").is_dir())
change('mkdir',['-m','710','result'],lambda p: result.is_dir() and result.stat().st_mode&511==0o710)
change('mkfifo',['result'],lambda p: stat.S_ISFIFO(result.stat().st_mode))
change('touch',['-d','@12345','src'],lambda p: eq(src,b'new') and src.stat().st_mtime==12345)
change('truncate',['-s','5','src'],lambda p: eq(src,b'new\0\0'))
change('chmod',['604','src'],lambda p: src.stat().st_mode&511==0o604)
change('chown',['42','src'],lambda p: src.stat().st_uid==42 and src.stat().st_gid==0)
change('chgrp',['43','src'],lambda p: src.stat().st_gid==43 and src.stat().st_uid==0)
change('tee',['-a','src'],lambda p: eq(src,b'newend') and p.stdout==b'end',b'end')
change('dd',['if=src','of=result','bs=1','skip=1','status=none'],lambda p: eq(result,b'ew'))
change('split',['-b','2','src','x'],lambda p: eq(Path('xaa'),b'ne') and eq(Path('xab'),b'w'))
change('shred',['-u','-n','0','-z','src'],lambda p: not src.exists() and eq(dst,b'old'))
change('fallocate',['-l','4096','src'],lambda p: src.stat().st_size==4096 and src.read_bytes()[:3]==b'new')
change('mktemp',['item.XXXXXX'],lambda p: Path(p.stdout.decode().strip()).stat().st_mode&511==0o600)
change('sync',['src'],lambda p: eq(src,b'new') and not p.stdout)

def full_output(args, data, label, want=None, pattern=None):
    name = args[0]
    cmd = [stage/name,*args[1:]]
    expected = {'ls':2,'dir':2,'vdir':2,'sort':2,'expr':3,'printenv':2,'env':125,
                'sed':4,'awk':2,'gawk':2,'grep':2,'fgrep':2,'egrep':2,'xargs':123,
                'getopt':3}.get(name,1)
    for order in boundary.schedules(True):
        key = 'write-'+order+'-'+label
        normal,broken = boundary.paired(cmd,data,env,1,True,order)
        valid = normal[1]==want if pattern is None else re.search(pattern,normal[1],re.M)
        ok = normal[0]==0 and valid and broken[0]==expected and not broken[1] and broken[2]
        record(name,key,ok,(normal[0],normal[1][:64],broken))
        print('PRESSURE',name,key,normal[0],broken[0],shlex.join(args))
    result = boundary.partial(cmd,data,env,1,normal[1])
    valid,code,stdout,stderr,prefix = result
    record(name,'write-prefix-'+label,valid and code==expected and not stdout and stderr,result)
    print('PREFIX',name,'write-'+label,code,len(prefix))


def exact(cmd, want, data=b'', status=0, label='output'):
    args = shlex.split(cmd)
    p = run(args,data)
    if want and status==0:
        full_output(args,data,label,want)
    record(args[0],label,p.returncode==status and p.stdout==want and not p.stderr,
           (p.returncode,p.stdout,p.stderr))


with workspace() as tmp:
    files()
    for command,expected in [
        ('basename /tmp/name.rs .rs','name'),('dirname /tmp/a','/tmp'),('readlink sym','dst'),
        ('realpath sym',tmp+'/dst'),('pwd',tmp),('stat -c %s src','3'),('cat src',None),
        ('du -b src','3\tsrc'),('wc -c src','3 src'),('find dir -type f','dir/file'),
        ('ls -1 dir','file'),('dir dir','file'),('echo -n new',None),('printf %s new',None),
        ('seq 2 2 6','2\n4\n6'),('expr 10 - 3','7'),('factor 84','84: 2 2 3 7'),
        ('numfmt --to=iec 1024','1.0K'),('date -u -d @0 +%F','1970-01-01'),
        ('id -u','0'),('whoami','root'),('printenv LC_ALL','C'),('uname -m',os.uname().machine),
        ('arch',os.uname().machine),('hostname',os.uname().nodename),('getconf PAGESIZE',str(os.sysconf('SC_PAGE_SIZE'))),
        ('which cat',str(stage/'cat')),('env -i X=Y','X=Y'),('sleep 0',''),('true',''),
        ('test -f src',''),('[ src -ef src ]',''),('pathchk src',''),('cmp src src',''),
        ('rustbox-env true',''),('rustbox-primitives true',''),
    ]:
        exact(command,b'new' if expected is None else (expected+'\n' if expected else '').encode())
    for cmd in ('nice','nohup','timeout 2','setsid','flock lock','prlimit -n=64','chroot /'):
        exact(cmd+' /bin/sh -c "exit 7"',b'',status=7,label='child')
    exact('false',b'',status=1,label='value')
    for cmd in ('test -d src','[ -d src ]','printenv NO_SUCH','which NOT_HERE'):
        exact(cmd,b'',status=1,label='negative')
    for names, data, wanted in [
        ('sort',b'c\na\nb\n',b'a\nb\nc\n'),
        ('uniq',b'c\nc\nb\n',b'c\nb\n'),('tac',b'a\nb\n',b'b\na\n'),
        ('rev',b'abc\n',b'cba\n'),('head -n1',b'a\nb\n',b'a\n'),
        ('tail -n1',b'a\nb\n',b'b\n'),('cut -d: -f2',b'a:b:c\n',b'b\n'),
        ('tr a-z A-Z',b'abc\n',b'ABC\n'),('paste -sd,',b'a\nb\n',b'a,b\n'),
        ('fold -w2',b'abcd\n',b'ab\ncd\n'),('fmt -w 5',b'ab cd ef\n',b'ab\ncd ef\n'),
        ('expand -t4',b'a\tb',b'a   b'),('unexpand -t4',b'    a',b'\ta'),
        ('sed s/b/x/g',b'abc',b'axc'),("awk '{print $2}'|gawk '{print $2}'",b'abc 42\n',b'42\n'),
        ('grep abc|fgrep abc|egrep a.c',b'no\nabc\n',b'abc\n'),
        ('bc',b'7*6\n',b'42\n'),('dc',b'7 6 * p\n',b'42\n'),('m4',b'eval(7*6)\n',b'42\n'),
        ('jq .a',b'{"a":42}',b'42\n'),('xargs -n1 /bin/echo',b'a b\n',b'a\nb\n'),
        ('less|more',b'a\nb\n',b'a\nb\n'),('xxd -p',b'AB',b'4142\n'),
        ('base64|basenc --base64',b'abc',b'YWJj\n'),('base32',b'abc',b'MFRGG===\n'),
        ('tsort',b'one two\ntwo three\n',b'one\ntwo\nthree\n'),
    ]:
        for command in names.split('|'):
            exact(command,wanted,data,label='bytes')
    for name in ('md5','sha1','sha224','sha256','sha384','sha512','blake2b'):
        exact(('b2' if name=='blake2b' else name)+'sum src',
              hashlib.new(name,b'new').hexdigest().encode()+b'  src\n')

def matches(command, pattern, data=b'', status=0):
    args = shlex.split(command)
    p = run(args,data)
    ok = p.returncode==status and re.search(pattern,p.stdout,re.M)
    if status==0 and p.stdout:
        full_output(args,data,'format',pattern=pattern)
    record(args[0],'format',ok,(p.returncode,p.stderr,p.stdout))


def entry_pair(present, denied, first):
    # The name starts absent or linked to dst. Model both serial orders.
    def serial(order):
        slot = 'dst' if present else None
        status = [1,1]
        for i in order:
            if denied & (1 << i):
                continue
            if i == 0 and slot is None:
                slot, status[i] = 'src', 0
            elif i == 1 and slot is not None:
                slot, status[i] = None, 0
        return status, slot

    with workspace():
        files()
        os.chmod('.',0o755)
        if present:
            os.link('dst','slot')
        before = snapshot()
        cmd = [('link','src','slot'),('unlink','slot')]
        ps = {}
        for i in (first,1-first):
            # Both see the same directory. A denied caller cannot modify it.
            drop = dict(user=65534,group=65534,extra_groups=[]) if denied & (1 << i) else {}
            ps[i] = subprocess.Popen([stage/cmd[i][0],*cmd[i][1:]],env=env,
                                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,**drop)
        replies = [ps[i].communicate(timeout=6) for i in (0,1)]
        rc = [ps[i].returncode for i in (0,1)]
        after = snapshot()
        slot = after.pop('slot',None)
        before.pop('slot',None)
        state = None if slot is None else next((n for n in ('src','dst') if after.get(n)==slot),'invalid')
        # Only the link counts of src and dst (including alias) may change.
        for name in ('src','dst','alias'):
            row = before[name]
            change = (state=='src') if name=='src' else (state=='dst')-present
            before[name] = (row[0],row[1]+change,*row[2:])
        ok = (before==after and (rc,state) in (serial((0,1)),serial((1,0))) and
              all(not out and bool(err)==bool(code) for (out,err),code in zip(replies,rc)))
        for name in ('link','unlink'):
            record(name,f'mixed-{present}-{denied}-{first}',ok,(rc,state,replies))

for present in range(2):
    for denied in range(4):
        for first in range(2):
            entry_pair(present,denied,first)


with workspace() as tmp:
    files()
    # Symlink operands are themselves directory entries. The referent must survive.
    for name,args in [('link',['sym','second']),('unlink',['second'])]:
        p = run([name,*args])
        second = Path('second')
        valid = (second.is_symlink() and second.lstat().st_ino==Path('sym').lstat().st_ino
                 if name=='link' else not os.path.lexists(second))
        record(name,'symlink',p.returncode==0 and not p.stdout and not p.stderr and valid
               and Path('sym').lstat().st_nlink==(2 if name=='link' else 1)
               and eq(dst,b'old'),p.stderr)
    for cmd in ('link','unlink'):
        for argc in range(4):
            if argc!=(2 if cmd=='link' else 1):
                reject(cmd,'arity'+str(argc),['src','result','dst'][:argc])
    # Two callers contend for one directory entry. Accept either winner.
    for i in range(8):
        for name in ('link','unlink'):
            cmds = ([['link',f,'race'] for f in ('src','dst')] if name=='link'
                    else [['unlink','race']]*2)
            ps = [subprocess.Popen([stage/name,*c[1:]],env=env,
                                   stdout=subprocess.PIPE,stderr=subprocess.PIPE) for c in cmds]
            replies = [p.communicate(timeout=6) for p in ps]
            rc = [p.returncode for p in ps]
            ok = sorted(rc)==[0,1] and all(not out and bool(err)==bool(code)
                                           for (out,err),code in zip(replies,rc))
            if ok:
                ok = (Path('race').samefile(cmds[rc.index(0)][1]) if name=='link'
                      else not os.path.lexists('race'))
            record(name,'contend'+str(i),ok and eq(src,b'new') and eq(dst,b'old'),(rc,replies))
    Path('change').write_bytes(b'--- a\n+++ a\n@@ -1,2 +1,2 @@\n-1 a\n+1 b\n 2 b\n')
    Path('a').write_bytes(b'1 a\n2 b\n')
    Path('b').write_bytes(b'2 c\n3 d\n')
    for cmd,want in [
        ('join a b',b'2 b c\n'),('comm -12 a a',Path('a').read_bytes()),
        ('diff a a',b''),('sdiff -s a a',b''),('diff3 a a a',b''),
        ('rustbox-text cat src',b'new'),('rustbox-encode base64 src',b'bmV3\n'),
        ('rustbox-hash md5sum src',b'22af645d1859cb5ca6da0c484f1f37ea  src\n'),
        ('rustbox-elf strings -n 2 src',b'new\n'),('strings -n 2 src',b'new\n'),
        ('shuf -n1 src',b'new\n'),('pr -T a',Path('a').read_bytes()),
        ('getopt -o a -- -a hi',b" -a -- 'hi'\n"),('groups',b'root\n'),
        ('sysctl -n kernel.ostype',b'Linux\n'),('users',b''),('who',b''),
        ('mountpoint -q /proc',b''),('kill -0 1',b''),('run-parts --test empty',b''),
        ('nproc',str(len(os.sched_getaffinity(0))).encode()+b'\n'),
        ('cksum src',subprocess.check_output(['/usr/bin/cksum','src'])),
        ('sum src',subprocess.check_output(['/usr/bin/sum','src'])),
    ]:
        exact(cmd,want)
    for cmd,pattern in [
        ('vdir dir',br' file$'),('file src',br'ASCII text'),('df -P /',br' +/$'),
        ('du -a dir',br'dir/file$'),('lsns',br'\bpid\b'),('lsmod',br'^Module'),
        ('ps -ef',br'\b1\b'),('pstree',br'init|sh'),
        ('free -k',br'^Mem: +'+Path('/proc/meminfo').read_bytes().split()[1]+br' '),
        ('uptime',br'load average'),('vmstat',br'\bid\b'),('lscpu',os.uname().machine.encode()),
        ('findmnt -n /proc',br'proc'),('stat -c %F sym',br'symbolic link'),
        ('ip link show lo',br'\blo\b'),('ss -l',br'State|Netid'),('dmesg',br'Linux version'),
        ('lsmem',br'Memory|RANGE'),
        ('cal 2 2024',br'\b29\b'),('ncal 2 2024',br'\b29\b'),
        ('uuidgen',br'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
        ('uuidparse 550e8400-e29b-41d4-a716-446655440000',br'550e8400-e29b-41d4-a716-446655440000'),
        ('mcookie',br'^[0-9a-f]{32}$'),('hostid',br'^[0-9a-f]{8}$'),
        ('getfacl src',br'^user::rw-'),('getfattr -d src',br'^$'),
        ('nl a',br'1\s+1 a'),('od -An -tx1 src',br'6e 65 77'),
        ('hexdump -C src',br'6e 65 77'),('column -t a',br'^1 +a$'),
        ('dircolors -b',br'LS_COLORS'),('ptx a',br'1|2'),('clear',br'\x1b\['),
        ('readelf -h /bin/sh',br'ELF64'),('size /bin/sh',br'\btext\b'),
        ('addr2line -e /bin/sh 0',br'\?\?:'),('ldd /bin/bash',br'libc\.so'),

    ]:
        matches(cmd,pattern)
    for n in ('rustbox-kmod','kmod'):
        matches(n+' lsmod',br'^Module')
    if (stage/'objdump').exists():
        matches('objdump -f /bin/sh',br'elf64')
    for cmd in ('chrt -o 0','ionice -c 3','taskset -c 0','setpriv --no-new-privs','unshare -m'):
        exact(cmd+' /bin/sh -c "exit 7"',b'',status=7,label='child')
    for cmd in ('rustbox-archive gzip','rustbox-compress gzip','gzip','xz','bzip2','lz4','lz4c','zstd'):
        name=cmd.split()[0]
        raw = bytes(range(256))*17
        p=run([*cmd.split(),'-c'],raw)
        q=run([*cmd.split(),'-dc'],p.stdout)
        record(name,'roundtrip',p.returncode==q.returncode==0 and q.stdout==raw,(p.stderr,q.stderr))
        for alias in {'gzip':'gunzip zcat','xz':'unxz xzcat','bzip2':'bunzip2 bzcat',
                      'lz4':'unlz4 lz4cat','zstd':'unzstd zstdcat'}.get(name,'').split():
            exact(alias+' -c',raw,p.stdout,label='decode')

    def effect(cmd, valid, data=b''):
        args = shlex.split(cmd)
        p = run(args,data)
        record(args[0],'effect',p.returncode==0 and valid(p.stdout),(p.returncode,p.stderr,p.stdout))

    effect('rustbox-fs cp src copy',lambda _: eq(Path('copy'),b'new') and eq(src,b'new'))
    effect('patch a change',lambda _: eq(Path('a'),b'1 b\n2 b\n'))
    effect('csplit -s b 2',lambda _: eq(Path('xx00'),b'2 c\n') and eq(Path('xx01'),b'3 d\n'))
    effect('ar rc lib.a src',lambda _: Path('lib.a').read_bytes().endswith(b'new\n'))
    effect('ranlib lib.a',lambda _: run(['ar','t','lib.a']).stdout==b'src\n')
    effect('tar cf bundle.tar src',lambda _: tarfile.open('bundle.tar').extractfile('src').read()==b'new')
    effect('zip bundle.zip src',lambda _: zipfile.ZipFile('bundle.zip').read('src')==b'new')
    exact('unzip -p bundle.zip src',b'new')
    matches('zipinfo -1 bundle.zip',br'^src$')
    effect('cpio -o -H newc',lambda out: out.startswith(b'070701') and b'src\0' in out and b'TRAILER!!!' in out,b'src\n')
    effect('mkinitramfs -o image.gz dir',lambda _: Path('image.gz').read_bytes().startswith(b'\x1f\x8b'))
    matches('lsinitramfs image.gz',br'file$')
    missing = run(['unmkinitramfs','image.gz','unpacked'])
    record('unmkinitramfs','absent',missing.returncode==1 and not Path('unpacked').exists(),missing.stderr)
    Path('unpacked').mkdir()
    effect('unmkinitramfs image.gz unpacked',lambda _: any(eq(f,b'keep') for f in Path('unpacked').rglob('file')))
    effect('rsync -a dir/ dest/',lambda _: eq(Path('dest/file'),b'keep'))
    effect('setfattr -n user.test -v keep src',lambda _: os.getxattr(src,'user.test')==b'keep')
    exact('getfattr --only-values -n user.test src',b'keep',label='value')
    matches('attr -g test src',br'keep')
    effect('setfacl -m u:42:r-- src',lambda _: b'user:42:r--' in run(['getfacl','-n','src']).stdout)
    matches('chacl -l src',br'u:42:r--')
    effect('setcap cap_net_bind_service=i src',lambda _: bool(os.getxattr(src,'security.capability')))
    exact('getcap src',b'src cap_net_bind_service=i\n')
    effect('mknod pipe p',lambda _: stat.S_ISFIFO(Path('pipe').stat().st_mode))
    effect('updatedb -U '+tmp+'/dir -o index',lambda _: Path('index').stat().st_size>0)
    exact('locate -d index -c file',b'1\n')
    Path('file.1').write_text('.TH FILE 1\n.SH NAME\nfixturetext\n')
    matches('nroff -man file.1',br'fixturetext')
    matches('man ./file.1',br'fixturetext')
    effect('ed -s b',lambda _: eq(Path('b'),b'3 d\n'),b'1d\nw\nq\n')
    effect('vi a',lambda _: eq(Path('a'),b'2 b\n'),b'dd:wq\n')
    Path('scan.l').write_text('%%\na return 1;\n%%\n')
    Path('parse.y').write_text('%token A\n%%\ninput: A ;\n%%\n')
    effect('flex -o scan.c scan.l',lambda _: b'yylex' in Path('scan.c').read_bytes())
    effect('bison -o parse.c parse.y',lambda _: b'yyparse' in Path('parse.c').read_bytes())
    Path('unit.pc').write_text('Name: demo\nDescription: probe\nVersion: 1.9\n')
    env['PKG_CONFIG_LIBDIR']=tmp
    for name in ('pkgconf','pkg-config'):
        exact(name+' --modversion unit',b'1.9\n')
    del env['PKG_CONFIG_LIBDIR']
    for name in ('objcopy','strip'):
        cmd = 'objcopy /bin/bash clone' if name=='objcopy' else 'strip -o clone2 /bin/bash'
        effect(cmd,lambda _: Path(cmd.split()[-1]).read_bytes().startswith(b'\x7fELF'))
    matches('nm -D /bin/bash',br'\bfree\b')
    effect('time -p /bin/echo tick',lambda out: out==b'tick\n')
    matches('top -bn1 -p 1',br'^ *1 ')
    matches('watch -xt -q 1 -n 0.1 /bin/echo checked',br'checked')
    matches('capsh --print',br'^Uid:\s+0\s+0\s+0\s+0$')
    matches('iostat',br'cpu')
    matches('lsblk',br'NAME')
    matches('lspci',br'[0-9a-f]{2}:')
    matches('reset',br'\x1b')
    matches('pinky',br'^Login +Name +TTY +Idle +When +Where$')
    exact('tty',b'not a tty\n',status=1)
    Path('emptylog').touch()
    exact('utmpdump emptylog',b'')

    # Query a test process with the same unprivileged identity as its observer.
    os.chmod('.',0o755)
    prefix = [stage/'setpriv','--reuid=3022','--regid=3022','--clear-groups']
    with src.open('rb') as stream, subprocess.Popen([*prefix,'/bin/sleep','60'],stdin=stream) as task:
        try:
            pid = str(task.pid)
            for _ in range(200):
                if Path('/proc',pid,'comm').read_text().strip()=='sleep':
                    break
                time.sleep(.01)
            for name,args,pattern in [('pmap',[pid],br'^ total [1-9]'),
                                      ('lsof',['-p',pid,'-a','-d','0'],br'/src$'),
                                      ('fuser',['src'],pid.encode())]:
                p=run([*prefix,stage/name,*args])
                record(name,'process',p.returncode==0 and re.search(pattern,p.stdout,re.M),
                       (p.returncode,p.stdout,p.stderr))
            exact('pgrep -P '+str(os.getpid())+' -x sleep',(pid+'\n').encode())
            exact('pkill -0 -P '+str(os.getpid())+' -x sleep',b'')
            exact('pidof -s /bin/sleep',(pid+'\n').encode())
            effect('renice 10 '+pid,lambda _: os.getpriority(os.PRIO_PROCESS,task.pid)==10)
        finally:
            task.terminate()
    exact('nsenter -t 1 -m /bin/sh -c "exit 7"',b'',status=7,label='child')
    for cmd in ('stty -a','logname'):
        p=run(cmd.split())
        record(cmd.split()[0],'no-terminal',p.returncode==1 and p.stderr and not p.stdout,p.stderr)
    with subprocess.Popen([stage/'yes','once'],stdout=subprocess.PIPE) as task:
        try:
            record('yes','lines',task.stdout.read(10)==b'once\nonce\n',None)
        finally:
            task.terminate()
    for cmd in ('fsfreeze -f src','fstrim src','blockdev --getss src','blkdiscard src','swapon src','swapoff src'):
        p=run(cmd.split())
        record(cmd.split()[0],'regular-file',p.returncode==1 and p.stderr and eq(src,b'new'),
               (p.returncode,p.stderr))
    with Path('disk').open('wb') as disk:
        disk.truncate(8<<20)
    effect('sfdisk -q disk',lambda _: Path('disk').read_bytes()[510:512]==b'\x55\xaa',
           b'label: dos\nlabel-id: 0x12345678\nstart=2048,size=2048,type=83\n')
    exact('blkid -p -s PTTYPE -o value disk',b'dos\n')
    exact('partx -rg -o NR,START,END,SECTORS disk',b'1 2048 4095 2048\n')
    matches('fdisk -l disk',br'0x12345678')
    disk = Path('disk')
    original = disk.read_bytes()
    for cmd in ('wipefs -a disk','mkswap -q disk'):
        p = run(cmd.split())
        record(cmd.split()[0],'partitioned',p.returncode==1 and p.stderr and disk.read_bytes()==original,
               (p.returncode,p.stderr))
    disk.write_bytes(bytes(len(original)))
    effect('mkswap -q -L sample disk',lambda _: Path('disk').read_bytes()[4086:4096]==b'SWAPSPACE2')
    before = disk.read_bytes()
    effect('wipefs -a disk',lambda _: disk.read_bytes()==before[:4086]+bytes(10)+before[4096:])
    p=run(['rustbox-accounts','passwd','-S','rb-missing'])
    record('rustbox-accounts','missing-account',p.returncode==1 and b'passwd' in p.stderr and not p.stdout,
           (p.returncode,p.stderr))
# Inventory only. Several names have shared usage, no help, or parse this
# token as an ordinary argument. Never credit these calls as positive tests.
for path in sorted(stage.iterdir()):
    with workspace():
        p = subprocess.run([path,'--help'],input=b'',capture_output=True,env=env,timeout=6)
        print('ADVERTISE',json.dumps([path.name,p.returncode,p.stdout.decode(),p.stderr.decode()]))

standard_cli.exercise(stage, workspace, files, snapshot, record, env)
standard_cli.entries(stage, workspace, files, snapshot, record, env)
standard_cli.parent_errors(stage, workspace, files, snapshot, record, env)
standard_cli.copy_parent_errors(stage, workspace, files, snapshot, record, env)
standard_cli.stage_pairs(stage, workspace, files, snapshot, record, env)
standard_cli.stage_pairs(stage, workspace, files, snapshot, record, env, cross_parent=True)
standard_cli.move_entries(stage, workspace, files, snapshot, record, env)
standard_cli.move_entries(stage, workspace, files, snapshot, record, env, batches=True)
standard_cli.move_mixed(stage, workspace, files, snapshot, record, env)
standard_cli.transfer_policy(stage, workspace, files, snapshot, record, env)
standard_cli.copy_link_metadata(stage, workspace, files, snapshot, record, env)
standard_cli.copy_link_attributes(stage, workspace, files, snapshot, record, env)
standard_cli.move_tree_batch(stage, workspace, files, snapshot, record, env)
standard_cli.move_metadata_fault(stage, workspace, files, snapshot, record, env)
standard_cli.move_mixed_limits(stage, workspace, files, snapshot, record, env)
standard_cli.host_identifier(stage, workspace, record, env)
standard_cli.move_rebind(stage, workspace, files, snapshot, record, env, mixed=True)
standard_cli.move_rebind(stage, workspace, files, snapshot, record, env)
standard_cli.move_exchange(stage, workspace, files, snapshot, record, env)
standard_cli.stage_peer(stage, workspace, files, snapshot, record, env)
standard_cli.stage_open(stage, workspace, files, snapshot, record, env)
standard_cli.stage_clone(stage, workspace, files, snapshot, record, env)
standard_cli.stage_write(stage, workspace, files, snapshot, record, env)
lexical.exercise(stage, workspace, files, snapshot, run, record, env)
lexical.grammar(stage, workspace, files, snapshot, record, env)
booleans.exercise(stage, workspace, files, snapshot, record, env)
boundary.exercise(stage, workspace, files, snapshot, run, record, env)
print('EFFECTS',len(seen),'failed',failed)
sys.exit(bool(failed))
