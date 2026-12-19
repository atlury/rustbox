"""Summarize the installed sweep per applet. No test count closes a contract."""
import csv, shlex
import advertised, primitive_cases, terminal_cases, users_cases, zone_cases, logname_cases, decimal_cases, sleep_cases, env_cases, hexfloat_cases, echo_cases, compression_cases, nproc_cases, printenv_cases, context_cases, radix_cases, lexical, standard_cli
from pathlib import Path
import sys
from installed_names import inventory, positive, suites

if len(sys.argv) not in (3,4):
    sys.exit('review.py SWEEP MODELS [STAGE]')
sweep, proofs = map(Path, sys.argv[1:3])
installed = inventory(Path(sys.argv[3]).resolve()) if len(sys.argv)==4 else None
for model in ('EchoDelivery','ProcessorSample','Printenv','ContextRead','EncodingPipe','RadixDecode','FlushBatch','CodecBatch','EntryRace','WriterProgress','DeniedPeer','DirectoryOperand','LinkMetadata','StageFailure','MoveExchange','MoveBatch'):
    for suffix in ('.tla','.cfg'):
        src = Path(__file__).resolve().parents[2]/'proofs'/(model+suffix)
        if src.read_bytes() != (proofs/model/src.name).read_bytes():
            sys.exit('stale model '+src.name)
    logs = {'tlc':'Model checking completed. No error has been found.', 'Stuck':'Deadlock reached'}
    if model=='EncodingPipe':
        logs['Write'] = 'Deadlock reached'
    elif model=='RadixDecode':
        for tag in ('RejectHex','SkipNul','FlushPrefix'):
            logs[tag] = 'Invariant Preserved is violated'
    elif model=='FlushBatch':
        logs['Pinned'] = 'Invariant Preserved is violated'
        logs['ReleaseAll'] = 'Invariant Preserved is violated'
    elif model=='CodecBatch':
        logs['JoinAll'] = 'Invariant Preserved is violated'
        logs['InOrder'] = 'Invariant Preserved is violated'
    elif model=='WriterProgress':
        logs['Held'] = 'Deadlock reached'
        logs['WouldBlock'] = 'Deadlock reached'
    else:
        logs['Replace'] = 'Invariant Preserved is violated'
    if model=='LinkMetadata':
        logs['Referent'] = 'Invariant Preserved is violated'
        logs['Ownership'] = 'Invariant Preserved is violated'
    if model=='StageFailure':
        logs['Times'] = 'Invariant Preserved is violated'
        logs['Private'] = 'Invariant Preserved is violated'
    if model in ('MoveExchange','MoveBatch'):
        logs['Undo' if model=='MoveExchange' else 'Lost'] = 'Invariant Preserved is violated'
        logs['Redirect'] = 'Invariant Preserved is violated'
    if model=='DirectoryOperand':
        logs['Guard'] = 'Invariant Preserved is violated'
    for tag,expected in logs.items():
        if expected not in (proofs/f'{model}.{tag}.log').read_text():
            sys.exit('missing model result '+model+' '+tag)

# Cross-check the blocked and failing processes against each other and the sweep.
observed, prefixes, passed = {},{},set()
for arch in ('aarch64','x86_64'):
    branches = (sweep/f'{arch}-branches.log').read_text().splitlines()
    expected = []
    for mode in ('full','compact'):
        expected.append('BEGIN '+mode)
        for op in ('b','t','T'):
            expected.extend('EFFECT sed '+label+' pass' for label in
                            ('undefined-'+op+'-early','undefined-'+op+'-late','defined-'+op))
        expected.extend(('SED_BRANCH_INPUT 9 0','END '+mode))
    if [line.rstrip() for line in branches if line.strip()]!=expected+['WAVE_PASS']:
        sys.exit('missing branch case '+arch)
    removal = (sweep/arch/(arch+'-removalpath.log')).read_text()
    if 'sorryAx' in removal or any(removal.count(f"'Checked.{claim}' depends on axioms:")!=1
                                   for claim in ('rmStat','unlink','directoryOnly')):
        sys.exit('missing removal proof '+arch)
    log = (sweep/(arch+'-effects.log')).read_text().splitlines()
    for mode,count in [('full',3846),('compact',3834)]:
        begin,end = 'BEGIN '+mode,'END '+mode
        if log.count(begin)!=1 or log.count(end)!=1:
            sys.exit('missing or duplicate guest section')
        section = log[log.index(begin)+1:log.index(end)]
        if not section or section[-1]!=f'EFFECTS {count} failed 0':
            sys.exit('incomplete section '+arch+' '+mode)
        if section.count('14 BIND comparisons and 12 independent DNS checks passed')!=1:
            sys.exit('missing DNS results '+arch+' '+mode)
        grammar = [line for line in section if line.startswith('GRAMMAR ')]
        if sorted(grammar)!=['GRAMMAR basename 255 71 9','GRAMMAR dirname 255 36 7']:
            sys.exit('incomplete path option checks '+arch+' '+mode)
        standard = [line for line in section if line.startswith('STANDARD ')]
        if sorted(standard)!=['STANDARD arch 24 4','STANDARD link 24 3','STANDARD uname 226 17',
                             'STANDARD unlink 24 3','STANDARD whoami 24 4']:
            sys.exit('incomplete standard option checks '+arch+' '+mode)
        limits = [line for line in section if line.startswith('LIMITS ')]
        if sorted(limits)!=['LIMITS false --help 482','LIMITS false --version 300',
                            'LIMITS true --help 478','LIMITS true --version 299']:
            sys.exit('incomplete Boolean output limits '+arch+' '+mode)
        diagnostics = [line for line in section if line.startswith('DIAGNOSTIC ')]
        if sorted(diagnostics)!=['DIAGNOSTIC false --help 45','DIAGNOSTIC false --version 45',
                                 'DIAGNOSTIC true --help 44','DIAGNOSTIC true --version 44']:
            sys.exit('incomplete Boolean diagnostic limits '+arch+' '+mode)
        for suite in ('nine','wave','kernel','archive','interface'):
            path = (sweep/mode/f'{arch}-interface.log' if suite=='interface'
                    else sweep/f'{arch}-{mode}-{suite}.log')
            marker = 'NINE_PASS' if suite=='nine' else 'WAVE_PASS'
            if not path.is_file() or path.read_text().splitlines().count(marker)!=1:
                sys.exit('missing or duplicate guest result '+str(path))
        before = len(passed)
        for line in section:
            if not line.startswith(('EFFECT ','PRESSURE ','PREFIX ')):
                continue
            tag,name,label,*values = line.split(maxsplit=5)
            key = arch,mode,name,label
            if tag=='EFFECT':
                if values!=['pass'] or key in passed:
                    sys.exit('invalid case '+line)
                passed.add(key)
            elif tag=='PREFIX':
                if key in prefixes or len(values)!=2 or values[1]!='1':
                    sys.exit('invalid prefix '+line)
                prefixes[key] = values[0]
            else:
                if key in observed or len(values)!=3 or not all(
                        v.isdecimal() and 0<=int(v)<=255 for v in values[:2]):
                    sys.exit('invalid pressure result '+line)
                observed[key] = tuple(values)
        host = {f'file-{i}-{label}' for i in range(4)
                for label in ('absent','short','exact','long','exact-read','long-read','eof','open')}
        if {key for a,m,n,key in passed if (a,m,n)==(arch,mode,'hostid') and key.startswith('file-')}!=host:
            sys.exit('incomplete host identifier checks')
        if len(passed)-before!=count:
            sys.exit('missing guest case '+arch+' '+mode)


def outcome(arch,mode,name,label):
    key = arch,mode,name
    item = observed.pop((*key,label),None)
    if not item:
        sys.exit('missing writer result '+str((*key,label)))
    normal,broken,cmd = item
    for order in ('close-first','drain-first','nonblock'):
        if observed.pop((*key,label.replace('pair-',order+'-',1)),None)!=item:
            sys.exit('inconsistent release order '+name)
    if prefixes.pop((*key,label.replace('pair-','',1)),None)!=broken:
        sys.exit('inconsistent short write '+name)
    try:
        args = shlex.split(cmd)
    except ValueError:
        sys.exit('malformed command '+cmd)
    if not args or args[0]!=name or int(broken)==0:
        sys.exit('invalid writer result '+cmd)
    if name in ('true','false'):
        if (label not in ('pair-info--help-stdout','pair-info--version-stdout')
                or args!=[name,label[len('pair-info'):-len('-stdout')]] or int(normal)!=int(name=='false')):
            sys.exit('incorrect Boolean replay '+cmd)
    if label.startswith('pair-label'):
        flag = label[len('pair-label'):-len('-stderr')]
        operands = {'id':[],'ls':['src'],'dir':['src'],'vdir':['src'],'mkdir':['new'],'mkfifo':['new'],'mknod':['new','p']}
        if args[1:]!=[flag,*operands.get(name,['src','dst'])] or int(normal)!=(2 if name in ('ls','dir','vdir') else 1):
            sys.exit('wrong label rejection '+cmd)
    if label.startswith('write-'):
        if normal!='0':
            sys.exit('failed control '+cmd)
        if name=='pgrep' and len(args)==5 and args[2].isdecimal():
            cmd = shlex.join([*args[:2],'PARENT_PID',*args[3:]])
    else:
        wanted = {'printenv':2,'tty':3}.get(name,1) if label.endswith('-stdout') else int(normal) or 1
        if int(broken)!=wanted:
            sys.exit('lost failure '+cmd)
    return f'{cmd} ({normal}/{broken})'


def yes_cases():
    lines = 'default empty spaces many bytes delimiter posix line4095 line4096 line4097 line8191 line8192 line8193'
    for route in range(4):
        for flag in ('help','version','invalid'):
            yield f'{route}-{flag}'
        for label in lines.split():
            for n in (0,1,8192,16387):
                yield f'{route}-{label}-{n}'
        for label in ('both-line','both-help','both-version','both-invalid','close','drain','signal','nonblock'):
            yield f'{route}-{label}'
        for flag in ('invalid','help','version'):
            yield f'{route}-{flag}-pressure'


def sync_cases():
    modes = ['all','file','data','filesystem']
    for mode in modes:
        yield mode
        for failed in modes:
            yield mode+'-'+failed
    yield from 'all-f-success all-f empty-data conflict0 conflict1 conflict2'.split()
    for mode in modes[1:]:
        for label in ('repeat','mixed','links','partial','limit'):
            yield mode+'-'+label
    yield from 'bad unknown double-dash dash'.split()
    for word in ('data','file-system','help','version'):
        for width in range(1,len(word)+1):
            yield word+str(width)
            yield word+'-arg'+str(width)
    yield from ('help-pressure','version-pressure')
    for route in range(3):
        for label in ('help','version','data'):
            yield f'route{route}-{label}'
    yield from ('dispatch'+str(i) for i in range(4))
    yield from ('conflict-pressure','missing-pressure','invalid-pressure')
    for group in [('drain','close'),('write-only','denied','close-error')]:
        for mode in modes[1:]:
            for label in group:
                yield mode+'-'+label


rows, binaries = {},{}
with (sweep/'effects.csv').open() as f:
    for r in csv.DictReader(f):
        key = r['arch'],r['profile']
        name = r['name']
        identity = r['binary'],r['sha256']
        if installed is not None and installed.pop((*key,name),None)!=identity:
            sys.exit('installed executable mismatch '+str((*key,name)))
        digest = binaries.setdefault((*key,r['binary']),r['sha256'])
        if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest) or digest!=r['sha256']:
            sys.exit('invalid or inconsistent executable hash '+name)
        labels = r['checks'].split()
        cases = set(labels)
        if len(cases)!=len(labels):
            sys.exit('duplicate case '+name)
        expected = {suite for suite,names in suites.items() if name in names.split()}
        if cases & suites.keys()!=expected or positive.isdisjoint(cases):
            sys.exit('missing or misattributed positive case '+name)
        for case in cases - suites.keys():
            visit = (*key,name,case)
            if visit not in passed:
                sys.exit('missing direct evidence '+str(visit))
            passed.remove(visit)
        group = rows.setdefault(name,{})
        if key in group or 'boundary' not in cases or len(cases)<2:
            sys.exit(f'duplicate or incomplete evidence {name} {key}')
        group[key] = cases

if installed or len(binaries)!=54 or len(rows)!=310 or not {'objdump','link','unlink'} <= rows.keys():
    sys.exit('incomplete command inventory')
for arch in ('aarch64','x86_64'):
    expected = []
    for mode in ('full','compact'):
        digest = binaries[arch,mode,'rustbox-primitives']
        expected.extend(['BEGIN '+mode,f'YES {arch} {mode} rustbox-primitives {digest}'])
        expected.extend('EFFECT yes '+case+' pass' for case in yes_cases())
        expected.extend(['YES_OPERATIONS 264 0','END '+mode])
    log = (sweep/f'{arch}-yes.log').read_text().splitlines()
    if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
        sys.exit('incomplete yes evidence '+arch)
    expected = []
    for mode in ('full','compact'):
        digest = binaries[arch,mode,'rustbox-primitives']
        expected.extend(['BEGIN '+mode,f'SYNC {arch} {mode} rustbox-primitives {digest}'])
        expected.extend('EFFECT sync '+case+' pass' for case in sync_cases())
        expected.extend(['SYNC_OPERATIONS 130 0','END '+mode])
    log = (sweep/f'{arch}-sync.log').read_text().splitlines()
    if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
        sys.exit('incomplete sync evidence '+arch)
    expected = []
    labels = ('normal end operand invalid io empty again help help-sink version version-sink '
              'pair close-first drain-first nonblock prefix').split()
    for mode in ('full','compact'):
        expected.append('BEGIN '+mode)
        for i,name in enumerate(('mcookie','rustbox-primitives')):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append(f'MCOOKIE {mode} {name} {digest}')
            expected.extend(f'EFFECT mcookie {i}-{case} pass' for case in labels)
        expected.extend(['MCOOKIE_OPERATIONS 32 0','END '+mode])
    log = (sweep/f'{arch}-mcookie.log').read_text().splitlines()
    if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
        sys.exit('incomplete mcookie evidence '+arch)
nproc_cases.check(sweep,binaries)
printenv_cases.check(sweep,binaries)
context_cases.check(sweep,binaries)
radix_cases.check(sweep,binaries)
echo_cases.check(sweep,binaries)
decimal_cases.check(sweep,binaries)
hexfloat_cases.check(sweep,binaries)
logname_cases.check(sweep,binaries)
primitive_cases.check(sweep,binaries)
primitive_cases.slots(sweep,binaries)
users_cases.check(sweep,binaries)
users_cases.check_accounts(sweep,binaries)
users_cases.check_dump(sweep,binaries)
users_cases.check_uptime(sweep,binaries)
zone_cases.check(sweep,binaries)
terminal_cases.check(sweep,binaries)
sleep_cases.check(sweep,binaries)
env_cases.check(sweep,binaries)
compression_cases.check(sweep,binaries)
compression_cases.check_workers(sweep,binaries)
advertised.collect(sweep,rows)
pairs = {f'mixed-{p}-{d}-{i}' for p in range(2) for d in range(4) for i in range(2)}
pairs.update(f'contend{i}' for i in range(8))
report = []
for name,group in sorted(rows.items()):
    profiles = ['full'] if name=='objdump' else ['full','compact']
    expected = {(a,m) for a in ('aarch64','x86_64') for m in profiles}
    cases = next(iter(group.values()))
    if expected!=group.keys() or any(v!=cases for v in group.values()):
        sys.exit('inconsistent release observations for '+name)
    primary = cases & {'pair-stdout','pair-stderr','pair-silent'}
    pressure = sorted(k for k in cases if k.startswith('pair-') and k.endswith(('-stdout','-stderr')))
    if len(primary)!=1 or not pressure:
        sys.exit('missing output or diagnostic pressure for '+name)
    if name in ('cp','mv','install','ginstall'):
        required = {'parent-'+side+'-'+part for side in ('in','out') for part in ('missing','dst')}
        required.update(('parent-close-state','parent-resume-state','parent-resume-message',
                         'stage-fd-4','stage-fd-5','stage-raw','stage-dots','stage-absolute','stage-symlink',
                         'stage-sibling' if name=='mv' else 'stage-directory'))
        if name in ('cp','mv'):
            required.update(('link-owner-eio','link-owner-denied'))
            labels = ('plain','archive','owner','reset') if name=='cp' else ('rename','refuse','fallback')
            required.update('transfer-'+label for label in labels)
            methods = ('archive','preserve') if name=='cp' else ('cross-mount',)
            required.update('link-meta-'+method+'-'+kind for method in methods for kind in ('live','dangling'))
            attrs = (('archive','both','owner','times','reset-owner','reset-times','neither')
                     if name=='cp' else ('cross-mount',))
            required.update('link-attrs-'+key+'-'+kind for key in attrs for kind in ('live','dangling'))
            required.update('metadata-eio-'+dst for dst in ('new','dst','dir-file'))
            required.update(('stage-rebind-accept','stage-rebind-decline'))
        else:
            required.add('stage-leading')
        required.update(('stage-open','stage-peer-close','stage-peer-drain'))
        if name=='mv':
            required.update('tree-batch-'+order+'-'+kind for order in ('local','foreign')
                            for kind in ('write','copy'))
            required.update('tree-batch-'+where+'-'+action for where in ('source','target','both')
                            for action in ('accept','decline'))
            required.update('metadata-refused-'+dst+'-'+kind for dst in ('new','dst')
                            for kind in ('live','dangling'))
            required.update('entry-'+label for label in ('tree','empty','exchange','mix','tree-mix'))
            required.update('mixed-'+first+'-'+mode for first in ('local','foreign')
                            for mode in ('copy','refuse'))
            required.update('limit-'+first+'-'+case for first in ('local','foreign')
                            for case in ('write','tree','tree-refuse'))
            required.update('mixed-rebind-'+parent+'-'+answer for parent in ('source','destination','both')
                            for answer in ('accept','decline'))
            required.update('rebind-'+parent+'-'+answer for parent in ('source','destination','both')
                            for answer in ('accept','decline'))
            required.update('exchange-'+label for label in
                            ('regular','symlink','trees','file-tree','missing','foreign'))
            required.update('identity-'+label for label in ('dots','absolute','symlink','directory'))
            required.update('identity-'+layout+flag for layout in ('same','down','up','across')
                            for flag in ('-v','--no-copy'))
            required.update('entry-'+label for label in ('fifo','sym','dirsym','dangling',
                            'backup','multi','foreign-v','foreign--no-copy'))
        for label in ('new','existing','linked','raw'):
            required.add('stage-write-'+label)
            if name=='cp':
                required.add('stage-clone-'+label)
        if not required <= cases:
            sys.exit('incomplete staging cases for '+name)
    if name in ('cp','mv','install','ginstall','mkdir','mkfifo','mknod','id','ls','dir','vdir'):
        flags = {'-Z','--context'}
        if name!='mv':
            flags.add('--context=label')
        if name in ('install','ginstall'):
            flags.add('--preserve-context')
        if name=='cp':
            flags.update(('--preserve=context','--preserve=mode,context','--no-preserve=context'))
        required = {'label-help'}
        if name not in ('ls','dir','vdir','id'):
            required.add('literal-label')
        for flag in flags:
            required.update(('label'+flag,'pair-label'+flag+'-stderr'))
        if not required <= cases:
            sys.exit('missing label checks for '+name)
    replays = sorted(k for k in cases if k.startswith('write-pair-'))
    outcomes, positive = [],[]
    for case in pressure+replays:
        items = {outcome(a,m,name,case) for a,m in group}
        if len(items)!=1:
            sys.exit('inconsistent observed command or status for '+name)
        (positive if case in replays else outcomes).append(items.pop())
    if name in ('true','false'):
        dispatch = {'dispatch-'+route for route in
                    ('direct','rustbox-env','rustbox-primitives','rustbox-primitives-rustbox-env')}
        if not dispatch | {'pair-silent'} <= cases:
            sys.exit('missing Boolean dispatch cases for '+name)
        for flag in ('--help','--version'):
            required = {'info'+flag,'ignored'+flag,'pair-ignored'+flag+'-silent','limits'+flag,'diagnostic'+flag}
            required.update(order+'-info'+flag+'-stdout' for order in
                            ('pair','close-first','drain-first','nonblock','prefix'))
            if not required <= cases:
                sys.exit('missing argument class for '+name)
    if name in standard_cli.authors and not standard_cli.labels(name)<=cases:
        sys.exit('incomplete standard cases for '+name)
    if name in lexical.usage and not lexical.labels(name)<=cases:
        sys.exit('incomplete lexical cases for '+name)
    if name=='time' and not {'pair-child-failure-stderr','pair-child-success-stderr'} <= cases:
        sys.exit('missing timing result')
    if name=='blkid' and 'pair-ambiguous-stderr' not in cases:
        sys.exit('missing ambiguous disk')
    race = 'partial: concurrent blocked writers'
    sinks = {k.split('-')[-1] for k in pressure}
    if replays:
        sinks.add('stdout')
    fault = 'partial: full, nonblocking, disconnected and one-byte '+' and '.join(sorted(sinks))
    if name=='yes':
        fault += ', full stdout'
    progress = 'partial: both release orders and nonblocking pair exited within 8 s'
    if name in ('true','false'):
        fault += ' + all help, version and ENOSPC diagnostic byte limits and simultaneous failures'
        progress += ' + four invocation forms with stdin held open'
    if name in lexical.usage:
        race += ' + all lexical modes with a blocked peer'
        fault += ' + exact diagnostics and unchanged workspace for lexical modes'
    if name in standard_cli.authors:
        race += ' + blocked peers for every output class'
        fault += ' + exact output failures and unchanged workspace'
        progress += ' + four dispatch routes with stdin held open'
    if name in ('cp','mv','install','ginstall'):
        race += ' + pinned destination parent and replacement during blocked diagnostic'
        fault += ' + destination lookup, descriptor limit and short write'
        if name in ('cp','mv'):
            race += ' + link pin replacement model before publication'
            progress += ' + fair LinkMetadata model'
            fault += ' + timestamp and symlink owner failures, transfer permissions'
        if name=='mv':
            fault += ' + injected symlink timestamp failures'
        if name=='cp':
            fault += ' + forced clone failure'
        if name=='mv':
            race += ' + parent replacement during confirmation and two-caller exchange model'
            fault += ' + cross-device refusal with --no-copy and --exchange'
            progress += ' + fair MoveExchange and MoveBatch models'
        progress += ' + fair StageFailure model'
    if name=='rm':
        required = {'slash'+option+'-'+kind for option in ('-i','-di','-ri')
                    for kind in ('file','hardlink','symlink','missing','directory')}
        if not (required | {'late-di','late-ri'}) <= cases:
            sys.exit('missing rm directory operand checks')
        race += ' + directory type before lookup and at removal'
        fault += ' + changed and missing directory operand'
        progress += ' + fair DirectoryOperand model'
    if name=='find' and not {'delete-sym','delete-empty/'} <= cases:
        sys.exit('missing find removal controls')
    if name=='unlink':
        if not {'slash-dir','slash-nonempty','slash-file','slash-link','slash-missing'} <= cases:
            sys.exit('missing unlink directory refusal')
        fault += ' + directory-only operand'
        progress += ' + fair DirectoryOperand model'
    if 'success' in cases and name!='sync':
        if not {'denied-close','denied-resume'} <= cases:
            sys.exit('missing denied caller for '+name)
        race += ' + permitted peer committed during denial'
        fault += ' + permission denial'
        progress += ' + fair DeniedPeer model'
    if name in ('link','ln'):
        flags = [''] if name=='link' else ['-T','-sT']
        parents = {'parent'+flag+'-'+side+'-'+component for flag in flags
                   for side in ('in','out') for component in ('missing','dst')}
        if name=='link':
            parents.update(('parent-directory','parent-close','parent-resume'))
        if not parents <= cases:
            sys.exit('missing parent errors for '+name)
    if name in ('link','unlink'):
        entries = {'success','symlink','arity0','arity3','directory/','directory/.'}
        if name=='link':
            entries.update(('arity1','same-name','hardlink','absent-source','directory//','directory/./.'))
        else:
            entries.update(('arity2','nonempty'))
        if not entries <= cases:
            sys.exit('missing entry operations for '+name)
        if not pairs <= cases:
            sys.exit('missing interleavings for '+name)
        for a,m in group:
            if f"'Checked.{name}' depends on axioms:" not in (sweep/f'{a}-{m}.proof').read_text():
                sys.exit(f'missing {name} trace for {a} {m}')
        race += ' + one slot, two callers and replacement during diagnostic'
        fault += ' and denied directory writes'
        progress += ' + fair EntryRace model'
    if name=='sed':
        race += ' + unresolved branches before and after the first producer write'
        fault += ' + diagnostic on stderr with status 4 and no input consumed'
        progress += ' + unresolved branch exited with the input writer open'
    regular = sorted(k for k in cases - pairs if not k.startswith(('pair-','write-','close-first-','drain-first-','nonblock-','prefix-')))
    if name in lexical.usage:
        regular = sorted(set(regular)-lexical.labels(name))+[f'{len(lexical.labels(name))} lexical checks']
    if name=='sed':
        regular.append('9 branch input checks')
    if name in decimal_cases.entries:
        regular.append('complete decimal fields after leading zeros and large exponents')
    if name in ('xargs',*env_cases.wrappers):
        regular.append('xargs command byte limit with no input items')
        fault += ' + rejected oversized empty-input commands before launch'
    if name in ('watch','flock','xargs','find','time','run-parts',*env_cases.wrappers):
        regular.append('missing commands and child exits 126 and 127')
        fault += ' + failed exec status write and shared memory allocation'
    if name in ('watch','m4','ldd','curl','wget',*env_cases.wrappers):
        fault += ' + failed exec status read during command capture'
    if name in ('watch','m4',*env_cases.wrappers):
        regular.append('512 KiB child output captured intact')
        progress += ' + returned on status read error with output larger than the capture pipe'
    if name in ('flock',*env_cases.wrappers):
        regular.append('named locks on new and existing files, directories, links and byte ranges')
        regular.append('inherited BSD and OFD locks and unlocks checked through a second opener')
        fault += ' + mandatory deadline errors and optional timing failures before and after locking'
        race += ' + contended lock, alias conflict and pathname replacement during kernel wait'
        race += ' + child descriptor inheritance, exclusion during execution and release before diagnostics'
        fault += ' + missing executable, exhausted pipe descriptors, failed verbose output and child death'
        progress += ' + peer acquired while command diagnostic was blocked'
        fault += ' + lock target type, metadata failure, descriptor exhaustion and conflicting lease'
        progress += ' + FIFO rejection, timed conflict and lock acquired after observed retry and peer release'
    if name in ('stty','rustbox-env','rustbox-primitives'):
        regular.append('30 stty settings across all 36 state bytes and ordered window and speed queries')
        race += ' + later changes survive blocked stty output or diagnostics'
        fault += ' + refused terminal updates, locked ECHO and PTY parity mismatches, window errors and failed output after updates'
        progress += ' + stty sane peer completed before drain or disconnect'
    if name in ('clear','reset','rustbox-primitives'):
        regular.append('terminal command bytes, rejection grammar and raw pseudoterminal output')
        race += ' + separate replies and two blocked writers sharing one pipe'
        fault += ' + all output and rejection prefixes, sink failures and both SIGPIPE dispositions'
        progress += ' + blocked, nonblocking and disconnected terminal command writers'
        if name!='clear':
            regular.append('reset applies sane and preserves unrelated terminal fields before output')
            race += ' + reset never overwrites peer settings after entering output'
            fault += ' + failed reset probe, read or set and locked ECHO readback mismatch'
    if name in ('mcookie','rustbox-primitives'):
        regular.append('mcookie emits 32 lowercase hexadecimal digits and LF')
        race += ' + separate mcookie writers under backpressure'
        fault += ' + mcookie empty and failed kernel replies, full sink and short write'
        progress += ' + mcookie write resumed or disconnected'
    if name in ('getconf',*env_cases.wrappers):
        regular.append('getconf system and path queries, process limits and narrowed affinity')
        race += ' + getconf kept its result while a peer saw a replaced link'
        fault += ' + getconf memory and affinity errors, missing paths, confinement and failed writes'
        progress += ' + getconf queried a FIFO without a writer and resumed or disconnected'
    if name in ('hostname',*env_cases.wrappers):
        regular.append('hostname reads and changes raw names through 64 bytes')
        race += ' + peer changed the name during blocked output and a rejected change'
        fault += ' + confinement, uname, sethostname, length, privilege and output failures'
        progress += ' + peer completed before blocked delivery resumed or disconnected'
    if name in ('hostid','rustbox-env','rustbox-primitives'):
        regular.append('hostid reads the first four bytes or falls back on a missing or short file')
        regular.append('hostid checks literal and local address precedence, missing tables, retry and TCP fallback')
        fault += ' + hostid reports file open and read failures without printing an identifier'
    if name in ('hostid','who','pinky','dig','host','nslookup','curl','wget','rustbox-env','rustbox-primitives'):
        race += ' + a pinned resolver read sees the old file after replacement while a peer rejects the new FIFO'
        fault += ' + resolver file read errors and FIFOs produce diagnostics'
        progress += ' + no FIFO reader and both callers finish after lease release'
    if name in primitive_cases.record_names or name in ('rustbox-text','rustbox-hash','rustbox-fs','rustbox-primitives'):
        regular.append('terminal EOF ends the current record reader, including a final fragment')
        race += ' + terminal input queued after EOF remains available for its next reader'
        progress += ' + no refill after EOF on the same record reader'
    if name in ('sort','uniq','curl','wget','e2label','rustbox-text','rustbox-env','rustbox-primitives'):
        fault += ' + failed output mode change preserves the prior file and identifies the operation'
    if name in ('sort','split','rustbox-text','rustbox-primitives'):
        fault += ' + missing directory reported without referring to archive input'
    if name in ('sort','uniq','rustbox-text','rustbox-primitives'):
        regular.append('bare sort check and uniq grouping defaults in argument order')
        regular.append('named output retry after the downstream reader exits')
        race += ' + exclusive output directory lock under contention'
        fault += ' + unchanged destination and no staging file on a busy directory'
        progress += ' + upstream writer returns while the reader holds the directory lock'
    if name in ('sort','rustbox-text','rustbox-primitives'):
        regular.append('sort byte order for all 32 combinations of b, d, f, i and r with raw, stable and unique ties')
        regular.append('stable sort across 1,057 runs and merge sizes 32, 33 and 65')
        race += ' + simultaneous sorts own disjoint pairs of anonymous scratch files'
        fault += ' + scratch read and write failures preserve existing named output'
        progress += ' + groups of up to 32 runs strictly reduce each intermediate pass'
        regular.append('sort checks the first disordered or forbidden equal pair and quiet status')
        race += ' + sort checks the pinned input while a peer checks the replacement'
        fault += ' + sort distinguishes disorder from read and diagnostic errors'
        progress += ' + sort reports disorder while the producer keeps its pipe open'
        regular.append('sort merges stdin once at its first position and preserves repeated named inputs')
        race += ' + one buffered reader owns stdin across all merge operands'
        fault += ' + duplicate dash operands cannot split a long input record'
        progress += ' + terminal EOF ends the merge without consuming the next request'
        regular.append('sort permits staged in-place merges and ordinary append after EOF')
        race += ' + merge inputs checked against stdout by device and inode'
        fault += ' + sort rejects aliased merge output before changing that file'
        progress += ' + merge cannot read records it appends to the same regular inode'
    if name in ('uniq','rustbox-text','rustbox-primitives'):
        regular.append('uniq compares byte keys and selects run members, counts and separators')
        race += ' + uniq reads the pinned input after replacement and publishes in place by rename'
        fault += ' + uniq preserves the destination on read, write, mode, close and rename errors'
        progress += ' + uniq emits repeated records before EOF and stops on a failed delimiter write'
    if name in ('comm','rustbox-text','rustbox-primitives'):
        regular.append('comm checks duplicate counts, visible columns, totals and input order')
        race += ' + comm compares the pinned second file while a peer reads its replacement'
        fault += ' + comm rejects conflicting separators before missing inputs and preserves write prefixes'
        progress += ' + comm rejects conflicting delimiters without opening either FIFO'
    if name in ('paste','rustbox-text','rustbox-primitives'):
        regular.append('paste interleaves records or joins each file with cycling separators')
        race += ' + paste keeps a pinned input across replacement and shares repeated stdin columns'
        fault += ' + paste preserves one-byte prefixes and reports skipped serial inputs'
        progress += ' + paste streams complete rows and drops exhausted readers from further input'
    if name in ('column','rustbox-primitives'):
        regular.append('column checks aligned output, row order, fields, headers and exact 32 MiB fits')
        race += ' + column keeps its pinned operand after replacement while a peer reads the new file'
        fault += ' + column rejects excess padding before row output and preserves earlier rows'
        progress += ' + column waits for EOF before formatting and exits after a failed write'
    if name in ('uuidgen','rustbox-primitives'):
        regular.append('uuidgen count, version, variant, node, time and namespace bytes')
        race += ' + independent uuidgen writers under backpressure'
        fault += ' + uuidgen zero and failed entropy, unavailable clock, disconnected and partial output'
        progress += ' + uuidgen stops on failure and completes finite serviced counts'
    if name in ('uuidparse','rustbox-primitives'):
        regular.append('uuidparse variants, versions, UTC fields and column order')
        race += ' + uuidparse compares open input and output identities including hard links'
        fault += ' + uuidparse rejects aliased output before headings, preserves short write prefixes'
        progress += ' + uuidparse consumes complete lines and refuses output feedback'
    if name in ('rev','rustbox-primitives'):
        regular.append('rev reverses bytes or UTF-8 scalars within LF or NUL records')
        race += ' + rev reads the pinned second input after replacement'
        fault += ' + rev keeps completed records on late input failure'
        progress += ' + rev resumes on drain and fails on disconnect'
    if name in ('tsort','ptx','rustbox-primitives','rustbox-text','awk','gawk','bc','m4','sed','flex','shuf'):
        regular.append('shared map growth and slot index coverage')
    if name in ('tsort','rustbox-text','rustbox-primitives'):
        regular.append('tsort checks cycle witnesses, parallel edges and a 4,097-node chain')
        race += ' + tsort keeps its result through input replacement'
        fault += ' + tsort rejects incomplete pairs, late read errors and failed results or diagnostics'
        progress += ' + tsort resumes or exits on both output streams'
    if name in ('sum','rustbox-hash','rustbox-primitives'):
        regular.append('BSD and System V checksums, block boundaries and option order')
        race += ' + sum retains a pinned input across replacement'
        fault += ' + sum discards incomplete checksums and preserves accepted output prefixes'
        progress += ' + blocked sum resumes or exits on disconnect'
    if name=='cksum':
        regular.append('shared BSD and System V sums on a multiblock input')
    if name in ('cat','rustbox-text','rustbox-primitives'):
        regular.append('cat flag combinations, numbering, split CRLF and every byte')
        race += ' + cat keeps a pinned input after replacement during blocked output'
        fault += ' + cat rejects self-copy, detects read errors and preserves accepted write prefixes'
        progress += ' + blocked cat continues on drain or exits on disconnect'
    if name in ('who','pinky','uptime','rustbox-env','rustbox-primitives'):
        regular.append('signed native login times including pre-epoch seconds')
    if name in ('who','rustbox-env','rustbox-primitives'):
        regular.append('who matches the exact terminal for -m, am i and -mq')
        fault += ' + who rejects invalid operand pairs before scanning and suppresses partial listings'
    if name in ('users','who','uptime','rustbox-env','rustbox-primitives'):
        fault += ' + failed live PID probe before any session output'
    if name in ('users','who','uptime','pinky','rustbox-env','rustbox-primitives'):
        fault += ' + rejected a FIFO at the live login database path'
        progress += ' + returned before connecting to a session FIFO'
    if name in ('users','who','uptime','pinky','logname','rustbox-env','rustbox-primitives'):
        regular.append('ignored login records with only ASCII whitespace in the user field')
        fault += ' + late session read failure before buffered output'
    if name in users_cases.account_names or name in ('rustbox-fs','rustbox-env','rustbox-primitives'):
        progress += ' + account lookups rejected passwd and group FIFOs without a writer'
    if name in ('who','rustbox-env','rustbox-primitives'):
        race += ' + who counts followed pinned live and named databases across replacement'
        fault += ' + who counts preserved write prefixes and handled clock failure in a test relink'
        progress += ' + independent who counts completed across split records and blocked output'
        progress += ' + who avoided implicit group and boot-time FIFO waits'
    if name in ('pinky','rustbox-env','rustbox-primitives'):
        fault += ' + pinky skipped the failed clock for -fq and diagnosed it for -f in a test relink'
        progress += ' + pinky avoided an implicit password database FIFO wait'
        race += ' + pinky kept the pinned account record during path replacement'
    if name in zone_cases.names:
        regular.append('TZif type zero and footer selection'+
                       (' with a controlled calendar clock' if name in ('cal','ncal','rustbox-primitives') else ''))
        fault += ' + malformed timezone fields produced the same result as UTC'
        progress += ' + skipped a localtime FIFO without a writer'
    if name in ('date','rustbox-env','rustbox-primitives'):
        race += ' + date read the pinned zone during replacement'
        progress += ' + date skipped a locale FIFO and accepted an explicit batch FIFO'
    if name in ('uptime','rustbox-env','rustbox-primitives'):
        regular.append('kernel uptime despite stale or future boot records, file timestamps for explicit paths')
        race += ' + uptime reads the pinned load averages while a second reader sees the replacement'
        fault += ' + uptime reports load failures before output, stops on partial writes and handles injected clock errors in a test relink'
        progress += ' + uptime rejects load FIFOs before opening for read and handles independent blocked writers'
    if name in ('utmpdump','rustbox-primitives'):
        regular.append('native utmp records in UTC from stdin and named files')
        race += ' + utmpdump pinned file replacement and independent blocked readers'
        progress += ' + utmpdump emits the previous record before waiting for the next'
        fault += ' + utmpdump keeps complete lines on truncation or read failure and stops on write failure'
    if name in ('users','rustbox-env','rustbox-primitives'):
        regular.append('sorted live and named session listings with duplicates')
        race += ' + independent users readers across replacement of pinned live and named files'
        fault += ' + incomplete records and failed name, space and newline writes'
        progress += ' + users resumed on explicit FIFO service, input completion, EOF, output service or disconnect'
    if name in ('logname','rustbox-env','rustbox-primitives'):
        regular.append('first account for the audit UID or first active terminal session for absent or unset UID')
        race += ' + logname readers across loginuid, passwd and session file replacement'
        fault += ' + invalid or oversized UID, pin and read errors, truncated sessions and failed name and newline writes'
        progress += ' + logname rejected all three FIFOs and resumed or failed after output service or disconnect'
    if name in ('timeout',*env_cases.wrappers):
        regular.append('verbose timeout status, diagnostics, terminal input and session creation')
        race += ' + foreground and process group signals with a waiting descendant'
        fault += ' + timeout reporter death, disconnected and full nonblocking stderr'
        progress += ' + direct and escalated termination before stderr service'
    if name in sleep_cases.entries:
        regular.append('88 sleep checks across four routes including a test signal handler')
        race += ' + independent waits during suspension and blocked diagnostics'
        fault += ' + wait EIO and failed, short and nonblocking diagnostic writes'
        progress += ' + two interrupted waits, stop, resume and cancellation'
    if name in sleep_cases.reports or name in ('rustbox-primitives','rustbox-fs','rustbox-text','rustbox-env'):
        progress += ' + resumed wait before subsequent output'
    if name in hexfloat_cases.entries:
        regular.append('hexadecimal scale after leading fractional zeros')
    if name in hexfloat_cases.entries and name!='m4':
        regular.append('hexadecimal one at the 4 KiB guest argument boundary')
        fault += ' + kernel rejection for oversized arguments before execution'
    if name=='m4':
        regular.append('large hexadecimal exponents cancel leading and trailing positions')
    if name in ('echo','rustbox-text','rustbox-primitives'):
        regular.append('248 echo checks across four routes, including all byte values')
        race += ' + echo peer with different option rules during a blocked write'
        fault += ' + echo byte prefixes, lost diagnostics and both SIGPIPE dispositions'
        progress += ' + idle stdin, scheduled sink and EchoDelivery model'
    if name in ('nproc','rustbox-env','rustbox-primitives'):
        regular.append('968 nproc checks across four routes including options, quotas and delivery')
        race += ' + pinned CPU list replacement and separate quota samples during blocked nproc writes'
        fault += ' + invalid nproc options, failed affinity queries, unavailable CPU data, short writes and lost diagnostics'
        progress += ' + FIFO refusal, bounded CPU samples, independent caller and fair ProcessorSample model'
    if name in ('printenv','rustbox-env','rustbox-primitives'):
        regular.append('468 environment, selection, display and delivery checks')
        race += ' + independent environments while output blocked'
        fault += ' + bounded address space, failed sinks and retained short writes'
        progress += ' + serviced record writes and fair Printenv model'
    if name in ('pwd','rustbox-fs','rustbox-primitives'):
        regular.append('384 physical, logical and diagnostic checks')
        race += ' + rename before lookup and during delivery, independent peer'
        fault += ' + missing directory, overlong path and retained short writes'
        progress += ' + bounded getcwd retry and fair ContextRead model'
    if name in ('tty','rustbox-env','rustbox-primitives'):
        regular.append('332 terminal, silent and diagnostic checks')
        race += ' + distinct pseudo-terminal and nonterminal callers while output blocked'
        fault += ' + failed terminal probe, missing terminal name, failed diagnostic and retained short writes'
        progress += ' + no input consumed and fair ContextRead model'
    if name in radix_cases.entries:
        regular.append('complete and split fixed-width groups through direct and nested dispatch')
        race += ' + open output retained across input name replacement'
        fault += ' + same inode, invalid width and extra operand before opening input'
        progress += ' + replies before EOF and bounded EncodingPipe model'
        if name in ('basenc','rustbox-encode','rustbox-primitives'):
            regular.append('Base58 waits for complete input')
            regular.append('strict and filtered Base32hex and Z85 alphabets')
            progress += ' + fragmented reads and short writes in RadixDecode'
            fault += ' + foreign Base32hex digits, Z85 NUL and incomplete groups'
        if name in radix_cases.formats:
            fault += ' + encode and decode ENOSPC, malformed input'
            if name=='basenc':
                fault += ', Z85 and URL prefix preservation, Base58 size limit'
    if name in ('yes','rustbox-text','rustbox-primitives'):
        regular.append('264 prefix, information and fault checks')
        race += ' + isolated peer fails while writer is stalled'
        fault += ' + both streams failing, zero to 16387 byte caps, EAGAIN and both SIGPIPE dispositions'
        progress += ' + reader resumes for 20003 bytes, growth per successful write'
    if name=='sync':
        regular.append('130 flush checks including all four syscall choices')
        race += ' + replace two names and run peer during blocked diagnostic'
        fault += ' + injected flush and close errors, descriptor exhaustion, fallback and ordered errors'
        progress += ' + no retained files during diagnostic, both release orders and fair FlushBatch model'
    if name in compression_cases.names or name in compression_cases.wrappers:
        aliases = compression_cases.names if name in compression_cases.wrappers else [name]
        count = sum(len(compression_cases.cases(n)) for n in aliases)
        regular.append(f'{count} compression checks including independent frames and test mode')
        race += ' + verify shared input during stalled decode'
        fault += ' + truncation, output limits, full sink and both SIGPIPE dispositions'
        progress += ' + verification completes before drain or reader close'
        regular.append(f'{len(aliases)} independently decoded frame pairs')
        race += ' + parallel frames in input order'
        fault += ' + invalid worker count and refused worker creation'
        progress += ' + return after creation failure and fair CodecBatch model'
        if not name.endswith('cat'):
            race += ' + delayed exclusive commit after a peer publishes'
            fault += ' + preserve target after staged write or decode failure'
            progress += ' + losing writer exits after stdin resumes'
    report.append((name,' '.join(profiles),'partial: '+' '.join(regular),race,fault,progress,
                   ' | '.join(positive),' | '.join(outcomes)))

if observed or prefixes or passed:
    sys.exit('unexpected pressure observations')
if sum(bool(r[-2]) for r in report)!=154:
    sys.exit('incomplete successful-output coverage')
writer = csv.writer(sys.stdout)
writer.writerow(['applet','profiles','correctness','races','faults','deadlocks','positive output replay','boundary command (resumed/failed sink exit)'])
writer.writerows(report)
