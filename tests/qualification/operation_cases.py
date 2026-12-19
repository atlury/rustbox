"""Check operation accounting and rejection of missing scope evidence."""
import csv
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

import operations

if len(sys.argv)!=2:
    sys.exit('operation_cases.py DECISIONS')
source = Path(sys.argv[1]).resolve(strict=True)


def rows(name):
    with (source/name).open() as f:
        return list(csv.DictReader(f))


rejected = 0


def reject(reason,call,*args):
    global rejected
    try:
        call(*args)
    except SystemExit as exc:
        if str(exc).startswith(reason):
            rejected += 1
            return
        raise
    sys.exit('failed to reject '+reason)


def counts(data,key):
    return sum(int(r[key]) for r in data)


surfaces = json.loads((source/'advertisements.json').read_text())
names = set(surfaces)
families = rows('families.csv')
cases = rows('operations.csv')
keys = {(r['applet'],r['operation']) for r in cases}
covered = {(name,op) for name in ('true','false') for op in ('silent','--help','--version')}
passed = covered | {(name,op) for name,ops in (
        ('basename','help version single zero suffix multiple attached repeated literal invalid'),
        ('dirname','help version single zero multiple interspersed invalid'))
        for op in ops.split()}
for name,ordinary in {
    'printenv':['all variables','selected variables','--null all','--null selected',
                'repeated names','missing names','option order'],
    'pwd':['default','--physical','--logical','last option','POSIX option order',
           'ignored operands','directory unavailable'],
    'tty':['terminal name','nonterminal','--silent','--quiet','name unavailable','probe failure'],
    'yes':['default line','operand lines','literal operands','POSIX option order'],
    'sync':['all filesystems','--file-system without operands','file','--data','--file-system'],
    'arch':['machine'],
    'whoami':['effective user','lookup failure'],
    'link':['ordinary entry','symlink entry','literal operand','refused request'],
    'unlink':['ordinary entry','symlink entry','literal operand','refused request'],
    'uname':['default','field subsets','repeated and mixed flags',
             '--all','--all-labeled','--kernel-name','--sysname','--nodename','--kernel-release',
             '--release','--kernel-version','--machine','--processor','--hardware-platform','--operating-system'],
}.items():
    passed.update((name,op) for op in ['--help','--version','invalid arguments',*ordinary])
passed = {(n,'invalid arguments' if op=='invalid' else op) for n,op in passed}
partial = {(name,'staged file output') for name in ('cp','mv','install','ginstall')}
for alias in 'bunzip2 bzcat bzip2 gunzip gzip lz4 lz4c lz4cat unlz4 unxz unzstd xz xzcat zcat zstd zstdcat'.split():
    for entry in (alias,'rustbox-compress','rustbox-archive'):
        prefix = '' if alias==entry else alias+' '
        partial.add((entry,prefix+'two-frame encode'))
        partial.add((entry,prefix+'decode and test'))
        if not alias.endswith('cat'):
            partial.add((entry,prefix+'publish decoded file'))
for fmt in 'base32 base32hex base64 base64url base16 base2lsbf base2msbf z85 base58'.split():
    for applet in (('basenc',fmt) if fmt in ('base32','base64') else ('basenc',)):
        for route in ('','rustbox-encode ','rustbox-primitives ','rustbox-primitives rustbox-encode '):
            entry,*rest = (route+applet).split()
            for op in ('encode','decode'):
                partial.add((entry,' '.join((*rest,fmt,op))))
race_only = set()
for prefix in ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env '):
    for op in ('local time input','live session count','named session file'):
        race_only.add(tuple((prefix+'uptime '+op).split(' ',1)))
    for op in ('who live sessions','who -m live sessions','who am i',
               'who -u idle time','who -su short listing',
               'pinky -fq short listing','pinky -fw remote listing','pinky -fi local listing','pinky -lfws selected users',
               'who -mq live count','who -b live boot','who -b named boot','uptime live session count',
               'uptime named session file','pinky short listing'):
        partial.add(tuple((prefix+op).split(' ',1)))
    for flag in ('--short','--message','--mesg','--writable','--time','--runlevel','--process','--login',
                 '--dead','--users','--all','-dlp','-sd','--heading --all','-asH','-sH'):
        partial.add(tuple((prefix+'who '+flag+' named records').split(' ',1)))
for family,commands in [('env','who uptime pinky find date'),('fs','stat ls dir vdir du touch'),
                        ('text','pr'),('','cal ncal')]:
    prefixes = ['', 'rustbox-primitives ']
    if family:
        prefixes.extend(['rustbox-'+family+' ','rustbox-primitives rustbox-'+family+' '])
    partial.update(tuple((prefix+command+' local time input').split(' ',1))
                   for prefix in prefixes for command in commands.split())
for command in 'ls dir vdir getfacl setfacl chacl chown chgrp install ginstall chroot who pinky'.split():
    group = 'rustbox-env' if command in ('chroot','who','pinky') else 'rustbox-fs'
    operation = {'who':'-T group lookup','pinky':'-l account lookup'}.get(command,'account lookup')
    for prefix in ('',group+' ','rustbox-primitives ','rustbox-primitives '+group+' '):
        partial.add(tuple((prefix+command+' '+operation).split(' ',1)))
partial.update(('m4',kind) for kind in ('decimal fields','hexadecimal fractions','esyscmd'))
for group,commands in [('rustbox-text','printf seq'),('rustbox-env','sleep timeout watch flock')]:
    for command in commands.split():
        for prefix in ('',group+' ','rustbox-primitives ','rustbox-primitives '+group+' '):
            entry,*args = (prefix+command).split()
            partial.add((entry,' '.join((*args,'decimal fields'))))
            if command!='flock':
                partial.add((entry,' '.join((*args,'hexadecimal fractions'))))
complete_names = {name for name,_ in passed} | {'nproc','echo','clear','reset','cat','sum','mcookie','tsort','rev','logname','users','utmpdump','hostname','getconf','uuidparse','column','paste','comm','uniq'}
for prefix in ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env '):
    partial.add(tuple((prefix+'xargs empty input byte limit').split(' ',1)))
    commands = ['watch','flock','xargs','find']
    if prefix in ('','rustbox-primitives '):
        commands += ['time','run-parts']
    for cmd in commands:
        partial.add(tuple((prefix+cmd+' launch error reporting').split(' ',1)))
    for op in ('watch direct output','watch shell output','ldd loader output'):
        partial.add(tuple((prefix+op).split(' ',1)))
    partial.add(tuple((prefix+'flock named lock target').split(' ',1)))
    partial.add(tuple((prefix+'flock lock timing').split(' ',1)))
    lifetime = tuple((prefix+'flock named command lifetime').split(' ',1))
    partial.add(lifetime)
    race_only.add(lifetime)
    partial.add(tuple((prefix+'timeout verbose signal delivery').split(' ',1)))
    passed.add(tuple((prefix+'sleep wait and cancellation').split(' ',1)))
for op in ('--help','--version','extra operand','invalid option','standard input','named session file'):
    passed.add(('utmpdump',op))
    passed.add(('rustbox-primitives','utmpdump '+op))
passed.update((name,op) for name in operations.help_replay.info_names for op in ('--help','--version'))
for name in 'rust-init agetty getty crontab klogd logger syslogd udhcpc'.split():
    passed.update((name,op) for op in ('--version','--help'))
passed.update(('rust-init',op) for op in ('help','-h','missing command','unknown command',
                                       '--help extra','-h extra','help extra','--version extra'))
for cmd,wrapper in (('pwd','rustbox-fs'),('tty','rustbox-env'),
                    ('printenv','rustbox-env'),('yes','rustbox-text')):
    for op in [op for name,op in passed if name==cmd]:
        passed.add((wrapper,cmd+' '+op))
        passed.add(('rustbox-primitives',cmd+' '+op))
        passed.add(('rustbox-primitives',wrapper+' '+cmd+' '+op))
for name,prefix in (('stty',''),('rustbox-env','stty '),('rustbox-primitives','stty '),
                    ('rustbox-primitives','rustbox-env stty ')):
    passed.update((name,prefix+op) for op in ('size speed sane cooked -cooked dec raw -raw decctlq -decctlq '
                  'cbreak -cbreak crt ek evenp -evenp oddp -oddp parity -parity pass8 -pass8 '
                  'litout -litout lcase -lcase LCASE -LCASE nl -nl tabs -tabs').split())
    partial.update((name,prefix+op) for op in ('--all','-a','mixed window and mode changes'))
for cmd in ('clear','reset'):
    for entry in (cmd,'rustbox-primitives'):
        prefix = '' if cmd==entry else cmd+' '
        ops = ['--help','default','invalid arguments']
        if cmd=='clear':
            ops.append('-x')
        for op in ops:
            passed.add((entry,prefix+op))
for route in ('echo','rustbox-text echo','rustbox-primitives echo','rustbox-primitives rustbox-text echo'):
    name,*args = route.split()
    for option in ('--help','--version','literal fields','-n','-e','-E','combined flags and order',
                   'POSIXLY_CORRECT','control escapes','cancel output','octal escapes',
                   'hexadecimal escapes','unknown and trailing escapes'):
        passed.add((name,' '.join((*args,option))))
for route in ('nproc','rustbox-env nproc','rustbox-primitives nproc','rustbox-primitives rustbox-env nproc'):
    name,*args = route.split()
    for option in ('--help','--version','invalid arguments','available with affinity',
                   '--all with restricted affinity','available with cgroup v2 quotas',
                   'OpenMP bounds and --ignore','--all with --ignore','repeated options and order',
                   'unavailable count'):
        passed.add((name,' '.join((*args,option))))
for prefix in ('','rustbox-text ','rustbox-primitives ','rustbox-primitives rustbox-text '):
    for op in ('--help','--version','invalid arguments','stdin and -','named and mixed inputs',
               '-A','-b','-e','-E','-n','-s','-t','-T','-u','-v','combined flags and order'):
        passed.add(tuple((prefix+'cat '+op).split(' ',1)))
for prefix in ('','rustbox-hash ','rustbox-primitives ','rustbox-primitives rustbox-hash '):
    for op in ('--help','--version','invalid arguments','default','-r','-s','--sysv',
               'flag order','named files','stdin and -'):
        passed.add(tuple((prefix+'sum '+op).split(' ',1)))
    for op in ('BSD length','System V length','CRC length','SHA-2 length'):
        partial.add(tuple((prefix+'cksum '+op).split(' ',1)))
    for size in (224,256,384,512):
        partial.add(tuple((prefix+f'sha{size}sum SHA-2 length').split(' ',1)))
for prefix in ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env '):
    for applet in ('getconf','hostname','hostid','users','logname','uptime','who'):
        for op in ('--help','--version','extra operand','invalid option'):
            passed.add(tuple((prefix+applet+' '+op).split(' ',1)))
    for op in ('missing variable','invalid system variable','invalid path variable',
               'PATH','LONG_BIT','PAGESIZE','PAGE_SIZE','_POSIX_VERSION','CLK_TCK','ARG_MAX','NGROUPS_MAX',
               'OPEN_MAX','CHILD_MAX','STREAM_MAX','TZNAME_MAX','LOGIN_NAME_MAX','_NPROCESSORS_CONF',
               '_NPROCESSORS_ONLN','_PHYS_PAGES','_AVPHYS_PAGES','NAME_MAX','PATH_MAX','LINK_MAX','PIPE_BUF'):
        passed.add(tuple((prefix+'getconf '+op).split(' ',1)))
    for op in ('hostname read name','hostname set name','hostid identifier file','logname audit UID lookup','logname terminal login fallback',
               'who -q live sessions','who --count named sessions','who -qaH live count','who invalid operand pair',
               'users live sessions','users named session file'):
        passed.add(tuple((prefix+op).split(' ',1)))
    for op in ('hostid address fallback','who --lookup','pinky --lookup','dig default resolver',
               'host default resolver','nslookup default resolver','curl hostname lookup','wget hostname lookup'):
        partial.add(tuple((prefix+op).split(' ',1)))
for prefix in ('','rustbox-primitives '):
    for op in ('generate','extra operand','invalid option','--help','--version'):
        passed.add(tuple((prefix+'mcookie '+op).split(' ',1)))
for prefix in ('','rustbox-text ','rustbox-primitives ','rustbox-primitives rustbox-text '):
    for op in ('--help','--version','invalid options','operand count','group conflicts','invalid values',
               'stdin and -','named input and --','named output','in-place output','LF and final record',
               '-z and --zero-terminated','-c and --count','-d and --repeated','-u and --unique',
               '-D and --all-repeated','--group','group method precedence','-f and --skip-fields',
               '-s and --skip-chars','-w and --check-chars','-i and --ignore-case','mixed and repeated flags'):
        passed.add(tuple((prefix+'uniq '+op).split(' ',1)))
    passed.add(tuple((prefix+'sort merge stdin ownership').split(' ',1)))
    passed.add(tuple((prefix+'sort merge output identity').split(' ',1)))
    for op in ('check mode precedence','check inputs and conflicts','diagnose first disorder',
               'quiet order check','strict ordering with -u',
               'scratch run reads','scratch run publication','scratch merge passes',
               'byte filtering and folding','byte prefix comparison','byte order ties'):
        passed.add(tuple((prefix+'sort '+op).split(' ',1)))
    for tool in ('uniq','sort'):
        passed.add(tuple((prefix+tool+' busy output directory').split(' ',1)))
    for op in ('--help','--version','invalid options','operand count','conflicting delimiters',
               'named files and --','stdin and -','repeated stdin','byte ordering and duplicates',
               'LF and final record','-z and --zero-terminated','-1 -2 -3 and combinations',
               '--output-delimiter','--total','default order warnings','--check-order','--nocheck-order',
               'repeated and abbreviated flags'):
        passed.add(tuple((prefix+'comm '+op).split(' ',1)))
    for op in ('--help','--version','invalid arguments','invalid delimiter list','stdin and -',
               'named files and --','repeated stdin','parallel columns','-s and --serial','LF and final record',
               '-z and --zero-terminated','-d and --delimiters','delimiter escapes','empty delimiter list',
               'separator cycling and reset','repeated and abbreviated flags'):
        passed.add(tuple((prefix+'paste '+op).split(' ',1)))
    for op in ('--help','--version','invalid arguments','stdin and -','named file','graph ordering',
               'cycle reporting','odd token count'):
        passed.add(tuple((prefix+'tsort '+op).split(' ',1)))
for route in ('ptx','rustbox-text ptx','rustbox-primitives ptx','rustbox-primitives rustbox-text ptx',
              'awk','gawk','bc','flex','m4','sed','shuf'):
    partial.add(tuple((route+' map indices').split(' ',1)))
for prefix in ('','rustbox-primitives '):
    for op in ('--help','--version','invalid arguments','stdin and -','named file','operand lists and --',
               'LF records','-0','--zero','repeated and abbreviated flags','byte locale','UTF-8 records','malformed UTF-8'):
        passed.add(tuple((prefix+'rev '+op).split(' ',1)))
for prefix in ('','rustbox-primitives '):
    for op in ('--help','--version','invalid arguments','invalid width','stdin and -','named files and --',
               'LF and final record','-e and --keep-empty-lines','default grid','-x and --fillrows',
               '-c and --output-width','COLUMNS','-t and --table','-s and --separator',
               '-o and --output-separator','-N and --table-columns','repeated and abbreviated flags',
               'byte and UTF-8 widths','input charges','padded row limit'):
        passed.add(tuple((prefix+'column '+op).split(' ',1)))
    for op in ('--help','--version','invalid option','invalid columns','standard input aliases regular output',
               'standard input','operands and --','invalid UUID','-n and --noheadings','-r and --raw',
               '-o and --output','repeated and abbreviated flags','variant and type','version 1 time',
               'version 6 time','version 7 time'):
        passed.add(tuple((prefix+'uuidparse '+op).split(' ',1)))
    for op in ('--help','--version','invalid option','extra operand','conflicting modes','invalid count',
               'unused name options','default','-r and --random','-C and --count with random','-t and --time',
               '-6 and --time-v6','-7 and --time-v7'):
        passed.add(tuple((prefix+'uuidgen '+op).split(' ',1)))
    for op in ('-m and --md5','-s and --sha1','-n namespace and -N name','-x and --hex'):
        partial.add(tuple((prefix+'uuidgen '+op).split(' ',1)))
partial.add(('sed','undefined branch before input'))
partial.update((name,'preserve symlink ownership and times') for name in ('cp','mv'))
partial.update(('mv',op) for op in ('non-directory rename on one mount',
                                    'directory rename on one mount','regular files on mixed mounts',
                                    'directories on mixed mounts','--exchange'))
if len(race_only)!=16 or not race_only<=partial:
    sys.exit('missing uptime or lock race reviews')
if not partial<=keys or {n for n,op in keys if op=='inventory open'}!=names-complete_names:
    sys.exit('missing partial review or open inventory')
if (len(names)!=310 or len(families)!=33 or counts(families,'names')!=310
        or len(keys)!=len(cases) or len(keys)!=2338 or not passed<=keys or {n for n,_ in keys}!=names
        or counts(families,'passed')!=1410 or counts(families,'partial')!=len(partial)
        or sum(r['total']=='unknown' for r in families)!=31):
    sys.exit('incorrect operation accounting')
for row in cases:
    for dimension in ('correctness','races','faults','deadlocks'):
        key = row['applet'],row['operation']
        accepted = key in passed or (dimension=='races' and key in race_only)
        if row[dimension]!=('pass' if accepted else 'open'):
            sys.exit('unexpected scope decision '+row['applet']+' '+dimension)
reject('unaccounted family names',operations.families,names-{'objdump'})
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    operations.dest = root
    for arch in operations.arches:
        (root/arch).mkdir()
        for log in (source/arch).glob('*.log'):
            shutil.copy(log,root/arch)
    reject('unexpected uniq advertisement',operations.write_reports,names,
           dict(surfaces,uniq=[0,'uniq [INPUT]\n','']),covered)
    reject('unexpected column advertisement',operations.write_reports,names,
           dict(surfaces,column=[0,'column [FILE...]\n','']),covered)
    reject('unexpected rev advertisement',operations.write_reports,names,
           dict(surfaces,rev=[0,'rev [FILE...]\n','']),covered)
    reject('unexpected mcookie advertisement',operations.write_reports,names,
           dict(surfaces,mcookie=[0,'mcookie [FILE]\n','']),covered)
    for cmd in operations.help_replay.info_names:
        reject('changed options help messages',operations.write_reports,names,
               {**surfaces,cmd:[0,surfaces[cmd][1]+'x','']},covered)
    for cmd in ('clear','reset'):
        reject('unexpected terminal advertisement '+cmd,operations.write_reports,names,
               dict(surfaces,**{cmd:[0,'clear [-x] | reset [-x]\n','']}),covered)
    for fragment in ('cread -ignbrk','eof and eol','kill ^u','same as -ixany','-imaxbel -xcase min',
                     'including preceding settings','print the terminal speed','human-readable form',
                     'same as tab0','-parenb -istrip','same as [-]evenp'):
        reject('unexpected terminal advertisement stty',operations.write_reports,names,
               dict(surfaces,stty=[0,surfaces['stty'][1].replace(fragment,'?'),'']),covered)
    for key in covered:
        reject('missing compiled Boolean operation',operations.write_reports,names,surfaces,covered-{key})
    controls = [('ports','boolStatus'),('diagnosticstatus','boolRun'),
                ('output','booleanIsolation'),('output','booleanStreams'),
                ('file-results','write_all_sys_bound'),('components','ordered'),
                ('optionsteps','commandLine'),('optionsteps','separateSuffix'),('optionsteps','options'),
                ('output','scheduledReplies'),('output','errorResult'),
                ('output','portDiagnostic'),('output','portStreams'),('output','hardLink'),
                ('identity','kernel'),('identity','field'),('accounts','byId'),
                ('linktrace','link'),('linktrace','unlink'),('removalpath','unlink'),
                ('removalpath','directoryOnly')]
    controls.extend(('getconfpath',claim) for claim in
                    'caller standard pages product processors grow count descriptor result bounded'.split())
    controls.extend(('hostname',claim) for claim in 'hostname markers startup readResult setResult snapshot bounded'.split())
    controls.extend(('processorspath',claim) for claim in (
        'confine lookup installed presentCount nproc sparse independent cpuInput quotaCount hierarchy '
        'positive cpuLimit minimum maximumMode threads rounding ancestors progress bounds cli strict digitStep saturated').split())
    controls.extend(('sanepath',claim) for claim in 'stty termState termios characters finished settings windows updates readOnly speed baudIndex'.split())
    controls.extend(('terminalpath',claim) for claim in (
        'console bytes clearCLI resetCLI resetFinish isolation stopped bound atomicSize rawState setTerm').split())
    controls.extend(('zonepath',claim) for claim in (
        'accountInputs configBytes hourLimits offsetFields offsetBound transitionRead indexRead matchingLengths '
        'noTransitions zoneSelection transitionPoint tableBound localClock zoneFile rootedReader').split())
    controls.extend(('loadpath',claim) for claim in (
        'scan decimalPoint progress outputBound wholeDigit scaleDigit firstTwo truncate').split())
    controls.extend(('whorow',claim) for claim in 'flag selector needsIdle row col trimStep trimEnd trimProgress'.split())
    controls.extend(('userspath',claim) for claim in (
        'uptimeOrder uptimePins uptimeProbe uptimeCount archiveClock archiveAge scanPrefix scanEnd '
        'report reportNext reportStop reportProgress '
        'options sessionInput loginRecords pinFile size reopen replacement whoOperands whoTerminal whoArg '
        'whoOptions whoQuick whoCount whoSelection whoIdle pinkyIdle countLayout countSelection countProbe countOrder countBound '
        'uptimeOptions uptimeWall wallTime clock cvResult boottime uptimeSource bootSeconds showElapsed badElapsed uptimeDuration '
        'uptimeAverage uptimeFinish delimiterBound hms elapsedFields loadFields reportFields reportLayout '
        'nonSpace endIndex users selectSession beforeOutput delivery listing duplicates independent finiteOutput').split())
    controls.extend(('dumppath',claim) for claim in (
        'options source filterInput identity regularMode sameFile layout ipv4 printable padding iteration '
        'fields timestamp native').split())
    controls.extend(('lognamepath',claim) for claim in (
        'options session loginArg logname first retained isolated sources pins regular audit propagate account row accounts').split())
    controls.extend(('decimalpath',claim) for claim in (
        'parseExtended exponent separator completeField afterPadding offset progress').split())
    controls.extend(('hexfloatpath',claim) for claim in (
        'parseExtended separator expScan accumulation scaleBound scaleStep invariant leading capacity power '
        'significand normalized shiftBounds nearest exactTail roundedBounds encoding signedBits progress').split())
    controls.extend(('xargs',claim) for claim in 'xargs emptyBudget submit finish drainStatus'.split())
    controls.extend(('flockpath',claim) for claim in 'lockOpen openMode checked identity acquire timing committed delivery contention releaseBeforeReport launchResult reserveReply launchError interruptions captureOrder waitResult'.split())
    controls.extend(('timeoutpath',claim) for claim in (
        'monitor escalation channel timeout reporter independent').split())
    controls.extend(('durationpath',claim) for claim in (
        'floatArg scanArg format plainTime fallback sleep localeTime duration watch pause '
        'sumDuration carry sumValue nanosleep finiteService waitError waitLimit saturation ordered '
        'waitPolicy ownRequests noEarlyReturn cancellation').split())
    controls.extend(('echopath',claim) for claim in (
        'driver posix echoFlag flags echo scan controlsMap fallback hexDigit hexRun octDigit '
        'byteBound octalBound progress').split())
    controls.extend(('printenvpath',claim) for claim in (
        'printenv getopt dispatch quoteStyle visit eachEnv vars key publication bounded selected failedPrefix').split())
    controls.extend(('contextpath',claim) for claim in (
        'pwd pwdOptions lastFlag logical lookupOrder dot scanBound cwd retryBound confine terminal '
        'ttyOptions tty quietNameIndependent window probeStdin probeError').split())
    controls.extend(('radixpath',claim) for claim in 'encodeStream decodeStream normalize feeds codec selectors feed32 emit32 foreign32 update bound32 bound85 carryBound transform wholeInput wholeOutput'.split())
    controls.extend(('yespath',claim) for claim in (
        'yes writing repeated joined contents copiesBound copyLength productive streamPrefix growth').split())
    controls.extend(('syncpath',claim) for claim in (
        'sync options flush selection phases acquisition openFlush doFlush closed resultStep orderedErrors visited').split())
    controls.extend(('workerpath',claim) for claim in (
        'threads parallel encodeFrame success order run mapArg create failedBatch writePrefix map readProgress joined').split())
    controls.extend(('compressionargs',claim) for claim in ('applets','decodeFlags','testing','outputConflict'))
    controls.extend(('compressionjob',claim) for claim in (
        'sink retainedInput decodeLimited ordinarySuffix requestedRemoval exclusiveCommit links checkedIdentity preserve '
        'durableBeforeUnlink retire bounded').split())
    controls.extend([('compose','archivePaths'),('output','servicedWrite'),('file-results','write_all_sys_failure')])
    controls.extend(('sedbranch',claim) for claim in ('driver','compile','finish','report','unknownTarget'))
    controls.extend(('stagepair',claim) for claim in
                    ('stagePair','lookupResult','publication','stageNames','pairFailure'))
    controls.extend(('copynames',claim) for claim in
                    ('copyStream','cloneFailure','writeOrClose','copyOne','install','move','fallback'))
    controls.extend(('movemetadata',claim) for claim in ('policy','metadata','ownership','fallback','move','linkUpdates'))
    controls.extend(('linkmetadata',claim) for claim in ('pin','guard','sourceMode','times','pair','owner','rights'))
    controls.extend(('movemount',claim) for claim in
                    ('parentMount','prepare','forFiles','nextParent','prefixScan','sameMount','failedParent','otherMount',
                     'mixedPin','localFile','localTree','moveOpen','treeRights','filter','move','setExchange','exchangeCall','bothDirections'))
    controls.extend(('linkparents',claim) for claim in
                    ('prepare','slotMiss','firstError','originalErrno','unmatched'))
    controls.extend(('standardpath',claim) for claim in (
        'standardScan equalsByte startsWith nameField lookupUid getopt longSelection longFlag shortFlag '
        'scanProgress diagnose parse send emit linkInfo unlinkInfo archInfo whoamiInfo unameInfo '
        'archResult accountResult kernelResult fieldKeys fieldResult lineEnd').split())
    # Every claim must identify the reader that checked it. Keep explicit
    # controls above even if a future report accidentally loses a reference.
    cited = {token for case in cases for field in case if field.endswith(' claims')
             for token in case[field].split()}
    if any(token.count('.')!=1 for token in cited):
        sys.exit('unqualified proof reference')
    controls = sorted(set(controls) | {tuple(token.split('.')) for token in cited})
    for arch in operations.arches:
        for part,claim in controls:
            path = root/arch/(arch+'-'+part+'.log')
            data = path.read_text()
            if data.count("'Checked."+claim+"'")!=1:
                sys.exit('missing or duplicated control '+arch+' '+part+'.'+claim)
            path.write_text(data.replace("'Checked."+claim+"'", "'Checked.other'"))
            reject('missing implementation claims',operations.write_reports,names,surfaces,covered)
            path.write_text(data)
    if list(root.glob('*.csv')):
        sys.exit('published decisions from incomplete evidence')
    operations.write_reports(names,surfaces,covered)
    for name in ('families.csv','operations.csv','advertisements.json'):
        if (source/name).read_bytes()!=(root/name).read_bytes():
            sys.exit('inconsistent report '+name)
print('33 families verified and',rejected,
      'incomplete operation reviews rejected')
