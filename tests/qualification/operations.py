"""Combine the observed interfaces, per-name review and fresh release projections."""
import csv
import hashlib
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import sys

import advertised, primitive_cases, versions, help_replay, terminal_cases, users_cases, zone_cases, logname_cases, compression_cases, radix_cases
from installed_names import arches, inventory
import lexical, standard_cli

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'release-mir'))
import abi, components, diagnostic_status, file_results, linux_io, option_steps
import uuid_gen, uuid_path
import compose, compression_args, compression_job, worker_path
import init_usage, output_path, port_paths, primitive_bytes, startup
import ordertools, topology, cell_path, rev_path, column_path, paste_path, comm_path, uniq_path, sort_check, sort_scratch, sort_prefix, stream_ops, stream_lock, cookie_path, byte_iter, sum_path, words, cat_path, terminal_path, sane_path, users_path, zone_path, dump_path, logname_path, decimal_path, hexfloat_path, duration_path, timeout_path, flock_path, xargs_path
import echo_path, processors_path, printenv_path, context_path, radix_path, yes_path, sync_path, sed_script, boolean_messages, copy_names, link_metadata, move_metadata, move_mount, stage_path
import accounts, check, file_ops, getconf_path, identity, link_parents, link_trace, removal_path, slot_reader, standard_path


def implementation(arch,messages):
    base = proofs/arch
    work = dest/arch
    work.mkdir()
    bins = [stage/arch/m/'usr/bin' for m in ('full','compact')]
    subprocess.run([sys.executable,here.parent/'release-mir/installed.py',arch,base,compact/arch,*bins],check=True)
    files = sorted((base/'build'/(arch+'-unknown-linux-musl/release/deps')).glob('*.mir'))
    option_steps.validate(arch,files,work,messages)
    with (base/(arch+'.tsv')).open() as table:
        ctfe = {(r['mir'],int(r['line']),r['signature']) for r in csv.DictReader(table,delimiter='\t',quoting=csv.QUOTE_NONE)
                if r['emission']=='ctfe'}
    words.validate(arch,files,work,ctfe)
    byte_iter.validate(arch,files,work)
    cookie_path.validate(arch,files,work)
    for reader in (components,diagnostic_status,primitive_bytes,abi,linux_io,startup,file_results):
        reader.validate(arch,files,work)
    shutil.copy(base/(arch+'.types'),work)
    ordertools.slots(arch,files,work)
    for reader in (init_usage,ordertools,topology,cell_path,rev_path,column_path,paste_path,comm_path,uniq_path,sort_check,sort_scratch,sort_prefix,stream_ops,stream_lock,cat_path,sum_path,terminal_path,sane_path,users_path,zone_path,dump_path,uuid_path,uuid_gen,logname_path,decimal_path,hexfloat_path,duration_path,timeout_path,flock_path,xargs_path,echo_path,processors_path,printenv_path,context_path,radix_path,yes_path,sync_path,sed_script,standard_path,identity,getconf_path,accounts,link_trace,link_parents,removal_path,
                   stage_path,copy_names,link_metadata,move_metadata,move_mount):
        reader.validate(arch,files,work)
    covered = boolean_messages.validate(arch,base)
    # PortPaths includes unrelated copy theorems. Lean rechecks this
    # prerequisite in the combined file along with the fresh ABI projection.
    prerequisite = base/(arch+'-copy-status.lean')
    system, = [p for p in files if p.name.startswith('rustbox_sys-')]
    mir = system.read_text()
    operations = slot_reader.generate(mir,check.blocks)+'\n'+file_ops.generate(mir,arch,check.blocks)
    if prerequisite.read_text().count(operations)!=1:
        sys.exit('stale filesystem operations '+arch)
    shutil.copy(prerequisite,work)
    archive, = [p for p in files if p.name.startswith('rustbox_archive-') and 'fn archives::run(' in p.read_text()]
    for ext in ('.tsv','.lean'):
        shutil.copy(base/(arch+ext),work)
    (work/'build').symlink_to(base/'build')
    try:
        compose.validate(arch,work)
        worker_path.validate(arch,files,work)
        compression_args.validate(arch,[archive],work)
        compression_job.validate(arch,[archive],work)
        port_paths.validate(arch,work)
        output_path.validate(arch,work)
    finally:
        (work/'build').unlink()
    return covered


def families(names):
    result = {}
    with (here/'families.tsv').open() as f:
        for row in csv.DictReader(f,delimiter='\t'):
            for name in row['installed names'].split():
                if name in result:
                    sys.exit('duplicate family assignment '+name)
                result[name] = row['family']
    if result.keys()!=set(names):
        sys.exit('unaccounted family names '+str(sorted(result.keys()^set(names))))
    return result


def numeric_fields(name):
    digits = ' '.join('decimalpath.'+lemma for lemma in
                      'parseExtended exponent separator completeField afterPadding offset'.split())
    parser = ' '.join('hexfloatpath.'+lemma for lemma in
                      'parseExtended separator expScan accumulation scaleBound scaleStep invariant leading capacity power '
                      'significand normalized shiftBounds nearest exactTail roundedBounds encoding signedBits'.split())
    for applet,wrapper,caller in (
            ('printf','rustbox-text','floatArg'), ('seq','rustbox-text','scanArg'),
            ('m4',None,'format'), ('sleep','rustbox-env','pause sumDuration carry'),
            ('timeout','rustbox-env','duration'), ('watch','rustbox-env','watch'),
            ('flock','rustbox-env','')):
        routes = [(applet,)]
        if wrapper:
            routes.extend([(wrapper,applet),('rustbox-primitives',applet),
                           ('rustbox-primitives',wrapper,applet)])
        if wrapper=='rustbox-env':
            caller += ' sleep localeTime fallback'
            if applet in ('watch','flock'):
                caller += ' plainTime'
        consumer = ' '.join('durationpath.'+lemma for lemma in caller.split())
        faults,retry = consumer,''
        if applet=='sleep':
            faults += ' durationpath.nanosleep'
            retry = ' durationpath.finiteService'
        for entry,*args in routes:
            if entry!=name:
                continue
            yield ' '.join((*args,'decimal fields')),'Decimal fields',(
                ('open',digits+' '+consumer),('open',''),
                ('open','decimalpath.separator '+faults),
                ('open','decimalpath.progress'+retry))
            if applet!='flock':
                yield ' '.join((*args,'hexadecimal fractions')),'Hexadecimal fractions',(
                    ('open',parser+' '+consumer),('open',''),
                    ('open','hexfloatpath.significand hexfloatpath.encoding '+faults),
                    ('open','hexfloatpath.progress'+retry))


sane_state = 'sanepath.stty sanepath.termState sanepath.termios sanepath.characters'
sane_errors = 'terminalpath.rawState terminalpath.setTerm sanepath.stty'
sane_progress = 'sanepath.finished output.servicedWrite file-results.write_all_sys_bound'


def terminal_commands(command,prefix):
    clear = command=='clear'
    parser = 'terminalpath.console terminalpath.bytes ports.normalExit '
    parser += 'terminalpath.clearCLI' if clear else 'terminalpath.resetCLI'
    for op in (['--help','default','-x','invalid arguments'] if clear else
               ['--help','default','invalid arguments']):
        invalid = op=='invalid arguments'
        output = 'output.errorResult' if invalid else 'output.returnedWrite output.booleanStreams'
        race = 'output.scheduledReplies '
        race += 'terminalpath.isolation' if clear else 'terminalpath.resetFinish'
        if not invalid:
            race += ' terminalpath.atomicSize output.booleanIsolation'
        failed = 'ports.normalExit file-results.write_all_sys_failure '+output
        correct = parser+' '+output
        progress = 'terminalpath.bound output.servicedWrite file-results.write_all_sys_bound'
        if clear and op in ('default','-x'):
            failed += ' terminalpath.stopped'
        if not clear and op=='default':
            probe = ' contextpath.window contextpath.probeStdin '
            correct += probe+sane_state
            race += ' sanepath.finished'
            failed += probe+sane_errors
            progress += ' sanepath.finished'
        yield prefix+op,'Terminal commands',(
            ('pass',correct),('pass',race),('pass',failed),('pass',progress))


def echo_operations():
    driver = 'echopath.driver echopath.posix'
    render = 'echopath.echoFlag echopath.flags echopath.echo echopath.scan'
    controls = 'echopath.controlsMap echopath.fallback'
    digits = 'echopath.octDigit echopath.octalBound echopath.hexDigit echopath.hexRun echopath.byteBound'
    for op in ('--help','--version','literal fields','-n','-e','-E','combined flags and order',
               'POSIXLY_CORRECT','control escapes','cancel output','octal escapes',
               'hexadecimal escapes','unknown and trailing escapes'):
        info = op in ('--help','--version')
        parser = driver if info else ' '.join((driver,render,controls,digits))
        yield op,'Echo output',(
            ('pass',parser+' output.portStreams ports.portExit'),
            ('pass','echopath.posix output.scheduledReplies output.booleanIsolation'),
            ('pass','echopath.driver output.portDiagnostic ports.portExit file-results.write_all_sys_failure'),
            ('pass','echopath.driver echopath.progress output.servicedWrite file-results.write_all_sys_bound'))


def processor_counts():
    # The dispatch reader checks the named handler, confinement request,
    # forwarded arguments and status for all four routes. Keep a separate
    # contract for each spelling, even when the callee claims coincide.
    parsed = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
               'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
              'standardpath.parse processorspath.cli processorspath.strict ports.portExit')
    # Both samples run before parsing, even for information requests.
    setup = 'processorspath.confine processorspath.cpuInput processorspath.installed'
    samples = 'processorspath.lookup processorspath.nproc'
    installed = 'processorspath.presentCount processorspath.sparse processorspath.independent'
    available = ('processorspath.quotaCount processorspath.hierarchy '
                 'processorspath.positive processorspath.cpuLimit processorspath.rounding '
                 'processorspath.ancestors processorspath.progress getconfpath.processors getconfpath.grow getconfpath.count')
    omp = ('processorspath.minimum processorspath.maximumMode processorspath.threads '
           'processorspath.bounds')
    ignore = 'processorspath.digitStep processorspath.saturated'
    for op,logic in (
            ('--help',''),('--version',''),('invalid arguments',''),
            ('available with affinity',available+' '+omp),
            ('available with cgroup v2 quotas',available+' '+omp),
            ('OpenMP bounds and --ignore',available+' '+omp+' '+ignore),
            ('--all with restricted affinity',installed),
            ('--all with --ignore',installed+' '+ignore),
            ('repeated options and order',installed+' '+available+' '+omp+' '+ignore),
            ('unavailable count',installed+' '+available)):
        paths = ' '.join(filter(None,(setup,samples if logic else '',logic)))
        writes = 'standardpath.send standardpath.emit output.portStreams' if op not in ('invalid arguments','unavailable count') else ''
        yield op,'Processor counts',(
            ('pass',' '.join((parsed,paths,writes)).strip()),
            ('pass',('output.scheduledReplies output.booleanIsolation '+setup+' '+logic).strip()),
            ('pass',('standardpath.diagnose output.portDiagnostic file-results.write_all_sys_failure '+parsed+' '+paths+' '+writes).strip()),
            ('pass',('standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound '
                      'processorspath.cli '+paths).strip()))


def checksums(name):
    parse = 'optionsteps.options optionsteps.longOption optionsteps.shortOption optionsteps.priority optionsteps.info'
    read = 'sumpath.pin sumpath.sum sumpath.checksum sumpath.byteCount sumpath.caller'
    output = 'sumpath.output sumpath.failedInput'
    faults = 'file-results.write_all_sys_failure output.errorResult'
    progress = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for prefix in primitive_cases.sum_prefixes:
        entry,*args = (prefix+'sum').split()
        if entry==name:
            route = ' '.join([*args,''])
            for op in ('--help','--version','invalid arguments'):
                if not args and op!='invalid arguments':
                    continue
                result = 'output.errorResult' if op=='invalid arguments' else 'output.returnedWrite'
                yield route+op,'Stream checksums',(
                    ('pass',parse+' '+result),('pass',result+' output.scheduledReplies'),
                    ('pass',faults+' '+result),('pass',progress))
            for op in ('default','-r','-s','--sysv','flag order','named files','stdin and -'):
                logic = ' '.join((parse,read,output,'sumpath.blocks words.word_bsd_step words.word_sysv_fold'))
                yield route+op,'Stream checksums',(
                    ('pass',logic),('pass','sumpath.pin sumpath.sum output.scheduledReplies'),
                    ('pass',' '.join((read,output,faults,'sumpath.message'))),
                    ('pass',progress+' sumpath.progress sumpath.sum'))
        for alias in ('cksum','sha224sum','sha256sum','sha384sum','sha512sum'):
            entry,*args = (prefix+alias).split()
            if entry!=name:
                continue
            for op in (('BSD length','System V length','CRC length','SHA-2 length') if alias=='cksum' else ('SHA-2 length',)):
                path = 'sumpath.byteCount '+('sumpath.chunksRead' if op.startswith(('CRC','SHA')) else
                                             'sumpath.checksum sumpath.errno')
                yield ' '.join((*args,op)),'Stream checksums',(('open',path),('open',''),('open',path),('open',''))


def standard_options(prefix,scope,parse,wait):
    # Direct information requests are already counted by the shared replay.
    for op in ('extra operand','invalid option','--help','--version'):
        if not prefix and op.startswith('--'):
            continue
        reply = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
        yield prefix+op,scope,(
            ('pass',parse+' '+reply),('pass',reply+' output.scheduledReplies'),
            ('pass',parse+' '+reply+' file-results.write_all_sys_failure'),('pass',wait))


def configuration(name):
    parse = ('getconfpath.caller ports.normalExit optionsteps.options optionsteps.info '
             'optionsteps.shortOption optionsteps.longOption optionsteps.priority')
    wait = 'getconfpath.bounded optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for route in ('getconf','rustbox-env getconf','rustbox-primitives getconf','rustbox-primitives rustbox-env getconf'):
        entry,_,args = route.partition(' ')
        if entry!=name:
            continue
        prefix = args+' ' if args else ''
        yield from standard_options(prefix,'Configuration queries',parse,wait)
        for variables,claims in (
            ('missing variable,invalid system variable,invalid path variable',''),
            ('PATH','getconfpath.standard'),('LONG_BIT',''),
            ('PAGE_SIZE,PAGESIZE,_POSIX_VERSION,ARG_MAX,NGROUPS_MAX,OPEN_MAX,CHILD_MAX,STREAM_MAX,'
             'TZNAME_MAX,LOGIN_NAME_MAX,CLK_TCK','getconfpath.result'),
            ('_PHYS_PAGES,_AVPHYS_PAGES','getconfpath.pages getconfpath.product'),
            ('_NPROCESSORS_CONF,_NPROCESSORS_ONLN','getconfpath.processors getconfpath.grow getconfpath.count'),
            ('NAME_MAX,PATH_MAX,LINK_MAX,PIPE_BUF','getconfpath.descriptor getconfpath.result')):
            for op in variables.split(','):
                scope = parse+' '+claims
                yield prefix+op,'Configuration queries',(
                    ('pass',scope+' output.returnedWrite output.errorResult'),
                    ('pass',scope+' output.scheduledReplies output.booleanIsolation'),
                    ('pass',scope+' output.errorResult file-results.write_all_sys_failure'),
                    ('pass',wait+' '+claims))


def host_name(name):
    parse = ('hostname.hostname hostname.startup hostname.markers ports.normalExit optionsteps.options optionsteps.info '
             'optionsteps.shortOption optionsteps.longOption optionsteps.priority')
    wait = 'hostname.bounded optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for route in ('hostname','rustbox-env hostname','rustbox-primitives hostname','rustbox-primitives rustbox-env hostname'):
        entry,_,args = route.partition(' ')
        if entry!=name:
            continue
        prefix = args+' ' if args else ''
        yield from standard_options(prefix,'Hostname',parse,wait)
        read = 'identity.kernel identity.decoded hostname.readResult hostname.snapshot'
        change = 'hostname.setResult identity.hostname'
        yield prefix+'read name','Hostname',(
            ('pass',parse+' '+read+' output.returnedWrite'),
            ('pass',read+' output.scheduledReplies output.booleanIsolation'),
            ('pass',read+' output.returnedWrite output.errorResult file-results.write_all_sys_failure'),
            ('pass',wait))
        yield prefix+'set name','Hostname',(
            ('pass',parse+' '+change),('pass',change+' output.scheduledReplies'),
            ('pass',change+' output.errorResult file-results.write_all_sys_failure'),('pass',wait))


def host_identifier(name):
    parse = ('hostid.options optionsteps.options optionsteps.priority optionsteps.info '
             'optionsteps.shortOption optionsteps.longOption')
    source = 'hostid.pin hostid.source hostid.read hostid.fallback catpath.source'
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for route in ('hostid','rustbox-env hostid','rustbox-primitives hostid','rustbox-primitives rustbox-env hostid'):
        entry,_,args = route.partition(' ')
        if entry!=name:
            continue
        prefix = args+' ' if args else ''
        yield from standard_options(prefix,'Host identifier',parse,wait)
        yield prefix+'identifier file','Host identifier',(
            ('pass',parse+' '+source+' identity.four identity.littleEndian identity.hexLine hostid.output output.returnedWrite'),
            ('pass',source+' identity.four output.scheduledReplies'),
            ('pass',source+' hostid.output file-results.reader_read file-results.write_all_sys_failure output.errorResult'),
            ('pass',wait+' hostid.progress'))


def resolver_inputs(name):
    files = 'hostid.pin hostid.resolverFiles catpath.source'
    errors = 'hostid.propagate identity.resolver identity.readError file-results.reader_read'
    for cmd,op in (('hostid','address fallback'),('who','--lookup'),('pinky','--lookup'),
                   ('dig','default resolver'),('host','default resolver'),('nslookup','default resolver'),
                   ('curl','hostname lookup'),('wget','hostname lookup')):
        local = ' hostid.fallback identity.hosts identity.answers' if cmd=='hostid' else ''
        child = ' hostid.child hostid.reply flockpath.captureOrder' if cmd in ('curl','wget') else ''
        for prefix in ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env '):
            entry,_,operation = (prefix+cmd+' '+op).partition(' ')
            if name==entry:
                yield operation,'Resolver inputs',(
                    ('open',files+' identity.table'+local),('open',files),
                    ('open',files+' '+errors+child+(' flockpath.reserveReply flockpath.launchError' if child else '')),('open','hostid.resolverFiles'+child))


def uuid_generation(name):
    if name not in ('uuidgen','rustbox-primitives'):
        return
    prefix = '' if name=='uuidgen' else 'uuidgen '
    scope = 'UUID generation'
    parse = ('uuidgen.options uuidgen.selection uuidgen.count uuidgen.prepareRows optionsteps.options '
             'optionsteps.shortOption optionsteps.longOption optionsteps.priority optionsteps.info')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for op in ('--help','--version','invalid option','extra operand','conflicting modes',
               'invalid count','unused name options'):
        if not prefix and op.startswith('--'):
            continue
        reply = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
        yield prefix+op,scope,(
            ('pass',parse+' '+reply),('pass',reply+' output.scheduledReplies'),
            ('pass',parse+' '+reply+' file-results.write_all_sys_failure'),('pass',wait))
    emit = 'uuidgen.rows uuidgen.bits uuidgen.bytes uuidgen.delivery byte-iter.hexDigits byte-iter.hexBuilder'
    source = 'cookiepath.reply cookiepath.complete uuidgen.rows'
    failures = 'output.errorResult file-results.write_all_sys_failure'
    for op in ('default','-r and --random','-C and --count with random','-t and --time','-6 and --time-v6','-7 and --time-v7'):
        clock = ' uuidgen.time uuidgen.packed' if '--time' in op else ''
        yield prefix+op,scope,(
            ('pass',' '.join((parse,source,emit))+clock),
            ('pass',source+' uuidgen.delivery output.scheduledReplies'),
            ('pass',' '.join((parse,source,emit,failures))+clock),
            ('pass',wait+' cookiepath.progress uuidgen.count uuidgen.rows uuidgen.delivery'))
    named = 'uuidgen.namespaces uuidpath.positions uuidpath.digits uuidgen.digest uuidgen.feed'
    for op in ('-m and --md5','-s and --sha1','-n namespace and -N name','-x and --hex'):
        yield prefix+op,scope,(
            ('open',' '.join((parse,named,emit))),('open','uuidgen.rows output.scheduledReplies'),
            ('open',named+' uuidgen.delivery '+failures),('open',wait+' uuidgen.feed uuidgen.delivery'))


def uuid_parsing(name):
    if name not in ('uuidparse','rustbox-primitives'):
        return
    prefix = '' if name=='uuidparse' else 'uuidparse '
    scope = 'UUID parsing'
    parse = ('uuidpath.options uuidpath.columns optionsteps.options optionsteps.info optionsteps.priority '
             'optionsteps.shortOption optionsteps.longOption')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for op in ('invalid option','invalid columns','--help','--version'):
        if not prefix and op.startswith('--'):
            continue
        reply = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
        yield prefix+op,scope,(
            ('pass',parse+' '+reply),('pass',reply+' output.scheduledReplies'),
            ('pass',parse+' '+reply+' file-results.write_all_sys_failure'),('pass',wait))
    guard = ('uuidpath.sourceOrder uuidpath.refusal dumppath.identity '
             'dumppath.regularMode dumppath.sameFile')
    yield prefix+'standard input aliases regular output',scope,(
        ('pass',parse+' '+guard),('pass',guard+' output.scheduledReplies'),
        ('pass',guard+' output.portDiagnostic file-results.write_all_sys_failure'),
        ('pass',wait+' uuidpath.refusal'))
    read = 'revpath.firstEOF revpath.refill revpath.record revpath.boundary uuidpath.lines uuidpath.tokens uuidpath.operands'
    row = ('uuidpath.positions uuidpath.digits uuidpath.selection uuidpath.variants uuidpath.types '
           'uuidpath.layout uuidpath.widths uuidpath.padding')
    clock = 'uuidpath.versions uuidpath.fields uuidpath.bounds uuidpath.epoch uuidpath.splitTime uuidpath.utc'
    for op in ('standard input','operands and --','invalid UUID','-n and --noheadings','-r and --raw',
               '-o and --output','repeated and abbreviated flags','variant and type','version 1 time',
               'version 6 time','version 7 time'):
        yield prefix+op,scope,(
            ('pass',' '.join((parse,guard,read,row,clock,'output.returnedWrite'))),
            ('pass',guard+' output.scheduledReplies output.booleanIsolation'),
            ('pass',' '.join((parse,guard,read,row,clock,'file-results.reader_read',
                              'file-results.write_all_sys_failure output.portDiagnostic'))),
            ('pass',wait+' '+read+' revpath.afterEOF revpath.received revpath.consumed uuidpath.positions uuidpath.layout'))


def byte_order(args):
    transform = 'sortprefix.filters sortprefix.filtered ordertools.transform ordertools.transformCall'
    cache = ('sortprefix.eligibility sortprefix.bounded sortprefix.machine sortprefix.ordered '
             'sortprefix.shortcut ordertools.prefixKey')
    ties = 'sortprefix.fallback ordertools.compareRows'
    for op,claims in [('byte filtering and folding',transform),('byte prefix comparison',transform+' '+cache),
                      ('byte order ties',' '.join((transform,cache,ties)))]:
        yield ' '.join((*args,op)),'Sort byte order',(
            ('pass',claims),
            ('pass',claims+' sortscratch.separate'),
            ('pass',claims+' sortscratch.propagation diagnosticstatus.runSort'),
            ('pass',claims+' sortscratch.consumed sortscratch.reduction revpath.consumed'))


def scratch_runs(args):
    files = 'sortscratch.descriptors sortscratch.separate'
    read = 'sortscratch.cursor sortscratch.consumed stream-ops.scratch_read'
    write = 'sortscratch.buffered stream-ops.scratch_write stream-ops.scratch_write_bounded'
    runs = 'sortscratch.batches sortscratch.tail sortscratch.copyInput'
    groups = 'sortscratch.partition sortscratch.passes sortscratch.reduction'
    for op,logic in [('scratch run reads',read),('scratch run publication',write+' '+runs),
                     ('scratch merge passes',groups+' '+read+' '+write)]:
        yield ' '.join((*args,op)),'Sort scratch files',(
            ('pass',files+' '+logic),
            ('pass',files+' '+groups+' '+write),
            ('pass',files+' '+logic+' sortscratch.propagation pipeline.diagnostics compose.sortPaths compose.lastWriter diagnosticstatus.runSort'),
            ('pass',logic+' '+groups+' revpath.consumed revpath.received pipeline.noWait output.servicedWrite'))


def order_checks(args):
    parse = ('optionsteps.options optionsteps.shortOption optionsteps.longOption optionsteps.defaultValue '
             'optionsteps.method optionsteps.reset sortcheck.methods sortcheck.arguments')
    read = ('catpath.source sortcheck.reads revpath.firstEOF revpath.afterEOF revpath.record '
            'revpath.refill revpath.boundary')
    result = ('sortcheck.badPair sortcheck.firstBad sortcheck.diagnostic sortcheck.status '
              'diagnosticstatus.runSort')
    for op in ('check mode precedence','check inputs and conflicts','diagnose first disorder',
               'quiet order check','strict ordering with -u'):
        yield ' '.join((*args,op)),'Order checks',(
            ('pass',' '.join((parse,read,result))),
            ('pass',read+' output.scheduledReplies'),
            ('pass',' '.join((parse,read,result,'file-results.reader_read file-results.write_all_sys_failure'))),
            ('pass',read+' sortcheck.progress sortcheck.diagnostic revpath.consumed revpath.received '
                    'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'))


def adjacent_records(name):
    parse = ('uniqpath.options uniqpath.operands uniqpath.modes uniqpath.values optionsteps.commandLine '
             'optionsteps.options optionsteps.priority optionsteps.shortOption optionsteps.longOption '
             'optionsteps.attachedValue optionsteps.info optionsteps.defaultValue optionsteps.method optionsteps.reset')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    keys = 'uniqpath.blanks uniqpath.fields uniqpath.advance uniqpath.slice uniqpath.saturated'
    read = 'uniqpath.initial uniqpath.refill revpath.firstEOF revpath.record revpath.refill revpath.boundary'
    runs = ('uniqpath.groupFirstRow uniqpath.groupStart uniqpath.beginRepeated uniqpath.members '
            'uniqpath.repeatedIndices uniqpath.groupEnd uniqpath.selection uniqpath.output uniqpath.delivery')
    for route in ('uniq','rustbox-text uniq','rustbox-primitives uniq','rustbox-primitives rustbox-text uniq'):
        entry,*args = route.split()
        if name!=entry:
            continue
        for op in ('--help','--version','invalid options','operand count','group conflicts','invalid values'):
            result = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
            yield ' '.join((*args,op)),'Adjacent records',(
                ('pass',parse+' '+result),('pass','uniqpath.options '+result+' output.scheduledReplies'),
                ('pass',parse+' '+result+' file-results.write_all_sys_failure'),('pass','uniqpath.options '+wait))
        for op in ('stdin and -','named input and --','named output','in-place output','LF and final record',
                   '-z and --zero-terminated','-c and --count','-d and --repeated','-u and --unique',
                   '-D and --all-repeated','--group','group method precedence','-f and --skip-fields',
                   '-s and --skip-chars','-w and --check-chars','-i and --ignore-case','mixed and repeated flags'):
            staged = op in ('named output','in-place output')
            source = 'uniqpath.sources catpath.source catpath.descriptor'
            publish = ('pipeline.flags pipeline.lock pipeline.beforeStage pipeline.diagnostics compose.sortPaths compose.lastWriter'
                       if staged else 'catpath.identityCheck output.portStreams')
            logic = ' '.join((parse,source,keys,read,runs,publish))
            yield ' '.join((*args,op)),'Adjacent records',(
                ('pass',logic),
                ('pass',' '.join((source,publish,'output.scheduledReplies'))),
                ('pass',logic+' output.portDiagnostic file-results.reader_read file-results.write_all_sys_failure'),
                ('pass',wait+' '+read+' uniqpath.advance uniqpath.progress revpath.afterEOF revpath.received '
                        'revpath.consumed'+(' pipeline.noWait pipeline.progress' if staged else '')))


def compare_records(name):
    parse = ('commpath.options commpath.values optionsteps.commandLine optionsteps.options optionsteps.priority '
             'optionsteps.shortOption optionsteps.longOption optionsteps.attachedValue optionsteps.info')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    inputs = 'commpath.sources catpath.source catpath.descriptor catpath.identityCheck'
    read = 'commpath.prime commpath.refill revpath.firstEOF revpath.record revpath.refill revpath.boundary'
    merge = 'commpath.select commpath.consume commpath.step commpath.repeated commpath.counters'
    write = 'commpath.flags commpath.prefixes commpath.delivery commpath.summary commpath.order commpath.completion'
    for route in ('comm','rustbox-text comm','rustbox-primitives comm','rustbox-primitives rustbox-text comm'):
        entry,*args = route.split()
        if name!=entry:
            continue
        for op in ('--help','--version','invalid options','operand count','conflicting delimiters'):
            if not args and op.startswith('--'):
                continue
            result = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
            yield ' '.join((*args,op)),'Comparing records',(
                ('pass',parse+' '+result),('pass','commpath.options '+result+' output.scheduledReplies'),
                ('pass',parse+' '+result+' file-results.write_all_sys_failure'),('pass','commpath.options '+wait))
        for op in ('named files and --','stdin and -','repeated stdin','byte ordering and duplicates',
                   'LF and final record','-z and --zero-terminated','-1 -2 -3 and combinations',
                   '--output-delimiter','--total','default order warnings','--check-order','--nocheck-order',
                   'repeated and abbreviated flags'):
            logic = ' '.join((parse,inputs,read,merge,write))
            yield ' '.join((*args,op)),'Comparing records',(
                ('pass',logic+' output.portStreams'),
                ('pass',inputs+' '+read+' commpath.consume output.scheduledReplies'),
                ('pass',logic+' output.portDiagnostic file-results.reader_read file-results.write_all_sys_failure'),
                ('pass',wait+' '+read+' commpath.step commpath.order commpath.summary '
                        'revpath.afterEOF revpath.received revpath.consumed'))


def paste_records(name):
    parse = ('pastepath.options optionsteps.commandLine optionsteps.options optionsteps.priority '
             'optionsteps.shortOption optionsteps.longOption optionsteps.attachedValue optionsteps.info')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    delimiters = 'pastepath.tokens pastepath.delimiters pastepath.cycling'
    inputs = 'pastepath.pins catpath.source catpath.descriptor catpath.identityCheck'
    read = 'revpath.firstEOF revpath.refill revpath.record revpath.boundary'
    serial = 'pastepath.files pastepath.diagnostics pastepath.serial pastepath.send'
    parallel = 'pastepath.shared pastepath.sourceIndex pastepath.parallel pastepath.publish'
    for route in ('paste','rustbox-text paste','rustbox-primitives paste','rustbox-primitives rustbox-text paste'):
        entry,*args = route.split()
        if name!=entry:
            continue
        for op in ('--help','--version','invalid arguments','invalid delimiter list'):
            if not args and op.startswith('--'):
                continue
            logic = parse+' '+delimiters if op=='invalid delimiter list' else parse
            result = 'output.returnedWrite' if op.startswith('--') else 'output.errorResult'
            yield ' '.join((*args,op)),'Pasting records',(
                ('pass',logic+' '+result),('pass',result+' output.scheduledReplies'),
                ('pass',logic+' '+result+' file-results.write_all_sys_failure'),('pass',wait))
        for op in ('stdin and -','named files and --','repeated stdin','parallel columns','-s and --serial',
                   'LF and final record','-z and --zero-terminated','-d and --delimiters','delimiter escapes',
                   'empty delimiter list','separator cycling and reset','repeated and abbreviated flags'):
            order = serial if op=='-s and --serial' else parallel if op=='parallel columns' else serial+' '+parallel
            logic = ' '.join((parse,delimiters,inputs,read,order))
            yield ' '.join((*args,op)),'Pasting records',(
                ('pass',logic+' output.portStreams'),
                ('pass',inputs+' '+order+' output.scheduledReplies'),
                ('pass',logic+' output.portDiagnostic file-results.reader_read file-results.write_all_sys_failure'),
                ('pass',wait+' '+order+' pastepath.tokens pastepath.cycling pastepath.consumed pastepath.progress '
                        'revpath.afterEOF revpath.received revpath.consumed'))


def column_layout(name):
    if name not in ('column','rustbox-primitives'):
        return
    prefix = '' if name=='column' else 'column '
    scope = 'Column layout'
    parse = ('columnpath.arguments optionsteps.commandLine optionsteps.options optionsteps.priority '
             'optionsteps.shortOption optionsteps.longOption optionsteps.attachedValue optionsteps.info')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    settings = 'columnpath.settings columnpath.numbers columnpath.modes'
    for op in ('--help','--version','invalid arguments','invalid width'):
        logic = parse+' '+settings if op=='invalid width' else parse
        output = 'output.errorResult' if op.startswith('invalid') else 'output.returnedWrite'
        yield prefix+op,scope,(
            ('pass',logic+' '+output),('pass','output.scheduledReplies '+output),
            ('pass',logic+' '+output+' file-results.write_all_sys_failure'),('pass',wait))
    inputs = 'revpath.inputs columnpath.files catpath.source catpath.descriptor catpath.identityCheck'
    records = 'revpath.firstEOF revpath.refill revpath.record revpath.boundary columnpath.rows columnpath.fields columnpath.delimiters'
    budget = 'columnpath.charges columnpath.chargeFits columnpath.admission columnpath.fits columnpath.appended'
    width = 'cellpath.selection cellpath.agreement cellpath.partition columnpath.scanning columnpath.measured columnpath.span'
    grid = ('columnpath.tab columnpath.capacity columnpath.cover columnpath.grid columnpath.position '
            'columnpath.inverse columnpath.endRow columnpath.indexFits')
    send = 'columnpath.order columnpath.padding output.portStreams'
    for op in ('stdin and -','named files and --','LF and final record','-e and --keep-empty-lines',
               'default grid','-x and --fillrows','-c and --output-width','COLUMNS','-t and --table',
               '-s and --separator','-o and --output-separator','-N and --table-columns',
               'repeated and abbreviated flags','byte and UTF-8 widths','input charges','padded row limit'):
        yield prefix+op,scope,(
            ('pass',' '.join((parse,settings,inputs,records,budget,width,grid,send))),
            ('pass',inputs+' output.scheduledReplies'),
            ('pass',' '.join((settings,inputs,records,budget,send,'output.portDiagnostic',
                              'file-results.reader_read file-results.write_all_sys_failure'))),
            ('pass',wait+' '+grid+' columnpath.scanning columnpath.order columnpath.rows columnpath.fields '
                    'cellpath.size revpath.afterEOF revpath.received revpath.consumed'))


def reversal(name):
    if name not in ('rev','rustbox-primitives'):
        return
    prefix = '' if name=='rev' else 'rev '
    parse = ('revpath.options optionsteps.options optionsteps.priority optionsteps.shortOption '
             'optionsteps.longOption optionsteps.info')
    wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
    for op in ('--help','--version','invalid arguments'):
        output = 'output.errorResult' if op=='invalid arguments' else 'output.returnedWrite'
        yield prefix+op,'Record reversal',(
            ('pass',parse+' '+output),('pass','output.scheduledReplies '+output),
            ('pass',output+' file-results.write_all_sys_failure'),('pass',wait))
    inputs = 'revpath.inputs revpath.operand catpath.source catpath.descriptor catpath.identityCheck'
    cells = 'cellpath.selection cellpath.masks cellpath.next cellpath.agreement cellpath.partition'
    read = 'revpath.input revpath.firstEOF revpath.refill revpath.record revpath.boundary revpath.reads revpath.operands'
    result = 'revpath.delimiters revpath.reversal revpath.send output.portStreams'
    for op in ('stdin and -','named file','operand lists and --','LF records','-0','--zero',
               'repeated and abbreviated flags','byte locale','UTF-8 records','malformed UTF-8'):
        yield prefix+op,'Record reversal',(
            ('pass',' '.join((parse,inputs,cells,read,result))),
            ('pass',inputs+' revpath.operands output.scheduledReplies'),
            ('pass',inputs+' '+read+' revpath.send output.portDiagnostic '
                    'file-results.reader_read file-results.write_all_sys_failure'),
            ('pass',wait+' cellpath.search cellpath.size cellpath.fits revpath.afterEOF revpath.received revpath.consumed '
                    'revpath.advance revpath.shorter revpath.readable revpath.allInputs'))


def graph_ordering(name):
    parse = 'topology.options optionsteps.options optionsteps.priority optionsteps.info'
    source = ('topology.source topology.input topology.token file-results.reader_read '
              'ordertools.getInsert slotindex.agreement slotindex.distinct')
    queue = 'topology.build topology.bounds topology.counters topology.queue topology.process topology.successor'
    cycles = 'topology.search topology.chase topology.restart topology.close topology.tracePath topology.status'
    output = 'topology.writeResult topology.result output.portStreams'
    progress = ('topology.seed topology.pop topology.decrement topology.drained topology.searchBound '
                'topology.findCycle topology.enabled topology.consume topology.smaller topology.cut topology.finish')
    for route in ('tsort','rustbox-text tsort','rustbox-primitives tsort','rustbox-primitives rustbox-text tsort'):
        entry,*args = route.split()
        if entry!=name:
            continue
        for op in ('--help','--version','invalid arguments','stdin and -','named file',
                   'graph ordering','cycle reporting','odd token count'):
            if not args and op.startswith('--'):
                continue  # direct information flags already have their own contracts
            logic = race = faults = parse
            wait = 'optionsteps.remaining output.servicedWrite'
            if op.startswith('--') or op=='invalid arguments':
                logic += ' output.returnedWrite' if op.startswith('--') else ' output.errorResult'
                faults = logic
            else:
                logic += ' '+source
                race += ' topology.source topology.input'
                faults += ' '+source+' output.portDiagnostic'
                wait += ' topology.input ordertools.rehash ordertools.get'
                if op!='odd token count':
                    logic += ' '+queue+' '+cycles+' topology.ordered '+output
                    faults += ' '+output
                    wait += ' '+progress
            yield ' '.join((*args,op)),'Graph ordering',(
                ('pass',logic),('pass',race+' output.scheduledReplies'),
                ('pass',faults+' file-results.write_all_sys_failure'),('pass',wait))


def concatenation(name):
    parse = ('optionsteps.options optionsteps.priority optionsteps.longOption optionsteps.shortOption '
             'optionsteps.info catpath.options')
    errors = 'file-results.write_all_sys_failure output.errorResult'
    progress = 'output.servicedWrite file-results.write_all_sys_bound'
    inputs = 'catpath.cat catpath.operand catpath.source catpath.descriptor catpath.identityCheck'
    read = 'catpath.plainMode catpath.readStep catpath.contents catpath.status'
    display = ('catpath.iteration catpath.catChunk catpath.nonempty catpath.lineEnd '
               'catpath.display catpath.lookahead catpath.splitCR')
    for route in primitive_cases.cat_routes:
        entry,*args = route.split()
        if entry!=name:
            continue
        prefix = ' '.join([*args,''])
        # Direct information requests use the shared parser checks.
        for op in ('--help','--version','invalid arguments'):
            if not args and op!='invalid arguments':
                continue
            output = 'output.errorResult' if op=='invalid arguments' else 'output.returnedWrite'
            yield prefix+op,'Concatenation',(
                ('pass',parse+' '+output),('pass','output.scheduledReplies '+output),
                ('pass',errors+' '+output+' output.booleanStreams'),('pass',progress+' catpath.options'))
        for op in ('stdin and -','named and mixed inputs',*['-'+c for c in 'AbeEnstTuv'],'combined flags and order'):
            numbered = op in ('-n','-b','combined flags and order')
            logic = ' '.join((parse,inputs,read))
            if op.startswith('-') and op!='-u' or numbered:
                logic += ' '+display
            counter = ' catpath.nextPush catpath.digitBounds catpath.carry catpath.allNines catpath.columns' if numbered else ''
            yield prefix+op,'Concatenation',(
                ('pass',logic+counter),('pass',inputs+' output.scheduledReplies'),
                ('pass',inputs+' '+read+' catpath.errors catpath.stopOnWrite '+errors+counter),
                ('pass',progress+' catpath.progress catpath.iteration'+counter))



def contracts(name,covered):
    # Each tuple names the status and the required Lean claims for a
    # single dimension. The guest and compiled checks are prerequisites.
    if name in ('true','false'):
        for op in ('silent','--help','--version'):
            if (name,op) not in covered:
                sys.exit('missing compiled Boolean operation '+name+' '+op)
            if op=='silent':
                yield op,'Boolean status commands',(
                    ('pass','diagnosticstatus.boolRun ports.boolStatus'),('pass','diagnosticstatus.boolRun'),
                    ('pass','diagnosticstatus.boolRun ports.boolExit'),('pass','diagnosticstatus.boolRun ports.boolStatus'))
            else:
                yield op,'Boolean status commands',(
                    ('pass','diagnosticstatus.boolRun ports.boolStatus output.booleanStreams'),('pass','output.booleanIsolation'),
                    ('pass','file-results.write_all_sys_failure output.booleanStreams'),('pass','file-results.write_all_sys_bound output.servicedWrite'))
    elif name in lexical.usage:
        parsing = ('optionsteps.options optionsteps.priority optionsteps.longOption optionsteps.shortOption '
                   'optionsteps.rawArgument optionsteps.commandLine optionsteps.literalTail '
                   'optionsteps.separateSuffix optionsteps.pathEntry')
        for op,_,_ in lexical.cases(name):
            value = parsing+' output.returnedWrite'
            if op in ('help','version'):
                value += ' optionsteps.info'
            else:
                value += ' components.pathPart components.ordered components.maximal '
                value += 'components.baseName components.removeEnding components.withSuffix' if name=='basename' else 'components.dirName'
            yield op,'Lexical paths',(
                ('pass',value),('pass','output.booleanIsolation output.returnedWrite'),
                ('pass','output.returnedWrite output.booleanStreams file-results.write_all_sys_failure '
                         'optionsteps.attachedValue'),
                ('pass','optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'))
        yield 'invalid arguments','Lexical paths',(
            ('pass',parsing+' components.pathPart output.errorResult'),('pass','output.scheduledReplies output.errorResult'),
            ('pass','output.errorResult file-results.write_all_sys_failure optionsteps.attachedValue'),
            ('pass','optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'))
    elif name in ('clear','reset'):
        yield from terminal_commands(name,'')
    elif name=='echo':
        yield from echo_operations()
    elif name=='nproc':
        yield from processor_counts()
    elif name=='printenv':
        scope = 'Environment output'
        parsed = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
                   'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
                  'standardpath.parse printenvpath.getopt printenvpath.printenv')
        progress = 'standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound'
        faults = 'standardpath.diagnose output.portDiagnostic ports.portExit file-results.write_all_sys_failure'
        for op in ('--help','--version','invalid arguments'):
            stream = 'ports.portExit' if op=='invalid arguments' else 'standardpath.send standardpath.emit output.portStreams'
            yield op,scope,(
                ('pass',parsed+' '+stream),
                ('pass','output.scheduledReplies output.booleanIsolation '+parsed),
                ('pass',faults+' '+parsed+' '+stream),
                ('pass',progress+' '+parsed))
        for op in ('all variables','selected variables','--null all','--null selected',
                   'repeated names','missing names','option order'):
            mode = ('printenvpath.vars' if op in ('all variables','--null all') else
                    'printenvpath.key printenvpath.selected')
            evidence = ('printenvpath.dispatch printenvpath.quoteStyle printenvpath.visit '
                        'printenvpath.publication '+mode)
            yield op,scope,(
                ('pass',parsed+' '+evidence+' standardpath.send output.portStreams'),
                ('pass','output.scheduledReplies output.booleanIsolation '+evidence),
                ('pass',faults+' printenvpath.failedPrefix printenvpath.bounded '+evidence),
                ('pass',progress+' printenvpath.eachEnv '+evidence))
    elif name in ('pwd','tty'):
        scope = 'Directory and terminal observations'
        parsed = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
                   'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
                  'contextpath.confine contextpath.'+name+'Options')
        if name=='tty':
            parsed += ' standardpath.parse contextpath.terminal contextpath.window contextpath.probeStdin contextpath.probeError'
        command = 'contextpath.'+name
        output = 'standardpath.send standardpath.emit output.portStreams'
        faults = 'standardpath.diagnose output.portDiagnostic ports.portExit file-results.write_all_sys_failure'
        progress = 'standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound contextpath.confine'
        for op in ('--help','--version','invalid arguments'):
            stream = 'ports.portExit' if op=='invalid arguments' else output
            yield op,scope,(
                ('pass',parsed+' '+command+' '+stream),
                ('pass','output.scheduledReplies output.booleanIsolation '+parsed),
                ('pass',faults+' '+parsed+' '+command+' '+stream),
                ('pass',progress+' '+parsed))
        if name=='pwd':
            query = ('contextpath.lastFlag contextpath.logical contextpath.lookupOrder '
                     'contextpath.dot contextpath.cwd')
            advance = 'contextpath.scanBound contextpath.retryBound'
            modes = ('default','--physical','--logical','last option','POSIX option order',
                     'ignored operands','directory unavailable')
        else:
            query = 'contextpath.terminal contextpath.quietNameIndependent contextpath.window contextpath.probeStdin contextpath.probeError'
            advance = 'contextpath.terminal contextpath.tty'
            modes = ('terminal name','nonterminal','--silent','--quiet','name unavailable','probe failure')
        for op in modes:
            evidence = command+' '+query
            yield op,scope,(
                ('pass',parsed+' '+evidence+' '+output),
                ('pass','output.scheduledReplies output.booleanIsolation contextpath.confine '+evidence),
                ('pass',faults+' '+output+' '+evidence),
                ('pass',progress+' '+advance+' '+evidence))
    elif name=='yes':
        parse = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
                  'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
                 'standardpath.standardScan yespath.yes')
        progress = 'standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound'
        failed = 'standardpath.diagnose output.portDiagnostic ports.portExit file-results.write_all_sys_failure'
        for op in ('--help','--version'):
            yield op,'Repeated output',(
                ('pass',parse+' output.portStreams'),('pass','output.scheduledReplies output.booleanIsolation '
                                                              'yespath.yes'),
                ('pass',failed+' standardpath.send standardpath.emit output.portStreams output.booleanStreams'),('pass',progress+' yespath.yes'))
        yield 'invalid arguments','Repeated output',(
            ('pass',parse+' ports.portExit'),('pass','output.scheduledReplies yespath.yes'),
            ('pass',failed+' yespath.yes'),('pass',progress+' yespath.yes'))
        for op in ('default line','operand lines','literal operands','POSIX option order'):
            yield op,'Repeated output',(
                ('pass',parse+' yespath.repeated yespath.joined yespath.contents yespath.streamPrefix'),
                ('pass','output.scheduledReplies yespath.writing yespath.streamPrefix'),
                ('pass',failed+' yespath.writing yespath.streamPrefix'),
                ('pass',progress+' yespath.copiesBound yespath.copyLength yespath.productive yespath.growth'))
    elif name=='sync':
        parse = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
                  'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
                 'standardpath.parse syncpath.options syncpath.phases')
        progress = 'standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound syncpath.phases'
        failed = 'standardpath.diagnose output.portDiagnostic ports.portExit file-results.write_all_sys_failure'
        for op in ('--help','--version'):
            yield op,'File synchronization',(
                ('pass',parse+' output.portStreams'),('pass','output.scheduledReplies output.booleanIsolation '
                                                              'syncpath.options'),
                ('pass',failed+' standardpath.send standardpath.emit output.portStreams output.booleanStreams'),('pass',progress))
        yield 'invalid arguments','File synchronization',(
            ('pass',parse+' syncpath.sync ports.portExit'),('pass','output.scheduledReplies syncpath.sync'),
            ('pass',failed+' syncpath.selection'),('pass',progress))
        for op in ('all filesystems','--file-system without operands','file','--data','--file-system'):
            named = op in ('file','--data','--file-system')
            policy = 'syncpath.sync syncpath.selection syncpath.flush syncpath.resultStep'
            access = ' syncpath.acquisition syncpath.openFlush syncpath.doFlush' if named else ''
            yield op,'File synchronization',(
                ('pass',parse+' '+policy+access+' ports.portExit'),
                ('pass','output.scheduledReplies syncpath.phases syncpath.flush'+access),
                ('pass',failed+' '+policy+(' syncpath.orderedErrors syncpath.closed syncpath.doFlush' if named else '')),
                ('pass',progress+access+(' syncpath.visited' if named else ' syncpath.flush')))
    elif name in standard_cli.authors:
        scope = 'Entry and identity commands'
        parser = ('standardpath.getopt standardpath.equalsByte standardpath.startsWith '
                   'standardpath.longSelection standardpath.longFlag standardpath.shortFlag '
                  + ('standardpath.parse' if name=='uname' else 'standardpath.standardScan')+' standardpath.'+name+'Info')
        reject = 'standardpath.diagnose output.portDiagnostic ports.portExit'
        write = 'standardpath.send standardpath.emit output.portStreams output.booleanStreams'
        scheduled = 'output.scheduledReplies output.booleanIsolation'
        failure = 'file-results.write_all_sys_failure '+reject
        progress = 'standardpath.scanProgress output.servicedWrite file-results.write_all_sys_bound'

        def decision(op,logic='',*,output=False,ordinary=False):
            value = ' '.join(filter(None,(parser,logic,'output.portStreams' if output else 'ports.portExit')))
            race = (scheduled if output else 'output.scheduledReplies')+' standardpath.'+name+'Info'
            fault = failure+(' '+write if output else '')
            advance = progress+' standardpath.'+name+'Info'
            if ordinary:
                race += ' '+logic
                fault += ' '+logic
                advance += ' '+logic
            return op,scope,tuple(('pass',s) for s in (value,race,fault,advance))

        for op in ('--help','--version'):
            yield decision(op,output=True)
        yield decision('invalid arguments', 'linktrace.'+name if name in ('link','unlink') else
                       {'arch':'standardpath.archResult','uname':'standardpath.kernelResult','whoami':'standardpath.accountResult'}[name])
        if name in ('link','unlink'):
            logic = 'linktrace.'+name+' linktrace.untouched linktrace.roundTrip '
            logic += ('output.hardLink linkparents.prepare linkparents.slotMiss linkparents.firstError '
                       'linkparents.originalErrno linkparents.unmatched'
                      if name=='link' else 'removalpath.unlink removalpath.directoryOnly')
            for op in ('ordinary entry','symlink entry','literal operand','refused request'):
                yield decision(op,logic,ordinary=True)
        elif name=='arch':
            yield decision('machine','identity.kernel identity.decoded standardpath.archResult',output=True,ordinary=True)
        elif name=='whoami':
            logic = ('accounts.byId accounts.firstUser standardpath.lookupUid standardpath.nameField '
                     'standardpath.accountResult')
            yield decision('effective user',logic,output=True,ordinary=True)
            yield decision('lookup failure',logic,ordinary=True)
        else:
            logic = ('identity.kernel identity.decoded identity.field standardpath.fieldKeys '
                     'standardpath.kernelResult standardpath.fieldResult standardpath.lineEnd')
            for op in ('default',*('--'+word for word in standard_cli.options),
                       'field subsets','repeated and mixed flags'):
                yield decision(op,logic,output=True,ordinary=True)
    else:
        yield from concatenation(name)
        yield from checksums(name)
        yield from graph_ordering(name)
        yield from reversal(name)
        yield from column_layout(name)
        yield from paste_records(name)
        yield from compare_records(name)
        yield from adjacent_records(name)
        for tool in ('uniq','sort'):
            for prefix in ('','rustbox-text ','rustbox-primitives ','rustbox-primitives rustbox-text '):
                entry,*args = (prefix+tool).split()
                if name!=entry:
                    continue
                lock = 'pipeline.flags pipeline.lock pipeline.beforeStage'
                status = 'diagnosticstatus.runSort' if tool=='sort' else 'output.errorResult'
                if tool=='sort':
                    stdin = 'pipeline.mergeOnly pipeline.namedInputs pipeline.afterDash pipeline.oneReader'
                    records = 'revpath.firstEOF revpath.afterEOF revpath.record revpath.refill'
                    yield ' '.join((*args,'merge stdin ownership')),'Merge stdin ownership',(
                        ('pass',stdin+' '+records),('pass',stdin+' '+records),
                        ('pass',stdin+' '+records+' pipeline.mergeOpen file-results.reader_read'),
                        ('pass',stdin+' '+records+' revpath.consumed revpath.received'))
                    guard = ('pipeline.mergeGuard pipeline.mergeRoute pipeline.mergeOpen '
                             'catpath.source catpath.descriptor catpath.identityCheck pipeline.refuseAlias')
                    yield ' '.join((*args,'merge output identity')),'Merge output identity',(
                        ('pass',guard+' '+status),('pass',guard),
                        ('pass',guard+' '+status+' file-results.write_all_sys_failure'),
                        ('pass',guard+' pipeline.noFeedback output.servicedWrite file-results.write_all_sys_bound'))
                    yield from order_checks(args)
                    yield from scratch_runs(args)
                    yield from byte_order(args)
                yield ' '.join((*args,'busy output directory')),'Output directory contention',(
                    ('pass',lock+' '+status),('pass',lock+' pipeline.noWait'),
                    ('pass',lock+' '+status+' file-results.write_all_sys_failure'),
                    ('pass','pipeline.noWait pipeline.progress output.servicedWrite file-results.write_all_sys_bound'))
        yield from uuid_parsing(name)
        yield from uuid_generation(name)
        yield from configuration(name)
        yield from host_name(name)
        yield from host_identifier(name)
        yield from resolver_inputs(name)
        for route in ('ptx','rustbox-text ptx','rustbox-primitives ptx','rustbox-primitives rustbox-text ptx',
                      'awk','gawk','bc','flex','m4','sed','shuf'):
            entry,*args = route.split()
            if entry==name:
                yield ' '.join((*args,'map indices')),'Map indices',(
                    ('open','slotindex.agreement slotindex.distinct slotindex.moved'),('open',''),
                    ('open','slotindex.distinct'),('open','ordertools.rehash ordertools.get'))
        if name in ('mcookie','rustbox-primitives'):
            prefix = '' if name=='mcookie' else 'mcookie '
            path = 'cookiepath.route cookiepath.options optionsteps.options optionsteps.priority'
            for op in ('generate','extra operand','invalid option','--help','--version'):
                if op=='generate':
                    source = 'cookiepath.source cookiepath.reply cookiepath.complete cookiepath.output'
                    yield prefix+op,'Random identifiers',(
                        ('pass',path+' '+source+' byte-iter.hexDigits byte-iter.hexBuilder'),
                        ('pass','cookiepath.source cookiepath.complete output.scheduledReplies'),
                        ('pass',source+' output.errorResult file-results.write_all_sys_failure'),
                        ('pass','cookiepath.progress optionsteps.remaining output.servicedWrite'))
                else:
                    reply = 'optionsteps.info output.returnedWrite' if op.startswith('--') else 'output.errorResult'
                    yield prefix+op,'Random identifiers',(
                        ('pass',path+' '+reply),('pass',reply+' output.scheduledReplies'),
                        ('pass',reply+' file-results.write_all_sys_failure'),
                        ('pass','optionsteps.remaining output.servicedWrite'))
        if name in help_replay.info_names:
            path = 'optionsteps.directInfo optionsteps.info output.returnedWrite'
            for op in ('--help','--version'):
                yield op,'Help and version replays',(
                    ('pass',path+' optionsteps.options optionsteps.priority optionsteps.longOption'),
                    ('pass',path+' output.scheduledReplies output.booleanIsolation'),
                    ('pass',path+' output.booleanStreams file-results.write_all_sys_failure'),
                    ('pass',path+' output.servicedWrite file-results.write_all_sys_bound'))
        if name in versions.init_names:
            yield '--version','Help and version replays',(
                ('pass','output.versionEntry output.versionResult'),
                ('pass','output.versionEntry output.scheduledReplies'),
                ('pass','output.versionResult file-results.write_all_init_failure'),
                ('pass','output.servicedWrite file-results.write_all_init_bound'))
            if name=='rust-init':
                for op in ('--help','-h','help','missing command','unknown command',
                           '--help extra','-h extra','help extra','--version extra'):
                    reject = op=='unknown command' or op.endswith(' extra')
                    path = 'initusage.run initusage.'+('validate' if reject else 'usage')
                    delivery = 'output.formattedBytes output.bestEffort' if reject else 'output.helpResult'
                    yield op,'Help and version replays',(
                        ('pass',path+' '+delivery),('pass',path+' output.scheduledReplies'),
                        ('pass',path+' '+delivery+' file-results.write_all_init_failure'),
                        ('pass',path+' output.servicedWrite file-results.write_all_init_bound'))
            else:
                path = 'initusage.run initusage.'+{'crontab':'command','udhcpc':'dhcp'}.get(name,'helpers')
                yield '--help','Help and version replays',(
                    ('pass',path+' output.writeDelivery'),('pass',path+' output.scheduledReplies'),
                    ('pass',path+' file-results.write_all_sys_failure output.bestEffort file-results.write_all_init_failure'),
                    ('pass',path+' output.servicedWrite file-results.write_all_sys_bound file-results.write_all_init_bound'))
        if name in compression_cases.names or name in compression_cases.wrappers:
            aliases = compression_cases.names if name in compression_cases.wrappers else [name]
            for alias in aliases:
                prefix = '' if alias==name else alias+' '
                yield prefix+'two-frame encode','Compression workers',(
                    ('open','workerpath.threads workerpath.parallel workerpath.encodeFrame workerpath.success'),
                    ('open','workerpath.order workerpath.run workerpath.mapArg'),
                    ('open','workerpath.create workerpath.failedBatch workerpath.writePrefix'),
                    ('open','workerpath.map workerpath.readProgress workerpath.joined'))
                yield prefix+'decode and test','Compression decoding',(
                    ('open','compressionargs.applets compressionargs.decodeFlags compressionargs.testing compressionjob.sink'),
                    ('open','compressionjob.retainedInput output.scheduledReplies'),
                    ('open','compressionargs.outputConflict compressionjob.decodeLimited file-results.write_all_sys_failure'),
                    ('open','output.servicedWrite file-results.write_all_sys_bound'))
                if not alias.endswith('cat'):
                    yield prefix+'publish decoded file','Compression decoding',(
                        ('open','compressionargs.applets compressionjob.ordinarySuffix compressionjob.requestedRemoval'),
                        ('open','compose.archivePaths compressionjob.exclusiveCommit compressionjob.links compressionjob.checkedIdentity'),
                        ('open','compressionjob.preserve compressionjob.durableBeforeUnlink'),
                        ('open','compressionjob.retire compressionjob.bounded'))
        for prefix in ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env '):
            entry,_,operation = (prefix+'xargs empty input byte limit').partition(' ')
            if entry==name:
                yield operation,'Xargs empty input',(
                    ('open','xargs.xargs xargs.emptyBudget'),
                    ('open','xargs.xargs xargs.submit'),
                    ('open','xargs.emptyBudget xargs.submit'),
                    ('open','xargs.xargs xargs.finish xargs.drainStatus'))
        for cmd in ('watch','flock','xargs','find','time','run-parts'):
            prefixes = ('','rustbox-primitives ') if cmd in ('time','run-parts') else (
                '','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')
            for prefix in prefixes:
                entry,_,operation = (prefix+cmd+' launch error reporting').partition(' ')
                if entry==name:
                    yield operation,'Launch error reporting',(
                        ('open','flockpath.launchResult flockpath.launchError flockpath.waitResult'),
                        ('open','flockpath.reserveReply flockpath.launchError'),
                        ('open','flockpath.reserveReply flockpath.launchError'),
                        ('open','flockpath.interruptions flockpath.captureOrder'))
        for cmd,op in (('watch','direct output'),('watch','shell output'),('ldd','loader output'),('m4','esyscmd')):
            prefixes = ('',) if cmd=='m4' else ('','rustbox-env ','rustbox-primitives ','rustbox-primitives rustbox-env ')
            for prefix in prefixes:
                entry,_,operation = (prefix+cmd+' '+op).partition(' ')
                if entry==name:
                    yield operation,'Captured command output',(
                        ('open','hostid.child flockpath.launchResult'),
                        ('open','flockpath.captureOrder'),
                        ('open','flockpath.captureOrder hostid.child flockpath.reserveReply flockpath.launchError'),
                        ('open','flockpath.captureOrder flockpath.interruptions hostid.child'))
        for route in ('flock','rustbox-env flock','rustbox-primitives flock','rustbox-primitives rustbox-env flock'):
            entry,*args = route.split()
            if entry==name:
                yield ' '.join((*args,'named lock target')),'Named lock targets',(
                    ('open','flockpath.lockOpen flockpath.openMode flockpath.checked'),
                    ('open','flockpath.identity flockpath.checked'),
                    ('open','flockpath.checked flockpath.acquire'),
                    ('open','flockpath.identity flockpath.acquire'))
                yield ' '.join((*args,'lock timing')),'Lock timing',(
                    ('open','flockpath.timing flockpath.committed flockpath.delivery'),
                    ('open','flockpath.committed flockpath.contention'),
                    ('open','flockpath.committed flockpath.delivery flockpath.contention'),
                    ('open','flockpath.timing flockpath.acquire flockpath.contention'))
                yield ' '.join((*args,'named command lifetime')),'Named command lifetime',(
                    ('open','flockpath.delivery flockpath.launchResult flockpath.waitResult'),
                    ('pass','flockpath.openMode flockpath.identity flockpath.releaseBeforeReport flockpath.waitResult'),
                    ('open','flockpath.launchResult flockpath.releaseBeforeReport flockpath.interruptions'),
                    ('open','flockpath.releaseBeforeReport flockpath.interruptions file-results.write_all_sys_bound'))
        for route in ('timeout','rustbox-env timeout','rustbox-primitives timeout','rustbox-primitives rustbox-env timeout'):
            entry,*args = route.split()
            if entry==name:
                yield ' '.join((*args,'verbose signal delivery')),'Timeout signal delivery',(
                    ('open','timeoutpath.monitor timeoutpath.escalation'),
                    ('open','timeoutpath.channel timeoutpath.timeout'),
                    ('open','timeoutpath.reporter timeoutpath.timeout file-results.write_all_sys_failure'),
                    ('open','timeoutpath.independent timeoutpath.channel file-results.write_all_sys_bound'))
        for route in ('sleep','rustbox-env sleep','rustbox-primitives sleep','rustbox-primitives rustbox-env sleep'):
            entry,*args = route.split()
            if entry==name:
                yield ' '.join((*args,'wait and cancellation')),'Sleep waits',(
                    ('pass','durationpath.pause durationpath.sumDuration durationpath.carry durationpath.sumValue '
                            'durationpath.waitLimit durationpath.saturation durationpath.ordered durationpath.waitPolicy '
                            'durationpath.ownRequests durationpath.noEarlyReturn durationpath.cancellation'),
                    ('pass','durationpath.ownRequests durationpath.cancellation output.scheduledReplies'),
                    ('pass','durationpath.waitError durationpath.nanosleep durationpath.pause '
                            'output.errorResult file-results.write_all_sys_failure'),
                    ('pass','durationpath.finiteService durationpath.nanosleep durationpath.waitPolicy '
                            'durationpath.cancellation output.servicedWrite file-results.write_all_sys_bound'))
        for route in ('stty','rustbox-env stty','rustbox-primitives stty','rustbox-primitives rustbox-env stty'):
            entry,*args = route.split()
            if name==entry:
                for token in ('sane',*terminal_cases.settings):
                    state = sane_state if token=='sane' else 'sanepath.stty sanepath.termState sanepath.settings'
                    yield ' '.join((*args,token)),'Terminal commands',(
                        ('pass',state),('pass','sanepath.finished output.scheduledReplies'),
                        ('pass',sane_errors+' output.portDiagnostic'),('pass',sane_progress))
                for option in ('size','speed'):
                    query = 'sanepath.readOnly '
                    query += 'sanepath.windows' if option=='size' else 'sanepath.termState sanepath.speed sanepath.baudIndex'
                    yield ' '.join((*args,option)),'Terminal commands',(
                        ('pass',query+' output.portStreams'),('pass','sanepath.readOnly output.scheduledReplies'),
                        ('pass','sanepath.readOnly terminalpath.rawState output.portDiagnostic file-results.write_all_sys_failure'),
                        ('pass','sanepath.readOnly output.servicedWrite file-results.write_all_sys_bound'))
                for option in ('-a','--all','mixed window and mode changes'):
                    path = 'sanepath.windows'
                    if option=='mixed window and mode changes':
                        path += ' sanepath.updates sanepath.settings'
                    yield ' '.join((*args,option)),'Terminal commands',(
                        ('open',path),('open',''),('open',path+' output.portDiagnostic'),('open',''))
        if name=='rustbox-primitives':
            for command in ('clear','reset'):
                yield from terminal_commands(command,command+' ')
        parse = (' optionsteps.options optionsteps.priority optionsteps.shortOption '
                 'optionsteps.longOption optionsteps.info')
        wait = 'optionsteps.remaining output.servicedWrite file-results.write_all_sys_bound'
        framing = 'userspath.readEnd userspath.scanEnd userspath.records '
        advance = 'userspath.readProgress userspath.fullRecord userspath.scanPrefix'
        progress = advance+' output.servicedWrite file-results.write_all_sys_bound'
        live = 'userspath.session userspath.filterSession '
        stamp = 'dumppath.layout dumppath.timestamp dumppath.native '
        zone = 'zonepath.timezone zonepath.configBytes zonepath.regularInput zonepath.dateZone '
        offsets = ('zonepath.hourLimits zonepath.offsetFields zonepath.offsetBound '
                   'zonepath.transitionRead zonepath.indexRead zonepath.matchingLengths '
                   'zonepath.noTransitions zonepath.zoneSelection zonepath.transitionPoint zonepath.tableBound '
                   'zonepath.cycle zonepath.latestRule zonepath.season')
        zone_pins = (zone+'hostid.pin zonepath.localClock zonepath.zoneFile zonepath.rootedReader '
                     'userspath.reopen userspath.replacement userspath.uptimeOrder userspath.uptimePins ')
        for group,commands in zone_cases.groups.items():
            for command in commands.split():
                routes = [(),('rustbox-primitives',)]
                if group:
                    routes.extend([('rustbox-'+group,),('rustbox-primitives','rustbox-'+group)])
                for route in routes:
                    first,*rest = (*route,command)
                    if name==first:
                        races = ('pass',zone_pins) if command=='uptime' else ('open',zone+'userspath.replacement')
                        yield ' '.join((*rest,'local time input')),'Implicit time inputs',(
                            ('open',zone+offsets),races,
                            ('open',zone+offsets+' file-results.read_limited'),
                            ('open',zone+'file-results.read_limited'))
        database = 'hostid.pin userspath.pinFile userspath.sessionInput userspath.size '
        pinned = 'catpath.source userspath.reopen userspath.replacement '
        confined = database+'userspath.loginRecords '
        accounts = 'zonepath.configBytes zonepath.regularInput zonepath.accountInputs'
        for command in (*users_cases.account_names,'who','pinky'):
            group = 'rustbox-env' if command in ('chroot','who','pinky') else 'rustbox-fs'
            request = {'who':'-T group lookup','pinky':'-l account lookup'}.get(command,'account lookup')
            for route in ((),('rustbox-primitives',),(group,),('rustbox-primitives',group)):
                first,*rest = (*route,command)
                if first==name:
                    yield ' '.join((*rest,request)),'Implicit account inputs',(
                        ('open',accounts),('open',pinned+accounts),('open',accounts),('open',accounts))
        def session_report(checks,inputs,loops=''):
            return (('open',stamp+checks+' userspath.report output.returnedWrite'),
                    ('open',inputs+pinned+'output.scheduledReplies'),
                    ('open',inputs+database+checks+' userspath.report userspath.reportStop '
                            'file-results.reader_read file-results.write_all_sys_failure'),
                    ('open',inputs+database+loops+'userspath.reportNext userspath.reportProgress '+progress))

        for route in users_cases.routes:
            entry,*args = route.split()
            scan = framing+'userspath.visit '
            for applet,label in [('who','live sessions'),('who','-q live sessions'),
                                 ('who','-m live sessions'),('who','am i'),('who','-mq live count'),
                                 ('uptime','live session count'),('pinky','short listing')]:
                launch,*rest = [*route.split()[:-1],applet]
                if launch==name:
                    path = scan+('' if applet=='pinky' else live)+'userspath.'+applet
                    if applet=='uptime':
                        prefix = ' '.join(rest)+' ' if rest else ''
                        entry_checks = 'userspath.options userspath.uptimeOptions userspath.uptimeSource'+parse
                        yield from standard_options(prefix,'Session listings',entry_checks,wait)
                        clock = ('userspath.uptimeSource userspath.uptimeWall userspath.uptimeArg userspath.liveClock '
                                 'userspath.uptimeOrder userspath.uptimeProbe userspath.uptimeCount '
                                 'userspath.wallTime userspath.clock userspath.cvResult userspath.boottime '
                                 'userspath.bootSeconds userspath.showElapsed userspath.badElapsed ')
                        load = ('hostid.resolverFiles userspath.loadInput userspath.decimalEnd '
                                'userspath.delimiterBound userspath.overflow file-results.read_limited ')
                        decimal = ('loadpath.scan loadpath.decimalPoint loadpath.wholeDigit '
                                   'loadpath.firstTwo loadpath.truncate loadpath.scaleDigit ')
                        bounds = 'loadpath.progress loadpath.outputBound '
                        report = 'userspath.uptimeDuration userspath.uptimeAverage userspath.uptimeFinish '
                        fields = ('userspath.hms userspath.elapsedFields userspath.loadFields '
                                  'userspath.reportFields userspath.reportLayout ')
                        archive = scan+'userspath.uptime userspath.archiveClock userspath.archiveAge'
                        for operation,checks in ((label,path),('named session file',archive)):
                            yield ' '.join((*rest,operation)),'Session listings',(
                                ('open',stamp+clock+load+decimal+bounds+report+fields+checks),
                                ('pass',zone_pins+load+confined+pinned+clock+live+checks+' output.scheduledReplies'),
                                ('open',zone+clock+load+decimal+confined+report+checks+' file-results.write_all_sys_failure'),
                                ('open',zone+load+bounds+confined+report+progress))
                        continue
                    metadata = zone+'zonepath.accountInputs '
                    if applet=='pinky':
                        path += ' userspath.pinkyIdle'
                        for op in ('-fq short listing','-fw remote listing','-fi local listing','-lfws selected users'):
                            yield ' '.join((*rest,op)),'Session listings',session_report(path,zone)
                    if applet=='who':
                        entry_checks = 'userspath.whoOptions userspath.whoOperands'+parse
                        layout = ('userspath.whoSelection userspath.whoIdle whorow.flag whorow.selector '
                                  'whorow.needsIdle whorow.row whorow.col whorow.trimStep whorow.trimEnd ')
                        trim = 'whorow.trimProgress '
                        if label=='live sessions':
                            prefix = ' '.join(rest)+' ' if rest else ''
                            yield from standard_options(prefix,'Session listings',entry_checks,wait)
                            selection = scan+'userspath.who '+layout
                            boot = selection+'userspath.whoBoot userspath.whoFallback'
                            for source in ('-b live boot','-b named boot'):
                                yield ' '.join((*rest,source)),'Session listings',session_report(boot,metadata,trim)
                            named = session_report(entry_checks+' '+selection+'lognamepath.session',metadata,trim)
                            for flag in ('--time','--runlevel','--process','--login','--dead','--users','--all',
                                         '--short','--message','--mesg','--writable','--heading --all','-sH','-dlp','-sd','-asH'):
                                yield ' '.join((*rest,flag,'named records')),'Session listings',named
                        if label in ('-q live sessions','-mq live count'):
                            quick = 'userspath.whoTerminal userspath.whoQuick userspath.whoCount '
                            fields = 'userspath.countLayout userspath.countSelection userspath.countOrder '
                            counts = [label] if label.startswith('-m') else [label,'--count named sessions','-qaH live count']
                            for operation in counts:
                                probe = '' if operation.startswith('--count') else live+'userspath.countProbe '
                                status = 'open' if operation.startswith('-m') else 'pass'
                                yield ' '.join((*rest,operation)),'Session listings',(
                                    (status,entry_checks+' '+quick+fields+scan+probe+'lognamepath.session output.returnedWrite'),
                                    (status,confined+pinned+fields+'output.scheduledReplies'),
                                    (status,confined+quick+scan+probe+'file-results.reader_read file-results.write_all_sys_failure output.errorResult'),
                                    (status,confined+quick+'userspath.countBound optionsteps.remaining '+progress))
                            continue
                        path += ' userspath.whoOperands userspath.whoTerminal userspath.whoArg '+layout
                        if label=='live sessions':
                            for request in ('-u idle time','-su short listing'):
                                yield ' '.join((*rest,request)),'Session listings',session_report(path,metadata,trim)
                        if label=='am i':
                            yield ' '.join((*rest,'invalid operand pair')),'Session listings',(
                                ('pass',entry_checks+' output.errorResult'),('pass','output.scheduledReplies'),
                                ('pass',entry_checks+' output.errorResult file-results.write_all_sys_failure'),('pass',wait))
                    yield ' '.join((*rest,label)),'Session listings',session_report(
                        'lognamepath.session '+path,metadata,trim if applet=='who' else '')
            if name==entry:
                prefix = ' '.join(args)+' ' if args else ''
                yield from standard_options(prefix,'Session listings','userspath.options userspath.users'+parse,wait)
                for operation in ('live sessions','named session file'):
                    yield ' '.join((*args,operation)),'Session listings',(
                        ('pass',confined+'userspath.options'+parse+' lognamepath.session userspath.users '
                                'userspath.nonSpace userspath.endIndex userspath.selectSession userspath.listing '
                                'userspath.duplicates userspath.delivery output.returnedWrite'),
                        ('pass',confined+pinned+'userspath.independent userspath.beforeOutput '
                                'output.scheduledReplies'),
                        ('pass',confined+pinned+scan+(live if operation=='live sessions' else '')+
                                'file-results.reader_read userspath.beforeOutput userspath.delivery '
                                'file-results.write_all_sys_failure output.errorResult'),
                        ('pass',confined+'optionsteps.remaining userspath.finiteOutput '+progress))
        if name in ('utmpdump','rustbox-primitives'):
            prefix = '' if name=='utmpdump' else 'utmpdump '
            scope = 'Native session dump'
            entry = 'dumppath.options dumppath.source'+parse
            yield from standard_options(prefix,scope,entry,wait)
            source = 'dumppath.filterInput dumppath.identity dumppath.regularMode dumppath.sameFile '
            render = ('dumppath.fields dumppath.layout dumppath.ipv4 dumppath.printable dumppath.padding '
                      'dumppath.iteration dumppath.timestamp dumppath.native ')
            scan = framing+'userspath.dump userspath.dumpArg '
            for op in ('standard input','named session file'):
                file = 'catpath.source ' if op=='standard input' else 'hostid.pin '+pinned
                yield prefix+op,scope,(
                    ('pass',source+scan+render+'output.returnedWrite '+entry),
                    ('pass',file+source+'output.scheduledReplies'),
                    ('pass',file+source+scan+'file-results.reader_read file-results.write_all_sys_failure output.errorResult'),
                    ('pass','optionsteps.remaining dumppath.iteration '+progress))
        for route in logname_cases.routes:
            entry,*args = route.split()
            if name==entry:
                prefix = ' '.join(args)+' ' if args else ''
                options = 'lognamepath.options'+parse
                yield from standard_options(prefix,'Audit UID lookup',options,wait)
                files = 'hostid.pin lognamepath.sources lognamepath.pins lognamepath.regular catpath.source'
                select = 'lognamepath.audit lognamepath.propagate lognamepath.logname file-results.read_limited'
                race = files+' output.scheduledReplies'
                faults = files+' '+select+' file-results.reader_read file-results.write_all_sys_failure output.errorResult'
                bound = wait+' lognamepath.pins lognamepath.regular file-results.read_limited'
                yield prefix+'audit UID lookup','Audit UID lookup',(
                    ('pass',options+' '+select+' accounts.login accounts.byId lognamepath.account lognamepath.accounts '
                            'revpath.firstEOF revpath.refill revpath.record revpath.boundary output.returnedWrite'),
                    ('pass',race+' lognamepath.accounts'),
                    ('pass',faults+' lognamepath.account lognamepath.row lognamepath.accounts'),
                    ('pass',bound+' revpath.afterEOF revpath.received revpath.consumed lognamepath.accounts'))
                yield prefix+'terminal login fallback','Terminal login fallback',(
                    ('pass',options+' '+select+' contextpath.terminal lognamepath.session lognamepath.loginArg '
                            'lognamepath.first userspath.selectSession output.returnedWrite'),
                    ('pass',race+' lognamepath.retained lognamepath.isolated'),
                    ('pass',faults+' '+framing+'userspath.visit contextpath.terminal'),
                    ('pass',bound+' '+advance))
        yield from numeric_fields(name)
        if name in radix_cases.entries:
            for applet,selectors in radix_cases.formats.items():
                for route in ((applet,),('rustbox-encode',applet),('rustbox-primitives',applet),
                              ('rustbox-primitives','rustbox-encode',applet)):
                    if name!=route[0]:
                        continue
                    for fmt in selectors:
                        label = ' '.join((*route[1:],fmt))
                        for op in ('encode','decode'):
                            cli = 'radixpath.codec radixpath.selectors '
                            stream = cli+'radixpath.'+op+'Stream'
                            if fmt=='base58':
                                yield label+' '+op,'Encoding pipes',(
                                    ('open',cli+'radixpath.transform radixpath.wholeInput radixpath.wholeOutput'),
                                    ('open','output.scheduledReplies'),
                                    ('open',cli+'radixpath.wholeInput radixpath.wholeOutput file-results.write_all_sys_failure'),
                                    ('open',cli+'radixpath.wholeInput radixpath.wholeOutput output.servicedWrite'))
                                continue
                            value = 'radixpath.transform '+stream
                            checks = ''
                            if op=='encode':
                                value += ' radixpath.carryBound'
                            else:
                                value += ' radixpath.feeds'
                                if fmt=='base64url':
                                    value += ' radixpath.normalize'
                                elif fmt in ('base32','base32hex'):
                                    checks = ' radixpath.feed32 radixpath.emit32 radixpath.bound32'
                                    if fmt=='base32hex':
                                        checks += ' radixpath.foreign32'
                                elif fmt=='z85':
                                    checks = ' radixpath.update radixpath.bound85'
                            yield label+' '+op,'Encoding pipes',(
                                ('open',value+checks),('open','output.scheduledReplies'),
                                ('open',stream+checks+' file-results.write_all_sys_failure'),
                                ('open',stream+checks+' output.servicedWrite file-results.write_all_sys_bound'))
        for group,applets in (('rustbox-env',('nproc','printenv','tty')),
                               ('rustbox-fs',('pwd',)),('rustbox-text',('echo','yes'))):
            if name not in (group,'rustbox-primitives'):
                continue
            for applet in applets:
                for op,scope,decision in contracts(applet,covered):
                    yield applet+' '+op,scope,decision
                    if name=='rustbox-primitives':
                        yield group+' '+applet+' '+op,scope,decision
        if name=='sed':
            yield 'undefined branch before input','Branch input',(
                ('open','sedbranch.driver sedbranch.compile sedbranch.finish'),
                ('open',''),('open','sedbranch.report sedbranch.unknownTarget'),('open',''))
        if name in ('cp','mv','install','ginstall'):
            caller = {'cp':'copynames.copyOne','mv':'copynames.move copynames.fallback',
                      'install':'copynames.install','ginstall':'copynames.install'}[name]
            faults = 'stagepair.lookupResult stagepair.pairFailure copynames.copyStream copynames.writeOrClose'
            if name=='cp':
                faults += ' copynames.cloneFailure'
            if name=='mv':
                faults += ' movemetadata.policy movemetadata.metadata movemetadata.ownership movemetadata.fallback movemetadata.move'
            yield 'staged file output','Staged outputs',(
                ('open','stagepair.stageNames '+caller),
                ('open','stagepair.stagePair stagepair.publication'),
                ('open',faults),('open',''))
        if name in ('cp','mv'):
            yield 'preserve symlink ownership and times','Symlink metadata',(
                ('open','linkmetadata.times linkmetadata.pair linkmetadata.owner'),
                ('open','linkmetadata.pin linkmetadata.guard linkmetadata.sourceMode'),
                ('open','linkmetadata.rights movemetadata.linkUpdates'),('open',''))
        if name=='mv':
            yield 'non-directory rename on one mount','Move identity',(
                ('open','movemount.prepare movemount.forFiles movemount.sameMount movemount.otherMount'),
                ('open',''),('open','movemount.parentMount movemount.failedParent'),
                ('open','movemount.nextParent movemount.prefixScan'))
            yield 'directory rename on one mount','Move identity',(
                ('open','movemount.forFiles movemount.sameMount movemount.treeRights movemount.filter'),
                ('open',''),('open','movemount.parentMount movemount.failedParent'),
                ('open','movemount.nextParent movemount.prefixScan'))
            yield 'regular files on mixed mounts','Move identity',(
                ('open','movemount.forFiles movemount.otherMount movemount.mixedPin movemount.localFile'),
                ('open',''),('open','movemount.moveOpen movemount.parentMount copynames.writeOrClose'),
                ('open','movemount.nextParent movemount.prefixScan'))
            yield 'directories on mixed mounts','Move identity',(
                ('open','movemount.forFiles movemount.otherMount movemount.mixedPin movemount.localTree'),
                ('open',''),('open','movemount.moveOpen movemount.parentMount'),
                ('open','movemount.nextParent movemount.prefixScan'))
            yield '--exchange','Move identity',(
                ('open','movemount.move movemount.setExchange movemount.exchangeCall'),
                ('open',''),('open','movemount.bothDirections movemount.filter'),('open',''))
        if name not in ('cat','sum','mcookie','tsort','rev','logname','users','utmpdump','hostname','getconf','uuidparse','column','paste','comm','uniq'):
            yield 'inventory open','Per-applet review',(('open',''),)*4


def info_messages(surfaces):
    if tuple(surfaces['uniq'])!=(0,'uniq [-cdiuzD] [-f FIELDS] [-s CHARS] [-w CHARS] [--group[=METHOD]] [INPUT [OUTPUT]]\n',''):
        sys.exit('unexpected uniq advertisement')
    if tuple(surfaces['column'])!=(0,'column [-t [-s SEPS] [-o SEP] [-N HEADERS]] [-c WIDTH] [-xe] [FILE...]\n',''):
        sys.exit('unexpected column advertisement')
    if tuple(surfaces['rev'])!=(0,'rev [-0] [FILE...]\n',''):
        sys.exit('unexpected rev advertisement')
    if tuple(surfaces['mcookie'])!=(0,'mcookie\n',''):
        sys.exit('unexpected mcookie advertisement')
    messages = {}
    for name in help_replay.info_names:
        code,out,err = surfaces[name]
        if code or err:
            sys.exit('unexpected help status or stderr '+name)
        messages[name] = out.encode()
    try:
        help_replay.check_messages({k:hashlib.sha256(v).hexdigest() for k,v in messages.items()})
    except ValueError as error:
        sys.exit(str(error))
    return messages


def write_reports(names,surfaces,covered):
    info_messages(surfaces)
    for name in ('clear','reset'):
        if list(surfaces.get(name,()))!=[0,'clear [-x] | reset\n','']:
            sys.exit('unexpected terminal advertisement '+name)
    status,help_text,error = surfaces['stty']
    combinations = help_text.partition('Combination settings:')[2].partition('\n\n')[0]
    words = ' '.join(help_text.split())
    if ('size print rows and columns including preceding settings' not in words
            or '-a, --all print all current settings in human-readable form' not in words
            or 'speed print the terminal speed' not in words
            or '* tabs same as tab0 * -tabs same as tab3' not in words):
        sys.exit('unexpected terminal advertisement stty')
    if status or error or combinations.split()!=(
            '* [-]LCASE same as [-]lcase cbreak same as -icanon -cbreak same as icanon '
            'cooked same as brkint ignpar istrip icrnl ixon opost isig icanon, eof and eol characters '
            'to their default values -cooked same as raw crt same as echoe echoctl echoke '
            'dec same as echoe echoctl echoke -ixany intr ^c erase 0177 kill ^u '
            '* decctlq same as -ixany * -decctlq same as ixany ek erase and kill characters to their default values '
            'evenp same as parenb -parodd cs7 -evenp same as -parenb cs8 * [-]lcase same as xcase iuclc olcuc '
            'litout same as -parenb -istrip -opost cs8 -litout same as parenb istrip opost cs7 '
            'nl same as -icrnl -onlcr -nl same as icrnl -inlcr -igncr onlcr -ocrnl -onlret '
            'oddp same as parenb parodd cs7 -oddp same as -parenb cs8 [-]parity same as [-]evenp '
            'pass8 same as -parenb -istrip cs8 -pass8 same as parenb istrip cs7 '
            'raw same as -ignbrk -brkint -ignpar -parmrk -inpck -istrip -inlcr -igncr -icrnl -ixon '
            '-ixoff -icanon -opost -isig -iuclc -ixany -imaxbel -xcase min 1 time 0 -raw same as cooked sane '
            'same as cread -ignbrk brkint -inlcr -igncr icrnl icanon iexten echo echoe echok -echonl '
            '-noflsh -ixoff -iutf8 -iuclc -ixany imaxbel -xcase -olcuc -ocrnl opost -ofill onlcr '
            '-onocr -onlret nl0 cr0 tab0 bs0 vt0 ff0 isig -tostop -ofdel -echoprt echoctl echoke '
            '-extproc -flusho, all special characters to their default values').split():
        sys.exit('unexpected terminal advertisement stty')
    rows,totals = [],{}
    groups = families(names)
    verified = {}
    for arch in arches:
        verified[arch] = set()
        for part in ('ports','output','components','optionsteps','diagnosticstatus','file-results',
                     'standardpath','identity','hostname','getconfpath','hostid','accounts','linktrace','linkparents','removalpath',
                     'compressionargs','compressionjob','compose','workerpath','whorow',
                     'initusage','ordertools','slotindex','topology','cellpath','revpath','columnpath','pastepath','commpath','uniqpath','sortcheck','sortscratch','sortprefix','stream-ops','pipeline','catpath','sumpath','words','cookiepath','byte-iter','terminalpath','sanepath','userspath','loadpath','zonepath','dumppath','uuidpath','uuidgen','lognamepath','decimalpath','hexfloatpath','durationpath','timeoutpath','flockpath','xargs',
                     'echopath','processorspath','printenvpath','contextpath','radixpath','yespath','syncpath','sedbranch','stagepair','copynames','linkmetadata','movemetadata','movemount'):
            # Only the fresh, positive Lean checks produced above are eligible.
            log = (dest/arch/(arch+'-'+part+'.log')).read_text()
            claims = re.findall(r"^'Checked\.(\w+)' ",log,re.M)
            if not claims or 'sorryAx' in log or 'error:' in log:
                sys.exit('invalid implementation evidence '+arch+' '+part)
            verified[arch].update(part+'.'+claim for claim in claims)
    for name in sorted(names):
        family = groups[name]
        for op,scope,contract in contracts(name,covered):
            decisions,claims = zip(*contract)
            for status,evidence in contract:
                if status!='open' and not evidence:
                    sys.exit('unsourced decision '+name+' '+op)
                for arch in arches:
                    if not set(evidence.split())<=verified[arch]:
                        sys.exit('missing implementation claims '+arch+' '+name+' '+op)
            complete = decisions==('pass',)*4
            refs = (' '.join(dict.fromkeys(c.split())) for c in claims)
            rows.append((family,name,op,*decisions,*refs,scope))
            row = totals.setdefault(family,dict(names=set(),passed=0,partial=0,unknown=False))
            row['names'].add(name)
            if not complete:
                row['unknown'] = True
            if any(claims):
                row['passed' if complete else 'partial'] += 1
    with (dest/'advertisements.json').open('w') as f:
        json.dump(surfaces,f,sort_keys=True,indent=2)
        f.write('\n')
    with (dest/'operations.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['family','applet','operation','correctness','races','faults','deadlocks',
                         'correctness claims','race claims','fault claims','progress claims','scope in README'])
        writer.writerows(rows)
    with (dest/'families.csv').open('w',newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['family','names','total','passed','failed','partial','untested'])
        for family,row in sorted(totals.items()):
            unknown = row['unknown']
            total = 'unknown' if unknown else row['passed']+row['partial']
            writer.writerow([family,len(row['names']),total,row['passed'],'unknown' if unknown else 0,row['partial'],
                             'unknown' if unknown else 0])


if __name__=='__main__':
    if len(sys.argv)!=9:
        sys.exit('operations.py SWEEP MODELS STAGE PROOFS COMPACT VERSIONS HELP NEW_DIRECTORY')
    sweep,models,stage,proofs,compact,version_dir,help_dir,dest = (Path(s).resolve() for s in sys.argv[1:])
    dest.mkdir(parents=True)
    before = inventory(stage)
    versions.collect({a:(version_dir/(a+'.log')).read_text().splitlines() for a in arches},before)
    help_replay.collect({a:(help_dir/(a+'.log')).read_text().splitlines() for a in arches},before)
    with (dest/'review.csv').open('w') as f:
        subprocess.run([sys.executable,here/'review.py',sweep,models,stage],stdout=f,check=True)
    families({name for _,_,name in before})
    surfaces = advertised.collect(sweep,{name for _,_,name in before})
    messages = info_messages(surfaces)
    with ThreadPoolExecutor(2) as pool:
        covered = set.intersection(*pool.map(implementation,arches,[messages]*len(arches)))
    if before!=inventory(stage):
        sys.exit('installed files changed during review')
    names = {}
    for (_,_,name),(binary,_) in before.items():
        if names.setdefault(name,binary)!=binary:
            sys.exit('inconsistent provider '+name)
    write_reports(names,surfaces,covered)
    print(len(names),'names accounted for. Unreviewed operations block release.')
