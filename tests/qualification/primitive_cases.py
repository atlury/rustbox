"""Require every case, dispatch route and installed binary hash on both targets."""
import hashlib,sys

cat_routes = ('cat','rustbox-text cat','rustbox-primitives cat','rustbox-primitives rustbox-text cat')
cat_labels = ('show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting '
          'empty dash stop long-prefix order short ambiguous attached unknown version help '
          'help-sink version-sink lf byte eof missing directory same read').split()
for kind in ('plain','visible','pending'):
    cat_labels.extend(kind+'-'+order for order in ('pair','close-first','drain-first','nonblock'))
    if kind!='pending':
        cat_labels.append(kind+'-prefix')
cat_labels.extend(('diagnostic','late','resume','disconnect'))

sum_prefixes = ('','rustbox-hash ','rustbox-primitives ','rustbox-primitives rustbox-hash ')
sum_labels = 'default stop order sysv prefix invalid attached help version'.split()
for flag in 'rs':
    sum_labels.extend(flag+str(n) for n in (0,1,257,511,512,513,1023,1024,1025,8191,8192,8193))
    sum_labels.extend(flag+'-'+tag for tag in 'stdin missing read pair close-first drain-first nonblock prefix cksum late'.split())
sum_labels.extend(('crc','crc32b'))
for n in ('224','256','384','512'):
    sum_labels.extend(('sha'+n,'sha'+n+'sum','sha2-'+n))
sum_labels.extend('diagnostic help-sink version-sink resume disconnect'.split())

tsort_labels = [str(mask) for mask in range(64)]
tsort_labels.extend(('empty file stdin odd extra missing directory invalid cycle bytes chain '
                     'help help-sink version version-sink read late pair close-first drain-first nonblock prefix '
                     'cycle-pair cycle-close-first cycle-drain-first cycle-nonblock cycle-prefix resume disconnect').split())


rev_labels = ('empty files help help-sink version version-sink invalid unknown attached '
              'prefix-flag priority-flag help-first missing later directory same alias '
              'lf-bytes lf-utf8 zero-bytes zero-utf8 long-bytes long-utf8 repeat-bytes repeat-utf8 '
              'scalars split1 split2 split3 ctype lang priority absent posix latin other mixed stream-line stream-nul '
              'read late pair diagnostic-pair close-first diagnostic-close-first drain-first diagnostic-drain-first '
              'nonblock diagnostic-nonblock '
              'prefix resume disconnect').split()


sort_labels = 'lf nul large mixed many scratch one ordinary check names stable read alias terminal'.split()

sort_labels.extend('order-'+tag for tag in
                   ('empty single equal later quiet silent unique reverse nul numeric version key key-unique '
                    'merge output missing read pair close-first drain-first nonblock early late replace').split())

sort_labels.extend('scratch-'+tag for tag in
                   ('stable unique reverse inline spill merge-32 merge-33 merge-65 '
                    'read file-read write file-write pair').split())

sort_labels.extend(f'bytes-{i}-{mode}' for i in range(32) for mode in ('raw','s','u'))

uniq_labels = ('short-option long-option attached help help-sink version version-sink pair diagnostic-pair '
               'close-first diagnostic-close-first drain-first diagnostic-drain-first nonblock diagnostic-nonblock').split()
for mode in ('lf','nul'):
    uniq_labels.extend(mode+'-'+tag for tag in
                       ('default c d u cd cu du cdu D Dd Du Ddu D-none D-separate D-prepend '
                        'g-prepend g-append g-separate g-both').split())
uniq_labels.extend(('conflict-cD conflict-c conflict-d conflict-u conflict-D extra method empty stdin name split '
                    'embedded fields bytes zero repeat long unique field-lf combined rotate empty-width').split())
uniq_labels.extend(tag+'-'+key for key in 'fsw' for tag in ('bad','missing','saturated'))
uniq_labels.extend(('missing directory alias hardlink read delimiter stream data-pair data-close-first data-drain-first '
                    'data-nonblock prefix replace file-read file-write file-mode file-close file-publish in-place create').split())

comm_labels = ('fifo-first fifo-second missing-first missing-second conflict short-option long-option attached '
               'help help-sink version version-sink pair diagnostic-pair close-first diagnostic-close-first '
               'drain-first diagnostic-drain-first nonblock diagnostic-nonblock none one extra missing-value').split()
comm_labels.extend(f'{tag}-{mask}-{total}' for tag in ('lf','nul') for mask in range(8) for total in (0,1))
comm_labels.extend(('same empty-sep repeat shared split zero silent suppressed order-1 strict-1 ignore-1 '
                    'order-2 strict-2 ignore-2 paired-order paired-strict missing directory alias read stream data-pair data-close-first '
                    'data-drain-first data-nonblock prefix total replace').split())

paste_labels = ('short-option long-option attached help help-sink version version-sink pair diagnostic-pair '
                'close-first diagnostic-close-first drain-first diagnostic-drain-first nonblock diagnostic-nonblock '
                'missing-list trailing empty empty-serial stdin empty-fields serial shared repeat zero both no-seps '
                'escapes cycle absent-seps bytes split missing skip directory alias').split()
for mode in ('parallel','serial'):
    paste_labels.extend(mode+'-'+tag for tag in 'read pair close-first drain-first nonblock prefix resume disconnect'.split())
paste_labels.extend('final-lf separator serial-late serial-reset parallel-reset stream'.split())

column_labels = ('table-fit table-over row-limit field-limit plain-fit plain-over rows-over preserve empty down across files '
                 'environment bad-environment keep space fields header repeat split utf8 malformed ragged '
                 'empty-separator no-table abbreviation precedence header-only late-failure invalid missing-width '
                 'zero overflow help help-sink version version-sink missing directory alias read eof replace '
                 'pair close-first drain-first nonblock prefix').split()

uuidparse_labels = ('alias-heading alias-raw alias-type alias-operand alias-version '
                    'empty aligned raw repeat end split times types variants invalid help version '
                    'column missing flag short long stat header-full read reserved padding whitespace operand-order '
                    'help-sink version-sink operand-sink stream pair close-first '
                    'drain-first nonblock prefix').split()

uuidgen_labels = ['default','random','repeat']
for mode in ('time','time-v6','time-v7'):
    uuidgen_labels.extend(mode+suffix for suffix in ('','-entropy','-fixed','-before','-first','-last','-after','-clock'))
uuidgen_labels.extend('random-clock io zero again'.split())
for mode in ('md5','sha1'):
    uuidgen_labels.extend(mode+'-'+tag for tag in 'dns url oid x500 empty bytes long hex clock'.split())
uuidgen_labels.extend(('operand mixed duplicate namespace missing-name unused odd bad empty-count count overflow '
                       'value option help help-sink version version-sink '
                       'random-pair random-close-first random-drain-first random-nonblock random-prefix '
                       'pair close-first drain-first nonblock prefix').split())

hostid_labels = [f'truncate-{n}' for n in range(4)]
hostid_labels.extend('replace zeros ones end extra invalid unknown attached help help-sink version version-sink'.split())
for order in ('pair','close-first','drain-first','nonblock'):
    hostid_labels.extend((order,'diagnostic-'+order))
hostid_labels.append('prefix')


record_names = ('paste paste uniq sort sort shuf fmt cut comm join numfmt paste paste paste nl csplit '
                'dircolors rev column xxd paste rev uuidparse md5sum cksum b2sum sha1sum sha224sum '
                'sha256sum sha384sum sha512sum').split()


def record_eof(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.extend(('BEGIN '+mode,f'RECORDS {arch} {mode} {digest}'))
            for i,name in enumerate(record_names):
                count = 2 if name in ('rev','column','xxd','uuidparse') else 4
                expected.extend(f'EFFECT {name} {i}-{j} pass' for j in range(count))
            expected.extend(('RECORD_EOF 114 0','END '+mode))
        lines = (sweep/f'{arch}-recordeof.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete recordeof evidence '+arch)


def pipelines(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for i,wrapper in enumerate((None,'rustbox-text','rustbox-primitives','rustbox-primitives')):
                for name in ('uniq','sort'):
                    digest = binaries[arch,mode,'rustbox-primitives']
                    expected.append(f'STREAM {arch} {mode} {i} {name} {wrapper or name} {digest}')
                    expected.extend(f'EFFECT {name} {i}-{down}{suffix} pass'
                                    for down in ('uniq','sort') for suffix in ('','-retry'))
                expected.extend(f'EFFECT sort {i}-merge-{tag} pass' for tag in
                                ('stdin','link','second','nul','wide','ordinary','named','separate'))
                callers = ['sort','split']+(['e2label'] if i in (0,2) else [])+['curl','wget']
                expected.extend(f'EFFECT {name} {i}-publish pass' for name in callers)
            expected.extend(('STREAM_LOCKS 82 0','END '+mode))
        lines = (sweep/f'{arch}-pipeline.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete pipeline evidence '+arch)


def defaults(sweep,binaries):
    cases = {'uniq':'group abbr explicit long short bundle empty invalid',
             'sort':'long short bundle quiet diagnose explicit empty invalid',
             'od':'long short','pr':'long short','lscpu':'long short','prlimit':'long short'}
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for name,tags in cases.items():
                wrapper = {'lscpu':'rustbox-fs','prlimit':'rustbox-env'}.get(name,'rustbox-text')
                for i,exe in enumerate((name,wrapper,'rustbox-primitives','rustbox-primitives')):
                    expected.append(f'DEFAULT {arch} {mode} {i} {name} {exe} {digest}')
                    expected.extend(f'EFFECT {name} {i}-{tag} pass' for tag in tags.split())
            expected.extend(('BARE_DEFAULTS 96 0','END '+mode))
        lines = (sweep/f'{arch}-defaults.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete defaults evidence '+arch)


def check(sweep,binaries):
    defaults(sweep,binaries)
    pipelines(sweep,binaries)
    record_eof(sweep,binaries)
    for name,total,labels in [('cat',1349,cat_labels),('sum',289,sum_labels),('tsort',372,tsort_labels),('rev',104,rev_labels),
                              ('column',96,column_labels),('paste',232,paste_labels),('comm',336,comm_labels),
                              ('uniq',416,uniq_labels),('sort',588,sort_labels),('uuidparse',76,uuidparse_labels),('uuidgen',152,uuidgen_labels),('hostid',256,hostid_labels)]:
        wrapper = {'sum':'rustbox-hash','hostid':'rustbox-env'}.get(name,'rustbox-text')
        routes = (name,'rustbox-primitives') if name in ('rev','column','uuidparse','uuidgen') else (name,wrapper,'rustbox-primitives','rustbox-primitives')
        for arch in ('aarch64','x86_64'):
            expected = []
            for mode in ('full','compact'):
                expected.append('BEGIN '+mode)
                digest = binaries[arch,mode,'rustbox-primitives']
                if name=='uuidgen':
                    fixture = sweep/'clock'/arch/mode/'rustbox-primitives'
                    variant = hashlib.sha256(fixture.read_bytes()).hexdigest() if fixture.is_file() else None
                    if not variant or variant==digest:
                        sys.exit(f'incomplete uuidgen evidence {arch}')
                    expected.append(f'CLOCK {arch} {mode} {variant}')
                for i,exe in enumerate(routes):
                    expected.append(f'{name.upper()} {arch} {mode} {i} {exe} {digest}')
                    if name=='cat':
                        expected.extend(f'EFFECT cat {i}-{j} pass' for j in range(48 if i else 1024))
                    expected.extend(f'EFFECT {name} {i}-{tag} pass' for tag in labels)
                    if name=='sum' and i==0:
                        expected.append('EFFECT sum 0-wrap pass')
                if name=='cat':
                    expected.append('EFFECT cat carry pass')
                if name=='hostid':
                    for path,readers in [('hosts','hostid who pinky curl wget'),
                                         ('resolv.conf','hostid who pinky dig host nslookup curl wget')]:
                        for case in ('read','fifo','replace'):
                            expected.extend(f'EFFECT {n} {i}-{path}-{case} pass'
                                            for n in readers.split() for i in range(4))
                    expected.extend(f'ADDRESS {i} {kind} pass'
                                    for kind in ('literal','local','missing','retry','tcp') for i in range(4))
                expected.extend([f'{name.upper()}_OPERATIONS {total} 0','END '+mode])
            lines = (sweep/f'{arch}-{name}.log').read_text().splitlines()
            if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
                sys.exit(f'incomplete {name} evidence {arch}')


def slots(sweep,binaries):
    cases = []
    for n in (254,255,256):
        cases.extend(f'{name} {i}-{n}' for i in range(4) for name in ('tsort','ptx'))
        cases.extend(f'{name} {n}' for name in ('awk','gawk','bc','flex'))
    cases.extend(('m4 macros','sed patterns','awk move','gawk move','shuf sparse'))
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for name in ('rustbox-primitives','awk','bc','flex','m4','sed'):
                expected.append(f'SLOTS {mode} {name} {binaries[arch,mode,name]}')
            expected.extend('EFFECT '+case+' pass' for case in cases)
            expected.extend(['SLOT_CASES 41 0','END '+mode])
        lines = (sweep/f'{arch}-slots.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete slots evidence '+arch)
