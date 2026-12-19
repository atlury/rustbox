"""Check that damaged evidence cannot produce a per-applet report."""
import csv
from io import StringIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sweep,models,stage = (Path(p).resolve(strict=True) for p in sys.argv[1:])
review = Path(__file__).with_name('review.py')
rejected = 0


def check(folder,reason=None,proofs=models):
    global rejected
    p = subprocess.run([sys.executable,review,folder,proofs,stage],capture_output=True,text=True,timeout=30)
    if reason:
        if p.returncode!=1 or p.stdout or not p.stderr.startswith(reason):
            sys.exit(f'expected rejection for {reason}, received {p.returncode} {p.stderr}')
        rejected += 1
    elif p.returncode or p.stderr or len(list(csv.DictReader(StringIO(p.stdout))))!=310:
        sys.exit('invalid baseline '+p.stderr)


check(sweep)
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    for name in ('EchoDelivery','ProcessorSample','Printenv','ContextRead','EncodingPipe','RadixDecode','FlushBatch','CodecBatch','LinkMetadata','MoveBatch','MoveExchange','StageFailure','EntryRace','WriterProgress','DeniedPeer','DirectoryOperand'):
        (root/name).symlink_to(models/name)
        for log in models.glob(name+'.*.log'):
            if name in ('EchoDelivery','ProcessorSample','Printenv','ContextRead','EncodingPipe','RadixDecode','FlushBatch','CodecBatch','LinkMetadata','StageFailure','MoveExchange','MoveBatch'):
                (root/log.name).write_bytes(log.read_bytes())
            else:
                (root/log.name).symlink_to(log)
    for name,tags in [('EchoDelivery',('tlc','Replace','Stuck')),
                      ('ProcessorSample',('tlc','Replace','Stuck')),
                      ('Printenv',('tlc','Replace','Stuck')),
                      ('ContextRead',('tlc','Replace','Stuck')),
                      ('EncodingPipe',('tlc','Stuck','Write')),
                      ('RadixDecode',('tlc','RejectHex','SkipNul','FlushPrefix','Stuck')),
                      ('FlushBatch',('tlc','Pinned','ReleaseAll','Stuck')),
                      ('CodecBatch',('tlc','JoinAll','InOrder','Stuck')),
                      ('StageFailure',('tlc','Private','Times','Replace','Stuck')),
                      ('LinkMetadata',('tlc','Replace','Referent','Ownership','Stuck')),
                      ('MoveBatch',('tlc','Replace','Lost','Redirect','Stuck')),
                      ('MoveExchange',('tlc','Replace','Undo','Redirect','Stuck'))]:
        for tag in tags:
            log = root/f'{name}.{tag}.log'
            valid = log.read_bytes()
            log.write_text('missing evidence')
            check(sweep,'missing model result '+name+' '+tag,root)
            log.write_bytes(valid)
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    for arch in ('aarch64','x86_64'):
        log = arch+'-nproc.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('NPROC '+arch+' compact nproc rustbox-primitives ',
                       'NPROC '+arch+' full rustbox-env rustbox-primitives ',
                       'nproc 1-all-restricted pass','nproc 0-all-override pass','nproc 2-sparse-all pass',
                       'nproc 0-affinity-default pass','nproc 1-affinity-minimum pass',
                       'nproc 2-affinity-ignore pass','nproc 3-affinity-retry pass',
                       'nproc 0-affinity-all pass','nproc 1-affinity-all-ignore pass',
                       'nproc 0-present-fifo-available pass','nproc 1-present-fifo-all pass',
                       'nproc 2-present-fifo-help pass','nproc 3-present-fifo-version pass',
                       'nproc 0-present-fifo-invalid pass','nproc 1-present-replace pass',
                       'nproc 0-unavailable pass','nproc 3-peer pass','nproc 1-partial-all pass',
                       'nproc 2-over-limit-all pass','nproc 3-full pass','nproc 2-minimum pass',
                       'nproc 0-bad-limit pass','nproc 1-bad-list pass','nproc 3-parent-default pass',
                       'nproc 0-child-ignore pass','nproc 1-fraction-default pass','nproc 0-conflict pass',
                       'nproc 2-quota-bad-period-available pass','nproc 3-quota-too-large-all pass',
                       'nproc 2-quota-tighten pass','nproc 3-quota-relax pass',
                       'nproc 0-bad-quota-help pass','nproc 2-bad-quota-ignore pass',
                       'nproc 1-cli-ignore6-missing pass','nproc 2-cli-huge pass',
                       'nproc 0-cli-version-limit303 pass','nproc 1-cli-wide-limit20 pass',
                       'nproc 3-cli-diagnostic-close pass','nproc 0-cli-default-nonblock pass'):
            if marker not in source:
                sys.exit('missing control marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete processor evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        for suite,markers in (
            ('getconf',('GETCONF '+arch+' full getconf ','GETCONF '+arch+' compact rustbox-env ',
                        'GETCONF '+arch+' full rustbox-primitives ','getconf 0-_PHYS_PAGES-fault pass',
                        'getconf 1-_AVPHYS_PAGES-fault pass','getconf 2-_NPROCESSORS_CONF-fault pass',
                        'getconf 3-_NPROCESSORS_ONLN-fault pass','getconf 0-_NPROCESSORS_ONLN-one pass',
                        'getconf 1-PIPE_BUF pass','getconf 2-short pass','getconf 3-resume pass',
                        'getconf 2-close pass','getconf 1-absent pass')),
            ('hostname',('HOSTNAME '+arch+' full hostname ','HOSTNAME '+arch+' compact rustbox-env ',
                         'HOSTNAME '+arch+' compact rustbox-primitives ','hostname 0-confine-read pass',
                         'hostname 1-confine-set pass','hostname 2-uname pass','hostname 3-set pass',
                         'hostname 0-limit-read pass','hostname 1-long pass','hostname 2-prefix pass',
                         'hostname 0-trailing pass','hostname 1-dash-end pass','hostname 2-empty-end pass',
                         'hostname 3-double-end pass','hostname 2-post-extra pass',
                         'hostname 3-reader-resume pass','hostname 0-denied-close pass')),
            ('timeout',('TIMER '+arch+' full timeout ','TIMER '+arch+' compact rustbox-env ',
                        'TIMER '+arch+' compact rustbox-primitives ','timeout 0-group-grace-drain pass',
                        'timeout 1-foreground-grace-drain pass','timeout 2-group-kill-drain pass',
                        'timeout 3-foreground-grace-disconnect pass','timeout 0-group-grace-nonblock pass',
                        'timeout 1-writer pass','timeout 2-expiry pass','timeout 3-session pass','timeout 0-tty pass')),
            ('capture',('CAPTURE '+arch+' full watch ','CAPTURE '+arch+' compact m4 ',
                        'watch 0-direct pass','watch 1-shell pass','watch 2-direct-ok pass','watch 3-shell-ok pass',
                        'ldd 1 pass','curl 2 pass','wget 3 pass','m4 capture pass','m4 capture-ok pass',
                        'watch 2-write pass','flock 0-write pass','time 2-126 pass','run-parts 0-127 pass',
                        'find 1-memory pass','xargs 3-write pass',
                        'xargs 0-empty pass','xargs 1-eof pass','xargs 2-skip pass','xargs 3-exact pass')),
            ('flock',('LOCK '+arch+' full flock ','LOCK '+arch+' compact rustbox-env ',
                      'LOCK '+arch+' compact rustbox-primitives ','flock 0-nonblock pass','flock 1-timed pass',
                      'flock 2-metadata pass','flock 3-reopen pass','flock 1-create pass','flock 2-conflict pass',
                      'flock 0-replace pass','flock 3-lease pass','CLOCK '+arch+' full ',
                      'flock 0-bsd-after pass','flock 1-ofd-release pass','flock 2-bsd-deadline pass',
                      'flock 3-ofd-timed pass','flock 0-exec pass','flock 1-retry pass',
                      'flock 2-bsd-error-fork pass','flock 3-ofd-error-exec pass','flock 0-bsd-error-pipe pass',
                      'flock 1-ofd-error-output pass','flock 2-bsd-kill-close pass','flock 3-ofd-exit-exec pass'))):
            log = arch+'-'+suite+'.log'
            for item in sweep.iterdir():
                if item.name!=log:
                    (root/item.name).symlink_to(item)
            source = (sweep/log).read_text()
            for marker in markers:
                if marker not in source:
                    sys.exit('missing '+suite+' marker '+marker)
                (root/log).write_text(source.replace(marker,marker+'X',1))
                check(root,'incomplete '+suite+' evidence '+arch)
            for item in root.iterdir():
                item.unlink()
        log = arch+'-sleep.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('PAUSE '+arch+' compact sleep rustbox-primitives ',
                       'PAUSE '+arch+' full rustbox-env rustbox-primitives ',
                       'PAUSE '+arch+' compact rustbox-primitives rustbox-primitives ',
                       'PAUSE '+arch+' compact rustbox-fs ','PAUSE '+arch+' full tail ',
                       'INTERRUPT '+arch+' compact ','sleep 1-interrupt pass','sleep 2-interrupt-cancel pass',
                       'sleep 0-resume pass','sleep 1-stop pass','sleep 2-drain pass','sleep 3-disconnect pass',
                       'sleep 0-nonblock pass','sleep 1-prefix pass','free 2-resume pass','vmstat 1-resume pass',
                       'top 0-resume pass','iostat 1-resume pass','tail 3-resume pass','watch 1-resume pass',
                       'sleep 0-invalid pass','sleep 1-zero pass','sleep 2-whole pass',
                       'sleep 3-nano pass','sleep 1-carry pass','sleep 2-saturate pass','sleep 3-cancel pass'):
            if marker not in source:
                sys.exit('missing wait marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete sleep evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-decimal.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('DECIMAL '+arch+' compact m4 m4 ',
                       'DECIMAL '+arch+' full rustbox-primitives rustbox-primitives ',
                       'printf 0-values pass','seq 1-one pass','seq 3-end pass','m4 values pass',
                       'timeout 1-padded pass','sleep 2-wait-padded pass','watch 3-half pass',
                       'flock 0-padded pass','flock 2-plain pass','sleep 1-wait-plain pass'):
            if marker not in source:
                sys.exit('missing decimal marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete decimal evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-hexfloat.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('HEXFLOAT '+arch+' compact m4 m4 ',
                       'HEXFLOAT '+arch+' full rustbox-text rustbox-primitives ',
                       'printf 0-scale pass','seq 1-first pass','seq 3-step pass','m4 format pass',
                       'm4 above-left pass','m4 above-right pass','m4 long-left pass','m4 long-right pass',
                       'timeout 1-scale pass','sleep 2-scale pass','watch 3-power pass','sleep 1-decimal pass'):
            if marker not in source:
                sys.exit('missing hexadecimal scale marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete hexadecimal scale evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-hexargs.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('HEX_ARGUMENTS '+arch+' compact 4096','HEX_ROUTE printf 1 rustbox-text ',
                       'seq 0-edge pass','sleep 1-over pass','timeout 2-long pass','watch 3-edge pass'):
            if marker not in source:
                sys.exit('missing hexadecimal argument marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete hexadecimal argument evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-terminal.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('TERMINAL '+arch+' compact 1 rustbox-primitives ','TERMINAL '+arch+' full 2 reset ',
                       'terminal 0-short-pty pass','terminal 1-default-10 pass','terminal 2-sane pass',
                       'terminal 3-sane-failed-write pass','terminal 2-invalid-27 pass','terminal 1-shared pass',
                       'terminal 2-probe pass','terminal 3-read pass','terminal 2-set pass',
                       'terminal 4-sane pass','terminal 5-read pass','terminal 6-set pass','terminal 7-sane-high pass',
                       'terminal 2-locked pass','terminal 3-restored-close pass','terminal 2-refused-drain pass',
                       'terminal 4-dec pass','terminal 5--cooked pass','terminal 6-order pass','terminal 7-sizes pass',
                       'terminal 4-fail-all pass','terminal 5-fail-mixed pass','terminal 6-fail-window pass',
                       'terminal 7-fail-mode pass','terminal 4-fail-output pass',
                       'terminal 4--raw-read pass','terminal 7-decctlq-refused-close pass',
                       'terminal 5--litout pass','terminal 6--LCASE-refused-drain pass','terminal 4-oddp pass',
                       'terminal 4-fail-a pass','terminal 5-split-speed pass','terminal 6-size-close pass',
                       'terminal 7-speed-drain pass','terminal 4---all-output pass',
                       'terminal 4-pipe pass','terminal 5-locked pass','terminal 7-refused-close pass',
                       'terminal 0-invalid-signal pass','terminal 3-default-nonblock pass'):
            if marker not in source:
                sys.exit('missing terminal command marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete terminal command evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        for suite,markers in {
            'cat': ('CAT '+arch+' compact 1 rustbox-text ','cat 0-1023 pass','cat 3-47 pass',
                       'cat 0-same pass','cat 2-late pass','cat 3-resume pass','cat 1-disconnect pass',
                       'cat 2-visible-prefix pass','cat 1-pending-pair pass','cat carry pass'),
            'sum': ('SUM '+arch+' compact 1 rustbox-hash ','sum 0-wrap pass','sum 2-s-cksum pass',
                       'sum 3-r-late pass','sum 1-s-prefix pass','sum 0-resume pass','sum 3-disconnect pass'),
            'mcookie': ('MCOOKIE compact rustbox-primitives ','mcookie 0-empty pass','mcookie 1-io pass',
                       'mcookie 0-close-first pass','mcookie 1-prefix pass'),
            'hostid': ('HOSTID '+arch+' compact 1 rustbox-env ','hostid 0-replace pass','hostid 3-truncate-3 pass',
                       'hostid 2-zeros pass','hostid 1-extra pass','hostid 0-version-sink pass',
                       'hostid 3-prefix pass','hostid 2-diagnostic-nonblock pass','hostid 1-close-first pass',
                       'hostid 0-hosts-read pass','who 1-hosts-fifo pass','pinky 3-resolv.conf-read pass',
                       'curl 2-hosts-fifo pass','wget 0-resolv.conf-fifo pass','dig 1-resolv.conf-read pass',
                       'host 2-resolv.conf-read pass','nslookup 3-resolv.conf-fifo pass',
                       'who 0-hosts-replace pass','wget 3-resolv.conf-replace pass',
                       'ADDRESS 0 literal pass','ADDRESS 1 local pass','ADDRESS 2 retry pass','ADDRESS 3 tcp pass'),
            'accounts': ('ACCOUNTS '+arch+' compact ls 2 rustbox-fs ','ginstall 3-passwd pass',
                         'chroot 2-group pass','chacl 0-group pass','dir 1-passwd pass','chown 3-group pass'),
            'zones': ('ZONES '+arch+' compact date 2 rustbox-env ', 'uptime 0-localtime pass',
                      'CLOCK '+arch+' compact ','uptime 1-first pass','who 2-footer pass','pinky 0-no-footer pass',
                      'uptime 1-year pass','date 2-early-0 pass','date 3-late--1 pass','date 0-finish-0 pass',
                      'date 1-before pass','date 2-at pass','date 3-after pass','cal 0-first pass','ncal 1-footer pass',
                      'find 3-localtime pass','stat 1-localtime pass','date 2-locale pass',
                      'date 0-minute pass','date 1-rules pass','date 2-start pass','date 3-end pass',
                      'who 2-second pass','uptime 1-hour pass','date 0-batch pass','date 3-replace pass','ncal 1-localtime pass'),
            'uptime': ('UPTIME '+arch+' compact 1 rustbox-env ','uptime 3-stale pass',
                       'uptime 0-future pass','uptime 2-archive-stale pass','uptime 1-archive-future pass',
                       'uptime 0-archive-negative pass','uptime 3-archive-zero pass',
                       'CLOCK '+arch+' full ','uptime 0-clock-wall pass','uptime 1-clock-boot pass',
                       'uptime 3-clock-named pass','uptime 2-clock-maximum pass',
                       'uptime 0-attached pass','uptime 1-extra pass','uptime 2-diagnostic-close-first pass',
                       'uptime 2-partial pass','uptime 1-data-nonblock pass','uptime 3-unknown-sink pass',
                       'uptime 0-load-limit pass','uptime 1-load-excess pass','uptime 2-load-replace-fifo pass',
                       'uptime 0-fifo-last pass','uptime 1-fifo-future pass','uptime 2-fifo-unknown pass',
                       'uptime 3-fifo-cut pass','uptime 0-fifo-error pass',
                       'uptime 0-live-local-replace-pid pass','uptime 1-live-zone-replace-pid pass',
                       'uptime 2-live-load-replace-pid pass','uptime 3-live-db-replace-pid pass',
                       'uptime 3-named-local-replace-pid pass','uptime 2-named-zone-replace-pid pass',
                       'uptime 1-named-load-replace-pid pass','uptime 0-named-db-replace-pid pass',
                       'uptime 3-load-split pass','uptime 0-load-tail pass','uptime 0-load-dot pass','uptime 1-load-replace pass','uptime 2-load-fifo pass',
                       'uptime 3-load-read pass','uptime 0-load-stat pass','uptime 2-load-junk pass'),
            'utmpdump': ('UTMPDUMP '+arch+' compact 1 rustbox-primitives ','utmpdump 0-stdin pass',
                         'utmpdump 1-dash pass','utmpdump 1-same pass','utmpdump 0-replace pass',
                         'utmpdump 0-read pass','utmpdump 1-partial pass','utmpdump 0-resume pass',
                         'utmpdump 1-truncate pass','utmpdump 1-data-nonblock pass'),
            'recordeof': ('RECORDS '+arch+' compact ','paste 0-0 pass','paste 12-3 pass','paste 20-2 pass',
                          'rev 17-1 pass','rev 21-0 pass','column 18-0 pass','uuidparse 22-1 pass',
                          'dircolors 16-3 pass','csplit 15-1 pass','sha512sum 30-3 pass','RECORD_EOF 114 0'),
            'defaults': ('DEFAULT '+arch+' compact 1 sort rustbox-text ','uniq 0-group pass',
                         'uniq 1-long pass','uniq 2-short pass','uniq 3-bundle pass','uniq 0-empty pass',
                         'sort 0-long pass','sort 1-short pass','sort 2-quiet pass','sort 3-diagnose pass',
                         'sort 0-invalid pass','od 0-long pass','pr 1-short pass','lscpu 2-long pass',
                         'prlimit 3-short pass','BARE_DEFAULTS 96 0'),
            'pipeline': ('STREAM '+arch+' compact 3 sort rustbox-primitives ','sort 0-uniq pass',
                         'sort 3-sort pass','uniq 1-uniq pass','uniq 2-sort pass','sort 0-sort-retry pass',
                         'uniq 3-sort-retry pass','sort 0-merge-stdin pass','sort 1-merge-link pass',
                         'sort 2-merge-second pass','sort 3-merge-nul pass','sort 0-merge-wide pass',
                         'sort 1-merge-ordinary pass','sort 2-merge-named pass','sort 3-merge-separate pass',
                         'sort 0-publish pass','split 1-publish pass','e2label 2-publish pass',
                         'curl 3-publish pass','wget 0-publish pass','STREAM_LOCKS 82 0'),
            'sort': ('SORT '+arch+' compact 3 rustbox-primitives ','sort 0-lf pass','sort 1-nul pass',
                     'sort 2-large pass','sort 0-mixed pass','sort 3-many pass','sort 3-scratch pass',
                     'sort 0-one pass','sort 1-ordinary pass','sort 2-check pass','sort 3-names pass',
                     'sort 0-stable pass','sort 1-terminal pass','sort 0-read pass','sort 1-alias pass',
                     'sort 0-order-later pass','sort 1-order-unique pass','sort 3-order-quiet pass',
                     'sort 1-order-merge pass','sort 2-order-output pass','sort 1-order-read pass',
                     'sort 0-order-early pass','sort 3-order-late pass','sort 2-order-replace pass',
                     'sort 2-order-key-unique pass','sort 3-order-nonblock pass',
                     'sort 0-scratch-stable pass','sort 1-scratch-unique pass','sort 2-scratch-reverse pass',
                     'sort 3-scratch-inline pass','sort 0-scratch-spill pass','sort 1-scratch-merge-32 pass',
                     'sort 2-scratch-merge-33 pass','sort 3-scratch-merge-65 pass','sort 0-scratch-read pass',
                     'sort 1-scratch-file-read pass','sort 2-scratch-write pass','sort 3-scratch-file-write pass',
                     'sort 0-scratch-pair pass','sort 1-bytes-0-raw pass','sort 2-bytes-15-s pass',
                     'sort 3-bytes-31-u pass','SORT_OPERATIONS 588 0'),
            'uniq': ('UNIQ '+arch+' compact 3 rustbox-primitives ','uniq 0-lf-Du pass',
                     'uniq 1-nul-g-both pass','uniq 3-combined pass','uniq 2-rotate pass',
                     'uniq 1-stream pass','uniq 2-replace pass','uniq 2-delimiter pass','uniq 0-prefix pass',
                     'uniq 3-file-read pass','uniq 1-file-write pass','uniq 0-file-close pass',
                     'uniq 1-file-mode pass','uniq 2-file-publish pass','uniq 0-in-place pass',
                     'uniq 3-create pass','UNIQ_OPERATIONS 416 0'),
            'comm': ('COMM '+arch+' compact 3 rustbox-primitives ','comm 0-fifo-first pass',
                     'comm 2-fifo-second pass','comm 1-missing-first pass','comm 3-missing-second pass',
                     'comm 0-conflict pass','comm 3-nul-7-1 pass','comm 1-lf-0-0 pass',
                     'comm 2-shared pass','comm 1-strict-2 pass','comm 3-prefix pass','comm 3-total pass',
                     'comm 2-paired-order pass','comm 0-paired-strict pass',
                     'comm 1-stream pass','comm 2-replace pass','comm 0-data-nonblock pass'),
            'paste': ('PASTE '+arch+' compact 3 rustbox-primitives ','paste 2-missing-list pass',
                      'paste 1-escapes pass','paste 3-shared pass','paste 0-split pass','paste 2-zero pass',
                      'paste 1-serial-reset pass','paste 3-parallel-reset pass','paste 0-serial-late pass',
                      'paste 0-parallel-read pass','paste 2-serial-prefix pass','paste 1-serial-resume pass',
                      'paste 1-parallel-disconnect pass','paste 3-final-lf pass','paste 0-stream pass'),
            'column': ('COLUMN '+arch+' compact 1 rustbox-primitives ','column 0-table-fit pass',
                       'column 1-table-over pass','column 0-plain-fit pass','column 0-plain-over pass',
                       'column 1-rows-over pass','column 1-field-limit pass','column 0-row-limit pass',
                       'column 1-preserve pass','column 0-across pass',
                       'column 0-header pass','column 1-utf8 pass','column 0-replace pass',
                       'column 1-read pass','column 0-eof pass','column 1-nonblock pass','column 0-prefix pass'),
            'uuidgen': ('UUIDGEN '+arch+' compact 0 uuidgen ','CLOCK '+arch+' compact ',
                        'uuidgen 0-default pass','uuidgen 1-time-fixed pass','uuidgen 0-time-v6-clock pass',
                        'uuidgen 1-time-v7-entropy pass','uuidgen 0-zero pass','uuidgen 1-md5-hex pass',
                        'uuidgen 0-sha1-x500 pass','uuidgen 0-overflow pass','uuidgen 1-duplicate pass',
                        'uuidgen 0-time-before pass','uuidgen 1-time-v6-last pass','uuidgen 0-time-v7-after pass',
                        'uuidgen 1-random-prefix pass','uuidgen 0-random-pair pass',
                        'uuidgen 1-version-sink pass','uuidgen 0-close-first pass','uuidgen 1-prefix pass'),
            'uuidparse': ('UUIDPARSE '+arch+' compact 1 rustbox-primitives ','uuidparse 0-alias-heading pass',
                          'uuidparse 1-alias-raw pass','uuidparse 0-alias-type pass','uuidparse 1-alias-operand pass',
                          'uuidparse 1-stat pass','uuidparse 0-times pass','uuidparse 1-variants pass','uuidparse 0-read pass',
                          'uuidparse 1-reserved pass','uuidparse 0-padding pass','uuidparse 1-operand-order pass',
                          'uuidparse 0-whitespace pass','uuidparse 0-version-sink pass','uuidparse 1-operand-sink pass',
                          'uuidparse 1-stream pass','uuidparse 1-prefix pass','uuidparse 0-nonblock pass'),
            'rev': ('REV '+arch+' compact 1 rustbox-primitives ','rev 0-files pass','rev 0-scalars pass','rev 0-split2 pass',
                    'rev 1-zero-utf8 pass','rev 1-later pass','rev 1-prefix pass','rev 0-resume pass',
                    'rev 0-late pass','rev 1-disconnect pass','rev 0-alias pass','rev 1-diagnostic-close-first pass',
                    'rev 1-stream-nul pass','rev 0-stream-line pass','rev 0-prefix-flag pass','rev 1-mixed pass'),
            'slots': ('SLOTS full rustbox-primitives ','SLOTS compact awk ','tsort 0-255 pass',
                      'ptx 3-256 pass','gawk move pass','bc 256 pass','flex 255 pass','m4 macros pass',
                      'sed patterns pass','shuf sparse pass'),
            'tsort': ('TSORT '+arch+' compact 1 rustbox-text ','tsort 0-63 pass',
                      'tsort 1-file pass','tsort 2-read pass','tsort 3-drain-first pass','tsort 0-prefix pass',
                      'tsort 2-chain pass','tsort 3-help-sink pass','tsort 1-late pass','tsort 2-cycle-prefix pass',
                      'tsort 0-cycle-close-first pass','tsort 1-resume pass','tsort 3-disconnect pass'),
        }.items():
            log = f'{arch}-{suite}.log'
            for item in sweep.iterdir():
                if item.name!=log:
                    (root/item.name).symlink_to(item)
            source = (sweep/log).read_text()
            for marker in markers:
                if marker not in source:
                    sys.exit('missing '+suite+' marker '+marker)
                (root/log).write_text(source.replace(marker,marker+'X',1))
                check(root,f'incomplete {suite} evidence {arch}')
            for item in root.iterdir():
                item.unlink()
        log = arch+'-users.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('USERS '+arch+' compact 1 rustbox-env ','USERS '+arch+' full 3 rustbox-primitives ',
                       'users 1-who-help pass','users 3-who-version-sink pass','users 2-who-diagnostic-drain-first pass',
                       'users 0-who-ambiguous pass','users 1-who-extra pass','users 2-who-attached-count pass',
                       'users 0-who-rows-all pass','users 1-who-rows-short-heading pass','users 2-who-rows-state pass',
                       'users 3-who-rows-tail pass','users 1-who-rows-sink pass','users 0-who-rows-bundle pass',
                       'users 0-who-rows-wide pass','users 2-who-rows-signed pass','users 1-who-rows-no-idle pass',
                       'users 3-who-rows-nul pass','users 1-who-rows-trim pass',
                       'users 2-rows-replace pass','users 0-rows-read pass','users 1-rows-host pass',
                       'users 3-rows-end pass','users 2-rows-close-first pass','users 0-rows-nonblock pass',
                       'users 1-boot-split pass','users 3-boot-truncate pass',
                       'users 0-rows-display pass','users 2-rows-suffix pass','users 1-rows-newline pass',
                       'users 2-pinky-select pass','users 1-pinky-local pass','users 3-pinky-skip pass',
                       'users 3-remote-read pass','users 2-remote-line pass','users 1-remote-display pass',
                       'users 0-remote-replace pass','users 1-remote-drain-first pass','users 2-remote-end pass',
                       'users 3-who-count-all pass','users 2-who-count-aliases pass','users 0-who-count-ten pass',
                       'users 1-who-count-bytes pass','users 2-who-count-missing pass','users 3-who-count-empty pass',
                       'users 0-who-count-am-i pass','users 3-who-count-mine-named pass','users 1-who-count-no-tty pass',
                       'CLOCK '+arch+' full ','users 0-clock-quick pass','users 3-clock-named pass',
                       'users 2-clock-mine pass','users 1-clock-boot pass','users 0-clock-idle pass',
                       'users 3-clock-pinky pass','users 1-clock-pinky-idle pass','users 2-clock-short pass',
                       'users 1-count-live-replace pass','users 2-count-named-replace pass',
                       'users 3-count-close-first pass','users 0-count-nonblock pass','users 2-count-total pass',
                       'users 1-count-split pass','users 3-count-truncate pass',
                       'users 1-literal pass','users 0-help-sink pass','users 2-diagnostic-close-first pass',
                       'users 3-named-replace pass','users 0-users-fifo pass','users 1-who-fifo pass',
                       'users 2-who--q-fifo pass','users 3-who--m-fifo pass','users 0-who-am-i-fifo pass',
                       'users 1-uptime-fifo pass','users 2-pinky-fifo pass',
                       'users 1-two-files pass','users 0-bad-am pass','users 2-bad-i pass',
                       'users 0-mine pass','users 3-am-i pass','users 1-mine-count pass',
                       'users 1-mine-no-tty pass','users 2-mine-read pass',
                       'users 0-metadata pass','users 2-live-replace pass','users 3-named-fifo pass',
                       'users 0-padding pass','users 1-named-padding pass','users 2-padding-probe pass',
                       'users 3-who-padding pass','users 0-count-padding pass','users 1-pinky-padding pass',
                       'users 2-uptime-padding pass','users 1-who-time pass','users 2-who-boot pass',
                       'users 0-pinky-time pass','users 3-who-minimum pass',
                       'users 0-live pass','users 1-explicit pass','users 2-split pass',
                       'users 3-truncate pass','users 2-middle pass','users 1-resume pass',
                       'users 1-passwd-short pass','users 2-passwd-replace pass','users 3-count-stat pass',
                       'users 0-boot-stat pass','users 1-tty-group pass','users 0-explicit-group pass',
                       'users 0-disconnect pass','users 1-users-probe pass','users 2-who-probe pass',
                       'users 0-uptime-probe pass','users 3-count-probe pass','users 1-denied pass',
                       'users 2-archive-probe pass','users 0-users-read pass','users 1-who-read pass',
                       'users 2-count-read pass','users 3-uptime-read pass','users 0-pinky-read pass',
                       'users 2-dump-read pass','users 0-dump-short pass','users 2-dump-write pass'):
            if marker not in source:
                sys.exit('missing session listing marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete session listing evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-logname.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('LOGNAME '+arch+' compact 1 rustbox-env ','LOGNAME '+arch+' full 3 rustbox-primitives ',
                       'logname 0-session-replace pass','logname 1-refill pass','logname 2-pin-error pass',
                       'logname 3-limit pass','logname 0-extra pass','logname 3-diagnostic-nonblock pass',
                       'logname 0-padding pass','logname 1-skip-padding pass',
                       'logname 0-late pass','logname 1-first pass','logname 2-newline pass',
                       'logname 3-replace pass','logname 3-disconnect pass','logname 2-read pass',
                       'logname 0-id-read pass','logname 1-account-read pass','logname 2-long-id pass',
                       'logname 3-id-fifo pass','logname 0-account-fifo pass','logname 1-session-fifo pass',
                       'logname 2-id-replace pass','logname 3-account-replace pass'):
            if marker not in source:
                sys.exit('missing terminal login marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete terminal login evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-echo.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('ECHO '+arch+' compact rustbox-text rustbox-primitives ',
                       'echo 0-empty pass','echo 1-after-n pass','echo 3-posix-default pass',
                       'echo 2-hex-all pass','echo 1-octal-all pass','echo 2-cancel-field pass',
                       'echo 3-help-last pass','echo 0-binary-one pass','echo 1-both pass',
                       'echo 2-drain pass','echo 1-close pass','echo 0-nonblock pass','echo 3-signal pass'):
            if marker not in source:
                sys.exit('missing echo control marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete echo evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-printenv.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('PRINTENV '+arch+' compact printenv rustbox-primitives ',
                       'PRINTENV '+arch+' full rustbox-env rustbox-primitives ',
                       'printenv 0-repeat pass','printenv 3-reject pass','printenv 1-stop pass',
                       'printenv 2-style-bogus pass','printenv 3-raw pass','printenv 0-mixed-limit5 pass',
                       'printenv 3-tty-named pass','printenv 1-close pass','printenv 2-nonblock pass'):
            if marker not in source:
                sys.exit('missing control marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete printenv evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-context.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('CONTEXT '+arch+' compact pwd rustbox-primitives ',
                       'CONTEXT '+arch+' full tty rustbox-primitives ',
                       'pwd 3-last-l pass','pwd 1-dot-end pass','pwd 2-before pass',
                       'pwd deleted-L pass','pwd length4096 pass','pwd 0-limit1 pass',
                       'tty 0-probe pass','tty 1-probe--quiet pass','tty 2-probe-diag pass',
                       'tty 1-peer pass','tty 2-missing-silent pass','tty 3-missing-diag pass','tty 0-close pass'):
            if marker not in source:
                sys.exit('missing control marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete directory or terminal evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-radix.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('RADIX '+arch+' compact rustbox-encode rustbox-primitives ',
                       'base32 1-base32-encode pass','base64 2-base64-decode pass',
                       'basenc 3-z85-encode pass','basenc 0-base64url-decode pass',
                       'basenc z85-tail3 pass','basenc base64url-skip47 pass',
                       'basenc base58-source-over pass','basenc base16-decode-full pass',
                       'basenc 2-base58-encode pass','basenc 3-base58-decode pass',
                       'basenc 0-alphabet-hexW pass','basenc 1-alphabet-hexZ-padded pass',
                       'basenc 3-alphabet-hex-buffer pass','basenc 2-alphabet-hex-last pass',
                       'basenc 1-alphabet-z85-nul3 pass','basenc 3-alphabet-z85-buffer pass',
                       'basenc 0-alphabet-z85-overflow pass','basenc 2-alphabet-z85-partial pass'):
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete radix evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-codec.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('RADIX '+arch+' compact basenc rustbox-primitives ',
                       'base32 1-base32-encode-alias pass','base64 2-base64-decode-rebound pass',
                       'basenc 3-z85-filtered pass','basenc 0-base32hex-negative pass',
                       'basenc 2-base58-extra pass','basenc 1-base2lsbf-rewrap pass'):
            if marker not in source:
                sys.exit('missing codec control marker '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete codec evidence '+arch)
        for item in root.iterdir():
            item.unlink()
        log = arch+'-yes.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('YES '+arch+' compact rustbox-primitives ', 'EFFECT yes 0-help pass',
                       'EFFECT yes 1-line4096-8192 pass','EFFECT yes 2-both-line pass',
                       'EFFECT yes 3-drain pass','EFFECT yes 0-nonblock pass',
                       'EFFECT yes 2-invalid-pressure pass','EFFECT yes 3-version-pressure pass'):
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete yes evidence '+arch)
        for item in root.iterdir():
            item.unlink()
    for arch in ('aarch64','x86_64'):
        log = arch+'-sync.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('SYNC '+arch+' compact rustbox-primitives ', 'EFFECT sync all-file pass',
                       'EFFECT sync file-drain pass','EFFECT sync data-close-error pass',
                       'EFFECT sync filesystem-limit pass','EFFECT sync dispatch3 pass'):
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete sync evidence '+arch)
        for item in root.iterdir():
            item.unlink()
    for arch in ('aarch64','x86_64'):
        log = arch+'-workers.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('WORKER '+arch+' compact gzip rustbox-archive ', 'EFFECT zcat denied pass',
                       'EFFECT rustbox-archive unxz-staged pass','EFFECT rustbox-compress lz4c-ordered pass'):
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete worker evidence '+arch)
        # Corrupt one byte of each format without breaking base64 or the case label.
        for alias in ('gunzip','bzip2','xzcat','unlz4','zstd'):
            tag = 'ENCODE rustbox-compress '+alias+' '
            start = source.index(tag)+len(tag)
            (root/log).write_text(source[:start]+'A'+source[start+1:])
            check(root,'invalid worker frames '+arch)
        for item in root.iterdir():
            item.unlink()
    for arch in ('aarch64','x86_64'):
        log = arch+'-compression.log'
        for item in sweep.iterdir():
            if item.name!=log:
                (root/item.name).symlink_to(item)
        source = (sweep/log).read_text()
        for marker in ('CODEC '+arch+' compact gzip rustbox-archive ', 'EFFECT gzip stdin pass',
                       'EFFECT rustbox-archive bzcat-epipe pass','EFFECT rustbox-compress lz4c-publish-peer pass',
                       'EFFECT unxz publish-late pass','EFFECT zstdcat truncated pass',
                       'EFFECT bunzip2 file-limit pass','EFFECT unzstd keep pass'):
            if source.count(marker) not in (1,2):
                sys.exit('missing compression control '+marker)
            (root/log).write_text(source.replace(marker,marker+'X',1))
            check(root,'incomplete compression evidence '+arch)
        for item in root.iterdir():
            item.unlink()
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    log = 'aarch64-branches.log'
    for item in sweep.iterdir():
        if item.name!=log:
            (root/item.name).symlink_to(item)
    source = (sweep/log).read_text()
    for item in ('defined-b pass','undefined-t-early pass','undefined-T-late pass'):
        (root/log).write_text(source.replace('sed '+item,'sed other pass',1))
        check(root,'missing branch case')
with TemporaryDirectory() as tmp:
    root = Path(tmp)
    log = 'aarch64-effects.log'
    for item in sweep.iterdir():
        if item.name not in (log,'effects.csv'):
            (root/item.name).symlink_to(item)
    source = (sweep/log).read_text()
    table = (sweep/'effects.csv').read_bytes()
    (root/'effects.csv').write_bytes(table)
    for key,reason in (
            ('STANDARD uname 226 17','incomplete standard option checks'),
            ('EFFECT mv parent-resume-state pass','missing guest case'),
            ('EFFECT install parent-out-dst pass','missing guest case'),
            ('EFFECT ginstall stage-fd-5 pass','missing guest case'),
            ('EFFECT cp stage-rebind-accept pass','missing guest case'),
            ('EFFECT cp stage-clone-raw pass','missing guest case'),
            ('EFFECT cp link-attrs-reset-owner-dangling pass','missing guest case'),
            ('EFFECT cp link-attrs-times-live pass','missing guest case'),
            ('EFFECT mv link-attrs-cross-mount-live pass','missing guest case'),
            ('EFFECT cp transfer-reset pass','missing guest case'),
            ('EFFECT mv transfer-rename pass','missing guest case'),
            ('EFFECT mv transfer-refuse pass','missing guest case'),
            ('EFFECT cp link-owner-denied pass','missing guest case'),
            ('EFFECT mv link-owner-eio pass','missing guest case'),
            ('EFFECT mv link-meta-cross-mount-live pass','missing guest case'),
            ('EFFECT cp link-meta-archive-dangling pass','missing guest case'),
            ('EFFECT cp link-meta-preserve-live pass','missing guest case'),
            ('EFFECT mv tree-batch-foreign-copy pass','missing guest case'),
            ('EFFECT mv tree-batch-both-accept pass','missing guest case'),
            ('EFFECT cp metadata-eio-dir-file pass','missing guest case'),
            ('EFFECT mv metadata-eio-dst pass','missing guest case'),
            ('EFFECT mv metadata-refused-new-live pass','missing guest case'),
            ('EFFECT mv metadata-refused-dst-dangling pass','missing guest case'),
            ('EFFECT mv stage-write-new pass','missing guest case'),
            ('EFFECT ginstall stage-write-linked pass','missing guest case'),
            ('EFFECT mv entry-tree-mix pass','missing guest case'),
            ('EFFECT mv limit-local-tree pass','missing guest case'),
            ('EFFECT mv limit-foreign-tree-refuse pass','missing guest case'),
            ('EFFECT mv limit-foreign-write pass','missing guest case'),
            ('EFFECT mv mixed-rebind-both-decline pass','missing guest case'),
            ('EFFECT mv entry-mix pass','missing guest case'),
            ('EFFECT mv mixed-foreign-copy pass','missing guest case'),
            ('EFFECT mv mixed-local-refuse pass','missing guest case'),
            ('EFFECT mv entry-empty pass','missing guest case'),
            ('EFFECT mv rebind-both-accept pass','missing guest case'),
            ('EFFECT mv exchange-file-tree pass','missing guest case'),
            ('EFFECT mv exchange-foreign pass','missing guest case'),
            ('EFFECT mv identity-directory pass','missing guest case'),
            ('EFFECT mv identity-down--no-copy pass','missing guest case'),
            ('EFFECT mv entry-dirsym pass','missing guest case'),
            ('EFFECT mv entry-foreign-v pass','missing guest case'),
            ('EFFECT cp stage-peer-close pass','missing guest case'),
            ('EFFECT install stage-open pass','missing guest case'),
            ('EFFECT link parent-resume pass','missing guest case'),
            ('EFFECT ln parent-sT-in-dst pass','missing guest case'),
            ('EFFECT ln parent-T-out-missing pass','missing guest case'),
            ('EFFECT link symlink pass','missing guest case'),
            ('EFFECT unlink arity2 pass','missing guest case'),
            ('EFFECT link entry-resume pass','missing guest case'),
            ('EFFECT hostid file-3-long-read pass','incomplete host identifier checks'),
            ('EFFECT whoami missing-uid pass','missing guest case'),
            ('GRAMMAR dirname 255 36 7','incomplete path option checks'),
            ('EFFECT basename route-rustbox-fs pass','missing guest case'),
            ('EFFECT dirname rejected-writes pass','missing guest case'),
            ('DIAGNOSTIC false --help 45','incomplete Boolean diagnostic limits'),
            ('EFFECT basename lexical-repeated-limit pass','missing guest case'),
            ('EFFECT dirname batch1 pass','missing guest case'),
            ('LIMITS true --version 299','incomplete Boolean output limits'),
            ('EFFECT rm slash-ri-symlink pass','missing guest case'),
            ('EFFECT rm late-di pass','missing guest case'),
            ('EFFECT find delete-empty/ pass','missing guest case'),
            ('EFFECT unlink slash-dir pass','missing guest case'),
            ('EFFECT unlink slash-file pass','missing guest case'),
            ('EFFECT false dispatch-direct pass','missing guest case'),
            ('PRESSURE sort nonblock-stderr 2 2 sort missing','inconsistent release order')):
        if key not in source:
            sys.exit('missing control '+key)
        # Remove the entire line, including any trailing console whitespace.
        lines = source.splitlines(keepends=True)
        i = next(i for i,line in enumerate(lines) if line.strip()==key)
        (root/log).write_text(''.join(lines[:i]+lines[i+1:]))
        check(root,reason)
    for old,new,reason in (
            ('ADVERTISE ["jq", 3,','ADVERTISE ["jq", 0,','inconsistent advertisement'),
            ('ADVERTISE ["arch", 0,','ADVERTISE ["arch", 1,','incorrect installed help'),
            ('ADVERTISE ["true", 0,','ADVERTISE ["true", 1,','incorrect installed help'),
            ('ADVERTISE ["test",','LOST ["test",','incomplete advertisement inventory')):
        if old not in source:
            sys.exit('missing advertisement control '+old)
        (root/log).write_text(source.replace(old,new,1))
        check(root,reason)
    # Even a consistent false status across all release orders must fail.
    (root/log).write_text(source.replace('info--help-stdout 0 1 true --help',
                                         'info--help-stdout 1 1 true --help'))
    check(root,'incorrect Boolean replay')
    (root/log).write_text(source)
    rows = list(csv.DictReader(StringIO(table.decode())))
    for name,field,change,reason in (
            ('objdump','sha256',lambda _: '0'*64,'installed executable mismatch'),
            ('rm','binary',lambda _: 'rust-init','installed executable mismatch'),
            ('cat','checks',lambda s: s+' wave','missing or misattributed positive case'),
            ('curl','checks',lambda s: s.replace('interface','kernel'),'missing or misattributed positive case')):
        target = next(row for row in rows if row['name']==name)
        old = target[field]
        target[field] = change(old)
        with (root/'effects.csv').open('w',newline='') as f:
            writer = csv.DictWriter(f,fieldnames=rows[0])
            writer.writeheader()
            writer.writerows(rows)
        check(root,reason)
        target[field] = old
print(f'310 rows verified and {rejected} incomplete or misattributed reports rejected')
