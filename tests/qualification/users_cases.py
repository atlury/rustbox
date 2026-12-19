"""Require each session listing scenario and its installed executable."""
import hashlib,sys

routes = ('users','rustbox-env users','rustbox-primitives users',
          'rustbox-primitives rustbox-env users')
options = ('short-option long-option attached help help-sink version version-sink '
           'pair diagnostic-pair close-first diagnostic-close-first drain-first diagnostic-drain-first '
           'nonblock diagnostic-nonblock').split()
labels = options + ('marker literal missing named-missing extra directory empty inactive live explicit dash bytes '
          'passwd-short passwd-long passwd-replace tty-group count-group count-stat boot-stat boot-regular explicit-group '
          'users-fifo who-fifo who--q-fifo who--m-fifo who-am-i-fifo uptime-fifo pinky-fifo').split()
labels += ['who-'+key for key in options]
labels += 'who-ambiguous who-attached-count who-extra'.split()
labels += ('two-files bad-am bad-i mine am-i mine-count mine-no-tty mine-read '
          'clock-quick clock-named clock-all clock-mine clock-late clock-sink '
          'clock-plain clock-short clock-boot clock-idle clock-pinky clock-pinky-idle '
          'metadata padding named-padding padding-probe who-padding count-padding pinky-padding who-time who-boot who-minimum pinky-time uptime-padding '
          'users-probe who-probe uptime-probe count-probe denied archive-probe partial '
          'late users-read who-read uptime-read pinky-read count-read '
          'count-live count-named who-count-empty who-count-missing who-count-all who-count-aliases '
          'who-count-interspersed who-count-dash who-count-bytes who-count-ten who-count-am-i '
          'who-count-no-tty who-count-mine-named count-names count-total count-end count-pair count-close-first '
          'count-drain-first count-nonblock count-live-replace count-named-replace').split()
labels += ['who-rows-'+key for key in (
    'short message mesg writable state write short-heading boot time runlevel process login dead '
    'users all bundle short-dead heading all-short tail sink wide signed no-idle nul trim').split()]
labels += ('rows-read rows-header rows-host rows-display rows-newline rows-end rows-suffix '
           'rows-pair rows-close-first rows-drain-first rows-nonblock rows-replace '
           'pinky-remote pinky-local pinky-select pinky-skip remote-read remote-line remote-host '
           'remote-display remote-newline remote-end remote-pair remote-close-first remote-drain-first '
           'remote-nonblock remote-replace').split()
output = 'sink space middle newline named-replace live-replace named-fifo resume disconnect split truncate count-split count-truncate boot-split boot-truncate'.split()
dump = 'dump dump-short dump-read dump-write'.split()


account_names = 'ls dir vdir getfacl setfacl chacl chown chgrp install ginstall chroot'.split()


def check_accounts(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for name in account_names:
                group = 'rustbox-env' if name=='chroot' else 'rustbox-fs'
                for i,entry in enumerate((name,'rustbox-primitives',group,'rustbox-primitives')):
                    expected.append(f'ACCOUNTS {arch} {mode} {name} {i} {entry} {digest}')
                    expected.extend(f'EFFECT {name} {i}-{label} pass' for label in ('passwd','group'))
            expected.extend(['ACCOUNT_INPUTS 88 0','END '+mode])
        lines = (sweep/f'{arch}-accounts.log').read_text().splitlines()
        if [s.rstrip() for s in lines if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete accounts evidence {arch}')


def check(sweep,binaries):
    cases = [(r.split()[0],labels + (dump if i in (0,2) else []) + output) for i,r in enumerate(routes)]
    verify(sweep,binaries,'users','session listing',cases)


def check_uptime(sweep,binaries):
    checks = 'empty stale archive-stale future archive-future archive-negative archive-zero'.split()
    checks += options + ('extra missing directory short read unknown-sink partial '
                         'data-pair data-close-first data-drain-first data-nonblock').split()
    checks += ['fifo-'+x for x in 'last future unknown cut error'.split()]
    checks += ['load-'+x for x in 'valid split limit excess read fifo short junk joined dot empty overflow tail multiply add scale stat replace replace-fifo'.split()]
    checks += [mode+'-'+source+'-replace-pid' for mode in ('live','named') for source in ('local','zone','load','db')]
    checks += ['clock-'+x for x in 'wall named-wall boot boot-write zero minute day maximum named'.split()]
    verify(sweep,binaries,'uptime','uptime',[(r.split()[0].replace('users','uptime'),checks) for r in routes])


def check_dump(sweep,binaries):
    checks = options + ('empty stdin dash full-fields named unused missing directory extra same short prefix '
                        'stat read partial data-pair data-close-first data-drain-first data-nonblock '
                        'replace resume truncate').split()
    verify(sweep,binaries,'utmpdump','utmpdump',[(name,checks) for name in ('utmpdump','rustbox-primitives')])


def verify(sweep,binaries,name,label,cases):
    tag = name.upper()
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            if name in ('users','uptime'):
                path = sweep/'clock'/arch/mode/'rustbox-primitives'
                if not path.is_file():
                    sys.exit(f'incomplete {label} evidence {arch}')
                variant = hashlib.sha256(path.read_bytes()).hexdigest()
                if variant==digest:
                    sys.exit(f'incomplete {label} evidence {arch}')
                expected.append(f'CLOCK {arch} {mode} {variant}')
            count = 0
            for i,(entry,checks) in enumerate(cases):
                expected.append(f'{tag} {arch} {mode} {i} {entry} {digest}')
                expected.extend(f'EFFECT {name} {i}-{key} pass' for key in checks)
                count += len(checks)
            expected.extend([f'{tag}_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-{name}.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete {label} evidence {arch}')
