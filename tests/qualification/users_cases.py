"""Require each session listing scenario and its installed executable."""
import sys

routes = ('users','rustbox-env users','rustbox-primitives users',
          'rustbox-primitives rustbox-env users')
options = ('short-option long-option attached help help-sink version version-sink '
           'pair diagnostic-pair close-first diagnostic-close-first drain-first diagnostic-drain-first '
           'nonblock diagnostic-nonblock').split()
labels = options + ('marker literal missing named-missing extra directory empty inactive live explicit dash bytes '
          'users-fifo who-fifo who--q-fifo who--m-fifo who-am-i-fifo uptime-fifo pinky-fifo '
          'two-files bad-am bad-i mine am-i mine-count mine-no-tty mine-read '
          'metadata padding named-padding padding-probe who-padding count-padding pinky-padding who-time who-boot who-minimum pinky-time uptime-padding '
          'users-probe who-probe uptime-probe count-probe denied archive-probe partial '
          'late users-read who-read uptime-read pinky-read count-read').split()
output = 'sink space middle newline named-replace live-replace named-fifo resume disconnect split truncate'.split()
dump = 'dump dump-short dump-read dump-write'.split()


def check(sweep,binaries):
    cases = [(r.split()[0],labels + (dump if i in (0,2) else []) + output) for i,r in enumerate(routes)]
    verify(sweep,binaries,'users','session listing',cases)


def check_uptime(sweep,binaries):
    checks = 'empty stale archive-stale future archive-future archive-negative archive-zero'.split()
    checks += options + ('extra missing directory short read unknown-sink partial '
                         'data-pair data-close-first data-drain-first data-nonblock').split()
    checks += ['load-'+x for x in 'valid read fifo short junk joined dot empty overflow stat replace'.split()]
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
            count = 0
            for i,(entry,checks) in enumerate(cases):
                expected.append(f'{tag} {arch} {mode} {i} {entry} {digest}')
                expected.extend(f'EFFECT {name} {i}-{key} pass' for key in checks)
                count += len(checks)
            expected.extend([f'{tag}_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-{name}.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete {label} evidence {arch}')
