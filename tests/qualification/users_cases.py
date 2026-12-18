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
          'metadata padding named-padding padding-probe who-padding count-padding pinky-padding uptime-padding '
          'users-probe who-probe uptime-probe count-probe denied archive-probe partial '
          'late users-read who-read uptime-read pinky-read count-read').split()
output = 'sink space middle newline named-replace live-replace named-fifo resume disconnect split truncate'.split()
dump = 'dump dump-short dump-read dump-write'.split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            count = 0
            for i,route in enumerate(routes):
                expected.append(f'USERS {arch} {mode} {i} {route.split()[0]} {digest}')
                checks = labels + (dump if i in (0,2) else []) + output
                expected.extend(f'EFFECT users {i}-{label} pass' for label in checks)
                count += len(checks)
            expected.extend([f'USERS_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-users.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete session listing evidence '+arch)
