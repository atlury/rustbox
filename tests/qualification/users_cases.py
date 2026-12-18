"""Require each session listing scenario and its installed executable."""
import sys

routes = ('users','rustbox-env users','rustbox-primitives users',
          'rustbox-primitives rustbox-env users')
labels = ('missing named-missing extra directory empty inactive live explicit dash bytes '
          'users-probe who-probe uptime-probe count-probe denied archive-probe partial '
          'late sink space middle newline resume disconnect split truncate').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for i,route in enumerate(routes):
                expected.append(f'USERS {arch} {mode} {i} {route.split()[0]} {digest}')
                expected.extend(f'EFFECT users {i}-{label} pass' for label in labels)
            expected.extend([f'USERS_OPERATIONS {len(routes)*len(labels)} 0','END '+mode])
        actual = (sweep/f'{arch}-users.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete session listing evidence '+arch)
