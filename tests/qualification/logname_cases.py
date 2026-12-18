"""Require both login sources and their installed executable on each route."""
import sys
from users_cases import options

routes = ('logname','rustbox-env logname','rustbox-primitives logname',
          'rustbox-primitives rustbox-env logname')
labels = options + ('extra marker missing no-terminal empty inactive unnamed padding skip-padding other match end first width bytes '
                    'partial late read sink newline session-replace replace disconnect').split()
accounts = ('absent-id unset-id id no-tty limit zero overflow pin-error skip refill account-missing '
            'unused-account max-id unknown-id bad-id empty-id long-id id-read account-read '
            'account-sink id-fifo account-fifo session-fifo id-replace account-replace').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for i,route in enumerate(routes):
                expected.append(f'LOGNAME {arch} {mode} {i} {route.split()[0]} {digest}')
                expected.extend(f'EFFECT logname {i}-{label} pass' for label in labels)
            for i in range(len(routes)):
                expected.extend(f'EFFECT logname {i}-{label} pass' for label in accounts)
            count = len(routes)*(len(labels)+len(accounts))
            expected.extend([f'LOGNAME_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-logname.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete terminal login evidence '+arch)
