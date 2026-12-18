"""Require each terminal session scenario and its installed executable."""
import sys

routes = ('logname','rustbox-env logname','rustbox-primitives logname',
          'rustbox-primitives rustbox-env logname')
labels = ('missing no-terminal empty inactive unnamed other match end first width bytes '
          'partial late read sink newline replace disconnect').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for i,route in enumerate(routes):
                expected.append(f'LOGNAME {arch} {mode} {i} {route.split()[0]} {digest}')
                expected.extend(f'EFFECT logname {i}-{label} pass' for label in labels)
            expected.extend([f'LOGNAME_OPERATIONS {len(routes)*len(labels)} 0','END '+mode])
        actual = (sweep/f'{arch}-logname.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete terminal login evidence '+arch)
