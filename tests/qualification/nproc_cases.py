"""Independent inventory of installed processor-count checks."""
import sys


def cases():
    for index in range(4):
        for name in ('online installed restricted all-restricted override all-override ignore floor '
                     'unavailable no-sysfs full peer').split():
            yield f'{index}-{name}'
    for label in 'sparse single empty partial overlap reverse missing extra overflow limit over-limit'.split():
        for index in range(4):
            for result in ('all','available'):
                yield f'{index}-{label}-{result}'


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in ('nproc','rustbox-env','rustbox-primitives'):
                expected.append(f'NPROC {arch} {mode} {entry} rustbox-primitives {digest}')
            expected.extend(f'EFFECT nproc {label} pass' for label in cases())
            expected.extend(['NPROC_OPERATIONS 136 0','END '+mode])
        log = (sweep/f'{arch}-nproc.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete processor evidence '+arch)
