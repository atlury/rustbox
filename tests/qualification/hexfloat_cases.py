"""Require all shared hexadecimal scale consumers on each installed route."""
import sys

text = ('printf','seq')
timers = ('sleep','timeout','watch')
entries = (*text,*timers,'m4','rustbox-text','rustbox-env','rustbox-primitives')


def labels():
    for i in range(4):
        yield 'printf',f'{i}-scale'
        yield 'seq',f'{i}-first'
        yield 'seq',f'{i}-step'
    yield 'm4','format'
    for label in ('below','above','long'):
        for side in ('left','right'):
            yield 'm4',label+'-'+side
    for i in range(4):
        for command,tests in [('sleep','scale decimal'),('timeout','scale control'),('watch','scale power control')]:
            for label in tests.split():
                yield command,f'{i}-{label}'


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for entry in entries:
                provider = 'm4' if entry=='m4' else 'rustbox-primitives'
                digest = binaries[arch,mode,provider]
                expected.append(f'HEXFLOAT {arch} {mode} {entry} {provider} {digest}')
            expected.extend(f'EFFECT {name} {label} pass' for name,label in labels())
            expected.extend(['HEXFLOAT_OPERATIONS 47 0','END '+mode])
        actual = (sweep/f'{arch}-hexfloat.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete hexadecimal scale evidence '+arch)
