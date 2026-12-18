"""Bind complete decimal parsing, wait and lock evidence to both providers."""
import sys

entries = ('printf','seq','m4','sleep','timeout','watch','flock','rustbox-text','rustbox-env','rustbox-primitives')


def labels():
    for i in range(4):
        yield 'printf',f'{i}-values'
        yield 'seq',f'{i}-one'
        yield 'seq',f'{i}-end'
    yield 'm4','values'
    for i in range(4):
        for token in ('one','half','plain'):
            yield 'sleep',f'{i}-{token}'
        for token in ('padded','plain'):
            yield 'sleep',f'{i}-wait-{token}'
            yield 'timeout',f'{i}-{token}'
        yield 'timeout',f'{i}-fraction'
        for token in ('one','half','plain'):
            yield 'watch',f'{i}-{token}'
        for token in ('padded','plain'):
            yield 'flock',f'{i}-{token}'


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for entry in entries:
                provider = 'm4' if entry=='m4' else 'rustbox-primitives'
                digest = binaries[arch,mode,provider]
                expected.append(f'DECIMAL {arch} {mode} {entry} {provider} {digest}')
            expected.extend(f'EFFECT {cmd} {label} pass' for cmd,label in labels())
            expected.extend(['DECIMAL_OPERATIONS 65 0','END '+mode])
        actual = (sweep/f'{arch}-decimal.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete decimal evidence '+arch)
