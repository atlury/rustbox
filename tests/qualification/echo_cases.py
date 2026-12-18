"""Independent inventory of the installed echo observations."""
import sys


def cases():
    yield from ('empty fields raw literal n repeat toggle dash double unknown invalid-byte stop-options '
                'controls cancel cancel-field escaped-cancel unmatched across hex octal short-octal '
                'hex-all octal-all many large help version abbrev multiple after-n after-e posix-empty '
                'posix-default posix-first posix-bundle posix-n posix-help posix-version posix-cancel').split()
    for kind in ('help','version','line','binary'):
        yield 'full-'+kind
        for size in ('zero','one','last'):
            yield kind+'-'+size
    yield from ('both','quiet','quiet-stop','drain','close','nonblock','signal')


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in ('echo','rustbox-text','rustbox-primitives'):
                expected.append(f'ECHO {arch} {mode} {entry} rustbox-primitives {digest}')
            for i in range(4):
                expected.extend(f'EFFECT echo {i}-{label} pass' for label in cases())
            expected.extend(['ECHO_OPERATIONS 248 0','END '+mode])
        log = (sweep/f'{arch}-echo.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete echo evidence '+arch)
