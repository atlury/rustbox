"""Independent inventory of installed environment output checks."""
import sys


def cases():
    yield from ('control repeat reject all none none-nul empty missing case mixed assignment '
                'empty-key stop posix delimiter end bundle null-missing raw raw-select default-style').split()
    for style in ('literal shell shell-always shell-escape shell-escape-always c c-maybe escape '
                  'locale clocale bogus').split():
        for prefix in ('style-','style-null-','style-named-'):
            yield prefix+style
    yield from ('tty-all','tty-named','tty-null')
    for word in ('help','version','null'):
        for width in range(1,len(word)+1):
            yield word+str(width)
            yield word+str(width)+'-arg'
    yield from ('bad unknown first version-first full-all full-named full-mixed full-help '
                'full-version no-write both bad-diagnostic').split()
    for mode,last in (('all',38),('mixed',7),('nul',7)):
        for size in (0,1,4,5,last):
            yield f'{mode}-limit{size}'
    yield from ('drain','close','nonblock')


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in ('printenv','rustbox-env','rustbox-primitives'):
                expected.append(f'PRINTENV {arch} {mode} {entry} rustbox-primitives {digest}')
            for i in range(4):
                expected.extend(f'EFFECT printenv {i}-{label} pass' for label in cases())
            expected.extend(['PRINTENV_OPERATIONS 468 0','END '+mode])
        log = (sweep/f'{arch}-printenv.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete printenv evidence '+arch)
