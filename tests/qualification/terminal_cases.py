"""Independent inventory of terminal command outputs and schedules."""
import sys


settings = ('dec cooked -raw raw -cooked decctlq -decctlq cbreak -cbreak tabs -tabs crt ek '
            'lcase -lcase LCASE -LCASE nl -nl evenp -evenp parity -parity oddp -oddp '
            'pass8 -pass8 litout -litout').split()


def cases(name):
    if name=='stty':
        yield from settings
        yield from ('order','sizes','queries')
        for token in ('size','speed','-a','--all'):
            yield token
            yield token+'-read'
            yield token+'-output'
        yield from ('split-speed','fail-size','fail-mixed','fail-all','fail-a')
        yield from (token+'-read' for token in settings)
        yield from ('fail-window','fail-mode','fail-output')
        for token in settings:
            yield token+'-refused-drain'
            yield token+'-refused-close'
        yield from ('size-drain','size-close','speed-drain','speed-close')
        yield from ('pipe','read','set','locked','sane','sane-high','refused-drain','refused-close')
        return
    if name=='reset':
        yield 'short'
    yield from ('empty dash operand long abbrev upper byte twice extra after many diagnostic both').split()
    actions = [('default',11 if name=='clear' else 2),('help',19)]
    if name=='clear':
        actions.append(('short',7))
    for label,size in actions:
        yield label
        yield label+'-full'
        yield from (f'{label}-{i}' for i in range(size))
        yield label+'-pty'
        if label!='default' or name=='clear':
            yield label+'-tty'
    yield from (f'invalid-{i}' for i in range(28))
    if name=='reset':
        yield from ('probe','read','set','locked','sane','sane-failed-write',
                    'restored-drain','restored-close','refused-drain','refused-close')
    for label,_ in actions+[('invalid',28)]:
        for order in ('drain','close','nonblock','signal'):
            yield label+'-'+order
    yield 'shared'


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            routes = [('clear','clear'),('clear','rustbox-primitives'),
                      ('reset','reset'),('reset','rustbox-primitives'),
                      ('stty','stty'),('stty','rustbox-env'),
                      ('stty','rustbox-primitives'),('stty','rustbox-primitives')]
            for i,(name,entry) in enumerate(routes):
                expected.append(f'TERMINAL {arch} {mode} {i} {entry} {digest}')
                expected.extend(f'EFFECT terminal {i}-{label} pass' for label in cases(name))
            expected.extend(['TERMINAL_OPERATIONS 1004 0','END '+mode])
        actual = (sweep/f'{arch}-terminal.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete terminal command evidence '+arch)
