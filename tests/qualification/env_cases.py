"""Require every timeout and flock route on both Linux profiles."""
import hashlib,sys

wrappers = ('rustbox-env','rustbox-primitives')
labels = [mode+'-'+case for mode in ('foreground','group')
          for case in ('term-drain','grace-drain','kill-drain','grace-disconnect','grace-nonblock')]
labels += ['writer','expiry','session','tty']


def check(sweep,binaries):
    routes(sweep,binaries,'timeout','TIMER',56,labels)
    cases = (
        'nonblock timed shared exclusive device dangling metadata reopen directory regular '
        'symlink range create conflict expiry replace lease').split()
    cases += [name+'-'+case for name in ('bsd','ofd')
              for case in 'lock unlock quiet immediate after release begin end measured deadline timed'.split()]
    cases += 'fork exec busy zero retry'.split()
    for kind in ('bsd','ofd'):
        cases += [f'{kind}-{end}-{how}' for how in ('fork','close','exec') for end in ('exit','kill')]
        cases += [kind+'-error-'+how for how in ('fork','close','exec','pipe','output')]
    routes(sweep,binaries,'flock','LOCK',264,cases)


def routes(sweep,binaries,command,tag,count,cases):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.extend(f'{tag} {arch} {mode} {name} rustbox-primitives {digest}' for name in (command,*wrappers))
            if command=='flock':
                path = sweep/'clock'/arch/mode/'rustbox-primitives'
                variant = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else digest
                if variant==digest:
                    sys.exit(f'incomplete {command} evidence {arch}')
                expected.append(f'CLOCK {arch} {mode} {variant}')
            expected.extend(f'EFFECT {command} {route}-{case} pass' for route in range(4) for case in cases)
            expected.extend([f'{tag}_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-{command}.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete {command} evidence {arch}')
