"""Require every timeout and flock route on both Linux profiles."""
import sys

wrappers = ('rustbox-env','rustbox-primitives')
labels = [mode+'-'+case for mode in ('foreground','group')
          for case in ('term-drain','grace-drain','kill-drain','grace-disconnect','grace-nonblock')]
labels += ['writer','expiry','session','tty']


def check(sweep,binaries):
    routes(sweep,binaries,'timeout','TIMER',56,labels)
    routes(sweep,binaries,'flock','LOCK',68,(
        'nonblock timed shared exclusive device dangling metadata reopen directory regular '
        'symlink range create conflict expiry replace lease').split())


def routes(sweep,binaries,command,tag,count,cases):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.extend(f'{tag} {arch} {mode} {name} rustbox-primitives {digest}' for name in (command,*wrappers))
            expected.extend(f'EFFECT {command} {route}-{case} pass' for route in range(4) for case in cases)
            expected.extend([f'{tag}_OPERATIONS {count} 0','END '+mode])
        actual = (sweep/f'{arch}-{command}.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete {command} evidence {arch}')
