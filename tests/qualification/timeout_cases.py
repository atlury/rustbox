"""Require every verbose timeout route on both Linux profiles."""
import sys

entries = ('timeout','rustbox-env','rustbox-primitives')
labels = [mode+'-'+case for mode in ('foreground','group')
          for case in ('term-drain','grace-drain','kill-drain','grace-disconnect','grace-nonblock')]
labels += ['writer','expiry','session','tty']


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.extend(f'TIMER {arch} {mode} {name} rustbox-primitives {digest}' for name in entries)
            expected.extend(f'EFFECT timeout {route}-{case} pass' for route in range(4) for case in labels)
            expected.extend(['TIMER_OPERATIONS 56 0','END '+mode])
        actual = (sweep/f'{arch}-timeout.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete timeout evidence '+arch)
