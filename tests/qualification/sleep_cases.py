"""Require successful, failed and canceled waits on all installed routes."""
import sys

entries = ('sleep','rustbox-env','rustbox-primitives')
requests = ('missing invalid zero negative-zero finite whole nano carry minute hour day hex saturate cancel').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for entry in entries:
                expected.append(f'PAUSE {arch} {mode} {entry} rustbox-primitives {digest}')
            for route in range(4):
                expected.extend(f'EFFECT sleep {route}-{test} pass' for test in requests)
            expected.extend(['PAUSE_OPERATIONS 56 0','END '+mode])
        actual = (sweep/f'{arch}-sleep.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete sleep evidence '+arch)
