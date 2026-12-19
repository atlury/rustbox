"""Require successful, interrupted, failed and canceled waits on every route."""
import hashlib,sys

entries = ('sleep','rustbox-env','rustbox-primitives')
reports = {'free':4,'vmstat':4,'iostat':2,'top':2,'tail':4,'watch':4}
requests = ('missing invalid zero negative-zero finite whole nano carry minute hour day hex saturate '
            'cancel resume stop interrupt interrupt-cancel drain disconnect nonblock prefix').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for entry in (*entries,'rustbox-fs','rustbox-text',*reports):
                expected.append(f'PAUSE {arch} {mode} {entry} rustbox-primitives {digest}')
            fixture = sweep/'interrupt'/arch/mode/'rustbox-primitives'
            if not fixture.is_file() or (variant := hashlib.sha256(fixture.read_bytes()).hexdigest())==digest:
                sys.exit('incomplete sleep evidence '+arch)
            expected.append(f'INTERRUPT {arch} {mode} {variant}')
            for route in range(4):
                expected.extend(f'EFFECT sleep {route}-{test} pass' for test in requests)
            for name,count in reports.items():
                expected.extend(f'EFFECT {name} {route}-resume pass' for route in range(count))
            expected.extend(['PAUSE_OPERATIONS 108 0','END '+mode])
        actual = (sweep/f'{arch}-sleep.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete sleep evidence '+arch)
