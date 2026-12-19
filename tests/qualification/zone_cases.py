"""Require the installed routes that consult local time without TZ."""
import hashlib,sys

groups = {'env':'who uptime pinky find date', 'fs':'stat ls dir vdir du touch',
          'text':'pr', '':'cal ncal'}
names = set(' '.join(groups.values()).split()) | {'rustbox-'+g for g in groups if g} | {'rustbox-primitives'}


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            fixture = sweep/'clock'/arch/mode/'rustbox-primitives'
            if not fixture.is_file() or (variant := hashlib.sha256(fixture.read_bytes()).hexdigest())==digest:
                sys.exit(f'incomplete zones evidence {arch}')
            expected.append(f'CLOCK {arch} {mode} {variant}')
            for group,commands in groups.items():
                for name in commands.split():
                    entries = [name,'rustbox-primitives']
                    if group:
                        entries.extend(['rustbox-'+group,'rustbox-primitives'])
                    for i,entry in enumerate(entries):
                        expected.append(f'ZONES {arch} {mode} {name} {i} {entry} {digest}')
                        expected.extend(f'EFFECT {name} {i}-{key} pass' for key in ('localtime','hour','minute','second','first','footer','no-footer','year'))
                        if name=='date':
                            expected.extend(f'EFFECT date {i}-{key} pass' for key in ('east','west','rules','dst','start','end','seconds'))
                            expected.extend(f'EFFECT date {i}-{key}-{delta} pass' for key in ('early','late','finish') for delta in (-1,0,1))
                            expected.extend(f'EFFECT date {i}-{key} pass' for key in ('before','at','after','locale','batch','replace'))
            expected.extend(['ZONES_OPERATIONS 504 0','END '+mode])
        lines = (sweep/f'{arch}-zones.log').read_text().splitlines()
        if [s.rstrip() for s in lines if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete zones evidence {arch}')
