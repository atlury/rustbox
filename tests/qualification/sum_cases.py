"""Check both sum algorithms and the two shared cksum calls on every route."""
import sys

prefixes = ('','rustbox-hash ','rustbox-primitives ','rustbox-primitives rustbox-hash ')
labels = 'default stop order sysv prefix invalid attached help version'.split()
for flag in 'rs':
    labels.extend(flag+str(n) for n in (0,1,257,511,512,513,1023,1024,1025,8191,8192,8193))
    labels.extend(flag+'-'+tag for tag in 'stdin missing read pair close-first drain-first nonblock prefix cksum late'.split())
labels.extend(('crc','crc32b'))
for n in ('224','256','384','512'):
    labels.extend(('sha'+n,'sha'+n+'sum','sha2-'+n))
labels.extend('diagnostic help-sink version-sink resume disconnect'.split())


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for i,prefix in enumerate(prefixes):
                exe = (prefix+'sum').split()[0]
                digest = binaries[arch,mode,'rustbox-primitives']
                expected.append(f'SUM {arch} {mode} {i} {exe} {digest}')
                expected.extend(f'EFFECT sum {i}-{tag} pass' for tag in labels)
                if i==0:
                    expected.append('EFFECT sum 0-wrap pass')
            expected.extend(['SUM_OPERATIONS 289 0','END '+mode])
        lines = (sweep/f'{arch}-sum.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete sum evidence '+arch)
