"""Require every hostname, timeout, flock and captured command route on both Linux profiles."""
import hashlib,sys

wrappers = ('rustbox-env','rustbox-primitives')
labels = [mode+'-'+case for mode in ('foreground','group')
          for case in ('term-drain','grace-drain','kill-drain','grace-disconnect','grace-nonblock')]
labels += ['writer','expiry','session','tty']


def hostnames(sweep,binaries):
    hostname = 'short-option long-option attached help help-sink version version-sink'.split()
    for order in ('pair','close-first','drain-first','nonblock'):
        hostname.extend((order,'diagnostic-'+order))
    hostname += 'extra read end uname set confine-read confine-set long sink prefix read-nonblock'.split()
    for label in ('empty','dash','literal','bytes','limit'):
        hostname.extend((label,label+'-read'))
    hostname += 'trailing dash-end empty-end double-end post-option post-help post-extra'.split()
    hostname += 'reader-resume reader-close denied-resume denied-close'.split()
    routes(sweep,binaries,'hostname','HOSTNAME',188,hostname)


def check(sweep,binaries):
    hostnames(sweep,binaries)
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
    capture(sweep,binaries)


def capture(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            for name in ('watch','ldd','curl','wget','flock','xargs','find','time','run-parts',*wrappers,'m4'):
                digest = binaries[arch,mode,'m4' if name=='m4' else 'rustbox-primitives']
                expected.append(f'CAPTURE {arch} {mode} {name} {digest}')
            for i in range(4):
                expected.extend(f'EFFECT watch {i}-{case} pass' for case in ('direct','direct-ok','shell','shell-ok'))
                expected.extend(f'EFFECT {name} {i} pass' for name in ('ldd','curl','wget'))
            expected.extend(['EFFECT m4 capture pass','EFFECT m4 capture-ok pass'])
            for i in range(4):
                names = ('watch','flock','xargs','find')
                if i in (0,2):
                    names += ('time','run-parts')
                for label in ('missing','write','memory','126','127'):
                    expected.extend(f'EFFECT {name} {i}-{label} pass' for name in names)
            for i in range(4):
                expected.extend(f'EFFECT xargs {i}-{label} pass'
                                for label in ('empty','space','eof','skip','exact','short'))
            expected.extend(['CAPTURE_OPERATIONS 154 0','END '+mode])
        actual = (sweep/f'{arch}-capture.log').read_text().splitlines()
        if [line.rstrip() for line in actual if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete capture evidence {arch}')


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
