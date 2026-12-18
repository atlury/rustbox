"""Independent inventory for directory and terminal observations."""
import sys


def cases():
    for name,options,examples in [
        ('pwd',('logical','physical'),
         'default short short-p last-l last-p bundle long end absent empty relative wrong '
         'unknown file dot parent dot-end parent-end long-path slashes bytes dotted extra literal posix stop'),
        ('tty',('silent','quiet'),
         'probe probe-diag probe-s probe--silent probe--quiet probe-help probe-extra '
         'pipe regular slave short repeat silent-full notty-full silent-pipe quiet-pipe s-pipe '
         'extra literal end stop missing-name missing-silent missing-diag')]:
        for index in range(4):
            labels = []
            for word in (*options,'help','version'):
                for i in range(1,len(word)+1):
                    labels.extend((word+str(i),word+str(i)+'-arg'))
            labels.extend('bad-x bad--bad first-info version-first full-info full-version full-data both diagnostic'.split())
            labels.extend(examples.split())
            labels.extend(('drain','close','nonblock','before' if name=='pwd' else 'peer','limit0','limit1'))
            for label in labels:
                yield name,str(index)+'-'+label
    yield 'pwd','deleted-P'
    yield 'pwd','deleted-L'
    for boundary in (256,512,1024,2048,4096):
        for n in (boundary-1,boundary):
            yield 'pwd','length'+str(n)


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in ('pwd','tty','rustbox-fs','rustbox-env','rustbox-primitives'):
                expected.append(f'CONTEXT {arch} {mode} {entry} rustbox-primitives {digest}')
            expected.extend(f'EFFECT {name} {label} pass' for name,label in cases())
            expected.extend(['CONTEXT_OPERATIONS 716 0','END '+mode])
        log = (sweep/f'{arch}-context.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete directory or terminal evidence '+arch)
