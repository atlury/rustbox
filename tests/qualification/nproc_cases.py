"""Independent inventory of installed processor-count checks."""
import sys


def cases():
    for index in range(4):
        for name in ('online installed restricted all-restricted override all-override ignore floor '
                     'affinity-default affinity-minimum affinity-limit affinity-ignore affinity-retry '
                     'affinity-all affinity-all-ignore unavailable no-sysfs full peer').split():
            yield f'{index}-{name}'
    for index in range(4):
        for kind in ('available','all','help','version','invalid'):
            yield f'{index}-present-fifo-{kind}'
        yield f'{index}-present-replace'
    for label in 'sparse single empty partial overlap reverse missing extra overflow limit over-limit'.split():
        for index in range(4):
            for result in ('all','available'):
                yield f'{index}-{label}-{result}'

    for index in range(4):
        for label in ('minimum list-minimum floor-before-ignore raise ceiling conflict list-raise '
                      'bad-list empty-tail zero-tail bad-limit too-big zero all-unaffected').split():
            yield f'{index}-{label}'
    for label in ('parent','child','fraction','unlimited'):
        for index in range(4):
            for option in ('default','all','raised','limited','ignore'):
                yield f'{index}-{label}-{option}'
    for index in range(4):
        for label in ('relax','tighten'):
            yield f'{index}-quota-{label}'
    for label in ('round-up exact truncated bad-period bad-max bad-size extra-limit large too-large long').split():
        for index in range(4):
            for result in ('all','available'):
                yield f'{index}-quota-{label}-{result}'

            if label=='bad-period':
                for kind in ('help','version','invalid','extra','ignore'):
                    yield f'{index}-bad-quota-{kind}'
    for index in range(4):
        for label in cli():
            yield f'{index}-cli-{label}'


def cli():
    for flag,width in [('all',3),('help',4),('version',7),('ignore',6)]:
        for i in range(1,width+1):
            for suffix in (('','-separate','-missing') if flag=='ignore' else ('','-arg')):
                yield flag+str(i)+suffix
    yield from ('end leading repeat mixed limit overflow huge late-help first-info late-version '
                'wide near bounded all-precedence posix').split()
    for label in 'short unknown extra dash delimiter required prior bad-last'.split():
        yield label
        yield label+'-lost'
    for i in range(11):
        yield 'invalid'+str(i)
    for name,length in [('default',2),('all',2),('wide',21),('help',745),('version',304)]:
        yield 'full-'+name
        yield 'lost-'+name
        for size in sorted({0,1,length//2,length-1}):
            yield f'{name}-limit{size}'
        for order in ('close','drain','nonblock'):
            yield name+'-'+order
    yield from ('diagnostic-peer-drain diagnostic-drain diagnostic-peer-close diagnostic-close '
                'diagnostic-nonblock').split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in ('nproc','rustbox-env','rustbox-primitives'):
                expected.append(f'NPROC {arch} {mode} {entry} rustbox-primitives {digest}')
            expected.extend(f'EFFECT nproc {label} pass' for label in cases())
            expected.extend(['NPROC_OPERATIONS 968 0','END '+mode])
        log = (sweep/f'{arch}-nproc.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete processor evidence '+arch)
