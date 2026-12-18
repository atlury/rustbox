"""Reconcile cat schedules and option combinations with each installation."""
import sys

routes = ('cat','rustbox-text cat','rustbox-primitives cat','rustbox-primitives rustbox-text cat')
labels = ('show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting '
          'empty dash stop long-prefix order short ambiguous attached unknown version help '
          'help-sink version-sink lf byte eof missing directory same read').split()
for kind in ('plain','visible','pending'):
    labels.extend(kind+'-'+order for order in ('pair','close-first','drain-first','nonblock'))
    if kind!='pending':
        labels.append(kind+'-prefix')
labels.extend(('diagnostic','late','resume','disconnect'))


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            expected.append('BEGIN '+mode)
            digest = binaries[arch,mode,'rustbox-primitives']
            for i,route in enumerate(routes):
                expected.append(f'CAT {arch} {mode} {i} {route.split()[0]} {digest}')
                expected.extend(f'EFFECT cat {i}-{j} pass' for j in range(48 if i else 1024))
                expected.extend(f'EFFECT cat {i}-{label} pass' for label in labels)
            expected.extend(['EFFECT cat carry pass','CAT_OPERATIONS 1349 0','END '+mode])
        lines = (sweep/f'{arch}-cat.log').read_text().splitlines()
        if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete cat evidence '+arch)
