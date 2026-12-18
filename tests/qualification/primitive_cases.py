"""Require every case, dispatch route and installed binary hash on both targets."""
import sys

cat_routes = ('cat','rustbox-text cat','rustbox-primitives cat','rustbox-primitives rustbox-text cat')
cat_labels = ('show-all number-nonblank show-ends number squeeze-blank show-tabs show-nonprinting '
          'empty dash stop long-prefix order short ambiguous attached unknown version help '
          'help-sink version-sink lf byte eof missing directory same read').split()
for kind in ('plain','visible','pending'):
    cat_labels.extend(kind+'-'+order for order in ('pair','close-first','drain-first','nonblock'))
    if kind!='pending':
        cat_labels.append(kind+'-prefix')
cat_labels.extend(('diagnostic','late','resume','disconnect'))

sum_prefixes = ('','rustbox-hash ','rustbox-primitives ','rustbox-primitives rustbox-hash ')
sum_labels = 'default stop order sysv prefix invalid attached help version'.split()
for flag in 'rs':
    sum_labels.extend(flag+str(n) for n in (0,1,257,511,512,513,1023,1024,1025,8191,8192,8193))
    sum_labels.extend(flag+'-'+tag for tag in 'stdin missing read pair close-first drain-first nonblock prefix cksum late'.split())
sum_labels.extend(('crc','crc32b'))
for n in ('224','256','384','512'):
    sum_labels.extend(('sha'+n,'sha'+n+'sum','sha2-'+n))
sum_labels.extend('diagnostic help-sink version-sink resume disconnect'.split())

tsort_labels = [str(mask) for mask in range(64)]
tsort_labels.extend('empty file stdin odd extra missing read pair close-first drain-first nonblock prefix'.split())


def check(sweep,binaries):
    for name,total,labels in [('cat',1349,cat_labels),('sum',289,sum_labels),('tsort',304,tsort_labels)]:
        wrapper = 'rustbox-hash' if name=='sum' else 'rustbox-text'
        for arch in ('aarch64','x86_64'):
            expected = []
            for mode in ('full','compact'):
                expected.append('BEGIN '+mode)
                digest = binaries[arch,mode,'rustbox-primitives']
                for i,exe in enumerate((name,wrapper,'rustbox-primitives','rustbox-primitives')):
                    expected.append(f'{name.upper()} {arch} {mode} {i} {exe} {digest}')
                    if name=='cat':
                        expected.extend(f'EFFECT cat {i}-{j} pass' for j in range(48 if i else 1024))
                    expected.extend(f'EFFECT {name} {i}-{tag} pass' for tag in labels)
                    if name=='sum' and i==0:
                        expected.append('EFFECT sum 0-wrap pass')
                if name=='cat':
                    expected.append('EFFECT cat carry pass')
                expected.extend([f'{name.upper()}_OPERATIONS {total} 0','END '+mode])
            lines = (sweep/f'{arch}-{name}.log').read_text().splitlines()
            if [line.rstrip() for line in lines if line.strip()]!=expected+['WAVE_PASS']:
                sys.exit(f'incomplete {name} evidence {arch}')
