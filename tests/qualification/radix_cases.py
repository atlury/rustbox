"""Independent expected cases for the installed encoding routes."""
import sys

formats = {
    'base32':('base32',),
    'base64':('base64',),
    'basenc':tuple('base32 base64 base32hex base64url base16 base2msbf base2lsbf z85 base58'.split()),
}
entries = (*formats,'rustbox-encode','rustbox-primitives')


def labels():
    for name,selectors in formats.items():
        for route in range(4):
            for fmt in selectors:
                for op in ('encode','decode'):
                    yield name,f'{route}-{fmt}-{op}'
    for route in range(4):
        for letter in 'WXYZ':
            for suffix in ('','-padded','-skip'):
                yield 'basenc',f'{route}-alphabet-hex{letter}{suffix}'
        for label in ('hex-last hex-edge hex-buffer z85-strict z85-nul0 z85-nul1 z85-nul2 '
                      'z85-nul3 z85-nul4 z85-nul5 z85-only z85-buffer z85-overflow z85-partial').split():
            yield 'basenc',f'{route}-alphabet-{label}'
    for name,selectors in formats.items():
        for fmt in selectors:
            cases = 'empty empty-decode default named width decode ignore invalid full decode-full'
            if fmt=='base58':
                cases += ' source-limit source-over digits-limit digits-over'
            else:
                cases += ' multi multi-decode'
            if fmt=='z85':
                cases += ' tail1 tail2 tail3 overflow'
            if fmt=='base64url':
                cases += ' foreign43 skip43 foreign47 skip47'
            for label in cases.split():
                yield name,fmt+'-'+label


def option_labels():
    for name,selectors in formats.items():
        for route in range(4):
            for fmt in selectors:
                for case in ('encode-alias','encode-rebound','decode-alias','decode-rebound',
                             'rewrap','filtered','negative','extra'):
                    yield name,f'{route}-{fmt}-{case}'


def check(sweep,binaries):
    verify(sweep,binaries,'radix',labels,'RADIX_OPERATIONS 334 0')
    verify(sweep,binaries,'codec',option_labels,'CODEC_OPTIONS 352 0')


def verify(sweep,binaries,suite,cases,summary):
    for arch in ('aarch64','x86_64'):
        expected = []
        for mode in ('full','compact'):
            digest = binaries[arch,mode,'rustbox-primitives']
            expected.append('BEGIN '+mode)
            for entry in entries:
                expected.append(f'RADIX {arch} {mode} {entry} rustbox-primitives {digest}')
            expected.extend(f'EFFECT {name} {label} pass' for name,label in cases())
            expected.extend([summary,'END '+mode])
        log = (sweep/f'{arch}-{suite}.log').read_text().splitlines()
        if [s.rstrip() for s in log if s.strip()]!=expected+['WAVE_PASS']:
            sys.exit(f'incomplete {suite} evidence '+arch)
