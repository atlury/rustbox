"""Required compression observations, independent of the guest driver."""
import sys

names = 'gzip gunzip zcat bzip2 bunzip2 bzcat xz unxz xzcat lz4 lz4c unlz4 lz4cat zstd unzstd zstdcat'.split()
wrappers = ('rustbox-archive','rustbox-compress')


def cases(name):
    common = ('stdin stream verify truncated long test-stdin two zero verify-force conflict exact short full '
              'drain-peer drain close-peer close epipe-peer epipe')
    extra = ('cat-output' if name.endswith('cat') else
             'file-limit file-truncated linked publish-peer publish-late default keep remove')
    return (common+' '+extra).split()


def check(sweep,binaries):
    for arch in ('aarch64','x86_64'):
        log = (sweep/f'{arch}-compression.log').read_text().splitlines()
        expected = []
        for profile in ('full','compact'):
            expected.append('BEGIN '+profile)
            for name in (*names,*wrappers):
                digest = binaries[arch,profile,'rustbox-archive']
                expected.append(f'CODEC {arch} {profile} {name} rustbox-archive {digest}')
            start = len(expected)
            for name in names:
                for entry in (name,*wrappers):
                    prefix = '' if name==entry else name+'-'
                    for label in cases(name):
                        expected.append(f'EFFECT {entry} {prefix}{label} pass')
            expected.extend([f'COMPRESSION_OPERATIONS {len(expected)-start} 0','END '+profile])
        if [line.rstrip() for line in log if line.strip()]!=expected+['WAVE_PASS']:
            sys.exit('incomplete compression evidence '+arch)
