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


def check_workers(sweep,binaries):
    import base64, bz2, lzma, subprocess, zlib
    from functools import lru_cache

    @lru_cache(maxsize=32)
    def frames(codec,packed):
        # For this fixed payload the LZ4 and Zstandard magic occurs only
        # at each frame start. Decode each fragment independently.
        if codec in ('lz4','zstd'):
            magic = bytes.fromhex('04224d18' if codec=='lz4' else '28b52ffd')
            if not packed.startswith(magic) or packed.count(magic)!=2:
                return False
            cut = packed.index(magic,4)
            def decode(data):
                return subprocess.check_output([codec,'-q','-dc'],input=data,timeout=10)
            return decode(packed[:cut])==b'A'*1048576 and decode(packed[cut:])==b'B\0end\xff'
        for expected in (b'A'*1048576,b'B\0end\xff'):
            stream = {'gzip':lambda:zlib.decompressobj(31),'bzip2':bz2.BZ2Decompressor,
                      'xz':lzma.LZMADecompressor}[codec]()
            if stream.decompress(packed)!=expected or not stream.eof:
                return False
            packed = stream.unused_data
        return not packed

    codecs = {n:fmt for fmt,group in (
        ('gzip','gzip gunzip zcat'),('bzip2','bzip2 bunzip2 bzcat'),('xz','xz unxz xzcat'),
        ('lz4','lz4 lz4c unlz4 lz4cat'),('zstd','zstd unzstd zstdcat')) for n in group.split()}
    for arch in ('aarch64','x86_64'):
        log = (sweep/f'{arch}-workers.log').read_text().splitlines()
        lines = iter(line.rstrip() for line in log if line.strip())

        def require(expected):
            if next(lines,None)!=expected:
                sys.exit('incomplete worker evidence '+arch+' '+str(expected))

        for profile in ('full','compact'):
            require('BEGIN '+profile)
            digest = binaries[arch,profile,'rustbox-archive']
            for name in (*names,*wrappers):
                require(f'WORKER {arch} {profile} {name} rustbox-archive {digest}')
            for name in names:
                for entry in (name,*wrappers):
                    prefix = '' if name==entry else name+'-'
                    labels = ['bad-count','denied']
                    if not name.endswith('cat'):
                        labels.append('staged')
                    for label in [*labels,'ordered']:
                        require(f'EFFECT {entry} {prefix}{label} pass')
                    tag = f'ENCODE {entry} {name} '
                    line = next(lines,'')
                    try:
                        valid = line.startswith(tag) and frames(codecs[name],
                            base64.b64decode(line[len(tag):],validate=True))
                    except (ValueError,OSError,EOFError,subprocess.SubprocessError,zlib.error,lzma.LZMAError):
                        valid = False
                    if not valid:
                        sys.exit(f'invalid worker frames {arch} {profile} {entry} {name}')
            require('CODEC_WORKERS 177 0')
            require('END '+profile)
        require('WAVE_PASS')
        require(None)
