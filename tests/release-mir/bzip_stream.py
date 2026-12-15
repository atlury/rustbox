"""Build libbz2 byte oracles and a /bin/sh test for a staged bzip2."""
import bz2
import random
import re
import sys
from pathlib import Path


def boundary(n):
    # With no RLE1 escape and no adjacent MTF zeros, n-1 bytes give
    # exactly n symbols including EOB. Sort rotations directly for BWT.
    for seed in range(64):
        data = random.Random(64*n+seed).randbytes(n-1)
        if re.search(rb'(.)\1{3}', data, re.S):
            continue
        last = bytes(row[-1] for row in sorted(data[i:]+data[:i] for i in range(len(data))))
        if not re.search(rb'(.)\1\1', bytes([min(data)])+last, re.S):
            return data
    raise ValueError(n)


def cases():
    yield 'empty', 9, b''
    for n in (1, 3, 4, 254, 255, 256, 510):
        yield f'run{n}', 1, b'a'*n + b'b'
    for pivot in (50, 100, 200, 600, 1200, 2400):
        for n in range(pivot-1, pivot+2):
            yield f'sym{n}', 1+n%9, boundary(n)
    data = random.Random(17).randbytes(103421)
    # A pending RLE1 packet can straddle the level-1 block limit.
    for gap in (0, 1, 4, 5):
        prefix = data[:99981-gap]
        assert not re.search(rb'(.)\1{3}', prefix, re.S)
        yield f'cap{gap}', 1, prefix + bytes([prefix[-1] ^ 255])*256 + b'end'
    for level in range(1, 10):
        yield f'level{level}', level, data


def build(root):
    root.mkdir(exist_ok=True)
    script = ['set -eu', 'cd "$(dirname "$0")"']
    for name, level, data in cases():
        (root/name).write_bytes(data)
        ref = bz2.compress(data, level)
        if name.startswith('sym'):
            n = int(name[3:])
            # Fixed block prefix, then the two-level alphabet bitmap.
            offset = 137 + 16*(1+len({x//16 for x in data}))
            bits = ''.join(f'{byte:08b}' for byte in ref)
            assert int(bits[offset:offset+3], 2) == 2+sum(n >= p for p in (200, 600, 1200, 2400))
            assert int(bits[offset+3:offset+18], 2) == (n+49)//50
        (root/(name+'.bz2')).write_bytes(ref)
        script.append(f'"$1" -{level}c {name} > actual && cmp {name}.bz2 actual || exit 1')
        script.append(f'"$1" -dc {name}.bz2 > actual && cmp {name} actual || exit 1')
    (root/'check.sh').write_text('\n'.join(script)+'\n')


if __name__ == '__main__':
    build(Path(sys.argv[1]))
