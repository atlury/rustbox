"""Compare the pure nproc parsers with integer and interval oracles on a 64-bit host."""
from itertools import product
from pathlib import Path
import random
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
MAX = 2**64-1
WS = b' \t\r\n\f'
ROW = struct.Struct('<6Q')


def expected(raw):
    # Python's unbounded integers and divmod avoid using the Rust overflow
    # guards and the subtraction-based rounding formula as their own oracle.
    def positive(field):
        if field.isdigit() and 0 < int(field) <= MAX:
            return int(field)
        return 0

    fields = [positive(f.strip(WS)) for f in raw.split(b',')]
    minimum = fields[0] if all(fields) else 0
    maximum = minimum if len(fields)==1 else 0
    ceiling = 0
    match = re.fullmatch(rb'(max|[0-9]+) ([0-9]+)\n',raw)
    if match and (period := positive(match[2])):
        if match[1]==b'max':
            ceiling = MAX
        elif quota := positive(match[1]):
            whole,remainder = divmod(quota,period)
            ceiling = whole + bool(remainder)

    count = 0
    if re.fullmatch(rb'[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*\n',raw):
        last = -1
        for part in raw[:-1].split(b','):
            pair = list(map(int,part.split(b'-')))
            lo,hi = pair[0],pair[-1]
            if not last < lo <= hi < 2**31:
                count = 0
                break
            count += hi-lo+1
            last = hi
    ignore = raw.lstrip(WS)
    if ignore.startswith(b'+'):
        ignore = ignore[1:]
    valid = ignore.isdigit()
    return count,ceiling,minimum,maximum,int(valid),min(int(ignore),MAX) if valid else 0


def samples():
    alphabet = b'01, -\n\xff'
    for length in range(6):
        yield from map(bytes,product(alphabet,repeat=length))
    values = [0,1,2,9,10,99999,100000,100001,2**31-1,2**31,MAX-1,MAX,MAX+1,10**100]
    rng = random.Random(314159)
    values.extend(rng.getrandbits(64) for _ in range(128))
    for a in values:
        for b in values:
            yield b'%d %d\n'%(a,b)
            yield b'%d-%d\n'%(a,b)
            yield b'%d,%d\n'%(a,b)
            yield b' \t%d, %d\f'%(a,b)
        for byte in range(256):
            yield b'%d%c'%(a,byte)
            yield b'max %d%c'%(a,byte)


def harness():
    sys = (ROOT/'crates/rustbox-sys/src/primitives/processors.rs').read_text()
    port = (ROOT/'applets/primitives/ports/nproc.rs').read_text()

    def extract(source,name):
        start = '\nfn '+name+'('
        assert source.count(start)==1
        return start+source.split(start)[1].split('\n}\n',1)[0]+'\n}\n'

    functions = ''.join(extract(sys,name) for name in ('count','positive','cpu_limit'))
    return functions + extract(port,'parse_omp_threads') + extract(port,'parse_u64_strict') + '''
use std::io::{Read, Write};
fn main() {
    assert_eq!(usize::BITS, 64);
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut rows = std::io::BufWriter::new(std::io::stdout().lock());
    let mut rest = &data[..];
    while !rest.is_empty() {
        let len = u16::from_le_bytes(rest[..2].try_into().unwrap()) as usize;
        let raw = &rest[2..2+len];
        let ignore = parse_u64_strict(raw);
        for value in [count(raw) as u64, cpu_limit(raw) as u64,
                      parse_omp_threads(raw,true).unwrap_or(0), parse_omp_threads(raw,false).unwrap_or(0),
                      u64::from(ignore.is_some()), ignore.unwrap_or(0)] {
            rows.write_all(&value.to_le_bytes()).unwrap();
        }
        rest = &rest[2+len..];
    }
    rows.flush().unwrap();
}
'''


def main():
    cases = list(samples())
    data = b''.join(struct.pack('<H',len(s))+s for s in cases)
    want = list(map(expected,cases))
    with tempfile.TemporaryDirectory() as d:
        src = Path(d)/'parsers.rs'
        binary = Path(d)/'parsers'
        src.write_text(harness())
        for check in ('yes','no'):
            subprocess.run(['rustc','--edition=2024','-O','-C','overflow-checks='+check,src,'-o',binary],
                           check=True,timeout=120)
            got = subprocess.run([binary],input=data,stdout=subprocess.PIPE,check=True,timeout=30).stdout
            if len(got)!=len(cases)*ROW.size:
                raise ValueError('incomplete parser evidence')
            for raw,result,oracle in zip(cases,ROW.iter_unpack(got),want):
                if result!=oracle:
                    raise ValueError((raw,result,oracle))
            print(len(cases),'nproc inputs matched with overflow-checks='+check)


if __name__=='__main__':
    main()
