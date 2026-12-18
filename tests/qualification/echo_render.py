"""Check echo's pure renderer with an independent token grammar."""
from itertools import product
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import re, struct

ROOT = Path(__file__).resolve().parents[2]
ESC = re.compile(rb'\\(x[0-9A-Fa-f]{1,2}|0[0-7]{0,3}|[1-7][0-7]{0,2}|[abcefnrtv\\])')
CONTROL = dict(zip(b'abefnrtv\\',b'\a\b\x1b\f\n\r\t\v\\'))


def expected(args,posix):
    flags = b''
    if not posix or args[:1]==[b'-n']:
        while args and re.fullmatch(rb'-[Een]+',args[0]):
            flags += args[0][1:]
            args = args[1:]
    data = b' '.join(args)
    if b'n' not in flags:
        data += b'\n'
    if not posix and flags.rfind(b'e')<=flags.rfind(b'E'):
        return data
    # Fields are separated by a space, which can never extend a token.
    parts = []
    at = 0
    for m in ESC.finditer(data):
        parts.append(data[at:m.start()])
        token = m[1]
        if token==b'c':
            return b''.join(parts)
        if token[0] in CONTROL:
            value = CONTROL[token[0]]
        else:
            value = int(token[1:],16) if token.startswith(b'x') else int(token,8)%256
        parts.append(bytes([value]))
        at = m.end()
    return b''.join(parts+[data[at:]])


def samples():
    for n in range(7):
        for tail in product(b'enEX',repeat=n):
            word = b'-'+bytes(tail)
            for head in ([],[b'-n'],[b'-e',b'-E']):
                yield head+[word,b'-e',br'x\c',b'end']
                yield head+[word,br'x\ty',b'-n']
    for a,b in product(range(256),repeat=2):
        pair = bytes([a,b])
        yield [b'-e',b'\\'+pair+b'7!',b'end']
        yield [b'-en',b'\\x'+pair+b'3',b'\\',b'c']
    for n in range(512):
        yield [b'-ne',br'\0%03o8\%03o0'%(n,n)]
    for arg in (b'',b'\\',br'\c',br'\x',br'\0',br'\3',br'\03',br'\x1',br'\077'):
        yield [b'-e',arg]
        yield [b'-e',arg,b'123']


HARNESS = r"""
fn main() {
    use std::io::Read;
    let mut data = vec![];
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut records = data.as_slice();
    let mut count = 0;
    while !records.is_empty() {
        let (head, tail) = records.split_at(2);
        let mut fields = vec![];
        records = tail;
        for _ in 0..=head[1] {
            let (size, rest) = records.split_at(2);
            let (field, rest) = rest.split_at(u16::from_le_bytes(size.try_into().unwrap()) as usize);
            fields.push(field);
            records = rest;
        }
        let expected = fields.pop().unwrap();
        let posix = head[0] != 0;
        assert_eq!(render_echo(&fields,posix),expected,"{fields:?}, POSIX {posix}");
        count += 1;
    }
    println!("{count} echo renderings matched");
}
"""


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'echo.rs'
        source = (ROOT/'engines/primitive-core/src/echo.rs').read_text()
        path.write_text('extern crate alloc;\n'+source+'\n'+HARNESS)
        data = bytearray()
        for args in samples():
            for posix in (False,True):
                data.extend([posix,len(args)])
                for field in [*args,expected(args,posix)]:
                    data.extend(struct.pack('<H',len(field)))
                    data.extend(field)
        for mode in ('on','off'):
            print('overflow checks',mode,flush=True)
            run(['rustc','--edition=2024','-O','-Coverflow-checks='+mode,str(path),
                 '-o',str(path.with_suffix(''))],check=True,timeout=90)
            run([path.with_suffix('')],input=data,check=True,timeout=60)
