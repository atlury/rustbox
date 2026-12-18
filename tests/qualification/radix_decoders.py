"""Check both Base32 alphabets and Z85 at every one-byte substitution and read split."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import base64

ROOT = Path(__file__).resolve().parents[2]
STANDARD = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
HEX = b'0123456789ABCDEFGHIJKLMNOPQRSTUV'
Z85 = b'0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#'


def expected(alphabet, raw, ignore):
    # Unbounded integers give an independent check of overflow and the
    # complete bytes before a malformed symbol. Treat padding as syntax.
    z85 = alphabet == Z85
    width = 5 if z85 else 8
    accepted = alphabet if z85 else alphabet + b'='
    data = bytes(b for b in raw if b != 10 and (not ignore or b in accepted))
    out = bytearray()
    for pos in range(0,len(data),width):
        block = data[pos:pos+width]
        if len(block)<width and (z85 or b'=' in block):
            return False,out
        value = 0
        digits = 0
        for b in block:
            if b not in alphabet:
                break
            digits += 1
            value = value * len(alphabet) + alphabet.index(b)
        if z85:
            if digits!=5 or value>=2**32:
                return False,out
            out.extend(value.to_bytes(4,'big'))
        else:
            count,bits = divmod(5*digits,8)
            decoded = (value >> bits).to_bytes(count,'big')
            out.extend(decoded)
            canonical = base64.b32encode(decoded).translate(bytes.maketrans(STANDARD,alphabet))
            if canonical != block.ljust(width,b'='):
                return False,out
    return True,out


def samples(word):
    for i in range(len(word)):
        for n in range(256):
            byte = bytes([n])
            # Exercise strict rejection after previous output and recovery
            # across a skipped byte with valid digits still to come.
            yield word + word[:i] + byte + word[i+1:] + word
            yield word[:i] + byte + word[i:]
    for i in range(len(word)+1):
        yield word[:i]
        if len(word)==8:
            for end in range(i+1,9):
                yield word[:i] + b'='*(end-i)


def cases():
    for kind,(alphabet,word) in enumerate(((STANDARD,b'MZXW6YTB'),(HEX,b'CPNMUOJ1'),(Z85,b'Hello'))):
        for raw in samples(word):
            for ignore in (False,True):
                ok,out = expected(alphabet,raw,ignore)
                yield bytes([kind,ignore,ok,len(raw),len(out)]) + raw + out


HARNESS = r"""
fn main() {
    use std::io::Read;
    let mut data = vec![];
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut rows = data.as_slice();
    let mut checked = [0usize; 3];
    let mut failed = [0usize; 3];
    while !rows.is_empty() {
        let (header, rest) = rows.split_at(5);
        let (raw, rest) = rest.split_at(header[3] as usize);
        let (want, rest) = rest.split_at(header[4] as usize);
        rows = rest;
        let kind = header[0] as usize;
        let ignore = header[1] != 0;
        for cut in 0..=raw.len() {
            let mut b32 = Base32Decoder::new();
            let mut group = GroupDecoder::default();
            let mut out = vec![];
            let mut feed = |s: &[u8], eof| match kind {
                0 | 1 => b32.feed(kind == 1, s, ignore, eof, &mut out),
                2 => group.update(Format::Z85, s, ignore, eof, &mut out),
                _ => unreachable!(),
            };
            let ok = feed(&raw[..cut], false) && feed(&raw[cut..], true);
            checked[kind] += 1;
            if (ok, out.as_slice()) != (header[2] != 0, want) {
                if failed[kind] == 0 {
                    eprintln!("kind={kind} raw={raw:?} ignore={ignore} cut={cut} got {ok} {out:?} expected {} {want:?}", header[2]);
                }
                failed[kind] += 1;
            }
        }
    }
    println!("Base32, Base32hex, Z85 splits {checked:?} failures {failed:?}");
    assert_eq!(failed, [0; 3]);
}
"""


def source():
    core = (ROOT/'engines/primitive-core/src/base_encoding.rs').read_text()
    port = (ROOT/'applets/primitives/ports/base64.rs').read_text()
    return '\n'.join((
        core[core.index('const B32_STD:'):core.index(';\n',core.index('const B32_HEX:'))+1],
        core[core.index('pub fn encode_base32('):core.index('/// Wrap raw')],
        port[port.index('#[derive(Clone, Copy, PartialEq, Eq)]\nenum Format'):port.index('const FORMATS:')],
        port[port.index('const Z85:'):port.index('impl Format {')],
        port[port.index('#[derive(Default)]\nstruct GroupDecoder'):port.index('fn transform(')],
        HARNESS))


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        path = Path(tmp)/'decoder.rs'
        path.write_text(source())
        inputs = b''.join(cases())
        for mode in ('on','off'):
            print('overflow checks',mode,flush=True)
            run(['rustc','--edition=2024','-O','-Adead_code','-Coverflow-checks='+mode,str(path),
                 '-o',str(path.with_suffix(''))],check=True,timeout=90)
            run([path.with_suffix('')],input=inputs,check=True,timeout=60)
