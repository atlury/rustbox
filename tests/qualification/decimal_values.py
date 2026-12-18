"""Compare complete decimal fields to exact rational values with explicit suffixes."""
from fractions import Fraction
from pathlib import Path
from random import Random
import struct
from subprocess import run
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]


def vectors():
    for width in (0,1,790,796,797,798,799,800,801,1024,8192,100000,100001):
        pad = '0'*width
        for digits in ('0','1','25','5001','1234567890123456789'):
            value = Fraction(int(digits),10**len(digits))
            yield pad+'0.'+digits,value
            yield pad+digits+'.0',Fraction(int(digits))
            yield '.'+pad+digits+'E+'+str(width),value
            yield digits+pad+'e-'+str(width+len(digits)),value
            yield '1.0e'+pad+'3',Fraction(1000)
        yield pad+'1',Fraction(1)
    # The midpoint between 1 and its successor, then a final nonzero
    # decimal digit far beyond the initial block of significant digits.
    half = str(5**53).rjust(53,'0')
    for n in (0,1,746,747,748,800,2048,100000):
        yield '1.'+half+'0'*n,Fraction(1)+Fraction(1,2**53)
        yield '1.'+half+'0'*n+'1',Fraction(1)+Fraction(1,2**53)+Fraction(1,10**(54+n))
    rng = Random(0x800)
    for _ in range(7000):
        n = rng.randint(1,95)
        digits = rng.randrange(1,10**n)
        pad = rng.randrange(1680)
        exp = rng.randrange(-345,315)
        value = Fraction(digits,10**n) * Fraction(10)**exp
        yield '0.'+'0'*pad+str(digits).zfill(n)+'e'+str(exp+pad),value


def inputs():
    for k,(token,value) in enumerate(vectors()):
        sign = ('-', '+', '')[k%3]
        sep = b'.' if k%2==0 else b','
        text = (sign+token).encode().replace(b'.',sep)
        try:
            expected = float(value)
        except OverflowError:
            expected = float('inf')
        error = bool(value and expected==0) or expected==float('inf')
        if sign=='-':
            expected = -expected
        # Incomplete exponents must leave the marker and sign unconsumed.
        for tail in (b'!',b'e-',b'E+'):
            yield struct.pack('<IIc?d',len(text+tail),len(text),sep,error,expected)+text+tail


HARNESS = r"""
extern crate alloc;
mod extfloat80;
fn main() {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut data = input.as_slice();
    let (mut total,mut wrong) = (0,0);
    while !data.is_empty() {
        let (h,rest) = data.split_at(18);
        let (arg,rest) = rest.split_at(u32::from_le_bytes(h[..4].try_into().unwrap()) as usize);
        data = rest;
        let got = extfloat80::parse_f80(arg,h[8])
            .map(|p| (p.consumed,p.range_error,p.value.to_f64().to_bits()));
        let want = (u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize,
                    h[9]!=0,u64::from_le_bytes(h[10..].try_into().unwrap()));
        if got!=Some(want) {
            if wrong<3 { println!("case {total} got {got:?}, expected {want:?}"); }
            wrong+=1;
        }
        total+=1;
    }
    println!("{total} decimal conversions, {wrong} differences");
    assert_eq!(wrong,0);
}
"""


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d/'extfloat80.rs').write_bytes((ROOT/'engines/primitive-core/src/extfloat80.rs').read_bytes())
        (d/'test.rs').write_text(HARNESS)
        data = b''.join(inputs())
        for mode in ('on','off'):
            print('overflow checks',mode,flush=True)
            run(['rustc','--edition=2024','-Adead_code','-O','-Coverflow-checks='+mode,
                 'test.rs','-o','test'],cwd=d,check=True,timeout=90)
            run([d/'test'],cwd=d,input=data,check=True,timeout=60)
