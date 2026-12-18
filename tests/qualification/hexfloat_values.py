"""Compare hexadecimal parsing with exact rational values, including subnormals."""
from fractions import Fraction
from pathlib import Path
from random import Random
from subprocess import run
from tempfile import TemporaryDirectory
import struct

ROOT = Path(__file__).resolve().parents[2]


def vectors():
    for zeroes in (0,1,2,3,8,15,23,24,25,64,270,512,8192):
        for digits in ('0','1','8','A','F','123456789abcdef','80000000000004',
                       '80000000000004000000000001','ffffffffffffffffffffffff'):
            for exponent in (-1075,-1074,-1022,-100,0,10,1023,1024,1025):
                yield '0','0'*zeroes+digits,4*(zeroes+1)+exponent
    # Digits beyond the retained significand change the sticky bit.
    # Discarded integer positions also contribute to the exponent.
    for i in (1,14,16,23,24,25,32,128):
        for j in (0,1,14,25,65):
            for n in ('0','1','f'):
                yield '8'+'0'*(i-1),'0'*j+n,-4*i
                yield '0'*i,'0'*j+n,0
    rng = Random(0x16f0)
    for _ in range(12000):
        n = rng.randrange(1,80)
        base = f'{rng.getrandbits(n*4):0{n}x}'
        pos = rng.randrange(n+1)
        left,right = base[:pos],base[pos:]
        if not pos:
            right = '0'*rng.randrange(40)+right
        yield left,right,rng.randrange(-1450,1200)


def inputs():
    for i,(whole,frac,power) in enumerate(vectors()):
        sep = b',' if i%2 else b'.'
        sign = '-' if i%3==0 else '+' if i%3==1 else ''
        value = Fraction(int(whole+frac,16),16**len(frac)) * Fraction(2)**power
        try:
            nearest = float(value)
        except OverflowError:
            nearest = float('inf')
        expected = -nearest if sign=='-' else nearest
        error = bool(value and nearest==0) or nearest==float('inf')
        source = f'{sign}0x{whole}.{frac}p{power:+d}'.encode().replace(b'.',sep)
        if i%5==0:
            source = source.upper()
        yield struct.pack('<Hc?d',len(source),sep,error,expected)+source+b'!'


HARNESS = r"""
extern crate alloc;
mod extfloat80;
mod sleep;
fn main() {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut data = input.as_slice();
    let (mut total, mut wrong) = (0,0);
    while !data.is_empty() {
        let (header, rest) = data.split_at(12);
        let n = u16::from_le_bytes(header[..2].try_into().unwrap()) as usize;
        let (field, rest) = rest.split_at(n+1);
        data = rest;
        let got = extfloat80::parse_f80(field,header[2])
            .map(|p| (p.consumed, p.range_error, p.value.to_f64().to_bits()));
        let want = (n, header[3]!=0, u64::from_le_bytes(header[4..].try_into().unwrap()));
        if got != Some(want) {
            if wrong<3 {
                println!("{} got {got:?}, expected {want:?}",String::from_utf8_lossy(field));
            }
            wrong += 1;
        }
        total += 1;
    }
    let mut durations = 0;
    for zeros in 0..=64 {
        for (suffix,mult) in [("",1),("s",1),("m",60),("h",3600),("d",86400)] {
            for digit in 1..16u64 {
                let token = format!("0x0.{}{digit:x}p{}{suffix}","0".repeat(zeros),4*zeros);
                // The exact duration is digit * mult / 16 seconds.
                let ns = digit*mult*62_500_000;
                let want = Some((ns/1_000_000_000,(ns%1_000_000_000) as u32));
                if sleep::parse_sleep_duration(token.as_bytes())!=want { durations+=1; }
            }
        }
    }
    println!("{total} conversions, {wrong} differences, 4875 durations, {durations} differences");
    assert_eq!((wrong,durations),(0,0));
}
"""


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name in ('extfloat80.rs','sleep.rs'):
            (d/name).write_bytes((ROOT/'engines/primitive-core/src'/name).read_bytes())
        (d/'test.rs').write_text(HARNESS)
        data = b''.join(inputs())
        for mode in ('on','off'):
            print('overflow checks',mode,flush=True)
            run(['rustc','--edition=2024','-Adead_code','-O','-Coverflow-checks='+mode,
                 'test.rs','-o','test'],cwd=d,check=True,timeout=90)
            run([d/'test'],cwd=d,input=data,check=True,timeout=60)
