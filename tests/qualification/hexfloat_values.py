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
    # An exponent compensating for the position of the only nonzero bit
    # can be very large even for a result of exactly one.
    for n in (249999,250000,250001,262144):
        for delta in (-1075,-1074,-1,0,1,1023,1024):
            yield '1'+'0'*n,'',-4*n+delta
            yield '0','0'*(n-1)+'1',4*n+delta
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
        yield struct.pack('<Ic?d',len(source),sep,error,expected)+source+b'!'

    # Well beyond possible scale cancellation, one overflows or underflows
    # while zero stays exact. Exercise the cap and further digit updates.
    for power in (2**67-1,2**67,2**67+1,2**127,2**4096):
        for sign in ('-','+'):
            for digit in (0,1):
                expected = float('inf') if digit and sign=='+' else 0.
                source = f'0x{digit}p{sign}{power}'.encode()
                yield struct.pack('<Ic?d',len(source),b'.',bool(digit),expected)+source+b'!'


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
        let (header, rest) = data.split_at(14);
        let n = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let (field, rest) = rest.split_at(n+1);
        data = rest;
        let got = extfloat80::parse_f80(field,header[4])
            .map(|p| (p.consumed, p.range_error, p.value.to_f64().to_bits()));
        let want = (n, header[5]!=0, u64::from_le_bytes(header[6..].try_into().unwrap()));
        if got != Some(want) {
            if wrong<3 {
                println!("{} got {got:?}, expected {want:?}",String::from_utf8_lossy(&field[..field.len().min(48)]));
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
    for n in [249999,250000,250001,262144] {
        let zeros = "0".repeat(n);
        for token in [format!("0x1{zeros}p-{}",4*n),
                      format!("0x0.{zeros}1p+{}",4*(n+1))] {
            if sleep::parse_sleep_duration(token.as_bytes())!=Some((1,0)) { durations+=1; }
        }
    }
    println!("{total} conversions, {wrong} differences, 4883 durations, {durations} differences");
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
