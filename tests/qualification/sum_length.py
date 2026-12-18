"""Reach the u64 byte limit in both checksum loops without reading 16 EiB."""
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parents[2]


def seeded(path, first, last, counter):
    text = (root/path).read_text()
    code = text[text.index(first):].split(last,1)[0]
    start = f'let mut {counter} = 0u64;'
    if code.count(start)!=1:
        raise ValueError(path)
    return code.replace(start,f'let mut {counter} = u64::MAX - 1;')


core = (root/'engines/primitive-core/src/sum.rs').read_text()
sums = seeded('applets/primitives/src/sum.rs','pub(crate) ', '#[test]', 'bytes')
chunks = seeded('applets/primitives/ports/cksum.rs','fn read_chunks(', 'fn compute_digest(', 'length')
driver = r'''
use std::cell::Cell;
mod stream {
    use super::Cell;
    pub struct Reader(pub Cell<usize>);
    impl Reader {
        pub fn read(&self, _: &mut [u8]) -> Result<usize,String> {
            Ok(self.0.replace(0))
        }
    }
}
use stream::Reader;
fn main() {
    let mut bad = 0;
    for n in [0,1,2,3,8192] {
        let expected = (u64::MAX - 1).checked_add(n as u64);
        for sysv in [true,false] {
            let result = checksum(&Reader(Cell::new(n)),sysv).ok();
            bad += usize::from(result != expected.map(|len| (0,len)));
        }
        let mut fed = 0;
        let result = read_chunks(&Reader(Cell::new(n)),|b| { fed += b.len(); Ok(()) });
        bad += usize::from(result != expected.ok_or(75) || fed != expected.map_or(0, |_| n));
    }
    assert_eq!(bad,0,"incorrect length or overflow result");
}
'''
with TemporaryDirectory() as tmp:
    src = Path(tmp)/'length.rs'
    src.write_text(core+sums+chunks+driver)
    for checks in ('no','yes'):
        run(['rustc','--edition=2024','-Adead_code','-C','overflow-checks='+checks,src,'-o',src.with_suffix('')],check=True)
        run([src.with_suffix('')],check=True)
