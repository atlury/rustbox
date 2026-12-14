const CHUNK: usize = 512;
const RANKED_MEAN: usize = 10;

const BATCH: usize = 4;

#[derive(Debug, Clone)]
pub(crate) struct Encoder {
    list: [u8; 256],
    pos: [i8; 256],
    ranked: bool,
}

#[inline(always)]
fn biased(r: u8) -> i8 {
    (r ^ 0x80) as i8
}

#[inline(always)]
fn unbiased(p: i8) -> u8 {
    p as u8 ^ 0x80
}

impl Encoder {
    pub(crate) const IDENTITY: Self = {
        let mut list = [0u8; 256];
        let mut pos = [0i8; 256];
        let mut i = 0;
        while i < 256 {
            list[i] = i as u8;
            pos[i] = (i as u8 ^ 0x80) as i8;
            i += 1;
        }
        Self {
            list,
            pos,
            ranked: false,
        }
    };

    pub(crate) fn encode(&mut self, input: &[u8], out: &mut [u8]) {
        for (inp, o) in input.chunks(CHUNK).zip(out.chunks_mut(CHUNK)) {
            let sum = if self.ranked {
                self.encode_ranked(inp, o)
            } else {
                self.encode_list(inp, o)
            };
            let ranked = sum > RANKED_MEAN * inp.len();
            if ranked != self.ranked {
                if ranked {
                    for (k, &b) in self.list.iter().enumerate() {
                        self.pos[b as usize] = biased(k as u8);
                    }
                } else {
                    for (b, &k) in self.pos.iter().enumerate() {
                        self.list[unbiased(k) as usize] = b as u8;
                    }
                }
                self.ranked = ranked;
            }
        }
    }

    fn encode_list(&mut self, input: &[u8], out: &mut [u8]) -> usize {
        let list = &mut self.list;
        let mut sum = 0usize;
        for (&b, o) in input.iter().zip(out.iter_mut()) {
            let mut carry = list[0];
            let mut r = 0usize;
            if carry != b {
                list[0] = b;
                r = 1;
                loop {
                    let cur = list[r];
                    list[r] = carry;
                    if cur == b {
                        break;
                    }
                    carry = cur;
                    r += 1;
                }
            }
            *o = r as u8;
            sum += r;
        }
        sum
    }

    fn encode_ranked(&mut self, input: &[u8], out: &mut [u8]) -> usize {
        let pos = &mut self.pos;
        let mut sum = 0usize;
        let mut i = 0;
        while i < input.len() {
            let rest = &input[i..];
            let mut old = [i8::MIN; BATCH];
            let mut m = 0;
            while m < BATCH.min(rest.len()) {
                let b = rest[m];
                if rest[..m].contains(&b) {
                    break;
                }
                let r0 = pos[b as usize];
                let ahead: u8 = old.iter().map(|&x| u8::from(x > r0)).sum();
                let r = unbiased(r0) + ahead;
                out[i + m] = r;
                sum += r as usize;
                old[m] = r0;
                m += 1;
            }
            for p in pos.iter_mut() {
                let behind: i8 = old.iter().map(|&x| i8::from(x > *p)).sum();
                *p = p.wrapping_add(behind);
            }
            for (j, &b) in rest[..m].iter().enumerate() {
                pos[b as usize] = biased((m - 1 - j) as u8);
            }
            i += m;
        }
        sum
    }
}

#[derive(Debug, Clone)]
pub(crate) struct DecodeList {
    list: [u8; 256],
}

impl DecodeList {
    pub(crate) const fn new(bytes: &[u8; 256]) -> Self {
        Self { list: *bytes }
    }

    #[allow(dead_code)] // bzip2 starts from the block's alphabet
    pub(crate) const IDENTITY: Self = Self::new(&Encoder::IDENTITY.list);

    #[allow(dead_code)] // the standalone codec does not need it
    #[inline(always)]
    pub(crate) fn front(&self) -> u8 {
        self.list[0]
    }

    #[inline(always)]
    pub(crate) fn decode(&mut self, r: u8) -> u8 {
        let r = r as usize;
        let b = self.list[r];
        if r < 16 {
            let (head, _) = self.list.split_first_chunk_mut::<16>().unwrap();
            let x = u128::from_le_bytes(*head);
            let low = ((1u128 << (8 * r)) << 8).wrapping_sub(1);
            *head = ((x & !low) | (((x << 8) | u128::from(b)) & low)).to_le_bytes();
        } else {
            self.list.copy_within(0..r, 1);
            self.list[0] = b;
        }
        b
    }
}
