extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

pub(crate) const DEFAULT_WORK_FACTOR: u8 = 30;

fn primitive_period(s: &[u8]) -> usize {
    let n = s.len();
    let mut pi = vec![0u32; n];
    let mut j = 0usize;
    for i in 1..n {
        while j > 0 && s[i] != s[j] {
            j = pi[j - 1] as usize;
        }
        if s[i] == s[j] {
            j += 1;
        }
        pi[i] = j as u32;
    }
    let p = n - j;
    if n % p == 0 { p } else { n }
}

pub(crate) fn bwt_forward_into(
    input: &[u8],
    _work_factor: u8,
    ws: &mut super::sais::Workspace,
    l: &mut Vec<u8>,
) -> u32 {
    let n = input.len();
    l.clear();
    if n == 0 {
        return 0;
    }
    l.reserve(n);
    if let Ok(m) = super::sais::sort_rotations_in(input, ws) {
        let (_, sa) = ws.rotated(n);
        let (m32, n32) = (m as u32, n as u32);
        let mut origin = 0u32;
        for (i, &r) in sa.iter().enumerate() {
            let p = r + m32;
            let p = (if p >= n32 { p - n32 } else { p }) as usize;
            if p == 0 {
                origin = i as u32;
                l.push(input[n - 1]);
            } else {
                l.push(input[p - 1]);
            }
        }
        return origin;
    }

    let p = primitive_period(input);
    if p <= 1 {
        l.resize(n, input[0]);
        return 0;
    }
    let u = &input[..p];
    let k = n / p;
    let m = super::sais::sort_rotations_in(u, ws).expect("primitive period is aperiodic");
    let (_, sa) = ws.rotated(p);
    let (m32, p32) = (m as u32, p as u32);
    let mut origin = 0u32;
    for (j, &r) in sa.iter().enumerate() {
        let rot = r + m32;
        let rot = (if rot >= p32 { rot - p32 } else { rot }) as usize;
        let ch = if rot == 0 {
            origin = (j * k) as u32;
            u[p - 1]
        } else {
            u[rot - 1]
        };
        l.extend(core::iter::repeat_n(ch, k));
    }
    origin
}

#[derive(Default)]
pub(crate) struct InverseBufs {
    links: Vec<u32>,
}

pub(crate) fn bwt_inverse_into(l: &[u8], origin: u32, bufs: &mut InverseBufs, out: &mut Vec<u8>) {
    let n = l.len();
    out.clear();
    if n == 0 {
        return;
    }
    let mut count = [0u32; 256];
    for &b in l {
        count[b as usize] += 1;
    }
    let mut cursor = [0u32; 256];
    let mut s = 0u32;
    for c in 0..256 {
        cursor[c] = s;
        s += count[c];
    }
    out.resize(n, 0);
    if bufs.links.len() < n {
        bufs.links.resize(n, 0);
    }
    let tt = &mut bufs.links[..n];
    let mut cur_b = l[0];
    let mut cur = cursor[cur_b as usize];
    for (t, &b) in tt.iter_mut().zip(l) {
        if b != cur_b {
            cursor[cur_b as usize] = cur;
            cur_b = b;
            cur = cursor[b as usize];
        }
        *t = cur | ((b as u32) << 24);
        cur += 1;
    }
    let mut i = origin as usize;
    for o in out.iter_mut().rev() {
        let v = tt[i];
        *o = (v >> 24) as u8;
        i = (v & 0x00FF_FFFF) as usize;
    }
}
