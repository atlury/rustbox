use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;

use super::{
    ALIGN_BITS, DIST_MODEL_END, DIST_MODEL_START, LIT_STATES, MATCH_LEN_MIN, PROB_INIT,
    RC_BIT_MODEL_TOTAL, RC_BIT_MODEL_TOTAL_BITS, RC_MOVE_BITS, RC_TOP_VALUE,
};

const LIT_CODER_SIZE: usize = 0x300;

const LIT_STRIDE: usize = 0x400;

const DICT_GROW_MIN: usize = 4096;

const WINDOW_SLACK: usize = 512;

const MAX_MATCH_LEN: usize = 273;

const NEXT_LIT: [u8; 16] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5, 0, 0, 0, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Props {
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
}

impl Props {
    pub fn parse(byte: u8) -> Result<Self, Error> {
        if byte >= 9 * 5 * 5 {
            return Err(Error::Corrupt);
        }
        let lc = (byte as u32) % 9;
        let r = (byte as u32) / 9;
        let lp = r % 5;
        let pb = r / 5;
        if lc + lp > 4 {
            return Err(Error::Corrupt);
        }
        Ok(Self { lc, lp, pb })
    }
}

#[derive(Clone)]
struct LenProbs {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; 16],
    mid: [[u16; 8]; 16],
    high: [u16; 256],
}

#[derive(Clone)]
struct Probs {
    is_match: [u16; 256],
    is_rep0_long: [u16; 256],
    is_rep: [u16; 16],
    is_rep0: [u16; 16],
    is_rep1: [u16; 16],
    is_rep2: [u16; 16],
    dist_slot: [[u16; 64]; 4],
    dist_special: [u16; 256],
    dist_align: [u16; 16],
    len: LenProbs,
    rep_len: LenProbs,
}

impl LenProbs {
    const INIT: Self = Self {
        choice: PROB_INIT,
        choice2: PROB_INIT,
        low: [[PROB_INIT; 8]; 16],
        mid: [[PROB_INIT; 8]; 16],
        high: [PROB_INIT; 256],
    };
}

impl Probs {
    const INIT: Self = Self {
        is_match: [PROB_INIT; 256],
        is_rep0_long: [PROB_INIT; 256],
        is_rep: [PROB_INIT; 16],
        is_rep0: [PROB_INIT; 16],
        is_rep1: [PROB_INIT; 16],
        is_rep2: [PROB_INIT; 16],
        dist_slot: [[PROB_INIT; 64]; 4],
        dist_special: [PROB_INIT; 256],
        dist_align: [PROB_INIT; 16],
        len: LenProbs::INIT,
        rep_len: LenProbs::INIT,
    };
}

pub(crate) struct Out<'a> {
    buf: &'a mut [u8],
    pos: usize,
    end: usize,
    pos_off: usize,
    vfloor: usize,
    dict_size: usize,
    ring: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Input,
    Full,
    Limit,
    Marker,
}

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub margin: usize,
    pub hard_left: u64,
    pub stop_at_limit: bool,
    pub exact_end: bool,
    pub marker_ok: bool,
    pub decode_when_full: bool,
}

pub(crate) struct LzmaDec {
    probs: Box<Probs>,
    lit: Vec<[u16; LIT_STRIDE]>,
    lc: u32,
    lp_mask: u32,
    pb_mask: u32,

    state: usize,
    reps: [u32; 4],

    range: u32,
    code: u32,
    pub in_pos: usize,

    pending_len: u32,
    pending_lit: Option<u8>,
}

impl LzmaDec {
    pub fn new(props: Props) -> Self {
        let mut d = Self {
            probs: Box::new(Probs::INIT),
            lit: Vec::new(),
            lc: 0,
            lp_mask: 0,
            pb_mask: 0,
            state: 0,
            reps: [0; 4],
            range: 0,
            code: 0,
            in_pos: 0,
            pending_len: 0,
            pending_lit: None,
        };
        d.set_props(props);
        d
    }

    pub fn set_props(&mut self, props: Props) {
        self.lc = props.lc;
        self.lp_mask = (1u32 << props.lp) - 1;
        self.pb_mask = (1u32 << props.pb) - 1;
        let coders = 1usize << (props.lc + props.lp);
        if self.lit.len() != coders {
            self.lit = vec![[PROB_INIT; LIT_STRIDE]; coders];
        }
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn reset_state(&mut self) {
        *self.probs = Probs::INIT;
        self.lit
            .iter_mut()
            .for_each(|c| c[..LIT_CODER_SIZE].fill(PROB_INIT));
        self.state = 0;
        self.reps = [0; 4];
        self.pending_len = 0;
        self.pending_lit = None;
    }

    pub fn init_range(&mut self, buf: &[u8]) -> Result<bool, Error> {
        let Some(b) = buf.get(..5) else {
            return Ok(false);
        };
        if b[0] != 0 {
            return Err(Error::Corrupt);
        }
        self.code = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        self.range = 0xFFFF_FFFF;
        self.in_pos = 5;
        Ok(true)
    }

    pub fn finish_range(&mut self, buf: &[u8], at_eof: bool) -> Result<Option<bool>, Error> {
        if self.range < RC_TOP_VALUE {
            let Some(&b) = buf.get(self.in_pos) else {
                return if at_eof {
                    Err(Error::UnexpectedEnd)
                } else {
                    Ok(None)
                };
            };
            self.range <<= 8;
            self.code = (self.code << 8) | b as u32;
            self.in_pos += 1;
        }
        Ok(Some(self.code == 0))
    }

    pub fn has_pending(&self) -> bool {
        self.pending_len != 0 || self.pending_lit.is_some()
    }

    #[inline(never)]
    pub fn run(&mut self, input: &[u8], o: &mut Out<'_>, lim: &Limits) -> Result<Stop, Error> {
        let mut hard_left = lim.hard_left;
        if let Some(b) = self.pending_lit {
            if o.pos >= o.end {
                return Ok(Stop::Full);
            }
            o.buf[o.pos] = b;
            o.pos += 1;
            hard_left = hard_left.saturating_sub(1);
            self.pending_lit = None;
        }
        if self.pending_len != 0 {
            let n = (self.pending_len as usize).min(o.end - o.pos);
            let dist1 = self.reps[0] as usize + 1;
            copy_match(o.buf, o.pos, dist1, n, o.ring);
            o.pos += n;
            hard_left = hard_left.saturating_sub(n as u64);
            self.pending_len -= n as u32;
            if self.pending_len != 0 {
                return Ok(Stop::Full);
            }
        }

        let buf: &mut [u8] = o.buf;
        let mut pos = o.pos;
        let end = o.end;
        let ring = o.ring;
        let dict_size = o.dict_size;
        let vfloor = o.vfloor;
        let pos_off = o.pos_off;
        let limit = pos.saturating_add(usize::try_from(hard_left).unwrap_or(usize::MAX));
        let in_len = input.len();
        let fast = match (
            in_len.checked_sub(FAST_IN),
            end.min(limit).min(buf.len()).checked_sub(FAST_OUT),
        ) {
            (Some(i), Some(p)) => Some((i, p)),
            _ => None,
        };

        let mut ip = self.in_pos;
        let mut range = self.range;
        let mut code = self.code;
        let mut state = self.state;
        let [mut rep0, mut rep1, mut rep2, mut rep3] = self.reps;
        let lc = self.lc;
        let lp_mask = self.lp_mask;
        let pb_mask = self.pb_mask;
        let p: &mut Probs = &mut self.probs;
        let lit: &mut [[u16; LIT_STRIDE]] = &mut self.lit;
        let mut pending_lit = None;
        let mut pending_len = 0u32;

        macro_rules! valid {
            () => {
                pos.wrapping_sub(vfloor).min(dict_size)
            };
        }
        macro_rules! back {
            ($dist1:expr) => {{
                let d1: usize = $dist1;
                if d1 <= pos { pos - d1 } else { pos + ring - d1 }
            }};
        }
        let mut prev: u32 = if valid!() > 0 {
            buf[back!(1)] as u32
        } else {
            0
        };

        macro_rules! normalize {
            () => {
                if range < RC_TOP_VALUE {
                    let b = match input.get(ip) {
                        Some(&b) => b,
                        None => 0,
                    };
                    range <<= 8;
                    code = (code << 8) | b as u32;
                    ip += 1;
                }
            };
        }
        macro_rules! bit {
            ($prob:expr) => {{
                normalize!();
                let pr = $prob as u32;
                let bound = (range >> RC_BIT_MODEL_TOTAL_BITS) * pr;
                if code < bound {
                    range = bound;
                    $prob = (pr + ((RC_BIT_MODEL_TOTAL - pr) >> RC_MOVE_BITS)) as u16;
                    0u32
                } else {
                    range -= bound;
                    code -= bound;
                    $prob = (pr - (pr >> RC_MOVE_BITS)) as u16;
                    1u32
                }
            }};
        }
        macro_rules! bitsel_p {
            ($pr:expr, $slot:expr $(; $out:ident = $v0:expr, $v1:expr)*) => {{
                normalize!();
                let pr: u32 = $pr;
                let bound = (range >> RC_BIT_MODEL_TOTAL_BITS) * pr;
                let zero = code < bound;
                let (r, c, t, outs) = sel(
                    zero,
                    (bound, code, pr.wrapping_sub(PROB_ZERO_BIAS), ($($v0,)*)),
                    (
                        range.wrapping_sub(bound),
                        code.wrapping_sub(bound),
                        pr,
                        ($($v1,)*),
                    ),
                );
                range = r;
                code = c;
                $slot = pr.wrapping_sub(t >> RC_MOVE_BITS) as u16;
                ($($out,)*) = outs;
                zero
            }};
        }
        macro_rules! tree {
            ($arr:expr, $bits:expr) => {{
                let t = $arr;
                let mut i = 1usize;
                let mut pr = t[1] as u32;
                for _ in 1..$bits {
                    let c = 2 * i;
                    let p0 = t[c] as u32;
                    let p1 = t[c | 1] as u32;
                    let z = bitsel_p!(pr, t[i]; pr = p0, p1);
                    i = (c | 1) - z as usize;
                }
                let z = bitsel_p!(pr, t[i]);
                (2 * i | 1) - z as usize - (1 << $bits)
            }};
        }
        macro_rules! length {
            ($lp:expr, $ps:expr) => {{
                let lp: &mut LenProbs = $lp;
                let ps = $ps as usize & 15;
                if bit!(lp.choice) == 0 {
                    tree!(&mut lp.low[ps], 3) as u32 + MATCH_LEN_MIN
                } else if bit!(lp.choice2) == 0 {
                    tree!(&mut lp.mid[ps], 3) as u32 + 8 + MATCH_LEN_MIN
                } else {
                    tree!(&mut lp.high, 8) as u32 + 16 + MATCH_LEN_MIN
                }
            }};
        }

        macro_rules! packet {
            ($fast:expr, $next:lifetime, $out:lifetime) => {{
                macro_rules! fail {
                    ($e:expr) => {
                        break $out Err(if !$fast && ip > in_len {
                            Error::UnexpectedEnd
                        } else {
                            $e
                        })
                    };
                }
                macro_rules! check_input {
                    () => {
                        if !$fast && ip > in_len {
                            break $out Err(Error::UnexpectedEnd);
                        }
                    };
                }
                macro_rules! put {
                    ($b:expr) => {{
                        let b: u8 = $b;
                        if !$fast && pos >= limit {
                            fail!(Error::Corrupt);
                        }
                        if !$fast && pos >= end {
                            pending_lit = Some(b);
                            break $out Ok(Stop::Full);
                        }
                        buf[pos] = b;
                        pos += 1;
                        prev = b as u32;
                        continue $next;
                    }};
                }

                let ppos = pos.wrapping_add(pos_off) as u32;
                let ps = (ppos & pb_mask) as usize;
                let sp = (state << 4 | ps) & 255;

                if bit!(p.is_match[sp]) == 0 {
                    let ctx = (((ppos & lp_mask) << lc) + (prev >> (8 - lc))) as usize;
                    let Some(probs) = lit.get_mut(ctx) else {
                        fail!(Error::Corrupt);
                    };
                    let sym;
                    if state < LIT_STATES {
                        sym = tree!(&mut *probs, 8) as u32;
                    } else {
                        if rep0 as usize >= valid!() {
                            fail!(Error::Corrupt);
                        }
                        let mb0 = buf[back!(rep0 as usize + 1)] as u32;
                        let mut s = 1u32;
                        let mut offs = 0x100u32;
                        let mut mbit = (mb0 << 1) & offs;
                        let mut idx = (offs + mbit + s) as usize;
                        let mut pr = probs[idx] as u32;
                        for k in 2..=9u32 {
                            let mb = mb0 << k;
                            let offs0 = offs & !mbit;
                            let offs1 = offs & mbit;
                            let i0 = (offs0 + (mb & offs0) + 2 * s) as usize;
                            let i1 = (offs1 + (mb & offs1) + 2 * s + 1) as usize;
                            let p0 = probs[i0] as u32;
                            let p1 = probs[i1] as u32;
                            bitsel_p!(pr, probs[idx];
                                s = 2 * s, 2 * s + 1;
                                offs = offs0, offs1;
                                idx = i0, i1;
                                pr = p0, p1);
                            mbit = mb & offs;
                        }
                        sym = s;
                    }
                    state = NEXT_LIT[state & 15] as usize;
                    check_input!();
                    put!(sym as u8);
                }

                let len;
                if bit!(p.is_rep[state & 15]) != 0 {
                    if bit!(p.is_rep0[state & 15]) == 0 {
                        if bit!(p.is_rep0_long[sp]) == 0 {
                            if rep0 as usize >= valid!() {
                                fail!(Error::Corrupt);
                            }
                            state = if state < LIT_STATES { 9 } else { 11 };
                            check_input!();
                            put!(buf[back!(rep0 as usize + 1)]);
                        }
                    } else {
                        let d;
                        if bit!(p.is_rep1[state & 15]) == 0 {
                            d = rep1;
                        } else {
                            if bit!(p.is_rep2[state & 15]) == 0 {
                                d = rep2;
                            } else {
                                d = rep3;
                                rep3 = rep2;
                            }
                            rep2 = rep1;
                        }
                        rep1 = rep0;
                        rep0 = d;
                    }
                    len = length!(&mut p.rep_len, ps);
                    state = if state < LIT_STATES { 8 } else { 11 };
                } else {
                    len = length!(&mut p.len, ps);
                    let ls = (len - MATCH_LEN_MIN).min(3) as usize;
                    let slot = tree!(&mut p.dist_slot[ls], 6) as u32;
                    let dist = if slot < DIST_MODEL_START {
                        slot
                    } else {
                        let nd = (slot >> 1) - 1;
                        let base = (2 | (slot & 1)) << nd;
                        if slot < DIST_MODEL_END {
                            let ds = &mut p.dist_special;
                            let mut i = base as usize + 1;
                            let mut m = 1usize;
                            let mut pr = ds[i] as u32;
                            for _ in 0..nd {
                                let p0 = ds[i + m] as u32;
                                let p1 = ds[i + 2 * m] as u32;
                                bitsel_p!(pr, ds[i]; i = i + m, i + 2 * m; pr = p0, p1);
                                m <<= 1;
                            }
                            (i - m) as u32
                        } else {
                            let mut direct = 0u32;
                            for _ in 0..nd - ALIGN_BITS {
                                normalize!();
                                range >>= 1;
                                let t = code.wrapping_sub(range);
                                let zero = (t as i32) < 0;
                                code = sel(zero, code, t);
                                direct = (direct << 1) | !zero as u32;
                            }
                            let da = &mut p.dist_align;
                            let mut i = 1usize;
                            let mut a = 0u32;
                            let mut pr = da[1] as u32;
                            for k in 0..ALIGN_BITS - 1 {
                                let c = 2 * i;
                                let p0 = da[c] as u32;
                                let p1 = da[c | 1] as u32;
                                bitsel_p!(pr, da[i]; i = c, c | 1; pr = p0, p1; a = a, a | 1 << k);
                            }
                            bitsel_p!(pr, da[i]; a = a, a | 1 << (ALIGN_BITS - 1));
                            base.wrapping_add(direct << ALIGN_BITS).wrapping_add(a)
                        }
                    };
                    if dist == 0xFFFF_FFFF {
                        check_input!();
                        if !lim.marker_ok || (lim.exact_end && pos != limit) {
                            fail!(Error::Corrupt);
                        }
                        break $out Ok(Stop::Marker);
                    }
                    rep3 = rep2;
                    rep2 = rep1;
                    rep1 = rep0;
                    rep0 = dist;
                    state = if state < LIT_STATES { 7 } else { 10 };
                }
                check_input!();
                if rep0 as usize >= valid!() || (!$fast && len as usize > limit - pos) {
                    fail!(Error::Corrupt);
                }
                let len = len as usize;
                let dist1 = rep0 as usize + 1;
                if $fast {
                    copy_fast(buf, pos, dist1, len, ring);
                    pos += len;
                } else {
                    let n = len.min(end - pos);
                    copy_match(buf, pos, dist1, n, ring);
                    pos += n;
                    if n < len {
                        pending_len = (len - n) as u32;
                        break $out Ok(Stop::Full);
                    }
                }
                prev = buf[pos - 1] as u32;
                continue $next;
            }};
        }

        let result: Result<Stop, Error> = 'run: loop {
            if let Some((ip_fast, pos_fast)) = fast {
                'fast: while ip <= ip_fast && pos <= pos_fast {
                    packet!(true, 'fast, 'run);
                }
            }
            if pos >= limit && lim.stop_at_limit {
                break Ok(Stop::Limit);
            }
            if in_len.saturating_sub(ip) < lim.margin {
                break Ok(Stop::Input);
            }
            if pos >= end && !lim.decode_when_full {
                break Ok(Stop::Full);
            }
            packet!(false, 'run, 'run);
        };

        o.pos = pos;
        self.in_pos = ip;
        self.range = range;
        self.code = code;
        self.state = state;
        self.reps = [rep0, rep1, rep2, rep3];
        if pending_lit.is_some() {
            self.pending_lit = pending_lit;
        }
        if pending_len != 0 {
            self.pending_len = pending_len;
        }
        result
    }
}

#[inline(always)]
fn sel<T>(c: bool, a: T, b: T) -> T {
    core::hint::select_unpredictable(c, a, b)
}

const PROB_ZERO_BIAS: u32 = RC_BIT_MODEL_TOTAL - (1 << RC_MOVE_BITS) + 1;

const FAST_IN: usize = 24;

const FAST_OUT: usize = MAX_MATCH_LEN + 16;

#[inline(always)]
fn copy_fast(buf: &mut [u8], pos: usize, dist1: usize, n: usize, ring: usize) {
    if dist1 >= 16 && dist1 <= pos {
        let src = pos - dist1;
        if n <= 16 {
            let mut t = [0u8; 16];
            t.copy_from_slice(&buf[src..src + 16]);
            buf[pos..pos + 16].copy_from_slice(&t);
            return;
        }
        if n <= dist1 && n > 64 {
            buf.copy_within(src..src + n, pos);
            return;
        }
        let mut i = 0;
        while i < n {
            let mut t = [0u8; 16];
            t.copy_from_slice(&buf[src + i..src + i + 16]);
            buf[pos + i..pos + i + 16].copy_from_slice(&t);
            i += 16;
        }
        return;
    }
    copy_match(buf, pos, dist1, n, ring);
}

#[inline(never)]
fn copy_match(buf: &mut [u8], pos: usize, dist1: usize, n: usize, ring: usize) {
    if n == 0 {
        return;
    }
    if dist1 > pos {
        let src = pos + ring - dist1;
        let first = n.min(ring - src);
        buf.copy_within(src..src + first, pos);
        if first < n {
            copy_linear(buf, pos + first, dist1, n - first);
        }
        return;
    }
    copy_linear(buf, pos, dist1, n);
}

#[inline(always)]
fn copy_linear(buf: &mut [u8], pos: usize, dist1: usize, n: usize) {
    let src = pos - dist1;
    let room = buf.len() - pos;
    if dist1 >= n {
        if n <= 16 && room >= 16 {
            let mut t = [0u8; 16];
            t.copy_from_slice(&buf[src..src + 16]);
            buf[pos..pos + 16].copy_from_slice(&t);
        } else {
            buf.copy_within(src..src + n, pos);
        }
    } else if dist1 >= 8 && room >= n + 8 {
        let mut i = 0;
        while i < n {
            let mut t = [0u8; 8];
            t.copy_from_slice(&buf[src + i..src + i + 8]);
            buf[pos + i..pos + i + 8].copy_from_slice(&t);
            i += 8;
        }
    } else if dist1 == 1 {
        let b = buf[src];
        buf[pos..pos + n].fill(b);
    } else {
        let mut filled = dist1;
        buf.copy_within(src..pos, pos);
        while filled < n {
            let take = filled.min(n - filled);
            buf.copy_within(pos..pos + take, pos + filled);
            filled += take;
        }
    }
}

pub(crate) struct Window {
    buf: Vec<u8>,
    dict_size: usize,
    slack: usize,
    pos: usize,
    full: bool,
    pos_off: usize,
}

impl Window {
    pub const fn new(dict_size: usize) -> Self {
        Self::with_lead(dict_size, 0)
    }

    pub const fn with_lead(dict_size: usize, lead: usize) -> Self {
        Self {
            buf: Vec::new(),
            dict_size: if dict_size == 0 { 1 } else { dict_size },
            slack: WINDOW_SLACK.saturating_add(lead),
            pos: 0,
            full: false,
            pos_off: 0,
        }
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn dict_size(&self) -> usize {
        self.dict_size
    }

    pub fn allocated(&self) -> usize {
        self.buf.capacity()
    }

    fn ring(&self) -> usize {
        self.dict_size.saturating_add(self.slack)
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn recent(&self, back: usize, n: usize) -> &[u8] {
        if back <= self.pos {
            let s = self.pos - back;
            &self.buf[s..s + n]
        } else {
            let s = self.pos + self.buf.len() - back;
            &self.buf[s..s + n.min(self.buf.len() - s)]
        }
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn reset(&mut self) {
        self.pos = 0;
        self.full = false;
        self.pos_off = 0;
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn release(&mut self) {
        self.buf = Vec::new();
        self.reset();
    }

    #[inline]
    fn reserve(&mut self, n: usize) {
        if self.buf.len() < self.ring() {
            self.grow(n);
        }
    }

    #[cold]
    fn grow(&mut self, n: usize) {
        let ring = self.ring();
        let need = self.pos.saturating_add(n).saturating_add(1).min(ring);
        let have = self.buf.len();
        if need <= have {
            return;
        }
        let new_len = need
            .max(have.saturating_mul(2))
            .max(DICT_GROW_MIN)
            .min(ring);
        #[cfg(test)]
        test_stats::add_dict_bytes(new_len - have);
        self.buf.reserve_exact(new_len - have);
        self.buf.resize(new_len, 0);
    }

    #[inline]
    fn advance(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.ring() {
            self.pos = 0;
            self.full = true;
            self.pos_off = self.pos_off.wrapping_add(self.ring());
        }
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub fn append(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let seg = bytes.len().min(self.ring() - self.pos);
            self.reserve(seg);
            self.buf[self.pos..self.pos + seg].copy_from_slice(&bytes[..seg]);
            self.advance(seg);
            bytes = &bytes[seg..];
        }
    }
}

#[inline]
pub(crate) fn run_window(
    dec: &mut LzmaDec,
    input: &[u8],
    win: &mut Window,
    out: &mut [u8],
    written: &mut usize,
    lim: &Limits,
) -> Result<Stop, Error> {
    let room = out.len() - *written;
    let (_, r) = run_window_with(dec, input, win, room, lim, |new| {
        out[*written..*written + new.len()].copy_from_slice(new);
        *written += new.len();
    });
    r
}

#[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
#[inline]
pub(crate) fn run_window_ahead(
    dec: &mut LzmaDec,
    input: &[u8],
    win: &mut Window,
    room: usize,
    lim: &Limits,
) -> (usize, Result<Stop, Error>) {
    run_window_with(dec, input, win, room, lim, |_| {})
}

#[inline(always)]
fn run_window_with(
    dec: &mut LzmaDec,
    input: &[u8],
    win: &mut Window,
    mut room: usize,
    lim: &Limits,
    mut emit: impl FnMut(&[u8]),
) -> (usize, Result<Stop, Error>) {
    let mut lim = *lim;
    let mut total = 0usize;
    loop {
        let ring = win.ring();
        let start = win.pos;
        let idle = !dec.has_pending()
            && ((lim.hard_left == 0 && lim.stop_at_limit)
                || input.len().saturating_sub(dec.in_pos) < lim.margin);
        let mut seg = room.min(ring - start);
        if !idle && seg > 0 {
            win.reserve(seg.min(MAX_MATCH_LEN + 16));
        }
        seg = seg.min(win.buf.len().saturating_sub(start));
        let mut o = Out {
            pos: start,
            end: start + seg,
            pos_off: win.pos_off,
            vfloor: if win.full {
                start.wrapping_sub(win.dict_size)
            } else {
                0
            },
            dict_size: win.dict_size,
            ring,
            buf: &mut win.buf,
        };
        let r = dec.run(input, &mut o, &lim);
        let n = o.pos - start;
        emit(&win.buf[start..start + n]);
        total += n;
        win.advance(n);
        lim.hard_left = lim.hard_left.saturating_sub(n as u64);
        if matches!(r, Ok(Stop::Full)) && seg < room {
            room -= n;
            continue;
        }
        return (total, r);
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_contiguous(
    dec: &mut LzmaDec,
    input: &[u8],
    out: &mut [u8],
    pos: &mut usize,
    floor: usize,
    end: usize,
    dict_size: usize,
    lim: &Limits,
) -> Result<Stop, Error> {
    let mut o = Out {
        pos: *pos,
        end,
        pos_off: 0usize.wrapping_sub(floor),
        vfloor: floor,
        dict_size: dict_size.max(1),
        ring: 0,
        buf: out,
    };
    let r = dec.run(input, &mut o, lim);
    *pos = o.pos;
    r
}

#[cfg(test)]
pub(crate) mod test_stats {
    extern crate std;

    use core::cell::Cell;

    std::thread_local! {
        /// LZMA2 cores constructed on this thread.
        static CORES_BUILT: Cell<u64> = const { Cell::new(0) };
        /// Window bytes allocated (and zero-filled) on this thread.
        static DICT_BYTES: Cell<u64> = const { Cell::new(0) };
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub(crate) fn reset() {
        CORES_BUILT.with(|c| c.set(0));
        DICT_BYTES.with(|c| c.set(0));
    }

    #[allow(dead_code)]
    pub(crate) fn cores_built() -> u64 {
        CORES_BUILT.with(|c| c.get())
    }

    #[cfg_attr(not(any(feature = "xz", feature = "lzma2")), allow(dead_code))]
    pub(crate) fn dict_bytes() -> u64 {
        DICT_BYTES.with(|c| c.get())
    }

    #[allow(dead_code)]
    pub(crate) fn add_core() {
        CORES_BUILT.with(|c| c.set(c.get() + 1));
    }

    pub(super) fn add_dict_bytes(n: usize) {
        DICT_BYTES.with(|c| c.set(c.get() + n as u64));
    }
}
