//! Lazy DFAs over one NFA.
//!
//! `Fwd`: subset construction on demand.  A state is the set of NFA nodes
//! reached right after a byte (before the epsilon closure, which needs the
//! next byte for the assertions), kept as groups ordered by the position
//! where their match would start, oldest first.  A transition entry is
//! `next * w | flags` (the flags are the high bits): M says that a match ends *before* the byte
//! read; SPECIAL marks an entry the scanning loop must look at (a match, the
//! next state dead or idle, or news about where the oldest group started).
//! An idle state is the unanchored search with no thread alive: it only
//! waits for a byte that can start a match, and the scanner skips to such a
//! byte.
//!
//! Where the match starts.  The scanner follows the start of the oldest
//! group of its state: BORN says that the oldest group of the next state is
//! the one that starts at this byte, SHIFT that it is an old group but not
//! the oldest (its start is then only bounded from below).  At a match,
//! M_FRESH says that the group starting at this byte matched, M_LOST that an
//! old group other than the oldest did.  When the start of the final match
//! is known this way, no backward pass is needed to find it.
//!
//! `Back`: the same over the transposed NFA, from a match end towards the
//! start.  Its closure at a position is the set of NFA nodes from which the
//! end is reachable (gnulib's sifted state); m says that the start node is
//! in it, i.e. a match starts here.

use alloc::{vec::Vec, vec, boxed::Box};
use super::nfa::*;
use super::parse::set_has;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;

pub const UNK: u32 = u32::MAX;

/// How a state is left, in one word kept in the state's own row (its last
/// column: a scan that asks has the row at hand, and nothing else of the
/// automaton is read).  Bits 0-1, the kind: 0 the state does not stay on
/// any byte, 1 it stays with nothing said, 3 it stays and a match of the
/// oldest group ends before every such byte.  Bits 2-4: how many bytes
/// leave it; 4: more than three.  From bit 8: the bytes that leave it, or
/// (more than three) which of `tables` says which bytes stay.  UNK: not
/// asked yet.
const LV_KIND: u32 = 3;
/// Bit 5 of that word: the oldest group of the state has reached a loop
/// over every byte that the end of the regex follows.  Whatever the rest
/// of the buffer holds, that group matches up to its end, and a scan need
/// not read it.  Known when the state is made: the word of such a state is
/// UNK_T until its leaving is asked.
pub const LV_TAIL: u32 = 1 << 5;
const UNK_T: u32 = UNK ^ 1;

/// The bytes a scan stands in one state before it asks how the state is
/// left (the answer is kept with the state): about what starting a search
/// for a leaving byte costs, in bytes walked through the table, so the
/// searches that find nothing cost no more than the walk did.  Measured on
/// a workload of 12 M scans: 1 and 16 cost 1 to 2 % more instructions than
/// 4, cycles the same from 1 to 16; 64 costs 5 %.  Two ways to make it
/// adapt (a state with short stays asked less and less; the stretch of an
/// automaton doubled by a short stay and halved by a long one) were each
/// worse than the constant on that workload and on bench/run.sh.
pub const STRETCH: usize = 4;
/// The flags are the high bits: an entry without any is the next state
/// itself (the offset of its row), and the scanning loop has no shift on
/// the path from one state to the next.
pub const NEXT: u32 = (1 << 26) - 1;
pub const M: u32 = 1 << 26;
pub const SPECIAL: u32 = 1 << 27;
pub const BORN: u32 = 1 << 28;
pub const SHIFT: u32 = 1 << 29;
pub const M_FRESH: u32 = 1 << 30;
pub const M_LOST: u32 = 1 << 31;
pub const FLAGS: u32 = !NEXT;
const SEP: u32 = u32::MAX;
const CAP: usize = 4 << 20;

pub enum Skip {
    Unknown,
    /// every byte may start a match
    No,
    One(u8),
    Two(u8, u8),
    Three(u8, u8, u8),
    Table(Box<[bool; 256]>),
}
impl Skip {
    /// the first byte of `rest` that is not skipped
    #[inline]
    pub fn find(&self, rest: &[u8]) -> Option<usize> {
        match self {
            Skip::No | Skip::Unknown => Some(0),
            Skip::One(a) => crate::bytes::memchr(*a, rest),
            Skip::Two(a, b) => crate::bytes::memchr2(*a, *b, rest),
            Skip::Three(a, b, c) => crate::bytes::memchr3(*a, *b, *c, rest),
            Skip::Table(t) => rest.iter().position(|&x| t[x as usize]),
        }
    }
    fn of(t: Box<[bool; 256]>) -> Skip {
        let bs: Vec<u8> = (0..=255u8).filter(|&b| t[b as usize]).collect();
        match bs.len() {
            1 => Skip::One(bs[0]),
            2 => Skip::Two(bs[0], bs[1]),
            3 => Skip::Three(bs[0], bs[1], bs[2]),
            256 => Skip::No,
            _ => Skip::Table(t),
        }
    }
}

#[repr(C)]
pub struct Fwd {
    pub trans: Vec<u32>,
    pub w: usize,
    pub cap: usize,
    /// the idle state of a regex without assertions (premultiplied), and its skip
    pub idle: u32,
    /// what the automaton sees at an edge of the buffer (`Nfa::edge`);
    /// CTX_OTHER: the regex has no assertion, every context is that one
    pub edge: u8,
    /// a regex with assertions searched anywhere: its states without a
    /// thread alive are the four of `init_cache`
    pub waiting: bool,
    pub init_cache: [u32; 4],
    pub skip: Skip,
    /// a byte of the buffer counts 1 >> wshift in `Regex::weight`: 3 where the
    /// bytes that start nothing are passed by a search for a byte, 1 by a
    /// table of bytes (or not known yet), 0 through the automaton, 6 for
    /// a regex that only matches at the start of the buffer
    pub wshift: u8,
    /// The bytes every match begins with, when there are two or more of
    /// them and the search has an idle state: the idle search looks for
    /// this string, and goes on in `lit_state`, the state after it.  (The
    /// automaton is in that state after the first occurrence of the string
    /// past an idle position whatever came between: no thread that began
    /// before the occurrence can be alive, it would have read the string.)
    pub lit: Option<Box<[u8]>>,
    pub lit_state: u32,
    unanchored: bool,
    // (from here on: what only the making of new states reads)
    /// per NFA node: a loop over every byte, then the end of the regex
    tailnode: Vec<bool>,
    states: Vec<(Rc<[u32]>, u8, bool)>,
    map: BTreeMap<(Rc<[u32]>, u8, bool), u32>,
    /// which bytes stay, for the states that more than three bytes leave
    tables: Vec<[bool; 256]>,
    stamp: Vec<u32>,
    tstamp: Vec<u32>,
    gen: u32,
    stack: Vec<u32>,
}

impl Fwd {
    pub fn new(nfa: &Nfa, unanchored: bool) -> Fwd {
        let mut f = Fwd {
            // (a column per class, one for the end of the buffer, one for how the state is left)
            w: nfa.ncls + 2,
            trans: Vec::new(),
            states: Vec::new(),
            map: BTreeMap::new(),
            unanchored,
            init_cache: [UNK; 4],
            idle: UNK,
            edge: nfa.edge(),
            waiting: unanchored && nfa.has_assert,
            skip: Skip::Unknown,
            // (a search that can only match at the start seldom goes far)
            wshift: if unanchored { 1 } else { 6 },
            lit: None,
            lit_state: UNK,
            cap: CAP,
            tables: Vec::new(),
            stamp: vec![0; nfa.st.len()],
            tstamp: vec![0; nfa.st.len()],
            gen: 0,
            stack: Vec::new(),
            tailnode: (0..nfa.st.len())
                .map(|n| {
                    let St::Split(a, mut b) = nfa.st[n] else { return false };
                    let St::Byte(set, back) = nfa.st[a as usize] else { return false };
                    if back as usize != n || nfa.sets[set as usize] != [u64::MAX; 4] {
                        return false;
                    }
                    loop {
                        match nfa.st[b as usize] {
                            St::Eps(nx) | St::Open(_, nx) | St::Close(_, _, nx) => b = nx,
                            St::Match => return true,
                            _ => return false,
                        }
                    }
                })
                .collect(),
        };
        f.reset();
        f
    }
    /// the oldest group of the state `s` (premultiplied) matches to the end of any buffer
    #[inline]
    pub fn tail(&self, s: usize) -> bool {
        let d = self.trans[s + self.w - 1];
        d != UNK && d & LV_TAIL != 0
    }
    fn reset(&mut self) {
        self.trans.clear();
        self.states.clear();
        self.map.clear();
        self.init_cache = [UNK; 4];
        self.idle = UNK;
        self.skip = Skip::Unknown;
        self.lit_state = UNK;
        self.tables.clear();
        self.intern(Vec::new(), 0, true); // 0: dead
    }
    /// true: the automaton was emptied (no state of before means anything now)
    #[inline]
    pub fn maybe_flush(&mut self) -> bool {
        if self.trans.len() > self.cap {
            self.reset();
            return true;
        }
        false
    }
    fn intern(&mut self, kernel: Vec<u32>, ctx: u8, committed: bool) -> u32 {
        let ctx = if kernel.is_empty() && committed { 0 } else { ctx };
        let key: (Rc<[u32]>, u8, bool) = (kernel.into(), ctx, committed);
        if let Some(&i) = self.map.get(&key) {
            return i;
        }
        let i = self.states.len() as u32;
        let tail = key.0.iter().take_while(|&&n| n != SEP).any(|&n| self.tailnode[n as usize]);
        self.states.push(key.clone());
        self.map.insert(key, i);
        self.trans.resize(self.trans.len() + self.w, UNK);
        if tail {
            *self.trans.last_mut().unwrap() = UNK_T;
        }
        i
    }
    /// the start state (premultiplied) for a search whose left neighbour is `left_ctx`
    #[inline]
    pub fn init(&mut self, nfa: &Nfa, left_ctx: u8) -> u32 {
        let c = self.init_cache[left_ctx as usize];
        if c != UNK {
            return c;
        }
        let s = if self.unanchored {
            self.intern(Vec::new(), left_ctx, false)
        } else {
            self.intern(vec![nfa.start], left_ctx, true)
        };
        let s = s * self.w as u32;
        self.init_cache[left_ctx as usize] = s;
        if self.unanchored && !nfa.has_assert {
            self.idle = s;
        }
        s
    }
    /// The literal start of the regex, as its tree shows it.
    pub fn set_literal(&mut self, lit: Vec<u8>) {
        if lit.len() >= 2 {
            self.lit = Some(lit.into_boxed_slice());
            self.wshift = 3;
        }
    }
    /// The state (premultiplied) after the literal start, from the idle state.
    #[cold]
    pub fn make_lit_state(&mut self, nfa: &Nfa) -> u32 {
        let mut s = self.idle;
        let lit = self.lit.clone().unwrap();
        for i in 0..lit.len() {
            let c = nfa.cls[lit[i] as usize] as usize;
            let mut e = self.trans[s as usize + c];
            if e == UNK {
                e = self.compute(nfa, s / self.w as u32, c);
            }
            debug_assert!(e <= NEXT && e != 0, "a flag inside the literal start");
            s = e & NEXT;
        }
        self.lit_state = s;
        s
    }
    /// How many bytes of `rest` the scan stays in the state `s`
    /// (premultiplied), in the way `kind`.  0: it leaves at once, or does
    /// not stay that way.
    #[inline]
    pub fn stay(&mut self, nfa: &Nfa, s: usize, kind: u8, rest: &[u8]) -> usize {
        let mut d = self.trans[s + self.w - 1];
        if d >= UNK_T {
            d = self.leave(nfa, s);
        }
        if d & LV_KIND != kind as u32 {
            return 0;
        }
        match d >> 2 & 7 {
            0 => None,
            1 => crate::bytes::memchr((d >> 8) as u8, rest),
            2 => crate::bytes::memchr2((d >> 8) as u8, (d >> 16) as u8, rest),
            3 => crate::bytes::memchr3((d >> 8) as u8, (d >> 16) as u8, (d >> 24) as u8, rest),
            _ => {
                let t = &self.tables[(d >> 8) as usize];
                rest.iter().position(|&x| !t[x as usize])
            }
        }
        .unwrap_or(rest.len())
    }
    /// How the state (premultiplied) is left: asked when a scan has stood
    /// in it for a stretch, so that the rest of its stay is a search for a
    /// leaving byte and not a walk through the table.
    #[cold]
    #[inline(never)]
    fn leave(&mut self, nfa: &Nfa, s: usize) -> u32 {
        let i = s / self.w;
        // per class: 1 stays with nothing said, 3 stays with a match
        // of the oldest group before the byte, 2 leaves
        let mut how = vec![0u8; nfa.ncls];
        let mut n = [0usize; 4];
        for c in 0..nfa.ncls {
            let mut e = self.trans[s + c];
            if e == UNK {
                e = self.compute(nfa, i as u32, c);
            }
            how[c] = if e == s as u32 {
                1
            } else if e == s as u32 | SPECIAL | M {
                3
            } else {
                2
            };
        }
        for b in 0..256 {
            n[how[nfa.cls[b] as usize] as usize] += 1;
        }
        let kind: u8 = if n[1] >= n[3] { 1 } else { 3 };
        let out = 256 - n[kind as usize];
        let mut d = kind as u32;
        if out == 256 {
            d = 0;
        } else if out <= 3 {
            let mut k = 0;
            for b in 0..256 {
                if how[nfa.cls[b] as usize] != kind {
                    d |= (b as u32) << (8 + 8 * k);
                    k += 1;
                }
            }
            d |= k << 2;
        } else {
            let mut t = [false; 256];
            for b in 0..256 {
                t[b] = how[nfa.cls[b] as usize] == kind;
            }
            d |= 4 << 2 | (self.tables.len() as u32) << 8;
            self.tables.push(t);
        }
        if self.trans[s + self.w - 1] == UNK_T {
            d |= LV_TAIL;
        }
        self.trans[s + self.w - 1] = d;
        d
    }
    /// the bytes that take the idle state somewhere else
    #[cold]
    pub fn make_skip(&mut self, nfa: &Nfa) {
        let idle = self.idle;
        let mut t = Box::new([false; 256]);
        for b in 0..256usize {
            let c = nfa.cls[b] as usize;
            let mut e = self.trans[idle as usize + c];
            if e == UNK {
                e = self.compute(nfa, idle / self.w as u32, c);
            }
            t[b] = e != (idle | SPECIAL);
        }
        self.skip = Skip::of(t);
        self.wshift = match self.skip {
            Skip::One(_) | Skip::Two(..) | Skip::Three(..) => 3,
            Skip::No => 0,
            _ => 1,
        };
    }
    /// The same for a regex with assertions, whose search without a thread
    /// alive is in one of four states, by what the last byte was: the
    /// bytes that take any of them anywhere but to the one of the four that
    /// belongs to the byte.
    #[cold]
    pub fn make_skip_waiting(&mut self, nfa: &Nfa) {
        let init: Vec<u32> = (0..4).map(|l| self.init(nfa, l)).collect();
        let mut stop = vec![false; nfa.ncls];
        for c in 0..nfa.ncls {
            let to = init[nfa.ctx_of_cls[c] as usize] | SPECIAL;
            for l in 0..4 {
                let mut e = self.trans[init[l] as usize + c];
                if e == UNK {
                    e = self.compute(nfa, init[l] / self.w as u32, c);
                }
                stop[c] |= e != to;
            }
        }
        let mut t = Box::new([false; 256]);
        for b in 0..256usize {
            t[b] = stop[nfa.cls[b] as usize];
        }
        self.skip = Skip::of(t);
    }
    #[cold]
    #[inline(never)]
    pub fn compute(&mut self, nfa: &Nfa, s: u32, c: usize) -> u32 {
        
        let (kernel, left, committed) = self.states[s as usize].clone();
        let end = c == nfa.ncls;
        let right = if end { nfa.edge() } else { nfa.ctx_of_cls[c] };
        let byte = if end { 0 } else { nfa.rep[c] };
        self.gen += 1;
        let gen = self.gen;
        let mut out: Vec<u32> = Vec::new();
        let mut flag = false;
        let mut committed2 = committed;
        let mut groups: Vec<&[u32]> = kernel.split(|&x| x == SEP).filter(|g| !g.is_empty()).collect();
        let startg = [nfa.start];
        // the index of the group that starts at this byte, if there is one
        let fresh = if self.unanchored && !committed {
            groups.push(&startg);
            groups.len() - 1
        } else {
            usize::MAX
        };
        let mut first = usize::MAX; // the group that becomes the oldest of the next state
        let mut by = usize::MAX; // the group that matched
        for (gi, g) in groups.into_iter().enumerate() {
            let mut matched = false;
            let base = out.len();
            self.stack.clear();
            for &n in g.iter().rev() {
                self.stack.push(n);
            }
            while let Some(n) = self.stack.pop() {
                if self.stamp[n as usize] == gen {
                    continue;
                }
                self.stamp[n as usize] = gen;
                match nfa.st[n as usize] {
                    St::Match => matched = true,
                    St::Byte(set, nx) => {
                        if !end && set_has(&nfa.sets[set as usize], byte) && self.tstamp[nx as usize] != gen {
                            self.tstamp[nx as usize] = gen;
                            out.push(nx);
                        }
                    }
                    St::Split(a, b) => {
                        self.stack.push(b);
                        self.stack.push(a);
                    }
                    St::Eps(nx) | St::Open(_, nx) | St::Close(_, _, nx) => self.stack.push(nx),
                    St::Assert(a, nx) => {
                        if assert_ok(a, left, right, nfa.multiline) {
                            self.stack.push(nx);
                        }
                    }
                    St::Backref(..) => unreachable!(),
                }
            }
            if out.len() > base {
                out[base..].sort_unstable();
                out.push(SEP);
                if first == usize::MAX {
                    first = gi;
                }
            }
            if matched {
                flag = true;
                committed2 = true;
                by = gi;
                break;
            }
        }
        if out.last() == Some(&SEP) {
            out.pop();
        }
        let mut e = if flag { M } else { 0 };
        if flag && by == fresh {
            e |= M_FRESH;
        } else if flag && by != 0 {
            e |= M_LOST;
        }
        let mut special = flag || end || out.is_empty();
        if !out.is_empty() && first == fresh {
            // (out of the idle state the scanner knows without being told)
            if s * self.w as u32 != self.idle {
                e |= BORN;
                special = true;
            }
        } else if !out.is_empty() && first != 0 {
            e |= SHIFT;
            special = true;
        }
        let next = if end { 0 } else { self.intern(out, right, committed2) };
        debug_assert!(next as usize * self.w <= NEXT as usize);
        e |= next * self.w as u32 | if special { SPECIAL } else { 0 };
        self.trans[s as usize * self.w + c] = e;
        e
    }
}

pub struct Back {
    pub w: usize,
    pub trans: Vec<u32>,
    pub cid: Vec<u32>,
    states: Vec<(Rc<[u32]>, u8)>,
    map: BTreeMap<(Rc<[u32]>, u8), u32>,
    pub closures: Vec<Vec<u64>>,
    init_cache: [u32; 4],
    cmap: BTreeMap<Vec<u64>, u32>,
    stamp: Vec<u32>,
    gen: u32,
    stack: Vec<u32>,
}

impl Back {
    pub fn new(nfa: &Nfa) -> Back {
        let mut b = Back {
            w: nfa.ncls + 1,
            trans: Vec::new(),
            cid: Vec::new(),
            states: Vec::new(),
            map: BTreeMap::new(),
            closures: Vec::new(),
            init_cache: [UNK; 4],
            cmap: BTreeMap::new(),
            stamp: Vec::new(),
            gen: 0,
            stack: Vec::new(),
        };
        b.reset();
        b
    }
    fn reset(&mut self) {
        self.trans.clear();
        self.cid.clear();
        self.states.clear();
        self.map.clear();
        self.closures.clear();
        self.cmap.clear();
        self.init_cache = [UNK; 4];
        self.intern(Vec::new(), 0);
    }
    pub fn maybe_flush(&mut self) {
        if self.trans.len() > CAP {
            self.reset();
        }
    }
    fn intern(&mut self, kernel: Vec<u32>, ctx: u8) -> u32 {
        let ctx = if kernel.is_empty() { 0 } else { ctx };
        let key: (Rc<[u32]>, u8) = (kernel.into(), ctx);
        if let Some(&i) = self.map.get(&key) {
            return i;
        }
        let i = self.states.len() as u32;
        self.states.push(key.clone());
        self.map.insert(key, i);
        self.trans.resize(self.trans.len() + self.w, UNK);
        self.cid.resize(self.cid.len() + self.w, 0);
        i
    }
    #[inline]
    pub fn init(&mut self, right_ctx: u8) -> u32 {
        let c = self.init_cache[right_ctx as usize];
        if c != UNK {
            return c;
        }
        let s = self.intern(vec![0], right_ctx);
        self.init_cache[right_ctx as usize] = s;
        s
    }
    #[cold]
    #[inline(never)]
    pub fn compute(&mut self, nfa: &Nfa, s: u32, c: usize) -> u32 {
        
        let (kernel, right) = self.states[s as usize].clone();
        if self.stamp.is_empty() {
            self.stamp = vec![0; nfa.st.len()];
        }
        let beg = c == nfa.ncls;
        let left = if beg { nfa.edge() } else { nfa.ctx_of_cls[c] };
        let byte = if beg { 0 } else { nfa.rep[c] };
        self.gen += 1;
        let gen = self.gen;
        let mut bits = vec![0u64; (nfa.st.len() + 63) / 64];
        let mut out: Vec<u32> = Vec::new();
        self.stack.clear();
        self.stack.extend_from_slice(&kernel);
        while let Some(m) = self.stack.pop() {
            if self.stamp[m as usize] == gen {
                continue;
            }
            self.stamp[m as usize] = gen;
            bits[m as usize / 64] |= 1 << (m % 64);
            for &n in &nfa.preds_eps[m as usize] {
                if let St::Assert(a, _) = nfa.st[n as usize] {
                    if !assert_ok(a, left, right, nfa.multiline) {
                        continue;
                    }
                }
                self.stack.push(n);
            }
            if !beg {
                for &n in &nfa.preds_byte[m as usize] {
                    if let St::Byte(set, _) = nfa.st[n as usize] {
                        if set_has(&nfa.sets[set as usize], byte) {
                            out.push(n);
                        }
                    }
                }
            }
        }
        let flag = bits[nfa.start as usize / 64] >> (nfa.start % 64) & 1 != 0;
        let cid = match self.cmap.get(&bits) {
            Some(&i) => i,
            None => {
                let i = self.closures.len() as u32;
                self.closures.push(bits.clone());
                self.cmap.insert(bits, i);
                i
            }
        };
        out.sort_unstable();
        out.dedup();
        let next = if beg { 0 } else { self.intern(out, left) };
        let e = next << 1 | flag as u32;
        self.trans[s as usize * self.w + c] = e;
        self.cid[s as usize * self.w + c] = cid;
        e
    }
}
