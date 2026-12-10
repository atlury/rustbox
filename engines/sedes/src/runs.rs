//! Runs of commands that do nothing unless their regex matches.
//!
//! A command with one regex address, an `s` without an address, and (while
//! the `t` flag is down) a `t` have no effect when the regex does not match:
//! execution goes on at the next command, or past the block for `/re/{`.
//! The commands met from one such command on, as long as none matches, are a
//! chain; its regexes are the members.  If no member of a stretch of the
//! chain matches the pattern space, the whole stretch can be passed at once,
//! and one automaton for the union of the stretch's regexes answers that in
//! one scan.
//!
//! The stretches are the aligned blocks of 2, 4, 8... members.  At a member
//! the blocks that start there are looked at from the largest down: a block
//! is either tried (its union is scanned: no match passes the block, a match
//! goes on to the smaller blocks, which is a bisection) or only watched.
//! Watching is free: when execution has gone through a block without a
//! member matching, the union would have said so, and when a member matches
//! it would have matched.  A block is tried while that record says it pays:
//! with m misses and h hits seen, a try costs u (the scans of the union's
//! automata), saves c - u when it misses (c: what the block costs without
//! it when nothing matches) and wastes u when it hits, so it is tried
//! while m * (c - u) > h * u.  A chain whose blocks mostly match is
//! therefore run command by command, as if this module were not there.
//!
//! The costs are not counts of scans: a scan is taken to cost a call and
//! the bytes of the pattern space, each weighed by how the automaton
//! passes the bytes that start nothing (`Regex::weight`: next to nothing
//! where a literal start or one byte is searched for, a whole step where
//! every byte goes through the table).  Ten commands that each look for
//! their own literal are cheaper than one union that must read every
//! byte, however often they all miss; six hundred are not.  A block that
//! cannot pay at these costs (c <= u) is watched less and less, like one
//! that keeps matching.
//!
//! What a pass must leave behind: the "last regex" (the empty regex means
//! the last one tried) is that of the last member passed.  A chain with a
//! `t` between its members is passed only while the `t` flag is down; one
//! without is passed at any time.

use alloc::{vec::Vec, vec};
use crate::regex::{Mode, Regex, Regs};
use crate::script::{Addr, Kind, Script};

pub const NONE: u32 = u32::MAX;
/// The record of a block is halved when it holds this many observations
/// (how fast a block forgets; it does not set what pays).
const MEMORY: u32 = 1024;
/// What a regex call costs besides its scan, in bytes stepped through a
/// table (a call and its return, the command around it: some 60
/// instructions against 4 a step).
const CALL: u64 = 16;
/// What the union of a block costs to make, a member, in the same unit:
/// its tree, its automaton, and the states of the automaton as the first
/// scans meet them.
const BUILD: u64 = 1024;
struct Member {
    pc: u32,
    site: u32,
    engine: u32,
    /// (M flag, only at offset 0, has an assertion) as bits: regexes of one
    /// class share an automaton
    class: u8,
    /// `Regex::weight` of its regex, as last read
    w: u32,
}

/// The record of a block, kept apart for the two states a chain is met
/// in: before any substitution of the cycle (or since the last `t`), and
/// after one.  What a pattern space looks like to a chain differs between
/// the two (a dispatcher is met again right after the rule it chose has
/// rewritten the line; a chain of clean-ups after a rule mostly finds
/// something to do), and one record for both tries where only one pays.
#[derive(Default, Clone, Copy)]
struct Rec {
    miss: u32,
    hit: u32,
    tries: bool,
    /// what it takes to pass the block when nothing in it matches: regex
    /// calls, and the sum of their weights
    cc: u32,
    ca: u32,
    /// while it is not tried: enters to let go by before it is watched
    /// again, and how many after the next match (doubled by every match
    /// seen, so a block that always matches costs next to nothing to keep
    /// an eye on)
    wait: u32,
    backoff: u32,
}

#[derive(Default)]
struct Block {
    r: [Rec; 2],
    /// automata of its union, and the sum of their weights
    u: u32,
    ua: u32,
    /// its members
    n: u32,
    /// what tries after a substitution would have saved, while the union is not made
    owed: u64,
    unions: Vec<Regex>,
}

struct Chain {
    
    members: Vec<Member>,
    /// enters so far: the weights are read again at 1, 2, 4, 8...
    enters: u64,
    /// a `t` stands between its members: it is passed only while no substitution has been made
    has_t: bool,
    end_pc: u32,
    /// levels[l - 1]: the blocks of 2^l members that are more than their left half
    levels: Vec<Vec<Block>>,
}

struct Watch {
    /// which record: 1 after a substitution
    x: u8,
    chain: u32,
    level: u32,
    start: u32,
    end: u32,
}

pub struct Runs {
    /// per command: (chain, index of the member) or NONE
    pub at: Vec<(u32, u32)>,
    /// per command: `kind` as it is now
    on: Vec<u8>,
    chains: Vec<Chain>,
    watched: Vec<Watch>,
    pub watching: bool,
    /// the block (chain, start, level) is known to match
    hint: (u32, u32, u32),
    /// the next regex call is that of the member the watched blocks wait for
    pub armed: bool,
    /// the length of the pattern space at the last enter
    len: usize,
    /// enters, cycles and jumps back so far
    clock: u64,
    /// the members that are not entered until the clock says: (time,
    /// command, state), and the earliest of those times (u64::MAX: none)
    out: alloc::collections::BinaryHeap<core::cmp::Reverse<(u64, u32, u8)>>,
    pub due: u64,
    /// for the interpreter: `kind` of these commands has changed
    pub flip: Vec<u32>,
    regs: Regs,
    
}

impl Chain {
    fn exists(&self, l: usize, i: usize) -> bool {
        l >= 1 && l <= self.levels.len() && i < self.levels[l - 1].len()
    }
    /// (calls, weights) to pass the stretch of block (l, i) when nothing matches
    fn cost(&self, l: usize, i: usize, x: usize) -> (u32, u32) {
        if l == 0 {
            return match self.members.get(i) {
                Some(m) => (1, m.w),
                None => (0, 0),
            };
        }
        if self.exists(l, i) {
            let b = &self.levels[l - 1][i].r[x];
            (b.cc, b.ca)
        } else {
            self.cost(l - 1, 2 * i, x)
        }
    }
    /// `len`: of the pattern space the block was passed on, or was not
    fn note(&mut self, l: usize, i: usize, missed: bool, len: usize, x: usize) {
        let (lc, la) = self.cost(l - 1, 2 * i, x);
        let (rc, ra) = self.cost(l - 1, 2 * i + 1, x);
        let (cc, ca) = (lc + rc, la + ra);
        let b = &mut self.levels[l - 1][i];
        let c = CALL * cc as u64 + (len as u64 * ca as u64 >> 6);
        let u = CALL * b.u as u64 + (len as u64 * b.ua as u64 >> 6);
        let r = &mut b.r[x];
        if missed {
            r.miss += 1;
            // (a miss brings a block that can pay nearer to being tried:
            // it is watched again at once.  One that cannot pay is let be
            // for longer and longer, while that does not change.)
            r.backoff = if c > u { 0 } else { r.backoff.saturating_mul(2).saturating_add(1) };
        } else {
            r.hit += 1;
            r.backoff = r.backoff.saturating_mul(2).saturating_add(1);
        }
        r.wait = r.backoff;
        if r.miss + r.hit >= MEMORY {
            r.miss /= 2;
            r.hit /= 2;
        }
        r.tries = c > u && r.miss as u64 * (c - u) > r.hit as u64 * u;
        // After a substitution a union is not made for the asking: only
        // when the tries so far, had they been made, would have saved
        // what making it costs.  (Until then the block is watched as
        // before; the sum is never halved.  A union that the other state
        // has made is there to be used.)
        if x == 1 && b.unions.is_empty() {
            b.owed = if missed { b.owed + c.saturating_sub(u) } else { b.owed.saturating_sub(u) };
            if b.owed < BUILD * b.n as u64 {
                r.tries = false;
            }
        }
        (r.cc, r.ca) = if r.tries { (b.u, b.ua) } else { (cc, ca) };
    }
    /// The weights read again from the regexes (which are built when first
    /// used, and learn how they skip when they first do).
    #[cold]
    fn weigh(&mut self, engines: &[Regex]) {
        for m in self.members.iter_mut() {
            m.w = engines[m.engine as usize].weight();
        }
        for l in 1..=self.levels.len() {
            for i in 0..self.levels[l - 1].len() {
                for x in 0..2 {
                    let (lc, la) = self.cost(l - 1, 2 * i, x);
                    let (rc, ra) = self.cost(l - 1, 2 * i + 1, x);
                    let b = &mut self.levels[l - 1][i];
                    if !b.unions.is_empty() {
                        b.ua = b.unions.iter().map(|u| u.weight()).sum();
                    }
                    let r = &mut b.r[x];
                    (r.cc, r.ca) = if r.tries { (b.u, b.ua) } else { (lc + rc, la + ra) };
                }
            }
        }
    }
}

impl Runs {
    pub fn new(sc: &Script) -> Runs {
        let n = sc.cmds.len();
        let mut at = vec![(NONE, 0u32); n];
        let mut chains: Vec<Chain> = Vec::new();
        enum W {
            Member(usize, usize),
            Pass,
            PassT,
            Stop,
        }
        let member = |site: usize, next: usize| if sc.sites[site].engine.is_some() { W::Member(site, next) } else { W::Stop };
        let what = |pc: usize| -> W {
            let c = &sc.cmds[pc];
            if c.a2.is_some() {
                return W::Stop;
            }
            match (&c.a1, &c.kind) {
                (Some(Addr::Regex(s)), Kind::Block(j)) => {
                    if c.bang {
                        member(*s, *j)
                    } else {
                        W::Stop
                    }
                }
                (Some(Addr::Regex(s)), _) if !c.bang => member(*s, pc + 1),
                (None, Kind::S(sub)) if !c.bang => member(sub.site, pc + 1),
                (None, Kind::T(_)) if !c.bang => W::PassT,
                (None, Kind::Label) | (None, Kind::EndBlock) if !c.bang => W::Pass,
                (None, Kind::Block(_)) if c.bang => W::Pass,
                _ => W::Stop,
            }
        };
        for pc in 0..n {
            if at[pc].0 != NONE || !matches!(what(pc), W::Member(..)) {
                continue;
            }
            let id = chains.len() as u32;
            let mut members = Vec::new();
            let mut has_t = false;
            let mut cur = pc;
            let end_pc = loop {
                if cur >= n || at[cur].0 != NONE {
                    break cur;
                }
                match what(cur) {
                    W::Member(site, next) => {
                        at[cur] = (id, members.len() as u32);
                        let engine = sc.sites[site].engine.unwrap();
                        let (m, z, a) = sc.engines[engine].class();
                        members.push(Member { pc: cur as u32, site: site as u32, engine: engine as u32, class: m as u8 | (z as u8) << 1 | (a as u8) << 2, w: 32 });
                        cur = next;
                    }
                    W::Pass => cur += 1,
                    W::PassT => {
                        has_t = true;
                        cur += 1;
                    }
                    W::Stop => break cur,
                }
            };
            if members.len() < 2 {
                for m in &members {
                    at[m.pc as usize] = (NONE, 0);
                }
                continue;
            }
            let k = members.len();
            let mut levels = Vec::new();
            let mut l = 1;
            while 1 << (l - 1) < k {
                let half = 1usize << (l - 1);
                let nb = (k - half + (1 << l) - 1) >> l;
                let mut v = Vec::with_capacity(nb);
                for i in 0..nb {
                    let end = core::cmp::min(k, (i + 1) << l);
                    let mut seen = 0u8;
                    for m in &members[i << l..end] {
                        seen |= 1 << m.class;
                    }
                    let n = (end - (i << l)) as u32;
                    let r = Rec { cc: n, ca: 32 * n, ..Default::default() };
                    v.push(Block { r: [r; 2], n, u: seen.count_ones(), ua: 32 * seen.count_ones(), ..Default::default() });
                }
                levels.push(v);
                l += 1;
            }
            chains.push(Chain {
                
                members, enters: 0, has_t, end_pc: end_pc as u32, levels });
        }
        let mut r = Runs {
            on: Vec::new(),
            at,
            chains,
            watched: Vec::new(),
            watching: false,
            hint: (NONE, 0, 0),
            armed: false,
            len: 0,
            clock: 0,
            out: Default::default(),
            due: u64::MAX,
            flip: Vec::new(),
            regs: Regs::new(),
            
        };
        r.on = (0..n).map(|pc| r.kind0(pc)).collect();
        r
    }

    /// The member the watched blocks waited for has matched.
    /// What the interpreter keeps of a command.  Bits 0 and 1: `runs` is
    /// entered at it, before a substitution and after one.  Bits 2 and 3:
    /// it is a member of a chain that is passed in that state at all (after
    /// a substitution: one without a `t`); there `runs` is entered while a
    /// block is watched, whatever bits 0 and 1 say.
    pub fn kind(&self, pc: usize) -> u8 {
        self.on.get(pc).copied().unwrap_or(0)
    }
    fn kind0(&self, pc: usize) -> u8 {
        match self.at[pc].0 {
            NONE => 0,
            c => 5 + 10 * (!self.chains[c as usize].has_t) as u8,
        }
    }
    /// A cycle begins, or a jump goes back: time passes for the members
    /// that are let be.
    #[inline]
    pub fn tick(&mut self) {
        self.clock += 1;
        if self.clock >= self.due {
            self.wake();
        }
    }
    /// The members whose time is over are entered again.
    #[cold]
    fn wake(&mut self) {
        while let Some(&core::cmp::Reverse((t, pc, x))) = self.out.peek() {
            if t > self.clock {
                self.due = t;
                return;
            }
            self.out.pop();
            self.on[pc as usize] |= 1 << x;
            self.flip.push(pc);
        }
        self.due = u64::MAX;
    }
    #[cold]
    pub fn hit(&mut self) {
        self.armed = false;
        self.watching = false;
        self.hint.0 = NONE;
        while let Some(w) = self.watched.pop() {
            self.chains[w.chain as usize].note(w.level as usize, (w.start >> w.level) as usize, false, self.len, w.x as usize);
        }
    }

    /// At the member (c, k); `x`: 1 after a substitution (the `t` flag up:
    /// only for a chain without a `t`).  Some((pc, site)): no regex
    /// from here to pc matches the pattern space, and `site` is the last of
    /// them.  None: run the member.
    #[inline(never)]
    pub fn enter<const X: usize>(&mut self, pc: usize, engines: &[Regex], buf: &[u8], occ: &mut crate::regex::Occ) -> Option<(usize, usize)> {
        // (one copy of this for each state: what is indexed by it is at a known place)
        let x = X;
        
        let (c, k) = self.at[pc];
        // the watched blocks that execution has left matched nothing
        while let Some(w) = self.watched.last() {
            if w.chain == c && w.start < k && k < w.end {
                break;
            }
            let w = self.watched.pop().unwrap();
            self.chains[w.chain as usize].note(w.level as usize, (w.start >> w.level) as usize, true, self.len, w.x as usize);
        }
        self.clock += 1;
        if self.clock >= self.due {
            self.wake();
        }
        self.len = buf.len();
        let ch = &mut self.chains[c as usize];
        ch.enters += 1;
        if ch.enters & (ch.enters - 1) == 0 {
            ch.weigh(engines);
        }
        
        let n = ch.members.len();
        let mut top = if k == 0 { ch.levels.len() } else { core::cmp::min(k.trailing_zeros() as usize, ch.levels.len()) };
        if self.hint == (c, k, top as u32) {
            top -= 1;
        }
        self.hint.0 = NONE;
        // enters that can go by here: nothing is tried, nothing is due to be watched
        let mut quiet = u32::MAX;
        let mut l = top;
        while l >= 1 {
            let i = (k >> l) as usize;
            if i < ch.levels[l - 1].len() {
                let end = core::cmp::min(n, (i + 1) << l);
                
                if ch.levels[l - 1][i].r[x].tries {
                    if ch.levels[l - 1][i].unions.is_empty() {
                        let mut classes: Vec<(u8, Vec<crate::regex::parse::Ast>)> = Vec::new();
                        for m in &ch.members[i << l..end] {
                            let ast = engines[m.engine as usize].loose();
                            match classes.iter_mut().find(|x| x.0 == m.class) {
                                Some(x) => x.1.push(ast),
                                None => classes.push((m.class, vec![ast])),
                            }
                        }
                        // (those that can only match at offset 0 first: they fail fast)
                        classes.sort_by_key(|x| core::cmp::Reverse(x.0 & 2));
                        ch.levels[l - 1][i].unions = classes.into_iter().map(|(cl, parts)| Regex::union(parts, cl & 1 != 0)).collect();
                    }
                    
                    let regs = &mut self.regs;
                    
                    let matched = ch.levels[l - 1][i].unions.iter_mut().any(|u| u.exec(buf, 0, Mode::Bool, regs, occ));
                    ch.note(l, i, !matched, buf.len(), x);
                    quiet = 0;
                    if !matched {
                        
                        self.armed = false;
                        self.watching = !self.watched.is_empty();
                        let pc = if end < n { ch.members[end].pc } else { ch.end_pc };
                        return Some((pc as usize, ch.members[end - 1].site as usize));
                    }
                    // the left half is next; if it has no match the right half has one
                    if l > 1 {
                        self.hint = (c, k + (1 << (l - 1)), l as u32 - 1);
                    }
                } else if ch.levels[l - 1][i].r[x].wait > 0 {
                    ch.levels[l - 1][i].r[x].wait -= 1;
                    quiet = core::cmp::min(quiet, ch.levels[l - 1][i].r[x].wait);
                } else {
                    self.watched.push(Watch { x: x as u8, chain: c, level: l as u32, start: k, end: end as u32 });
                    quiet = 0;
                }
            }
            l -= 1;
        }
        if quiet > 0 {
            if quiet != u32::MAX {
                for l in 1..=top {
                    let i = (k >> l) as usize;
                    if i < ch.levels[l - 1].len() {
                        ch.levels[l - 1][i].r[x].wait -= quiet;
                    }
                }
            }
            // Nothing is tried here and nothing is due to be watched: the
            // member is not entered (its command reads nothing of this)
            // until the clock has gone that many ticks on.  (With no block
            // at all: never again, but while a block is watched.)
            if self.on[pc] >> x & 1 != 0 {
                self.on[pc] &= !(1 << x);
                self.flip.push(pc as u32);
                if quiet != u32::MAX {
                    let t = self.clock + quiet as u64;
                    self.out.push(core::cmp::Reverse((t, pc as u32, x as u8)));
                    self.due = core::cmp::min(self.due, t);
                }
            }
        }
        self.watching = !self.watched.is_empty();
        self.armed = self.watching || self.hint.0 != NONE;
        None
    }
}

