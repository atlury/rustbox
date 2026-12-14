//! The regex engine of sedes.  The specification is what gnulib's regexec
//! computes for GNU sed 4.10 in the C locale: leftmost start, longest end,
//! groups from the first path in priority order over exactly that span.

pub use crate::parse;
use crate::{bytes, dfa, nfa};
use alloc::{boxed::Box, vec, vec::Vec};

use alloc::collections::{BTreeMap, BTreeSet};
use dfa::{Back, Fwd, Skip, BORN, FLAGS, M, M_FRESH, M_LOST, NEXT, SHIFT, SPECIAL, STRETCH, UNK};
use nfa::starts_at_zero;
use nfa::*;

pub type Regs = Vec<(isize, isize)>;
const PRE_N: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// is there a match
    Bool,
    /// regs[0]
    Span,
    /// all groups
    Caps,
}

/// A regex as the script holds it: the automata are built at the first use.
#[repr(C)]
pub struct Regex {
    /// The first bytes of every match (up to `PRE_N` of them; none: 0),
    /// known once the automata are built: where they do not stand in the
    /// buffer the answer is no, and nothing of the automata is read.
    pre_len: u8,
    pre: [u8; PRE_N],
    /// `pre` is the whole literal start the automaton looks for
    pre_whole: bool,
    /// the regex is `pre` and nothing else: where it stands is the match
    all_lit: bool,
    /// there is an `inner`; and the calls to let by before it is asked again
    has_inner: bool,
    in_wait: u32,
    /// `pre` stands nowhere from `np_from` up to `np_upto` in the buffer of
    /// the epoch `np_epoch`
    np_from: u32,
    np_epoch: u64,
    np_upto: usize,
    /// the automaton has kept where it stood when it failed in this epoch
    en_epoch: u64,
    /// the tree has an assertion (the unions of `runs` ask at the start)
    asserts: bool,
    eng: Option<Box<Engine>>,
    /// Navarro-Raffinot 64-bit Glushkov NFA fast path for unanchored/assertion-free `Mode::Bool`
    glushkov: Option<Box<Glushkov64>>,
    /// a text that every match holds past its literal start (`Inner`)
    inner: Option<Box<Inner>>,

    pub nsub: usize,
    ast: parse::Ast,
    multiline: bool,
    icase: bool,
    has_backref: bool,
    capture_bt: bool,
    /// a union made by `union`: nobody asks for its tree again
    made: bool,
}

impl Regex {
    pub fn new(p: parse::Parsed, multiline: bool, icase: bool) -> Regex {
        let capture_bt = p.nullable_loop && p.nsub != 0;
        Regex {
            nsub: p.nsub,
            asserts: p.shape & (parse::SH_ANCHOR | parse::SH_WORD) != 0,
            ast: p.ast,
            multiline,
            icase,
            has_backref: p.has_backref,
            capture_bt,
            made: false,
            eng: None,
            glushkov: None,
            pre_len: 0,
            pre: [0; PRE_N],
            pre_whole: false,
            all_lit: false,
            has_inner: false,
            in_wait: 0,
            np_from: 0,
            np_epoch: 0,
            np_upto: 0,
            en_epoch: 0,
            inner: None,
        }
    }
    #[inline]
    pub fn exec(
        &mut self,
        buf: &[u8],
        from: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        if self.eng.is_none() {
            self.build();
        }
        if occ.grown {
            return self.exec_grown(buf, from, mode, regs, occ);
        }
        if self.pre_len != 0 {
            return self.exec_pre(buf, from, mode, regs, occ);
        }
        if mode == Mode::Bool {
            if let Some(ref g) = self.glushkov {
                return from <= buf.len() && g.matches(&buf[from..]);
            }
        }

        self.eng
            .as_mut()
            .unwrap()
            .exec(buf, from, usize::MAX, mode, regs, occ)
    }
    /// The same for a regex with a literal start, which is looked for
    /// first.  Nothing but that search is here: a miss, the commonest
    /// answer, sets up no more than the search needs, and where a regex
    /// without a literal start is called nothing of this is in the way.
    #[inline(never)]
    fn exec_pre(
        &mut self,
        buf: &[u8],
        from: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        let at = self.starts(buf, from, self.pre_len as usize, occ);
        if at == usize::MAX {
            return false;
        }
        self.exec_found(buf, from, at, mode, regs, occ)
    }
    /// The same for a regex with a literal start, which first stands at
    /// `at`.  A regex that is nothing but that text has its match there:
    /// the leftmost place, and no other length.
    #[inline(never)]
    fn exec_found(
        &mut self,
        buf: &[u8],
        from: usize,
        at: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        let mut from = from;
        let mut at = at;
        if self.all_lit {
            #[cfg(debug_assertions)]
            {
                let mut r0 = Regs::new();
                let want =
                    self.eng
                        .as_mut()
                        .unwrap()
                        .exec(buf, from, usize::MAX, mode, &mut r0, occ);
                assert!(
                    want,
                    "a regex that is a text: the text stands, the automaton has no match"
                );
                if mode != Mode::Bool {
                    assert_eq!(
                        &r0[..],
                        &[(at as isize, (at + self.pre_len as usize) as isize)][..],
                        "a regex that is a text: another match"
                    );
                }
            }

            if mode != Mode::Bool {
                regs.clear();
                regs.push((at as isize, (at + self.pre_len as usize) as isize));
            }
            return true;
        }
        {
            if self.has_inner {
                if self.in_wait > 0 {
                    self.in_wait -= 1;
                } else {
                    let b = self.inner_stands(buf, from, at, occ);
                    // (debug builds ask the automaton from the place given, too)
                    #[cfg(debug_assertions)]
                    if b == usize::MAX || b != from {
                        let mut r0 = Regs::new();
                        let want = self.eng.as_mut().unwrap().exec(
                            buf,
                            from,
                            usize::MAX,
                            mode,
                            &mut r0,
                            occ,
                        );
                        if b == usize::MAX {
                            assert!(!want, "inner: a match without the text");
                        } else {
                            let got = self.eng.as_mut().unwrap().exec(
                                buf,
                                b,
                                usize::MAX,
                                mode,
                                regs,
                                occ,
                            );
                            assert_eq!(want, got, "inner: the jump changed the answer");
                            if want && mode != Mode::Bool {
                                let n = if mode == Mode::Span { 1 } else { r0.len() };
                                assert_eq!(r0[..n], regs[..n], "inner: the jump changed the match");
                            }
                        }
                    }
                    if b == usize::MAX {
                        return false;
                    }
                    // (no match begins before `b`, and the literal start stands there)
                    if b != from {
                        from = b;
                        at = b;
                    }
                }
            }
            if !self.pre_whole {
                at = usize::MAX;
            }
        }
        if mode == Mode::Bool {
            if let Some(ref g) = self.glushkov {
                let start = if at != usize::MAX { at } else { from };
                return start <= buf.len() && g.matches(&buf[start..]);
            }
        }

        self.eng
            .as_mut()
            .unwrap()
            .exec(buf, from, at, mode, regs, occ)
    }
    /// Does the text that every match holds stand anywhere from `at` (the
    /// first place of the literal start) on: usize::MAX if not, and no
    /// match then.  Otherwise a place before which no match begins: `from`
    /// itself, or, where the regex is its literal start, a loop over one
    /// set of bytes and then the text (`Jump`), the place of the literal
    /// start that the first occurrence of the text belongs to.
    ///
    /// Without a jump, what was found is kept while the buffer is the
    /// same, and a regex whose text mostly stands is asked less and less
    /// (every yes doubles the calls let by, a no ends that).
    #[inline(never)]
    fn inner_stands(&mut self, buf: &[u8], from: usize, at: usize, occ: &Occ) -> usize {
        let i = self.inner.as_mut().unwrap();
        if let Some(j) = &i.jump {
            // An occurrence of the text at p belongs to a match only if
            // the bytes before it, back to the first that the loop cannot
            // take, are the loop's, and the literal start ends right
            // there (its last byte is not the loop's, so it can end
            // nowhere else).  The last byte of the text is not the
            // loop's either: a later occurrence lies past this one, and
            // the match it belongs to begins later.  So the first
            // occurrence that fits gives the leftmost place a match can
            // begin at.
            let k = j.start.len();
            let mut cur = at + k;
            loop {
                let p = match bytes::find(&buf[cur..], &i.finder) {
                    Some(x) => cur + x,
                    None => return usize::MAX,
                };
                let mut m = p;
                while m > from + k && parse::set_has(&j.set, buf[m - 1]) {
                    m -= 1;
                }
                if buf[m - k..m] == j.start[..] {
                    return m - k;
                }
                cur = p + 1;
            }
        }
        if i.epoch == occ.epoch() && at >= i.from && (i.at == usize::MAX || at <= i.at) {
            return if i.at != usize::MAX { from } else { usize::MAX };
        }
        let r = bytes::find(&buf[at..], &i.finder);
        i.epoch = occ.epoch();
        i.from = at;
        match r {
            Some(x) => {
                i.at = at + x;
                i.backoff = i.backoff.saturating_mul(2).saturating_add(1);
                self.in_wait = i.backoff;
                from
            }
            None => {
                i.at = usize::MAX;
                i.backoff = 0;
                usize::MAX
            }
        }
    }
    /// The same on a pattern space that has grown at its end since it was
    /// last changed otherwise (`N`, `G`): what earlier searches of this
    /// epoch found out is used, and what this one finds out is kept.
    #[inline(never)]
    fn exec_grown(
        &mut self,
        buf: &[u8],
        from: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        let k = self.pre_len as usize;
        let mut at = usize::MAX;
        let ep = occ.epoch();
        if self.en_epoch == ep {
            // (the automaton goes on from where it stood, if this is the same search)
        } else if k != 0 {
            // the literal start is looked for in what was added
            let known = self.np_epoch == ep && from >= self.np_from as usize;
            let q = if known {
                core::cmp::max(from, self.np_upto.saturating_sub(k - 1))
            } else {
                from
            };
            at = self.starts_grown(buf, q, k, occ);
            if at == usize::MAX {
                if !known {
                    if from > u32::MAX as usize {
                        return false;
                    }
                    self.np_from = from as u32;
                }
                self.np_epoch = ep;
                self.np_upto = buf.len();
                return false;
            }
            if !self.pre_whole {
                at = usize::MAX;
            }
        }

        let eng = self.eng.as_mut().unwrap();
        let r = eng.exec(buf, from, at, mode, regs, occ);
        if !r && eng.sv.epoch == ep {
            self.en_epoch = ep;
        }
        #[cfg(debug_assertions)]
        if eng.keep {
            // what going on from a kept state found is what a search from the start finds
            let mut regs2 = Regs::new();
            eng.keep = false;
            let r2 = eng.exec(buf, from, usize::MAX, mode, &mut regs2, occ);
            eng.keep = true;
            debug_assert!(
                r == r2 && (!r || mode == Mode::Bool || *regs == regs2),
                "resumed {} {:?}, fresh {} {:?}",
                r,
                regs,
                r2,
                regs2
            );
        }

        r
    }
    /// where the first bytes of a match first stand at or after `from`
    /// (usize::MAX: nowhere)
    #[inline(never)]
    fn starts_grown(&self, buf: &[u8], from: usize, k: usize, occ: &mut Occ) -> usize {
        self.starts(buf, from, k, occ)
    }
    #[inline(always)]
    fn starts(&self, buf: &[u8], from: usize, k: usize, occ: &mut Occ) -> usize {
        // (the bytes after the first are compared eight at a time, where
        // eight stand in the buffer: two registers, not one for every byte)
        let want = u64::from_le_bytes(self.pre);
        let mask = u64::MAX >> (8 * (PRE_N - k));
        let mut q = from;

        while let Some(i) = occ.next(self.pre[0], buf, q) {
            let n = buf.len();
            if let Some(c) = buf.get(i..i + PRE_N) {
                if (u64::from_le_bytes(c.try_into().unwrap()) ^ want) & mask == 0 {
                    return i;
                }
            } else if n >= PRE_N {
                // (the last eight bytes of the buffer, moved down to where `i` is)
                let c = u64::from_le_bytes(buf[n - PRE_N..].try_into().unwrap())
                    >> (8 * (i + PRE_N - n));
                if n - i >= k && (c ^ want) & mask == 0 {
                    return i;
                }
            } else if at_end(&buf[i..], &self.pre[..k]) {
                return i;
            }
            q = i + 1;
        }
        usize::MAX
    }

    #[cold]
    fn build(&mut self) {
        let nfa = Nfa::new(&self.ast, self.nsub, self.multiline, self.icase);
        let mut fwd = Fwd::new(&nfa, !nfa.only_at_zero);
        if !nfa.only_at_zero && !nfa.has_assert && !self.has_backref {
            let mut lit = Vec::new();
            literal(&self.ast, &mut lit);
            fwd.set_literal(lit);
        }
        let back = Back::new(&nfa);
        // a regex with back-references gets a twin without them (each
        // reference replaced by the body of its group: a superset of the
        // matches), which answers "no match" and bounds the leftmost start
        let relaxed = if self.has_backref || self.capture_bt {
            let r = if self.has_backref {
                relax(&self.ast, &self.ast)
            } else {
                self.ast.clone()
            };
            let rn = Nfa::new(&r, self.nsub, self.multiline, self.icase);
            let mut rf = Fwd::new(&rn, !rn.only_at_zero);
            if !rn.only_at_zero && !rn.has_assert {
                let mut lit = Vec::new();
                literal(&r, &mut lit);
                rf.set_literal(lit);
            }
            let rb = Back::new(&rn);
            Some(Box::new(Engine {
                nsub: self.nsub,
                has_backref: false,
                capture_bt: false,
                fwd: rf,
                back: rb,
                nfa: rn,
                posbuf: Vec::new(),
                prev: Vec::new(),
                relaxed: None,
                bt: BtState::default(),
                first: Vec::new(),
                leave: Vec::new(),
                minlen: Vec::new(),
                wstack: Vec::new(),
                wtrail: Vec::new(),
                wait: 0,
                backoff: 0,
                sv: Saved::default(),
                keep: false,
            }))
        } else {
            None
        };
        // (the twin's matches are a superset: its literal start serves both)
        let lit = match &relaxed {
            Some(r) => &r.fwd.lit,
            None => &fwd.lit,
        };
        if let Some(l) = lit {
            let k = l.len().min(PRE_N);
            self.pre[..k].copy_from_slice(&l[..k]);
            self.pre_len = k as u8;
            self.pre_whole = k == l.len() && relaxed.is_none();
            // (the regex is that text and nothing else: no group to report,
            // no other way to match)
            self.all_lit = self.pre_whole
                && self.nsub == 0
                && !self.icase
                && !self.asserts
                && literal(&self.ast, &mut Vec::new());
        }
        if self.pre_len != 0 && !self.icase {
            if let Some((text, jump)) = inner_literal(
                &self.ast,
                if self.pre_whole && !self.has_backref {
                    Some(&self.pre[..self.pre_len as usize])
                } else {
                    None
                },
            ) {
                self.inner = Some(Box::new(Inner {
                    finder: text.to_vec(),
                    jump,
                    epoch: 0,
                    from: 0,
                    at: 0,
                    backoff: 0,
                }));
                self.has_inner = true;
            }
        }
        self.glushkov = Glushkov64::try_new(&nfa, self.has_backref);
        self.eng = Some(Box::new(Engine {
            nsub: self.nsub,
            has_backref: self.has_backref,
            capture_bt: self.capture_bt,
            fwd,
            back,
            nfa,
            posbuf: Vec::new(),
            prev: Vec::new(),
            relaxed,
            bt: BtState::default(),
            first: Vec::new(),
            leave: Vec::new(),
            minlen: Vec::new(),
            wstack: Vec::new(),
            wtrail: Vec::new(),
            wait: 0,
            backoff: 0,
            sv: Saved::default(),
            keep: !self.has_backref,
        }));
        if self.made {
            self.ast = parse::Ast::Empty;
        }
    }

    /// What decides whether two regexes can share one automaton, and how it
    /// scans: (the M flag, every match starts at offset 0, has an assertion).
    pub fn class(&self) -> (bool, bool, bool) {
        debug_assert!(self.asserts == has_assert(&self.ast));
        (
            self.multiline,
            self.asserts && starts_at_zero(&self.ast, self.multiline),
            self.asserts,
        )
    }
    /// The regex without its groups, each back-reference replaced by the
    /// body of its group: it matches wherever the regex does.
    pub fn loose(&self) -> parse::Ast {
        if self.nsub == 0 && !self.has_backref {
            return self.ast.clone();
        }
        ungroup(&relax(&self.ast, &self.ast))
    }
    /// What a search of this regex that finds nothing is taken to cost a
    /// byte of the buffer, in 64ths of a byte taken through a table: by
    /// how the search passes the bytes that start nothing.  (`runs` weighs
    /// one way of passing a stretch of commands against another by it.)
    pub fn weight(&self) -> u32 {
        match &self.eng {
            // (the literal start is looked for before any automaton is read)
            _ if self.pre_len != 0 => 1,
            None => 32,
            Some(e) if e.has_backref => 64,
            Some(e) => 64 >> e.fwd.wshift,
        }
    }
    /// One regex that matches wherever any of the given ones does (all with
    /// the same M flag).  Only asked whether it matches.
    pub fn union(mut parts: Vec<parse::Ast>, multiline: bool) -> Regex {
        // a balanced tree of alternatives
        while parts.len() > 1 {
            let mut next = Vec::with_capacity(parts.len() / 2 + 1);
            let mut it = parts.into_iter();
            while let Some(a) = it.next() {
                match it.next() {
                    Some(b) => next.push(parse::Ast::Alt(Box::new(a), Box::new(b))),
                    None => next.push(a),
                }
            }
            parts = next;
        }
        Regex {
            nsub: 0,
            asserts: true,
            ast: parts.pop().unwrap_or(parse::Ast::Empty),
            multiline,
            icase: false,
            has_backref: false,
            capture_bt: false,
            made: true,
            eng: None,
            glushkov: None,
            pre_len: 0,
            pre: [0; PRE_N],
            pre_whole: false,
            all_lit: false,
            has_inner: false,
            in_wait: 0,
            np_from: 0,
            np_epoch: 0,
            np_upto: 0,
            en_epoch: 0,
            inner: None,
        }
    }
}

struct Glushkov64 {
    nullable: bool,
    first: u64,
    last: u64,
    char_mask: [u64; 256],
    follow: [u64; 64],
}

impl Glushkov64 {
    fn try_new(nfa: &Nfa, has_backref: bool) -> Option<Box<Self>> {
        if nfa.has_assert || has_backref {
            return None;
        }
        let mut state_to_bit = vec![u8::MAX; nfa.st.len()];
        let mut byte_states = [0u32; 64];
        let mut k = 0usize;
        for (i, &st) in nfa.st.iter().enumerate() {
            match st {
                St::Byte(_, _) => {
                    if k >= 64 {
                        return None;
                    }
                    state_to_bit[i] = k as u8;
                    byte_states[k] = i as u32;
                    k += 1;
                }
                St::Backref(_, _) | St::Assert(_, _) => return None,
                _ => {}
            }
        }
        let mut seen = vec![0u32; nfa.st.len()];
        let mut stack = Vec::with_capacity(32);
        let mut stamp = 0u32;
        let mut eps_closure = |entry: u32| -> (u64, bool) {
            stamp += 1;
            let mut mask = 0u64;
            let mut hits_match = false;
            stack.clear();
            stack.push(entry);
            while let Some(u) = stack.pop() {
                let ui = u as usize;
                if seen[ui] == stamp {
                    continue;
                }
                seen[ui] = stamp;
                match nfa.st[ui] {
                    St::Byte(_, _) => mask |= 1u64 << state_to_bit[ui],
                    St::Split(a, b) => {
                        stack.push(b);
                        stack.push(a);
                    }
                    St::Eps(a) | St::Open(_, a) | St::Close(_, _, a) => stack.push(a),
                    St::Match => hits_match = true,
                    St::Assert(_, _) | St::Backref(_, _) => {}
                }
            }
            (mask, hits_match)
        };

        let (first, nullable) = eps_closure(nfa.start);
        let mut last = 0u64;
        let mut follow = [0u64; 64];
        let mut char_mask = [0u64; 256];

        for bit in 0..k {
            let St::Byte(set_idx, next) = nfa.st[byte_states[bit] as usize] else {
                unreachable!()
            };
            let set = &nfa.sets[set_idx as usize];
            let bit_mask = 1u64 << bit;
            for b in 0..256usize {
                if parse::set_has(set, b as u8) {
                    char_mask[b] |= bit_mask;
                }
            }
            let (f_mask, f_match) = eps_closure(next);
            follow[bit] = f_mask;
            if f_match {
                last |= bit_mask;
            }
        }

        Some(Box::new(Self {
            nullable,
            first,
            last,
            char_mask,
            follow,
        }))
    }

    #[inline]
    fn matches(&self, hay: &[u8]) -> bool {
        if self.nullable {
            return true;
        }
        let first = self.first;
        let last = self.last;
        let mut cand = first;
        for &b in hay {
            let d = cand & self.char_mask[b as usize];
            if d == 0 {
                cand = first;
                continue;
            }
            if (d & last) != 0 {
                return true;
            }
            let mut next_cand = first;
            let mut r = d;
            while r != 0 {
                next_cand |= self.follow[r.trailing_zeros() as usize];
                r &= r - 1;
            }
            cand = next_cand;
        }
        false
    }
}

/// A text that every match of a regex holds somewhere past its literal
/// start: where the literal start stands a hundred times and that text
/// nowhere, one search says so, and the hundred starts are not walked.
/// (`s/{v -\([0-9]*46\)|/.../`: `{v -` begins every record, `46|` ends one.)
struct Inner {
    finder: Vec<u8>,
    jump: Option<Jump>,
    /// in the buffer of `epoch`, from `from` on, the text first stands at `at` (usize::MAX: nowhere)
    epoch: u64,
    from: usize,
    at: usize,
    /// calls to let by after the next yes
    backoff: u32,
}
/// The regex begins: its literal start, a loop over one set of bytes, the
/// text; neither the last byte of the literal start nor that of the text
/// is in the set.
struct Jump {
    start: Vec<u8>,
    set: parse::Set,
}

/// The longest run of two or more fixed bytes that every match of `t`
/// holds, the run the tree begins with apart.  The tree is read as the
/// sequence it is at the top (groups are their bodies); anything that is
/// not one fixed byte ends a run.  With `jump` asked for: if the tree
/// begins with a run, a loop over one set and a run again, as `Jump` says,
/// that second run is the text (of any length from one byte).
fn inner_literal(t: &parse::Ast, jump: Option<&[u8]>) -> Option<(Vec<u8>, Option<Jump>)> {
    enum It<'a> {
        Byte(u8),
        Loop(&'a parse::Set),
        Other,
    }
    fn flat<'a>(t: &'a parse::Ast, out: &mut Vec<It<'a>>) {
        use parse::Ast::*;
        match t {
            Empty => {}
            Lit(v) => out.extend(v.iter().map(|b| It::Byte(*b))),
            Set(s) => out.push(match parse::one_byte(s) {
                Some(b) => It::Byte(b),
                None => It::Other,
            }),
            Cat(a, b) => {
                flat(a, out);
                flat(b, out);
            }
            Group(_, a, _) => flat(a, out),
            Star(a) => out.push(match &**a {
                Set(s) => It::Loop(s),
                _ => It::Other,
            }),
            _ => out.push(It::Other),
        }
    }
    let mut seq = Vec::new();
    flat(t, &mut seq);
    let run = |from: usize| -> Vec<u8> {
        seq[from..]
            .iter()
            .map_while(|i| if let It::Byte(b) = i { Some(*b) } else { None })
            .collect()
    };
    // (`jump`: the literal start the search knows; it must be this run)
    if let Some(pre) = jump {
        let start = run(0);
        if let (true, Some(It::Loop(set))) = (start[..] == *pre, seq.get(start.len())) {
            let text = run(start.len() + 1);
            if !start.is_empty()
                && !text.is_empty()
                && text.len() <= 32
                && !parse::set_has(set, *start.last().unwrap())
                && !parse::set_has(set, *text.last().unwrap())
            {
                return Some((text, Some(Jump { start, set: **set })));
            }
        }
    }
    let mut best = Vec::new();
    let mut at = run(0).len();
    while at < seq.len() {
        let r = run(at);
        if r.len() >= 2 && r.len() > best.len() {
            best = r.clone();
        }
        at += r.len() + 1;
    }
    best.truncate(32);
    if best.is_empty() {
        None
    } else {
        Some((best, None))
    }
}

/// `pre` stands at the start of `rest`, the last bytes of a buffer.
#[cold]
#[inline(never)]
fn at_end(rest: &[u8], pre: &[u8]) -> bool {
    rest.len() >= pre.len() && rest[..pre.len()] == *pre
}

/// The bytes every match of `t` begins with, appended to `out`.  true: `t`
/// matches exactly those bytes, so what follows `t` goes on from there.
fn literal(t: &parse::Ast, out: &mut Vec<u8>) -> bool {
    use parse::Ast::*;
    match t {
        Empty => true,
        Set(s) => match parse::one_byte(s) {
            Some(c) => {
                out.push(c);
                true
            }
            None => false,
        },
        Lit(v) => {
            out.extend_from_slice(v);
            true
        }
        Cat(a, b) => literal(a, out) && literal(b, out),
        Group(_, a, _) => literal(a, out),
        Alt(a, b) => {
            let (mut la, mut lb) = (Vec::new(), Vec::new());
            let whole = literal(a, &mut la) & literal(b, &mut lb);
            let n = la.iter().zip(lb.iter()).take_while(|(x, y)| x == y).count();
            out.extend_from_slice(&la[..n]);
            whole && la.len() == n && lb.len() == n
        }
        Star(_) | Assert(_) | Backref(_) => false,
    }
}

fn has_assert(t: &parse::Ast) -> bool {
    use parse::Ast::*;
    match t {
        Cat(a, b) | Alt(a, b) => has_assert(a) || has_assert(b),
        Star(a) | Group(_, a, _) => has_assert(a),
        Assert(_) => true,
        _ => false,
    }
}

fn ungroup(t: &parse::Ast) -> parse::Ast {
    use parse::Ast::*;
    match t {
        Cat(a, b) => Cat(Box::new(ungroup(a)), Box::new(ungroup(b))),
        Alt(a, b) => Alt(Box::new(ungroup(a)), Box::new(ungroup(b))),
        Star(a) => Star(Box::new(ungroup(a))),
        Group(_, a, _) => ungroup(a),
        x => x.clone(),
    }
}

fn find_group<'a>(t: &'a parse::Ast, g: usize) -> Option<&'a parse::Ast> {
    use parse::Ast::*;
    match t {
        Cat(a, b) | Alt(a, b) => find_group(a, g).or_else(|| find_group(b, g)),
        Star(a) => find_group(a, g),
        Group(i, a, _) => {
            if *i == g {
                Some(a)
            } else {
                find_group(a, g)
            }
        }
        _ => None,
    }
}

fn relax(t: &parse::Ast, root: &parse::Ast) -> parse::Ast {
    let mut budget = parse::MAX_NODES;
    relax_bounded(t, root, &mut budget, 0)
}

fn relax_bounded(
    t: &parse::Ast,
    root: &parse::Ast,
    budget: &mut usize,
    depth: usize,
) -> parse::Ast {
    use parse::Ast::*;
    if *budget == 0 || depth > 16 {
        return Star(Box::new(Set([u64::MAX; 4])));
    }
    *budget -= 1;
    match t {
        Cat(a, b) => Cat(
            Box::new(relax_bounded(a, root, budget, depth)),
            Box::new(relax_bounded(b, root, budget, depth)),
        ),
        Alt(a, b) => Alt(
            Box::new(relax_bounded(a, root, budget, depth)),
            Box::new(relax_bounded(b, root, budget, depth)),
        ),
        Star(a) => Star(Box::new(relax_bounded(a, root, budget, depth))),
        Group(i, a, o) => Group(*i, Box::new(relax_bounded(a, root, budget, depth)), *o),
        Backref(g) => match find_group(root, *g) {
            Some(b) => strip(&relax_bounded(b, root, budget, depth + 1)),
            None => Empty,
        },
        x => x.clone(),
    }
}

fn strip(t: &parse::Ast) -> parse::Ast {
    use parse::Ast::*;
    match t {
        Cat(a, b) => Cat(Box::new(strip(a)), Box::new(strip(b))),
        Alt(a, b) => Alt(Box::new(strip(a)), Box::new(strip(b))),
        Star(a) => Star(Box::new(strip(a))),
        Group(i, a, o) => Group(*i, Box::new(strip(a)), *o),
        Assert(_) => Empty,
        x => x.clone(),
    }
}

/// Where bytes stand in the buffer the regexes are run on, as far as the
/// searches so far have found out: a script asks about one pattern space
/// many times between two changes of it (a chain of addresses, each
/// regex looking for the byte its matches start with), and the second
/// search for a byte need not read the buffer again.  Whoever changes the
/// buffer says so (`changed`); nothing is looked for that a search
/// without this memory would not have looked for.
pub struct Occ {
    /// Counts the changes told by `changed`.  A pattern space that has
    /// only grown at its end (`N`, `G`) is not changed in this sense: what
    /// is known of its bytes stays true, and a regex that has failed on it
    /// goes on from where it stood (see `Saved`).
    /// (its low half, which is also the stamp of what is known of a byte
    /// and never 0, and its high half)
    ver: u32,
    hi: u32,
    /// the buffer has grown at its end in this epoch: only then is anything
    /// kept for going on (a search on a buffer that never grows pays nothing)
    pub grown: bool,
    e: Box<[OccE; 256]>,
}
/// Of one byte: its first `n` places, which are all it has below `upto`.
#[derive(Clone, Copy)]
struct OccE {
    stamp: u32,
    upto: u32,
    n: u32,
    pos: [u32; OCC_N],
}
const OCC_N: usize = 5;
impl Occ {
    pub fn new() -> Occ {
        Occ {
            ver: 1,
            hi: 0,
            grown: false,
            e: Box::new(
                [OccE {
                    stamp: 0,
                    upto: 0,
                    n: 0,
                    pos: [0; OCC_N],
                }; 256],
            ),
        }
    }
    /// the buffer is another one now, or the same with other bytes
    #[inline]
    pub fn changed(&mut self) {
        self.ver = self.ver.wrapping_add(1);
        self.grown = false;
        if self.ver == 0 {
            self.wrapped();
        }
    }
    #[cold]
    fn wrapped(&mut self) {
        for e in self.e.iter_mut() {
            e.stamp = 0;
        }
        self.ver = 1;
        self.hi += 1;
    }
    /// the count of the changes told by `changed`
    #[inline]
    pub fn epoch(&self) -> u64 {
        (self.hi as u64) << 32 | self.ver as u64
    }
    /// the first place of `b` in `buf` at or after `from`
    #[inline]
    pub fn next(&mut self, b: u8, buf: &[u8], from: usize) -> Option<usize> {
        let r = self.next0(b, buf, from);
        debug_assert_eq!(r, crate::bytes::memchr(b, &buf[from..]).map(|i| i + from));
        r
    }
    #[inline(always)]
    fn next0(&mut self, b: u8, buf: &[u8], from: usize) -> Option<usize> {
        let len = buf.len();
        if len >= u32::MAX as usize {
            return crate::bytes::memchr(b, &buf[from..]).map(|i| i + from);
        }
        let e = &mut self.e[b as usize];
        let ver = self.ver;
        if e.stamp != ver {
            e.stamp = ver;
            e.upto = 0;
            e.n = 0;
        }
        for i in 0..e.n as usize {
            if e.pos[i] as usize >= from {
                return Some(e.pos[i] as usize);
            }
        }
        // (no place listed is left: there is none below `upto`)
        let upto = e.upto as usize;
        let start = core::cmp::max(from, upto);
        if start >= len {
            return None;
        }

        match crate::bytes::memchr(b, &buf[start..]) {
            Some(i) => {
                let q = start + i;
                if start == upto && (e.n as usize) < OCC_N {
                    e.pos[e.n as usize] = q as u32;
                    e.n += 1;
                    e.upto = q as u32 + 1;
                }
                Some(q)
            }
            None => {
                if start == upto {
                    e.upto = len as u32;
                }
                None
            }
        }
    }
}

#[derive(Default)]
struct BtState {
    memo: BTreeSet<(u32, u32, u32)>,
    intern: BTreeMap<(Regs, Regs), u32>,
    /// the next number `intern` gives out (never one given before in the same search)
    next_id: u32,
    /// (loop, the end of its run, id) -> the lowest place the loop has been
    /// entered at: every way out from there to the end has been started
    cover: BTreeMap<(u32, u32, u32), u32>,
    /// how many entries `memo`, `cover` and `intern` may hold together
    /// before it is asked whether they pay (`Bt::full`); how many there
    /// were when it was last asked; the paths they have cut short since
    lim: usize,
    base: usize,
    paid: usize,
    /// the forks of the NFA (0: not counted yet)
    forks: usize,
    /// the places of the buffer a search can stand at
    room0: usize,
    /// the groups whose registers what is still to come can depend on
    /// (bit g: group g + 1), and whether the copy of the registers is read
    key_mask: u64,
    track: bool,
    /// per node: for a fork whose first way only ever comes back to the
    /// fork (a loop), the groups opened on the way round; u64::MAX otherwise
    heads: Vec<u64>,
    /// what the last search for a loop's way out found: the bytes looked
    /// for, and that their first place at or after `ahead_from` is
    /// `ahead_at` (usize::MAX: none before the bound)
    ahead: Vec<u8>,
    /// the same for the bytes behind a second loop: the first place of
    /// `far` at or after `far_from` is `far_at`
    far: Vec<u8>,
    far_from: usize,
    far_at: usize,
    lv_wait: u32,
    lv_backoff: u32,
    ahead_from: usize,
    ahead_at: usize,
    regs: Regs,
    prev: Regs,
    best: Regs,
    /// undo log: before each change of the registers, their old values
    /// (where the copy is never read, `track` false: only the register
    /// that changes, and which it is)
    trail: Vec<(isize, isize)>,
    trail_id: Vec<u32>,
    trail_g: Vec<u32>,
    /// per NFA node: the bytes one of which must come next for a path from
    /// the node to get anywhere, and whether it may get somewhere without
    /// one (through an assertion, a back-reference or to the end)
    first: Vec<(parse::Set, u8)>,
    /// per NFA node that is a loop over one set of bytes: the bytes the
    /// loop takes and what follows it cannot, and how the first other byte
    /// is found
    loops: Vec<BtLoop>,
    /// scratch: the bytes that must follow the way out of a loop
    needle: Vec<u8>,
    found: Vec<u32>,
    /// The twin of a regex that can only match at the start of the buffer
    /// is asked for two things, a no and the longest end.  While it gives
    /// neither (`tw_streak` answers in a row, more than `tw_need`), calls
    /// are made without it, twice as many after every answer of no use
    /// (`tw_wait` to go, of `tw_backoff`); a search without it that cost
    /// more than its pass over the buffer doubles `tw_need`.
    tw_wait: u32,
    tw_backoff: u32,
    tw_need: u32,
    tw_streak: u32,
}

struct BtLoop {
    /// how the first byte is found that the loop cannot take or the way
    /// out can (LV_NONE: no loop over one set, or its way out may need no byte)
    kind: u8,
    b: [u8; 3],
    set: parse::Set,
    /// the same for the first byte the loop cannot take (LV_NONE: no loop over one set)
    rkind: u8,
    rb: [u8; 3],
    rset: parse::Set,
    /// a loop that is not over one set of bytes, and no optional group can
    /// be empty: `can_leave` is asked
    head: bool,
    /// what `needle` would say of the way out, where the registers have no
    /// part in it: NK_ASK (a back-reference may add its text), NK_NONE (no
    /// byte known), NK_ONE (the one byte `nb`), NK_MORE (more than one)
    nk: u8,
    nb: u8,
}
const NK_ASK: u8 = 0;
const NK_NONE: u8 = 1;
const NK_ONE: u8 = 2;
const NK_MORE: u8 = 3;

/// The bytes that must stand where the way `b` is taken, as `Bt::needle`
/// finds them, when no register is read on the way (None: one may be).
fn bt_fixed(nfa: &Nfa, mut b: u32, track: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut touched = 0u64;
    while out.len() < 256 {
        match nfa.st[b as usize] {
            St::Eps(nx) => b = nx,
            St::Open(g, nx) => {
                touched |= 1 << (g & 63);
                b = nx;
            }
            St::Close(g, opt, nx) => {
                touched |= if opt && track {
                    u64::MAX
                } else {
                    1 << (g & 63)
                };
                b = nx;
            }
            St::Byte(set, nx) => match parse::one_byte(&nfa.sets[set as usize]) {
                Some(c) => {
                    out.push(c);
                    b = nx;
                }
                None => break,
            },
            St::Backref(g, _) => {
                if nfa.icase || touched >> (g & 63) & 1 != 0 {
                    break;
                }
                return None;
            }
            _ => break,
        }
    }
    Some(out)
}

/// The memory of a search is keyed by the registers as far as what is to
/// come can depend on them.  The registers are read by a back-reference
/// (both ends of its group) and at the end of a group (its start: an
/// empty round of an optional group puts all registers back from the copy
/// made at the last end that was not empty; and whether that copy is
/// made).  A group that cannot be empty always takes the first branch
/// there, whatever its start.  So: without an optional group that can be
/// empty the copy is never read, and the key is the groups that a
/// back-reference names; with one, the key is those and the groups that
/// can be empty, in the registers and in the copy (each step keeps the
/// key a function of the key before).  What a path leaves in the other
/// registers changes its own answer only, and a place reached again with
/// the same key has no end that the first visit did not find.
/// (Keyed by all registers, `\(.*\n\)*` made a new key of every round and
/// the memory grew with the cube of the buffer.)
fn bt_key(nfa: &Nfa) -> (u64, bool) {
    if nfa.nsub > 63 {
        return (u64::MAX, nfa.has_opt);
    }
    let mut refd = 0u64;
    let mut empty = 0u64;
    let mut track = false;
    let mut seen = vec![u32::MAX; nfa.st.len()];
    let mut stack = Vec::new();
    for (i, s) in nfa.st.iter().enumerate() {
        match *s {
            St::Backref(g, _) => refd |= 1 << g,
            St::Open(g, nx) => {
                stack.clear();
                stack.push(nx);
                while let Some(x) = stack.pop() {
                    if seen[x as usize] == i as u32 {
                        continue;
                    }
                    seen[x as usize] = i as u32;
                    match nfa.st[x as usize] {
                        St::Close(h, opt, _) if h == g => {
                            empty |= 1 << g;
                            track |= opt;
                        }
                        St::Eps(nx)
                        | St::Assert(_, nx)
                        | St::Open(_, nx)
                        | St::Close(_, _, nx)
                        | St::Backref(_, nx) => stack.push(nx),
                        St::Split(a, b) => {
                            stack.push(a);
                            stack.push(b);
                        }
                        St::Byte(..) | St::Match => {}
                    }
                }
            }
            _ => {}
        }
    }
    if track {
        (refd | empty, true)
    } else {
        (refd, false)
    }
}

/// The forks that are loops: no way from the first branch to the end of
/// the regex but through the fork again.  Every path from such a fork
/// leaves it by its second branch, at this place or a later one.
fn bt_heads(nfa: &Nfa) -> Vec<u64> {
    let n = nfa.st.len();
    let mut out = vec![u64::MAX; n];
    let mut seen = vec![u32::MAX; n];
    let mut stack = Vec::new();
    'nodes: for (i, s) in nfa.st.iter().enumerate() {
        if let St::Split(a, _) = *s {
            let mut groups = 0u64;
            stack.clear();
            stack.push(a);
            while let Some(x) = stack.pop() {
                if x as usize == i || seen[x as usize] == i as u32 {
                    continue;
                }
                seen[x as usize] = i as u32;
                match nfa.st[x as usize] {
                    St::Match => continue 'nodes,
                    St::Open(g, nx) | St::Close(g, _, nx) => {
                        if g > 62 {
                            continue 'nodes;
                        }
                        groups |= 1 << g;
                        stack.push(nx);
                    }
                    St::Byte(_, nx) | St::Eps(nx) | St::Assert(_, nx) | St::Backref(_, nx) => {
                        stack.push(nx)
                    }
                    St::Split(a, b) => {
                        stack.push(a);
                        stack.push(b);
                    }
                }
            }
            out[i] = groups;
        }
    }
    out
}

/// The memory of a search is bounded by the buffer and by what it is
/// worth.  It has room for one entry for every fork of the regex at every
/// place of the buffer: what a search needs whose registers never change,
/// so such a search forgets nothing.  (Entries are places seen at a fork,
/// runs covered from a fork, and registers named.)  When the room is full,
/// the registers have changed: if, since this was last asked, the memory
/// has cut short at least as many paths as it has taken entries, the room
/// is doubled; if not, the memory is emptied and the room stays.
/// Forgetting costs time, never the answer.  A search whose keys are all
/// new stays in the first room; one that lives by its memory keeps all of
/// it.  No constant: a quarter of the room and four times the room, and a
/// quarter and four times the paths asked for an entry, were measured.
const BT_ROOM: (usize, usize) = (1, 1);
const BT_PAY: (usize, usize) = (1, 1);
/// instructions that one step of the search stands for, where work that
/// is not a step is counted in steps (measured at 4 and at 64 too)
const BT_STEP: usize = 16;
/// instructions of a call of the twin before its first byte (the twin of
/// a short buffer costs this, not its bytes; measured at 128 and 2048 too)
const BT_TWIN: u64 = 512;
/// the registers have no name: the memory is not in use, or was not when
/// they were put on the trail
const BT_NO_ID: u32 = u32::MAX;

fn bt_loops(nfa: &Nfa, first: &[(parse::Set, u8)]) -> Vec<BtLoop> {
    let mut out: Vec<BtLoop> = (0..nfa.st.len())
        .map(|_| BtLoop {
            kind: LV_NONE,
            b: [0; 3],
            set: [0; 4],
            rkind: LV_NONE,
            rb: [0; 3],
            rset: [0; 4],
            head: false,
            nk: NK_ASK,
            nb: 0,
        })
        .collect();
    let how = |set: &parse::Set| {
        let k: u32 = set.iter().map(|w| w.count_ones()).sum();
        let mut b = [0u8; 3];
        if k < 253 {
            return (LV_SET, b);
        }
        let mut j = 0;
        for c in 0..=255u8 {
            if !parse::set_has(set, c) {
                b[j] = c;
                j += 1;
            }
        }
        (LV_ALL + j as u8, b)
    };
    for (i, s) in nfa.st.iter().enumerate() {
        if let St::Split(a, b) = *s {
            if let St::Byte(set, back) = nfa.st[a as usize] {
                if back as usize == i {
                    let set = &nfa.sets[set as usize];
                    let l = &mut out[i];
                    l.rset = *set;
                    (l.rkind, l.rb) = how(set);
                    let f = &first[b as usize];
                    if f.1 == 0 {
                        for j in 0..4 {
                            l.set[j] = set[j] & !f.0[j];
                        }
                        (l.kind, l.b) = how(&l.set);
                    }
                }
            }
        }
    }
    out
}

/// (what every call reads comes first: a long script has thousands of
/// these, and each call finds its own cold)
#[repr(C)]
struct Engine {
    has_backref: bool,
    capture_bt: bool,
    nsub: usize,
    fwd: Fwd,
    nfa: Nfa,
    back: Back,
    relaxed: Option<Box<Engine>>,
    bt: BtState,
    posbuf: Vec<u32>,
    prev: Regs,
    /// for the walk without the backward pass: what `firsts` says, and how
    /// many matches to let go by before it is tried again (doubled each
    /// time it has to give up)
    first: Vec<(parse::Set, u8)>,
    leave: Vec<Leave>,
    /// per NFA node: the bytes of the shortest way from it to the end of the regex
    minlen: Vec<u32>,
    wstack: Vec<Frame>,
    wtrail: Vec<(u32, (isize, isize))>,
    wait: u32,
    backoff: u32,
    sv: Saved,
    /// a search may go on from `sv`, and leaves it behind when it fails
    /// (not the automaton of a regex with a back-reference, nor its twin)
    keep: bool,
}

/// Where a search that found no match stood at the end of the buffer: the
/// state of the forward automaton before the end, and what was known of
/// the start of its oldest group.  While the buffer only grows at its end
/// (the same epoch of `Occ`) the same search goes on from there and reads
/// only what was added: the state after a byte does not depend on what
/// follows it (an assertion at the old end is decided by the transition on
/// the next byte, which is now made).  A dead state stays dead.  Where the
/// search stood idle looking for a literal start, it looks again from so
/// far back that a literal across the old end is found.
#[derive(Clone, Copy, Default)]
struct Saved {
    epoch: u64,
    len: usize,
    from: usize,
    gstart: usize,
    s: u32,
    gknown: bool,
}

impl Engine {
    /// Search `buf` for the leftmost-longest match starting at or after `from`.
    /// `at`: where the literal start of the regex first stands at or after
    /// `from`, if the caller has looked (usize::MAX: it has not).
    #[inline(never)]
    fn exec(
        &mut self,
        buf: &[u8],
        from: usize,
        mut at: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        if self.has_backref || (self.capture_bt && mode == Mode::Caps) {
            return self.exec_bt(buf, from, mode, regs, occ);
        }
        let nfa = &self.nfa;
        // (what a call needs of the NFA's own header is kept with the
        // automaton, in the lines every call reads: `edge`, the classes)
        if from > 0 && nfa.only_at_zero {
            return false;
        }
        let len = buf.len();
        let w = self.fwd.w;
        let ncls = w - 2;
        // forward: the end of the leftmost-longest match
        if self.fwd.maybe_flush() {
            self.sv.epoch = 0;
        }
        let mut s;
        let mut p = from;
        let mut last = usize::MAX;
        // where the oldest group of the state started (a lower bound; exact
        // when gknown), and the same for the match that ends at `last`
        let mut gstart = from;
        let mut gknown = true;
        let mut mstart = from;
        let mut mknown = false;
        let mut tail_seen = false;

        let sv = &self.sv;
        if occ.grown && self.keep && sv.epoch == occ.epoch() && sv.from == from && sv.len <= len {
            // the same search on a buffer that has only grown: on from where it stood
            if sv.len == len || sv.s == 0 {
                return false;
            }
            s = sv.s as usize;
            p = sv.len;
            gstart = sv.gstart;
            gknown = sv.gknown;
            at = usize::MAX;
            if sv.s == self.fwd.idle {
                if let Some(l) = &self.fwd.lit {
                    p = core::cmp::max(from, p.saturating_sub(l.len() - 1));
                }
            }
        } else {
            let left = if from == 0 {
                self.fwd.edge
            } else if self.fwd.edge == CTX_OTHER {
                CTX_OTHER
            } else {
                nfa.ctx_of_cls[nfa.cls[buf[from - 1] as usize] as usize]
            };
            s = self.fwd.init(nfa, left) as usize;
        }
        'scan: loop {
            if s as u32 == self.fwd.idle {
                // no thread alive: skip to a byte that can start a match
                let rest = &buf[p..];
                if let Some(l) = &self.fwd.lit {
                    // (the first byte by memchr, the rest compared here: the
                    // automaton's own rows stay cold on a miss; byte by byte, a
                    // call of memcmp for two or three bytes costs more than they do)
                    let k = l.len();
                    let mut q = 0;
                    let found = if at != usize::MAX {
                        // (the caller has found it; from == p.  The bytes
                        // of the literal are not read: one cache line less)
                        let i = at - p;
                        at = usize::MAX;
                        Some(i)
                    } else {
                        let b0 = l[0];
                        loop {
                            match occ.next(b0, buf, p + q) {
                                Some(i) => {
                                    q = i - p;
                                    if rest.len() - q >= k
                                        && rest[q + 1] == l[1]
                                        && (k == 2
                                            || rest[q + 2..q + k]
                                                .iter()
                                                .zip(&l[2..])
                                                .all(|(x, y)| x == y))
                                    {
                                        break Some(q);
                                    }
                                    q += 1;
                                }
                                None => break None,
                            }
                        }
                    };
                    match found {
                        Some(i) => {
                            gstart = p + i;
                            gknown = true;
                            p += i + k;
                            s = self.fwd.lit_state as usize;
                            if s as u32 == UNK {
                                s = self.fwd.make_lit_state(nfa) as usize;
                            }

                            // (the literal is not the whole of a match: the state is not idle)
                        }
                        None => {
                            p = len;
                        }
                    }
                } else {
                    if let Skip::Unknown = self.fwd.skip {
                        self.fwd.make_skip(nfa);
                    }
                    let f = match self.fwd.skip {
                        Skip::One(a) => occ.next(a, buf, p).map(|i| i - p),
                        _ => self.fwd.skip.find(rest),
                    };

                    match f {
                        Some(i) => p += i,
                        None => p = len,
                    }
                    gstart = p;
                    gknown = true;
                }
            } else if self.fwd.waiting && self.fwd.init_cache.contains(&(s as u32)) {
                // no thread alive in a regex with assertions: skip the
                // bytes that start nothing after any byte, and stand in
                // the state that belongs to the last one skipped
                if let Skip::Unknown = self.fwd.skip {
                    self.fwd.make_skip_waiting(nfa);
                }
                let i = self.fwd.skip.find(&buf[p..]).unwrap_or(len - p);
                if i > 0 {
                    p += i;
                    s = self
                        .fwd
                        .init(nfa, nfa.ctx_of_cls[nfa.cls[buf[p - 1] as usize] as usize])
                        as usize;
                }
                gstart = p;
                gknown = true;
            }
            // the plain run: no match signalled, the next state alive
            let mut e;
            loop {
                let trans = &self.fwd.trans[..];
                let s0 = s;
                let stop = core::cmp::min(len, p + STRETCH);
                while p < stop {
                    e = trans[s + nfa.cls[buf[p] as usize] as usize];
                    if e > NEXT {
                        break;
                    }

                    s = e as usize;
                    p += 1;
                }
                if p < stop || p >= len {
                    break;
                }
                // a stretch, and the state where it was: if it stays on
                // bytes, the rest of the stay is a search for one that leaves
                if s == s0 {
                    let n = self.fwd.stay(nfa, s, 1, &buf[p..]);
                    if n > 0 {
                        p += n;
                        break;
                    }
                }
            }
            let c = if p < len {
                nfa.cls[buf[p] as usize] as usize
            } else {
                ncls
            };
            e = self.fwd.trans[s + c];
            if e == UNK {
                e = self.fwd.compute(nfa, (s / w) as u32, c);
            }
            if e & M != 0 {
                if mode == Mode::Bool {
                    return true;
                }
                last = p;
                if e & M_FRESH != 0 {
                    mstart = p;
                    mknown = true;
                } else {
                    mstart = gstart;
                    mknown = gknown && e & M_LOST == 0;
                }
            }
            if e & BORN != 0 {
                gstart = p;
                gknown = true;
            } else if e & SHIFT != 0 {
                gknown = false;
            }
            if p == len {
                break 'scan;
            }
            s = (e & NEXT) as usize;
            if s == 0 {
                break 'scan;
            }
            p += 1;
            if e & FLAGS == M | SPECIAL {
                if self.fwd.tail(s) {
                    // the oldest group matches whatever follows: to the end
                    if cfg!(debug_assertions) {
                        tail_seen = true;
                    } else {
                        last = len;
                        mstart = gstart;
                        mknown = gknown;
                        break 'scan;
                    }
                }
                // the run of matches: the oldest group matches before every byte
                let p0 = p;
                loop {
                    let trans = &self.fwd.trans[..];
                    let s0 = s;
                    let stop = core::cmp::min(len, p + STRETCH);
                    while p < stop {
                        let e2 = trans[s + nfa.cls[buf[p] as usize] as usize];
                        if e2 & FLAGS != M | SPECIAL || e2 & NEXT == 0 {
                            break;
                        }

                        s = (e2 & NEXT) as usize;
                        p += 1;
                    }
                    if p < stop || p >= len {
                        break;
                    }
                    if s == s0 {
                        let n = self.fwd.stay(nfa, s, 3, &buf[p..]);
                        if n > 0 {
                            p += n;
                            break;
                        }
                    }
                }
                if p > p0 {
                    last = p - 1;
                    mstart = gstart;
                    mknown = gknown;
                }
            }
        }

        debug_assert!(
            !tail_seen || (last == len && mstart == gstart && mknown == gknown),
            "tail: last {} len {} mstart {} gstart {} {} {}",
            last,
            len,
            mstart,
            gstart,
            mknown,
            gknown
        );
        let _ = tail_seen;
        if last == usize::MAX {
            if occ.grown && self.keep {
                self.sv = Saved {
                    epoch: occ.epoch(),
                    len,
                    from,
                    gstart,
                    s: s as u32,
                    gknown,
                };
            }
            return false;
        }
        let end = last;
        // the start is known: the span needs no backward pass (debug builds
        // make it all the same, to check the knowledge)
        if mknown && mode == Mode::Span && !cfg!(debug_assertions) {
            regs.clear();
            regs.push((mstart as isize, end as isize));
            return true;
        }
        // the groups without the backward pass, where every fork on the way
        // is decided by the next byte

        if mknown && mode == Mode::Caps {
            if self.wait > 0 {
                self.wait -= 1;
            } else if self.walk_forward(buf, mstart, end, regs) {
                self.backoff = 0;

                #[cfg(debug_assertions)]
                {
                    let mut r2 = Regs::new();
                    let st = self.back_scan(buf, from, end, true);
                    r2.push((st as isize, end as isize));
                    self.walk(st, end, &mut r2);
                    debug_assert!(*regs == r2, "forward walk {:?} sifted walk {:?}", regs, r2);
                }
                return true;
            } else {
                self.backoff = self.backoff.saturating_mul(2).saturating_add(1);
                self.wait = self.backoff;
            }
        }
        let lo = if cfg!(debug_assertions) { from } else { mstart };

        let start = self.back_scan(buf, lo, end, mode == Mode::Caps);

        debug_assert!(
            start >= mstart && (!mknown || start == mstart),
            "start {} mstart {} known {}",
            start,
            mstart,
            mknown
        );
        regs.clear();
        regs.push((start as isize, end as isize));
        if mode == Mode::Caps {
            self.walk(start, end, regs);
        }
        true
    }

    /// The backward pass from the end of the match down to `lo`: the start
    /// of the match and, for the walk, the sifted set of every position.
    #[inline]
    fn back_scan(&mut self, buf: &[u8], lo: usize, end: usize, caps: bool) -> usize {
        if self.nfa.preds_eps.is_empty() {
            self.nfa.make_preds();
        }
        let nfa = &self.nfa;
        let ncls = nfa.ncls;
        self.back.maybe_flush();
        let right = if end == buf.len() {
            nfa.edge()
        } else {
            nfa.ctx_of_cls[nfa.cls[buf[end] as usize] as usize]
        };
        let mut s = self.back.init(right);
        let w = self.back.w;
        self.posbuf.clear();
        let mut p = end;
        let mut start = usize::MAX;
        loop {
            let c = if p > 0 {
                nfa.cls[buf[p - 1] as usize] as usize
            } else {
                ncls
            };
            let i = s as usize * w + c;
            let mut e = self.back.trans[i];
            if e == UNK {
                e = self.back.compute(nfa, s, c);
            }
            if caps {
                self.posbuf.push(self.back.cid[i]);
            }
            if e & 1 != 0 {
                start = p;
            }
            if p == lo {
                break;
            }
            s = e >> 1;
            if s == 0 {
                break;
            }
            p -= 1;
        }
        debug_assert!(start != usize::MAX);

        start
    }

    /// The groups by a walk from the start alone: the first path in
    /// priority order that ends where the match ends, which is the path the
    /// sifted sets give.  A way that cannot take the next byte is no way; a
    /// loop over one set of bytes runs to the first byte outside the set (by
    /// a search) and is left there, or at the last place before it where
    /// what follows can take the byte.  Where two ways can both go on, the
    /// first is tried and the other remembered (`wstack`: a way out and the
    /// places it may be taken at, the highest first; `wtrail`: what the
    /// registers were).  false: an assertion stands at a fork, or coming
    /// back cost more than the backward pass would have: nothing is known.
    fn walk_forward(&mut self, buf: &[u8], start: usize, end: usize, regs: &mut Regs) -> bool {
        if self.first.is_empty() {
            self.first = firsts(&self.nfa);
            self.minlen = minlens(&self.nfa);
            self.leave = leaves(&self.nfa, &self.first, &self.minlen);
        }
        let nfa = &self.nfa;
        let first = &self.first[..];
        let leave = &self.leave[..];
        let (prev, stack, trail) = (&mut self.prev, &mut self.wstack, &mut self.wtrail);
        let n = self.nsub + 1;
        regs.clear();
        regs.push((start as isize, end as isize));
        regs.resize(n, (-1, -1));
        if nfa.has_opt {
            prev.clear();
            prev.extend_from_slice(regs);
        }
        let has = |s: &parse::Set, c: u8| s[(c >> 6) as usize] >> (c & 63) & 1 != 0;
        stack.clear();
        trail.clear();
        let budget = 8 * (end - start) + 256;
        let mut steps = 0usize;
        let mut node = nfa.start;
        let mut p = start;
        // (an arm that gets on goes round again; one that falls out of the
        // `match` has failed, and the walk comes back to the last way not taken)
        'walk: loop {
            match nfa.st[node as usize] {
                St::Match => {
                    if p == end {
                        return true;
                    }
                }
                St::Byte(set, nx) => {
                    // (with nothing to come back to, the byte is the one the match took)
                    if stack.is_empty() || (p < end && has(&nfa.sets[set as usize], buf[p])) {
                        p += 1;
                        node = nx;
                        continue 'walk;
                    }
                }
                St::Eps(nx) => {
                    node = nx;
                    continue 'walk;
                }
                St::Assert(a, nx) => {
                    node = nx;
                    if stack.is_empty() {
                        continue 'walk;
                    }
                    let l = if p == 0 {
                        CTX_EDGE
                    } else {
                        byte_ctx(buf[p - 1])
                    };
                    let r = if p == buf.len() {
                        CTX_EDGE
                    } else {
                        byte_ctx(buf[p])
                    };
                    if assert_ok(a, l, r, nfa.multiline) {
                        continue 'walk;
                    }
                }
                St::Split(a, b) => {
                    let lv = leave[node as usize];
                    if lv.kind == LV_ASSERT {
                        return false;
                    }
                    let (fa, fb) = (&first[a as usize], &first[b as usize]);
                    if nfa.loop_groups[node as usize]
                        .iter()
                        .any(|group| regs[*group as usize + 1].0 < 0)
                    {
                        if fb.1 & F_ASSERT != 0 {
                            return false;
                        }
                        node = b;
                        continue 'walk;
                    }
                    if lv.kind != LV_NONE {
                        // x*: to the first byte outside x
                        let rest = &buf[p..end];
                        let q = p + match lv.kind {
                            LV_ALL => rest.len(),
                            LV_ONE => crate::bytes::memchr(lv.b[0], rest).unwrap_or(rest.len()),
                            LV_TWO => {
                                crate::bytes::memchr2(lv.b[0], lv.b[1], rest).unwrap_or(rest.len())
                            }
                            LV_THREE => crate::bytes::memchr3(lv.b[0], lv.b[1], lv.b[2], rest)
                                .unwrap_or(rest.len()),
                            _ => {
                                let set = &fa.0;
                                rest.iter()
                                    .position(|&c| !has(set, c))
                                    .unwrap_or(rest.len())
                            }
                        };
                        if !lv.overlap || q == p {
                            // (with nothing to come back to, the way out is the one the match took)
                            if stack.is_empty()
                                || if q == end {
                                    fb.1 & F_MATCH != 0
                                } else {
                                    has(&fb.0, buf[q])
                                }
                            {
                                p = q;
                                node = b;
                                continue 'walk;
                            }
                        } else {
                            // what follows the loop can take bytes of x: the
                            // loop may have to be left before q, and is not
                            // left nearer the end of the match than the
                            // shortest way from there to the end of the regex
                            let cap = end - core::cmp::min(lv.min_out as usize, end);
                            if cap >= q {
                                stack.push(Frame {
                                    node: b,
                                    mark: trail.len() as u32,
                                    lo: p,
                                    hi: q,
                                });
                                if if q == end {
                                    fb.1 & F_MATCH != 0
                                } else {
                                    has(&fb.0, buf[q])
                                } {
                                    p = q;
                                    node = b;
                                    continue 'walk;
                                }
                            } else if cap >= p {
                                stack.push(Frame {
                                    node: b,
                                    mark: trail.len() as u32,
                                    lo: p,
                                    hi: cap + 1,
                                });
                            }
                        }
                    } else if p < end {
                        let c = buf[p];
                        if has(&fa.0, c) {
                            node = a;
                            if has(&fb.0, c) {
                                let left = (end - p) as u32;
                                if left < self.minlen[a as usize] {
                                    node = b;
                                } else if left >= self.minlen[b as usize] {
                                    steps += 1;
                                    if steps > budget {
                                        return false;
                                    }
                                    stack.push(Frame {
                                        node: b,
                                        mark: trail.len() as u32,
                                        lo: p,
                                        hi: p + 1,
                                    });
                                }
                            }
                            continue 'walk;
                        } else if has(&fb.0, c) {
                            node = b;
                            continue 'walk;
                        }
                    } else if fa.1 & F_MATCH != 0 {
                        node = a;
                        continue 'walk;
                    } else if fb.1 & F_MATCH != 0 {
                        node = b;
                        continue 'walk;
                    }
                }
                St::Open(g, nx) => {
                    let g = g as usize + 1;
                    for &descendant in &nfa.group_descendants[g - 1] {
                        let descendant = descendant as usize + 1;
                        if !stack.is_empty() {
                            trail.push((descendant as u32, regs[descendant]));
                        }
                        regs[descendant] = (-1, -1);
                    }
                    if !stack.is_empty() {
                        trail.push((g as u32, regs[g]));
                    }
                    regs[g] = (p as isize, -1);
                    node = nx;
                    continue 'walk;
                }
                St::Close(g, opt, nx) => {
                    let g = g as usize + 1;
                    if !stack.is_empty() {
                        if nfa.has_opt {
                            for i in 0..n {
                                trail.push((i as u32, regs[i]));
                                trail.push(((n + i) as u32, prev[i]));
                            }
                        } else {
                            trail.push((g as u32, regs[g]));
                        }
                    }
                    close_reg(regs, prev, g, p as isize, opt, nfa.has_opt);
                    node = nx;
                    continue 'walk;
                }
                St::Backref(..) => unreachable!(),
            }
            // back to the last way not taken, at its highest place left
            loop {
                let f = match stack.last_mut() {
                    Some(f) => f,
                    None => {
                        debug_assert!(false, "the walk found no path");
                        return false;
                    }
                };
                let fs = &first[f.node as usize].0;
                let mut r = f.hi;
                let mut found = false;
                while r > f.lo {
                    r -= 1;
                    if has(fs, buf[r]) {
                        found = true;
                        break;
                    }
                }
                steps += 1 + f.hi - r;
                if steps > budget {
                    return false;
                }
                while trail.len() > f.mark as usize {
                    let (i, v) = trail.pop().unwrap();
                    if (i as usize) < n {
                        regs[i as usize] = v;
                    } else {
                        prev[i as usize - n] = v;
                    }
                }
                if found {
                    node = f.node;
                    p = r;
                    if r == f.lo {
                        stack.pop();
                    } else {
                        f.hi = r;
                    }
                    break;
                }
                stack.pop();
            }
        }
    }

    /// The groups: the first path in priority order over the sifted sets.
    #[inline]
    fn walk(&mut self, start: usize, end: usize, regs: &mut Regs) {
        let nfa = &self.nfa;
        regs.resize(self.nsub + 1, (-1, -1));
        self.prev.clear();
        self.prev.extend_from_slice(regs);
        let mut node = nfa.start;
        let mut p = start;
        loop {
            match nfa.st[node as usize] {
                St::Match => break,
                St::Byte(_, nx) => {
                    p += 1;
                    node = nx;
                }
                St::Eps(nx) | St::Assert(_, nx) => node = nx,
                St::Split(a, b) => {
                    let cl = &self.back.closures[self.posbuf[end - p] as usize];
                    let body_sets_capture = nfa.loop_groups[node as usize]
                        .iter()
                        .any(|group| regs[*group as usize + 1].0 < 0)
                        && cl[b as usize / 64] >> (b % 64) & 1 != 0;
                    node = if body_sets_capture {
                        b
                    } else if cl[a as usize / 64] >> (a % 64) & 1 != 0 {
                        a
                    } else {
                        b
                    };
                }
                St::Open(g, nx) => {
                    for &descendant in &nfa.group_descendants[g as usize] {
                        regs[descendant as usize + 1] = (-1, -1);
                    }
                    regs[g as usize + 1] = (p as isize, -1);
                    node = nx;
                }
                St::Close(g, opt, nx) => {
                    close_reg(
                        regs,
                        &mut self.prev,
                        g as usize + 1,
                        p as isize,
                        opt,
                        nfa.has_opt,
                    );
                    node = nx;
                }
                St::Backref(..) => unreachable!(),
            }
        }
    }

    #[inline(never)]
    fn exec_bt(
        &mut self,
        buf: &[u8],
        from: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
    ) -> bool {
        // first without the memo (most searches are short, and taking it
        // up costs a thousand steps), for as many steps as there are nodes
        // of the regex at places of the buffer: a search that has made
        // more has stood at one of them twice, or its registers have
        // changed.  Beyond that the same search goes on with the memo,
        // which keeps it polynomial.  The memo only skips paths that
        // cannot change the answer.
        // Register-bearing epsilon cycles need a key from the first step.
        // Delaying memoization lets an empty back-reference revisit the same
        // node and position while only rewriting an equal register value.
        self.run_bt(buf, from, mode, regs, occ, 0)
    }

    /// `run_bt` for a regex that matches at the start of the buffer or
    /// nowhere, asked there.  Its twin is needed for no place: it is asked
    /// for a no and for the longest end, and while it gives neither, calls
    /// are made without it (see `tw_wait`).
    #[inline(never)]
    fn run_bt_zero(
        &mut self,
        buf: &[u8],
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
        budget: u64,
    ) -> bool {
        let n = self.nsub + 1;
        let alone = self.bt.tw_wait > 0;
        let bound;
        if alone {
            self.bt.tw_wait -= 1;
            bound = buf.len() as isize;
        } else {
            if !self
                .relaxed
                .as_mut()
                .unwrap()
                .exec(buf, 0, usize::MAX, Mode::Span, regs, occ)
            {
                self.bt.tw_streak = 0;
                self.bt.tw_backoff = 0;
                return false;
            }
            debug_assert!(regs[0].0 == 0);
            bound = regs[0].1;
        }
        let st = &mut self.bt;
        st.trail.clear();
        st.trail_id.clear();
        st.trail_g.clear();
        if st.first.is_empty() {
            bt_tables(&self.nfa, st);
        }
        st.ahead.clear();
        st.far.clear();
        st.far_from = usize::MAX;
        let mut bt = Bt {
            nfa: &self.nfa,
            buf,
            n,
            id: BT_NO_ID,
            best_end: -1,
            bound,
            bool_mode: mode == Mode::Bool,
            capture_mode: mode == Mode::Caps,
            done: false,
            memo: false,
            steps: budget,
            loop_depth: 0,
            st,
        };
        bt.dfs(self.nfa.start, 0);
        let (best_end, done, memo, used) = (
            bt.best_end,
            bt.done,
            bt.memo,
            budget.saturating_sub(bt.steps),
        );
        let st = &mut self.bt;
        if alone {
            // (debug builds: the twin has a match wherever this regex has one, and none ends later)
            #[cfg(debug_assertions)]
            {
                let mut r2 = Regs::new();
                let t = self.relaxed.as_mut().unwrap().exec(
                    buf,
                    0,
                    usize::MAX,
                    Mode::Span,
                    &mut r2,
                    occ,
                );
                assert!(t || !(best_end >= 0 || done), "a match without the twin's");
                assert!(!t || best_end <= r2[0].1, "a match longer than the twin's");
            }
            // what the search cost, against the twin's pass over the buffer
            if memo || used.saturating_mul(BT_STEP as u64) > buf.len() as u64 + BT_TWIN {
                st.tw_need = st.tw_need.saturating_mul(2).saturating_add(1);
                st.tw_streak = 0;
                st.tw_backoff = 0;
                st.tw_wait = 0;
            }
        } else if best_end == bound {
            st.tw_streak = 0;
            st.tw_backoff = 0;
        } else {
            st.tw_streak = st.tw_streak.saturating_add(1);
            if st.tw_streak > st.tw_need {
                st.tw_backoff = st.tw_backoff.saturating_mul(2).saturating_add(1);
                st.tw_wait = st.tw_backoff;
            }
        }
        if best_end >= 0 {
            regs.clear();
            regs.extend_from_slice(&st.best);
            regs[0] = (0, best_end);
            return true;
        }
        done
    }

    /// `budget`: the steps before the memory is taken up
    fn run_bt(
        &mut self,
        buf: &[u8],
        from: usize,
        mode: Mode,
        regs: &mut Regs,
        occ: &mut Occ,
        budget: u64,
    ) -> bool {
        let n = self.nsub + 1;
        {
            let st = &mut self.bt;
            // (the room of the memory, should it be taken up: see BT_ROOM)
            st.room0 = buf.len() - from + 1;
            // (whether a loop can be left is asked at the first fork of
            // every search: what the last one learned was of other bytes)
            st.lv_wait = 0;
            st.lv_backoff = 0;
            st.regs.clear();
            st.regs.resize(n, (-1, -1));
            st.prev.clear();
            st.prev.resize(n, (-1, -1));
        }
        if self.nfa.only_at_zero && from == 0 {
            return self.run_bt_zero(buf, mode, regs, occ, budget);
        }
        let mut steps = budget;
        let mut memo = false;
        let mut from = from;
        loop {
            // The twin without back-references matches wherever this regex
            // does: no match there, no match here; no match here starts
            // before the leftmost match there, or ends after the longest
            // match there from the same start.
            let rel = self.relaxed.as_mut().unwrap();
            if !rel.exec(buf, from, usize::MAX, Mode::Span, regs, occ) {
                return false;
            }
            let p = regs[0].0 as usize;
            let bound = regs[0].1;
            let st = &mut self.bt;
            for r in st.regs.iter_mut() {
                *r = (-1, -1);
            }
            for r in st.prev.iter_mut() {
                *r = (-1, -1);
            }
            st.trail.clear();
            st.trail_id.clear();
            st.trail_g.clear();
            if st.first.is_empty() {
                bt_tables(&self.nfa, st);
            }
            st.ahead.clear();
            st.far.clear();
            st.far_from = usize::MAX;
            let mut bt = Bt {
                nfa: &self.nfa,
                buf,
                n,
                id: BT_NO_ID,
                best_end: -1,
                bound,
                bool_mode: mode == Mode::Bool,
                capture_mode: mode == Mode::Caps,
                done: false,
                memo,
                steps,
                loop_depth: 0,
                st,
            };
            if bt.memo {
                bt.id = bt.intern();
            }
            bt.dfs(self.nfa.start, p);
            steps = bt.steps;
            memo = bt.memo;
            if bt.best_end >= 0 {
                let e = bt.best_end;
                regs.clear();
                regs.extend_from_slice(&self.bt.best);
                regs[0] = (p as isize, e);
                return true;
            }
            if bt.done {
                return true;
            }
            if p == buf.len() || self.nfa.only_at_zero {
                return false;
            }
            from = p + 1;
        }
    }
}

/// What a search reads of the regex, made at the first search: the first
/// bytes of every node, the loops over one set, the groups of the key.
#[cold]
fn bt_tables(nfa: &Nfa, st: &mut BtState) {
    st.first = firsts(nfa);
    st.loops = bt_loops(nfa, &st.first);
    (st.key_mask, st.track) = bt_key(nfa);
    st.heads = bt_heads(nfa);
    for (i, (l, h)) in st.loops.iter_mut().zip(st.heads.iter()).enumerate() {
        l.head = *h != u64::MAX && !st.track && l.rkind == LV_NONE;
        if let (true, St::Split(_, b)) = (l.rkind != LV_NONE, nfa.st[i]) {
            (l.nk, l.nb) = match bt_fixed(nfa, b, st.track) {
                None => (NK_ASK, 0),
                Some(v) if v.is_empty() => (NK_NONE, 0),
                Some(v) if v.len() == 1 => (NK_ONE, v[0]),
                Some(_) => (NK_MORE, 0),
            };
        }
    }
}

/// reached without taking a byte: the end of the regex, an assertion, a back-reference
const F_MATCH: u8 = 1;
const F_ASSERT: u8 = 2;
const F_BACKREF: u8 = 4;

fn firsts(nfa: &Nfa) -> Vec<(parse::Set, u8)> {
    let n = nfa.st.len();
    let mut out = vec![([0u64; 4], 0u8); n];
    let mut seen = vec![u32::MAX; n];
    let mut stack = Vec::new();
    for i in 0..n {
        let mut f = ([0u64; 4], 0u8);
        stack.clear();
        stack.push(i as u32);
        while let Some(x) = stack.pop() {
            if seen[x as usize] == i as u32 {
                continue;
            }
            seen[x as usize] = i as u32;
            match nfa.st[x as usize] {
                St::Byte(set, _) => {
                    for (a, b) in f.0.iter_mut().zip(nfa.sets[set as usize].iter()) {
                        *a |= *b;
                    }
                }
                St::Eps(nx) | St::Open(_, nx) | St::Close(_, _, nx) => stack.push(nx),
                St::Split(a, b) => {
                    stack.push(a);
                    stack.push(b);
                }
                St::Assert(..) => f.1 |= F_ASSERT,
                St::Backref(..) => f.1 |= F_BACKREF,
                St::Match => f.1 |= F_MATCH,
            }
        }
        out[i] = f;
    }
    out
}

/// A way of the forward walk not taken yet: `node` from one of the places
/// lo..hi (the highest first) where it can take the byte, with the
/// registers as they were at `mark` of the trail.
struct Frame {
    node: u32,
    mark: u32,
    lo: usize,
    hi: usize,
}

/// Of a fork that is a loop over one set of bytes: how the first byte
/// outside the set is found, and whether what follows the loop can take a
/// byte of the set (then the loop may have to be left before its end).
#[derive(Clone, Copy)]
struct Leave {
    kind: u8,
    overlap: bool,
    b: [u8; 3],
    /// the shortest way from the loop's way out to the end of the regex
    min_out: u32,
}
const LV_NONE: u8 = 0;
const LV_ALL: u8 = 1;
const LV_ONE: u8 = 2;
const LV_TWO: u8 = 3;
const LV_THREE: u8 = 4;
const LV_SET: u8 = 5;
/// an assertion stands at the fork: the walk gives up
const LV_ASSERT: u8 = 6;

fn minlens(nfa: &Nfa) -> Vec<u32> {
    const FAR: u32 = u32::MAX / 2;
    let mut m = vec![FAR; nfa.st.len()];
    loop {
        let mut changed = false;
        for (i, s) in nfa.st.iter().enumerate() {
            let v = match *s {
                St::Match => 0,
                St::Byte(_, nx) => core::cmp::min(FAR, m[nx as usize] + 1),
                St::Split(a, b) => core::cmp::min(m[a as usize], m[b as usize]),
                St::Eps(nx)
                | St::Assert(_, nx)
                | St::Open(_, nx)
                | St::Close(_, _, nx)
                | St::Backref(_, nx) => m[nx as usize],
            };
            if v < m[i] {
                m[i] = v;
                changed = true;
            }
        }
        if !changed {
            return m;
        }
    }
}

fn leaves(nfa: &Nfa, first: &[(parse::Set, u8)], minlen: &[u32]) -> Vec<Leave> {
    let mut out = vec![
        Leave {
            kind: LV_NONE,
            overlap: false,
            b: [0; 3],
            min_out: 0
        };
        nfa.st.len()
    ];
    for (i, s) in nfa.st.iter().enumerate() {
        if let St::Split(a, b) = *s {
            if (first[a as usize].1 | first[b as usize].1) & F_ASSERT != 0 {
                out[i].kind = LV_ASSERT;
            } else if let St::Byte(set, back) = nfa.st[a as usize] {
                if back as usize == i {
                    let set = &nfa.sets[set as usize];
                    let mut l = Leave {
                        kind: LV_SET,
                        overlap: false,
                        b: [0; 3],
                        min_out: minlen[b as usize],
                    };
                    l.overlap = set
                        .iter()
                        .zip(first[b as usize].0.iter())
                        .any(|(x, y)| x & y != 0);
                    let k: u32 = set.iter().map(|w| w.count_ones()).sum();
                    if k >= 253 {
                        let mut j = 0;
                        for c in 0..=255u8 {
                            if !parse::set_has(set, c) {
                                l.b[j] = c;
                                j += 1;
                            }
                        }
                        l.kind = LV_ALL + j as u8;
                    }
                    out[i] = l;
                }
            }
        }
    }
    out
}

/// gnulib update_regs at a group's end
#[inline]
fn close_reg(regs: &mut Regs, prev: &mut Regs, g: usize, p: isize, opt: bool, track: bool) {
    let _ = (prev, opt, track);
    regs[g].1 = p;
}

struct Bt<'a> {
    nfa: &'a Nfa,
    buf: &'a [u8],
    n: usize,
    best_end: isize,
    /// no match from this start ends after this
    bound: isize,
    bool_mode: bool,
    capture_mode: bool,
    done: bool,
    memo: bool,
    /// steps left before giving up (the run without the memo)
    steps: u64,
    /// the interned value of (regs, prev), kept only with the memo
    id: u32,
    loop_depth: u8,
    st: &'a mut BtState,
}

impl<'a> Bt<'a> {
    fn ctx(&self, pos: usize) -> (u8, u8) {
        let l = if pos == 0 {
            CTX_EDGE
        } else {
            byte_ctx(self.buf[pos - 1])
        };
        let r = if pos == self.buf.len() {
            CTX_EDGE
        } else {
            byte_ctx(self.buf[pos])
        };
        (l, r)
    }
    fn intern(&mut self) -> u32 {
        let mask = self.st.key_mask;
        let capture_mode = self.capture_mode;
        let part = |r: &Regs| -> Regs {
            r.iter()
                .enumerate()
                .skip(1)
                .filter(|(i, _)| capture_mode || *i > 64 || mask >> (i - 1) & 1 != 0)
                .map(|(_, x)| *x)
                .collect()
        };
        let key = (
            part(&self.st.regs),
            if self.st.track {
                part(&self.st.prev)
            } else {
                Regs::new()
            },
        );
        if let Some(&id) = self.st.intern.get(&key) {
            return id;
        }
        // The memory is bounded (`full`).  The numbers go on (one that the
        // trail still holds must never come to mean other registers);
        // should they run out, the search goes on without.
        self.room();
        if self.st.next_id == BT_NO_ID {
            self.memo = false;
            return BT_NO_ID;
        }
        let n = self.st.next_id;
        self.st.next_id += 1;
        self.st.intern.insert(key, n);
        n
    }
    /// The steps without the memory are used up: the search goes on with
    /// it.  What was walked before is not in it, and is not asked of it;
    /// the registers on the trail have no name yet (`BT_NO_ID`) and get
    /// one when the search comes back to them.
    #[cold]
    #[inline(never)]
    fn take_up(&mut self) {
        let st = &mut *self.st;
        st.memo.clear();
        st.intern.clear();
        st.cover.clear();
        st.next_id = 0;
        if st.forks == 0 {
            st.forks = core::cmp::max(
                1,
                self.nfa
                    .st
                    .iter()
                    .filter(|s| matches!(s, St::Split(..)))
                    .count(),
            );
        }
        st.lim = core::cmp::max(
            16,
            st.forks.saturating_mul(st.room0).saturating_mul(BT_ROOM.0) / BT_ROOM.1,
        );
        st.base = 0;
        st.paid = 0;
        self.steps = u64::MAX;
        self.memo = true;
        self.id = self.intern();
    }
    /// true: seen before
    #[inline]
    fn seen(&mut self, node: u32, pos: usize) -> bool {
        self.room();
        let seen = !self.st.memo.insert((node, pos as u32, self.id));
        self.st.paid += seen as usize;
        seen
    }
    /// before an entry is added
    #[inline]
    fn room(&mut self) {
        if self.st.memo.len() + self.st.cover.len() + self.st.intern.len() >= self.st.lim {
            self.full();
        }
    }
    #[cold]
    #[inline(never)]
    fn full(&mut self) {
        let st = &mut *self.st;
        let total = st.memo.len() + st.cover.len() + st.intern.len();
        if st.paid.saturating_mul(BT_PAY.0) >= (total - st.base).saturating_mul(BT_PAY.1) {
            st.lim = st.lim.saturating_mul(2);
            st.base = total;
        } else {
            // (a name forgotten is given a new number when its registers
            // come again: what the other two hold under the old one is
            // dead, and goes with it)
            st.memo.clear();
            st.cover.clear();
            st.intern.clear();
            st.base = 0;
        }
        st.paid = 0;
    }
    /// before the register of group `g` (its index) changes
    #[inline]
    fn save(&mut self, g: usize) {
        if !self.st.track {
            // (the end of a group changes nothing but its own register)
            self.st.trail.push(self.st.regs[g]);
            self.st.trail_g.push(g as u32);
            self.st.trail_id.push(self.id);
            return;
        }
        self.st.trail.extend_from_slice(&self.st.regs);
        self.st.trail.extend_from_slice(&self.st.prev);
        self.st.trail_id.push(self.id);
    }
    #[inline]
    fn unwind(&mut self, mark: usize) {
        if !self.st.track {
            while self.st.trail_id.len() > mark {
                self.id = self.st.trail_id.pop().unwrap();
                let g = self.st.trail_g.pop().unwrap();
                self.st.regs[g as usize] = self.st.trail.pop().unwrap();
            }
            if self.id == BT_NO_ID && self.memo {
                self.id = self.intern();
            }
            return;
        }
        while self.st.trail_id.len() > mark {
            self.id = self.st.trail_id.pop().unwrap();
            let t = self.st.trail.len();
            let n = self.n;
            self.st.prev.copy_from_slice(&self.st.trail[t - n..]);
            self.st
                .regs
                .copy_from_slice(&self.st.trail[t - 2 * n..t - n]);
            self.st.trail.truncate(t - 2 * n);
        }
        if self.id == BT_NO_ID && self.memo {
            self.id = self.intern();
        }
    }
    /// The bytes that must stand where the way `b` is taken, as far as they
    /// are known without a choice: single bytes, and the text of a group
    /// already closed that a back-reference asks for again.
    fn needle(&mut self, mut b: u32, mut touched: u64) -> (u32, u64) {
        let mut out = core::mem::take(&mut self.st.needle);
        out.clear();
        while out.len() < 256 {
            match self.nfa.st[b as usize] {
                St::Eps(nx) => b = nx,
                St::Open(g, nx) => {
                    // (a group past the 64th marks a lower one too: only ever a shorter needle)
                    touched |= 1 << (g & 63);
                    b = nx;
                }
                St::Close(g, opt, nx) => {
                    // (an empty round of an optional group puts every register back)
                    touched |= if opt && self.st.track {
                        u64::MAX
                    } else {
                        1 << (g & 63)
                    };
                    b = nx;
                }
                St::Byte(set, nx) => match parse::one_byte(&self.nfa.sets[set as usize]) {
                    Some(c) => {
                        out.push(c);
                        b = nx;
                    }
                    None => break,
                },
                St::Backref(g, nx) => {
                    let (so, eo) = self.st.regs[g as usize + 1];
                    if self.nfa.icase || touched >> (g & 63) & 1 != 0 || so < 0 || eo < so {
                        break;
                    }
                    // (a part of a long text is enough to look for, and
                    // nothing is known to follow a part)
                    let room = 256 - out.len();
                    if (eo - so) as usize > room {
                        out.extend_from_slice(&self.buf[so as usize..so as usize + room]);
                        break;
                    }
                    out.extend_from_slice(&self.buf[so as usize..eo as usize]);
                    b = nx;
                }
                _ => break,
            }
        }
        self.st.needle = out;
        (b, touched)
    }
    /// Can the loop `node` (a fork that every path leaves by `b`) be left at
    /// `pos` or later: do the bytes that must stand where it is left stand
    /// anywhere before `limit`.  The first 16 of them are looked for and
    /// the place found is kept: forks reached one after the other with
    /// the same 16 bytes to come (the rounds of one loop; the same loop
    /// after a group ended elsewhere) share one pass over the buffer.
    ///
    /// What the question costs is taken from the steps the search has left
    /// (`BT_STEP` instructions to a step, roughly: a search without the
    /// memory is given up by its steps, and one that asks this at every
    /// fork with a long text to look for is not cheap by the step).
    fn can_leave(&mut self, node: u32, b: u32, pos: usize, limit: usize) -> bool {
        let mut work = 0;
        let r = self.can_leave_at(node, b, pos, limit, &mut work);
        self.steps = self.steps.saturating_sub((work / BT_STEP) as u64);
        r
    }
    fn can_leave_at(
        &mut self,
        node: u32,
        mut b: u32,
        pos: usize,
        limit: usize,
        work: &mut usize,
    ) -> bool {
        let mut touched = self.st.heads[node as usize];
        let mut turns = 0;
        let (k, at) = loop {
            let at;
            (at, touched) = self.needle(b, touched);
            let k = self.st.needle.len();
            // (a needle: its bytes copied, the nodes read)
            *work += 32 + k / 2;
            if k > 0 {
                break (k, at);
            }
            // nothing known to stand at the way out, which is a loop
            // again: what must stand where that one is left stands later
            match self.nfa.st[at as usize] {
                St::Split(_, b2) if self.st.heads[at as usize] != u64::MAX && turns < 8 => {
                    touched |= self.st.heads[at as usize];
                    b = b2;
                    turns += 1;
                }
                _ => return true,
            }
        };
        if limit - pos < k {
            return false;
        }
        let st = &mut *self.st;
        let w = core::cmp::min(k, 16);
        let short = &st.needle[..w];
        // (an occurrence must begin by `last`)
        let last = limit - k;
        // (a search: its start, and a quarter of an instruction a byte)
        let mut find = |from: usize, to: usize| -> usize {
            // the first place in from..=to
            if from > to {
                return usize::MAX;
            }
            *work += 64 + (to + w - from) / 4;
            crate::bytes::find(&self.buf[from..to + w], short).map_or(usize::MAX, |i| from + i)
        };
        if st.ahead.as_slice() == short && pos <= st.ahead_at {
            if pos < st.ahead_from {
                let x = find(pos, core::cmp::min(st.ahead_from - 1, last));
                if x != usize::MAX {
                    st.ahead_at = x;
                }
                st.ahead_from = pos;
            }
        } else {
            let x = find(pos, last);
            st.ahead.clear();
            st.ahead.extend_from_slice(short);
            st.ahead_from = pos;
            st.ahead_at = x;
        }
        if st.ahead_at == usize::MAX || st.ahead_at > last {
            return false;
        }
        // the whole of them, from the place where their start stands
        if k != w {
            *work += 64 + (limit - st.ahead_at) / 4;
            if crate::bytes::find(&self.buf[st.ahead_at..limit], &st.needle).is_none() {
                return false;
            }
        }
        // Those bytes end at a loop again (`\n\(.*\n\)*{v -*\1|`: after
        // `{v ` the loop `-*`): what must stand where that loop is left
        // stands somewhere behind their first place.  The place found is
        // kept, as above: a later fork with the same bytes to come asks
        // from further on, and up to the place found the answer is the same.
        let from = st.ahead_at + k;
        let b2 = match self.nfa.st[at as usize] {
            St::Split(_, b2) if st.heads[at as usize] != u64::MAX => b2,
            _ => return true,
        };
        touched |= st.heads[at as usize];
        self.needle(b2, touched);
        let st = &mut *self.st;
        let k2 = st.needle.len();
        // (the needle, and its comparison with the one before)
        *work += 32 + k2;
        if k2 == 0 {
            return true;
        }
        if limit - from < k2 {
            return false;
        }
        if st.far == st.needle && (st.far_at == usize::MAX || from <= st.far_at) {
            if from < st.far_from {
                // (asked from further back: only what lies between is read)
                let to = core::cmp::min(limit, st.far_from + k2 - 1);
                *work += 64 + (to - from) / 4;
                if let Some(i) = crate::bytes::find(&self.buf[from..to], &st.needle) {
                    st.far_at = from + i;
                }
                st.far_from = from;
            }
        } else {
            *work += 64 + (limit - from) / 4;
            st.far_at = crate::bytes::find(&self.buf[from..limit], &st.needle)
                .map_or(usize::MAX, |i| from + i);
            st.far_from = from;
            st.far.clear();
            st.far.extend_from_slice(&st.needle);
        }
        st.far_at != usize::MAX
    }
    /// The ways out (`b`) of the loop `node` whose run began at `pos` and
    /// can go on to `q`: from `q` down.
    fn leave_loop(&mut self, node: u32, b: u32, pos: usize, q: usize, limit: usize) {
        let f = self.st.first[b as usize];
        // A run entered before at a lower place, with the same key: every
        // way out from here up has been started (a way out that is still
        // being walked is below every place it can lead to, or is this
        // very place reached again without a byte taken).
        let mut q_top = q;
        if self.memo {
            self.room();
            match self.st.cover.insert((node, q as u32, self.id), pos as u32) {
                Some(low) if low as usize <= pos => {
                    self.st.cover.insert((node, q as u32, self.id), low);
                    self.st.paid += 1;
                    return;
                }
                Some(low) => {
                    self.st.paid += 1;
                    q_top = low as usize - 1
                }
                None => {}
            }
        }
        let tries = |me: &mut Self, r: usize| -> bool {
            // true: stop
            if r < q && me.memo && me.seen(node, r) {
                return false;
            }
            let mark = me.st.trail_id.len();
            me.dfs(b, r);
            if me.done {
                return true;
            }
            me.unwind(mark);
            false
        };
        let (nk, nb) = (
            self.st.loops[node as usize].nk,
            self.st.loops[node as usize].nb,
        );
        if nk == NK_ONE {
            // (the one byte is known from the regex alone)
            let mut end = core::cmp::min(q_top + 1, limit);
            while end > pos {
                match crate::bytes::memrchr(nb, &self.buf[pos..end]) {
                    Some(i) => {
                        if tries(self, pos + i) {
                            break;
                        }
                        end = pos + i;
                    }
                    None => break,
                }
            }
            return;
        }
        if nk != NK_NONE {
            self.needle(b, 0);
            let k = self.st.needle.len();
            debug_assert!(nk == NK_ASK || k > 1);
            if k > 0 {
                // only where those bytes stand (and end by `limit`) can the way out get anywhere
                let needle = core::mem::take(&mut self.st.needle);
                let mut end = core::cmp::min(q_top + k, limit);
                if k == 1 {
                    while let Some(i) = crate::bytes::memrchr(needle[0], &self.buf[pos..end]) {
                        if tries(self, pos + i) {
                            break;
                        }
                        end = pos + i;
                    }
                } else {
                    // (the search goes forward, piece by piece from the
                    // last: forward is the one that is fast)
                    const PIECE: usize = 1 << 14;

                    let mut found = core::mem::take(&mut self.st.found);
                    // the occurrences that begin in [lo, hi)
                    let mut hi = end + 1 - core::cmp::min(k, end + 1);
                    'pieces: while hi > pos {
                        let lo = core::cmp::max(pos, hi.saturating_sub(PIECE));
                        found.clear();
                        let hay = &self.buf[lo..hi + k - 1];
                        let mut at = 0;
                        while let Some(i) = bytes::find(&hay[at..], &needle) {
                            found.push((lo + at + i) as u32);
                            at += i + 1;
                        }
                        for &r in found.iter().rev() {
                            if tries(self, r as usize) {
                                break 'pieces;
                            }
                        }
                        hi = lo;
                    }
                    self.st.found = found;
                }
                self.st.needle = needle;
                return;
            }
        }
        let mut r = q_top;
        loop {
            let can = f.1 != 0 || (r < self.buf.len() && parse::set_has(&f.0, self.buf[r]));
            if can && tries(self, r) {
                return;
            }
            if r == pos {
                return;
            }
            r -= 1;
        }
    }
    fn dfs(&mut self, mut node: u32, mut pos: usize) {
        let mut work: Vec<(u32, usize, usize)> = Vec::new();
        'outer: loop {
            'step: loop {
            if self.steps == 0 {
                // (with the memory there are steps without end; and should
                // its names run out, the search goes on without, to its end)
                if !self.memo && self.st.next_id != BT_NO_ID {
                    self.take_up();
                } else {
                    self.steps = u64::MAX;
                }
            }
            self.steps -= 1;
            match self.nfa.st[node as usize] {
                St::Match => {
                    if self.bool_mode {
                        self.done = true;
                        return;
                    } else if (pos as isize) > self.best_end {
                        self.best_end = pos as isize;
                        self.st.best.clone_from(&self.st.regs);
                        if self.best_end == self.bound {
                            self.done = true;
                            return;
                        }
                    }
                    break 'step;
                }
                St::Byte(set, nx) => {
                    // (no match from this start ends after `bound`)
                    if (pos as isize) < self.bound
                        && parse::set_has(&self.nfa.sets[set as usize], self.buf[pos])
                    {
                        pos += 1;
                        node = nx;
                    } else {
                        break 'step;
                    }
                }
                St::Eps(nx) => node = nx,
                St::Assert(a, nx) => {
                    let (l, r) = self.ctx(pos);
                    if !assert_ok(a, l, r, self.nfa.multiline) {
                        break 'step;
                    }
                    node = nx;
                }
                St::Split(mut a, mut b) => {
                    if self.nfa.loop_groups[node as usize]
                        .iter()
                        .any(|group| self.st.regs[*group as usize + 1].0 < 0)
                    {
                        core::mem::swap(&mut a, &mut b);
                    }
                    // a loop over one set of bytes runs for as long as the
                    // byte is in the set and the way out cannot take it
                    // a loop that cannot be left from here on leads nowhere
                    // (asked every time once the search has grown long;
                    // before that, as often as the answer has been no: a
                    // yes doubles the forks let by before the next question)
                    if self.st.loops[node as usize].head {
                        if self.st.lv_wait > 0 && !self.memo {
                            self.st.lv_wait -= 1;
                        } else {
                            let limit = core::cmp::max(pos, self.bound as usize);
                            if !self.can_leave(node, b, pos, limit) {
                                self.st.lv_backoff = 0;
                                break 'step;
                            }
                            self.st.lv_backoff =
                                self.st.lv_backoff.saturating_mul(2).saturating_add(1);
                            self.st.lv_wait = self.st.lv_backoff;
                        }
                    }
                    let lp = &self.st.loops[node as usize];
                    let find = |kind: u8, b: &[u8; 3], set: &parse::Set, rest: &[u8]| match kind {
                        LV_ALL => rest.len(),
                        LV_ONE => crate::bytes::memchr(b[0], rest).unwrap_or(rest.len()),
                        LV_TWO => crate::bytes::memchr2(b[0], b[1], rest).unwrap_or(rest.len()),
                        LV_THREE => {
                            crate::bytes::memchr3(b[0], b[1], b[2], rest).unwrap_or(rest.len())
                        }
                        _ => rest
                            .iter()
                            .position(|&c| !parse::set_has(set, c))
                            .unwrap_or(rest.len()),
                    };
                    // (no match from this start ends after `bound`)
                    let limit = core::cmp::max(pos, self.bound as usize);
                    if lp.kind != LV_NONE {
                        pos += find(lp.kind, &lp.b, &lp.set, &self.buf[pos..limit]);
                    }
                    // Where the loop can go on and the way out can be
                    // taken too, and the loop has far to go: the ways out
                    // are tried from the longest run down, as going round
                    // once more before leaving does, but each place is
                    // found by a search for what must follow the loop
                    // there, and a long buffer is not walked byte by byte,
                    // forth and then back.
                    if self.loop_depth < 16 && lp.rkind != LV_NONE && limit - pos >= 32 {
                        let q = pos + find(lp.rkind, &lp.rb, &lp.rset, &self.buf[pos..limit]);
                        if q - pos >= 32 {
                            self.loop_depth += 1;
                            self.leave_loop(node, b, pos, q, limit);
                            self.loop_depth -= 1;
                            if self.done {
                                return;
                            }
                            break 'step;
                        }
                    }
                    // a way that cannot take the next byte is no choice:
                    // only where both can is there something to come back to
                    let c = if pos < self.buf.len() {
                        self.buf[pos] as usize
                    } else {
                        256
                    };
                    let can = |n: u32| {
                        let f = &self.st.first[n as usize];
                        f.1 != 0 || (c < 256 && f.0[c >> 6] >> (c & 63) & 1 != 0)
                    };
                    if !can(a) {
                        if !can(b) {
                            break 'step;
                        }
                        node = b;
                        continue;
                    }
                    if !can(b) {
                        node = a;
                        continue;
                    }
                    if self.memo && self.seen(node, pos) {
                        break 'step;
                    }
                    work.push((b, pos, self.st.trail_id.len()));
                    node = a;
                }
                St::Open(g, nx) => {
                    for &descendant in &self.nfa.group_descendants[g as usize] {
                        let descendant = descendant as usize + 1;
                        self.save(descendant);
                        self.st.regs[descendant] = (-1, -1);
                    }
                    self.save(g as usize + 1);
                    self.st.regs[g as usize + 1] = (pos as isize, -1);
                    if self.memo && (self.capture_mode || g > 63 || self.st.key_mask >> g & 1 != 0)
                    {
                        self.id = self.intern();
                    }
                    node = nx;
                }
                St::Close(g, opt, nx) => {
                    self.save(g as usize + 1);
                    close_reg(
                        &mut self.st.regs,
                        &mut self.st.prev,
                        g as usize + 1,
                        pos as isize,
                        opt,
                        self.st.track,
                    );
                    if self.memo
                        && (self.capture_mode
                            || self.st.track
                            || g > 63
                            || self.st.key_mask >> g & 1 != 0)
                    {
                        self.id = self.intern();
                    }
                    node = nx;
                }
                St::Backref(g, nx) => {
                    let (so, eo) = self.st.regs[g as usize + 1];
                    if so < 0 || eo < 0 {
                        break 'step;
                    }
                    let n = (eo - so) as usize;
                    if self.bound - (pos as isize) < n as isize {
                        break 'step;
                    }
                    let a = &self.buf[so as usize..eo as usize];
                    let b = &self.buf[pos..pos + n];
                    let same = if self.nfa.icase {
                        a.eq_ignore_ascii_case(b)
                    } else {
                        a == b
                    };
                    if !same {
                        break 'step;
                    }
                    pos += n;
                    node = nx;
                }
            }
            }
            if let Some((next_b, next_pos, mark)) = work.pop() {
                self.unwind(mark);
                node = next_b;
                pos = next_pos;
            } else {
                break 'outer;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(pat: &str, ere: bool, text: &str) -> Option<Vec<(isize, isize)>> {
        let p = parse::parse(pat.as_bytes(), ere, false, false).unwrap();
        let mut r = Regex::new(p, false, false);
        let mut regs = Regs::new();
        if r.exec(text.as_bytes(), 0, Mode::Caps, &mut regs, &mut Occ::new()) {
            Some(regs)
        } else {
            None
        }
    }

    #[test]
    fn repeated_group_registers() {
        assert_eq!(
            caps("^((a|aa)){1,2}$", true, "aaa").unwrap()[1..3],
            [(1, 3), (1, 3)]
        );
        assert_eq!(
            caps("^((a|aa)){1,3}$", true, "aaa").unwrap()[1..3],
            [(2, 3), (2, 3)]
        );
        assert_eq!(
            caps("^((a)?b)*$", true, "abb").unwrap()[1..3],
            [(2, 3), (-1, -1)]
        );
    }

    #[test]
    fn leftmost_longest() {
        assert_eq!(caps("x*|y", true, "y").unwrap()[0], (0, 1));
        assert_eq!(caps("a|ab|abc", true, "zabcd").unwrap()[0], (1, 4));
        assert_eq!(caps(r"\(a*\)\1", false, "aaaaa").unwrap()[0], (0, 4));
        assert!(caps("a$", false, "ab").is_none());
    }

    #[test]
    fn refusals_and_errors() {
        let e = |p: &str, ere| {
            parse::parse(p.as_bytes(), ere, false, false)
                .err()
                .unwrap_or_default()
        };
        assert!(caps("a$\n", true, "a\n").is_none());
        assert!(parse::parse(br"^\(a\)*\1", false, false, false).is_ok());
        assert!(!e("a{2,1}", true).is_empty() && !e("a{2,1}", true).starts_with("refused"));
        assert!(!e("[:alpha:]", false).is_empty());
        assert!(e("[[:alpha:]]", false).is_empty());
    }
}
