//! Thompson NFA with priorities (first edge of a Split is preferred), built
//! from the gnulib-shaped tree.  Node kinds mirror gnulib's node types.

use alloc::{vec, vec::Vec};

use super::parse::{Assert, Ast, Set};

#[derive(Clone, Copy, Debug)]
pub enum St {
    Byte(u32, u32), // set index, next
    Split(u32, u32),
    Eps(u32),
    Assert(Assert, u32),
    Open(u32, u32),
    Close(u32, bool, u32),
    Backref(u32, u32),
    Match,
}

#[repr(C)]
pub struct Nfa {
    pub ncls: usize,
    pub start: u32,
    /// every match starts at offset 0 of the buffer
    pub only_at_zero: bool,
    pub has_assert: bool,
    pub has_word: bool,
    /// some group is marked as gnulib's optional subexpression
    pub has_opt: bool,
    pub multiline: bool,
    pub icase: bool,
    pub cls: [u8; 256],
    pub ctx_of_cls: Vec<u8>,
    pub st: Vec<St>,
    pub sets: Vec<Set>,
    pub nsub: usize,
    pub preds_eps: Vec<Vec<u32>>,
    pub preds_byte: Vec<Vec<u32>>,
    pub rep: Vec<u8>,
    /// Groups that every path through a nullable loop body opens.
    pub loop_groups: Vec<Vec<u32>>,
    /// Proper descendant groups, indexed by their enclosing group.
    pub group_descendants: Vec<Vec<u32>>,
}

pub const CTX_EDGE: u8 = 0;
pub const CTX_NL: u8 = 1;
pub const CTX_WORD: u8 = 2;
pub const CTX_OTHER: u8 = 3;

pub fn assert_ok(a: Assert, left: u8, right: u8, multiline: bool) -> bool {
    match a {
        Assert::Bol => left == CTX_EDGE || (multiline && left == CTX_NL),
        Assert::Eol => right == CTX_EDGE || (multiline && right == CTX_NL),
        Assert::BufFirst => left == CTX_EDGE,
        Assert::BufLast => right == CTX_EDGE,
        Assert::NoWordBefore => left != CTX_WORD,
        Assert::NoWordAfter => right != CTX_WORD,
        Assert::WordFirst => left != CTX_WORD && right == CTX_WORD,
        Assert::WordLast => left == CTX_WORD && right != CTX_WORD,
        Assert::InsideWord => left == CTX_WORD && right == CTX_WORD,
        Assert::InsideNotWord => left != CTX_WORD && right != CTX_WORD,
    }
}

pub fn byte_ctx(b: u8) -> u8 {
    if b == b'\n' {
        CTX_NL
    } else if b.is_ascii_alphanumeric() || b == b'_' {
        CTX_WORD
    } else {
        CTX_OTHER
    }
}

struct B {
    st: Vec<St>,
    sets: Vec<Set>,
    has_assert: bool,
    has_word: bool,
    loop_groups: Vec<(u32, Vec<u32>)>,
}

fn mandatory_groups(ast: &Ast) -> Vec<u32> {
    match ast {
        Ast::Group(group, body, _) => {
            let mut groups = mandatory_groups(body);
            groups.push(*group as u32);
            groups.sort_unstable();
            groups.dedup();
            groups
        }
        Ast::Cat(left, right) => {
            let mut groups = mandatory_groups(left);
            groups.extend(mandatory_groups(right));
            groups.sort_unstable();
            groups.dedup();
            groups
        }
        Ast::Alt(left, right) => {
            let right = mandatory_groups(right);
            mandatory_groups(left)
                .into_iter()
                .filter(|group| right.contains(group))
                .collect()
        }
        Ast::Star(_) => Vec::new(),
        _ => Vec::new(),
    }
}

fn group_descendants(ast: &Ast, nsub: usize) -> Vec<Vec<u32>> {
    fn visit(ast: &Ast, ancestors: &mut Vec<u32>, out: &mut [Vec<u32>]) {
        match ast {
            Ast::Group(group, body, _) => {
                let group = *group as u32;
                for ancestor in ancestors.iter().copied() {
                    out[ancestor as usize].push(group);
                }
                ancestors.push(group);
                visit(body, ancestors, out);
                ancestors.pop();
            }
            Ast::Cat(left, right) | Ast::Alt(left, right) => {
                visit(left, ancestors, out);
                visit(right, ancestors, out);
            }
            Ast::Star(body) => visit(body, ancestors, out),
            _ => {}
        }
    }

    let mut out = vec![Vec::new(); nsub];
    visit(ast, &mut Vec::new(), &mut out);
    for groups in &mut out {
        groups.sort_unstable();
        groups.dedup();
    }
    out
}

impl B {
    fn push(&mut self, s: St) -> u32 {
        self.st.push(s);
        (self.st.len() - 1) as u32
    }
    fn set(&mut self, s: &Set) -> u32 {
        if let Some(i) = self.sets.iter().position(|x| x == s) {
            return i as u32;
        }
        self.sets.push(*s);
        (self.sets.len() - 1) as u32
    }
    /// returns the entry of `t` continuing to `next`
    fn build(&mut self, t: &Ast, next: u32) -> u32 {
        match t {
            Ast::Empty => next,
            Ast::Set(s) => {
                let i = self.set(s);
                self.push(St::Byte(i, next))
            }
            Ast::Lit(v) => {
                // (as the concatenations it stands for: from the last byte back)
                let mut e = next;
                for &c in v.iter().rev() {
                    let mut s = [0u64; 4];
                    s[(c >> 6) as usize] = 1 << (c & 63);
                    let i = self.set(&s);
                    e = self.push(St::Byte(i, e));
                }
                e
            }
            Ast::Cat(a, b) => {
                let e = self.build(b, next);
                self.build(a, e)
            }
            Ast::Alt(a, b) => {
                let ea = self.build(a, next);
                let eb = self.build(b, next);
                if matches!(**a, Ast::Empty) {
                    // gnulib keeps the two ways of an alternation sorted by
                    // node number, and an empty left side is no node of its
                    // own but what follows the alternation, which is numbered
                    // after the right side: the empty way is tried last
                    self.push(St::Split(eb, ea))
                } else {
                    self.push(St::Split(ea, eb))
                }
            }
            Ast::Star(a) => {
                // At an equal end, leaving a nullable repetition precedes
                // another empty round. A consuming round can still win by
                // reaching the longer end selected by the backtracker.
                let nullable = super::parse::nullable(a);
                let s = self.push(St::Split(if nullable { next } else { 0 }, next));
                if nullable {
                    self.loop_groups.push((s, mandatory_groups(a)));
                }
                let e = self.build(a, s);
                self.st[s as usize] = if nullable {
                    St::Split(next, e)
                } else {
                    St::Split(e, next)
                };
                s
            }
            Ast::Group(g, a, opt) => {
                let c = self.push(St::Close(*g as u32, *opt, next));
                let e = self.build(a, c);
                self.push(St::Open(*g as u32, e))
            }
            Ast::Assert(a) => {
                self.has_assert = true;
                if !matches!(
                    a,
                    Assert::Bol | Assert::Eol | Assert::BufFirst | Assert::BufLast
                ) {
                    self.has_word = true;
                }
                self.push(St::Assert(*a, next))
            }
            Ast::Backref(g) => self.push(St::Backref(*g as u32, next)),
        }
    }
}

/// does every path through `t` begin with an assertion that holds only at offset 0?
pub fn starts_at_zero(t: &Ast, multiline: bool) -> bool {
    match t {
        Ast::Assert(Assert::BufFirst) => true,
        Ast::Assert(Assert::Bol) => !multiline,
        Ast::Cat(a, b) => {
            starts_at_zero(a, multiline)
                || (matches!(**a, Ast::Empty) && starts_at_zero(b, multiline))
        }
        Ast::Alt(a, b) => starts_at_zero(a, multiline) && starts_at_zero(b, multiline),
        Ast::Group(_, a, _) => starts_at_zero(a, multiline),
        _ => false,
    }
}

impl Nfa {
    pub fn new(ast: &Ast, nsub: usize, multiline: bool, icase: bool) -> Nfa {
        let mut b = B {
            st: vec![St::Match],
            sets: Vec::new(),
            has_assert: false,
            has_word: false,
            loop_groups: Vec::new(),
        };
        let start = b.build(ast, 0);
        // byte classes: bytes that no set (and no context) tells apart
        let mut cls = [0u8; 256];
        let mut ncls = 1usize;
        // (a set splits the classes its bytes are in, or the classes of the
        // bytes it leaves out, whichever are fewer: `[^;]` is one byte's work)
        let mut size = [0u16; 256];
        size[0] = 256;
        let mut inside = [0u16; 256];
        let mut to = [u16::MAX; 256];
        let mut refine = |set: &Set| {
            let k: u32 = set.iter().map(|w| w.count_ones()).sum();
            let flip = if k > 128 { u64::MAX } else { 0 };
            for i in 0..4 {
                let mut w = set[i] ^ flip;
                while w != 0 {
                    inside[cls[i * 64 + w.trailing_zeros() as usize] as usize] += 1;
                    w &= w - 1;
                }
            }
            for i in 0..4 {
                let mut w = set[i] ^ flip;
                while w != 0 {
                    let c = i * 64 + w.trailing_zeros() as usize;
                    w &= w - 1;
                    let old = cls[c] as usize;
                    if inside[old] == 0 {
                        // (a class already moved to: its count is spent)
                        continue;
                    }
                    if inside[old] == size[old] {
                        inside[old] = 0;
                        continue;
                    }
                    if to[old] == u16::MAX {
                        to[old] = ncls as u16;
                        size[ncls] = 0;
                        ncls += 1;
                    }
                    let new = to[old] as usize;
                    cls[c] = new as u8;
                    size[new] += 1;
                    size[old] -= 1;
                    inside[old] -= 1;
                    if inside[old] == 0 {
                        to[old] = u16::MAX;
                    }
                }
            }
        };
        for s in &b.sets {
            refine(s);
        }
        if b.has_assert {
            if multiline {
                let mut s = [0u64; 4];
                s[0] = 1 << b'\n';
                refine(&s);
            }
            if b.has_word {
                let mut s = [0u64; 4];
                for c in 0..=255u8 {
                    if byte_ctx(c) == CTX_WORD {
                        s[(c >> 6) as usize] |= 1 << (c & 63);
                    }
                }
                refine(&s);
            }
        }
        let mut rep = vec![0u8; ncls];
        for c in (0..256usize).rev() {
            rep[cls[c] as usize] = c as u8;
        }
        let has_assert = b.has_assert;
        let has_word = b.has_word;
        let ctx_of_cls = rep
            .iter()
            .map(|&c| {
                if !has_assert {
                    CTX_OTHER
                } else {
                    let x = byte_ctx(c);
                    if x == CTX_NL && !multiline {
                        CTX_OTHER
                    } else if x == CTX_WORD && !has_word {
                        CTX_OTHER
                    } else {
                        x
                    }
                }
            })
            .collect();
        let mut loop_groups = vec![Vec::new(); b.st.len()];
        for (node, groups) in b.loop_groups {
            loop_groups[node as usize] = groups;
        }
        Nfa {
            has_opt: b.st.iter().any(|s| matches!(s, St::Close(_, true, _))),
            st: b.st,
            sets: b.sets,
            start,
            nsub,
            multiline,
            icase,
            has_assert,
            has_word,
            only_at_zero: starts_at_zero(ast, multiline),
            preds_eps: Vec::new(),
            preds_byte: Vec::new(),
            cls,
            ncls: rep.len(),
            rep,
            ctx_of_cls,
            loop_groups,
            group_descendants: group_descendants(ast, nsub),
        }
    }
    /// The transposed edges, for the backward automaton: made when a match
    /// first needs its start or its groups found (most regexes of a long
    /// script never do).
    #[cold]
    pub fn make_preds(&mut self) {
        let n = self.st.len();
        let mut preds_eps = vec![Vec::new(); n];
        let mut preds_byte = vec![Vec::new(); n];
        for (i, s) in self.st.iter().enumerate() {
            let i = i as u32;
            match *s {
                St::Byte(_, nx) => preds_byte[nx as usize].push(i),
                St::Split(a, c) => {
                    preds_eps[a as usize].push(i);
                    if c != a {
                        preds_eps[c as usize].push(i);
                    }
                }
                St::Eps(nx)
                | St::Assert(_, nx)
                | St::Open(_, nx)
                | St::Close(_, _, nx)
                | St::Backref(_, nx) => preds_eps[nx as usize].push(i),
                St::Match => {}
            }
        }
        self.preds_eps = preds_eps;
        self.preds_byte = preds_byte;
    }
    /// context value of a buffer edge as the automata see it
    pub fn edge(&self) -> u8 {
        if self.has_assert {
            CTX_EDGE
        } else {
            CTX_OTHER
        }
    }
}
