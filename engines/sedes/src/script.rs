//! The sed script parser, after GNU sed 4.10 compile.c (default mode, not
//! --posix).  Everything sedes does not do exactly as GNU is refused here.

use crate::regex::{parse, Regex};
use alloc::collections::BTreeMap;
use alloc::{boxed::Box, format, string::String, string::ToString, vec::Vec};

pub enum ParseError {
    /// GNU sed rejects this script too
    Bad(String),
    /// Unresolved branch targets use GNU sed exit status 4.
    MissingLabel(String),
    /// GNU sed accepts it, sedes does not (yet)
    Refused(String),
}
use ParseError::*;

fn bad<T>(m: &str) -> Result<T, ParseError> {
    Err(Bad(m.to_string()))
}
fn refuse<T>(m: &str) -> Result<T, ParseError> {
    Err(Refused(m.to_string()))
}

pub enum Addr {
    Null,
    Num(u64),
    NumMod(u64, u64),
    Step(u64),
    StepMod(u64),
    Last,
    /// index of the regex site
    Regex(usize),
}

pub enum Rep {
    Lit(Vec<u8>),
    Group(usize),
}

pub struct Subst {
    pub site: usize,
    pub rep: Vec<Rep>,
    pub max_id: usize,
    pub global: bool,
    pub print: bool,
    pub numb: u64,
}

pub enum Kind {
    Block(usize),
    EndBlock,
    Label,
    B(usize),
    T(usize),
    TT(usize),
    A(Option<Vec<u8>>),
    Read(usize),
    I(Option<Vec<u8>>),
    C(Option<Vec<u8>>),
    D,
    DD,
    Eq,
    F,
    G,
    GG,
    H,
    HH,
    L(i64),
    N,
    NN,
    P,
    PP,
    Q(i32),
    QQ(i32),
    S(Box<Subst>),
    X,
    Y(Box<[u8; 256]>),
    Z,
}

pub struct Cmd {
    pub a1: Option<Addr>,
    pub a2: Option<Addr>,
    pub bang: bool,
    pub kind: Kind,
}

/// One use of a regex in the script.  `engine` None: the empty regex.
pub struct Site {
    pub engine: Option<usize>,
    /// GNU compiled it without groups (an address); see match_regex
    pub no_sub: bool,
}

pub struct Script {
    pub reads: Vec<Vec<u8>>,
    pub cmds: Vec<Cmd>,
    pub sites: Vec<Site>,
    pub engines: Vec<Regex>,
    pub quiet: bool,
}

pub struct Opts {
    pub ere: bool,
    pub null_data: bool,
}

struct Rd<'a> {
    d: &'a [u8],
    p: usize,
}
const EOF: i32 = -1;

impl<'a> Rd<'a> {
    fn inchar(&mut self) -> i32 {
        if self.p < self.d.len() {
            self.p += 1;
            self.d[self.p - 1] as i32
        } else {
            self.p += 1;
            EOF
        }
    }
    fn savchar(&mut self, _ch: i32) {
        self.p -= 1;
    }
    fn in_nonblank(&mut self) -> i32 {
        loop {
            let c = self.inchar();
            if c != b' ' as i32 && c != b'\t' as i32 {
                return c;
            }
        }
    }
    fn in_integer(&mut self, mut ch: i32) -> u64 {
        let mut n: u64 = 0;
        while ch >= b'0' as i32 && ch <= b'9' as i32 {
            n = n
                .saturating_mul(10)
                .saturating_add((ch - b'0' as i32) as u64);
            if n > i64::MAX as u64 {
                n = i64::MAX as u64;
            }
            ch = self.inchar();
        }
        self.savchar(ch);
        n
    }
    fn read_end_of_cmd(&mut self) -> Result<(), ParseError> {
        let ch = self.in_nonblank();
        if ch == b'}' as i32 || ch == b'#' as i32 {
            self.savchar(ch);
        } else if ch != EOF && ch != b'\n' as i32 && ch != b';' as i32 {
            return bad("extra characters after command");
        }
        Ok(())
    }
    fn read_label(&mut self) -> Vec<u8> {
        let mut b = Vec::new();
        let mut ch = self.in_nonblank();
        while ch != EOF
            && ch != b'\n' as i32
            && ch != b' ' as i32
            && ch != b'\t' as i32
            && ch != b';' as i32
            && ch != b'}' as i32
            && ch != b'#' as i32
        {
            b.push(ch as u8);
            ch = self.inchar();
        }
        self.savchar(ch);
        b
    }
    fn snarf_char_class(&mut self, b: &mut Vec<u8>) -> i32 {
        let mut ch = self.inchar();
        if ch == b'^' as i32 {
            b.push(ch as u8);
            ch = self.inchar();
        }
        if ch == b']' as i32 {
            b.push(ch as u8);
            ch = self.inchar();
        }
        let mut state = 0;
        let mut delim = 0;
        loop {
            let mut keep = false;
            if ch == EOF || ch == b'\n' as i32 {
                return ch;
            }
            let c = ch as u8;
            match c {
                b'.' | b':' | b'=' => {
                    if state == 1 {
                        delim = c;
                        state = 2;
                        keep = true;
                    } else if state == 2 && c == delim {
                        state = 3;
                        keep = true;
                    }
                }
                b'[' => {
                    if state == 0 {
                        state = 1;
                    }
                    keep = true;
                }
                b']' => {
                    if state == 0 || state == 1 {
                        return ch;
                    } else if state == 3 {
                        state = 0;
                    }
                }
                _ => {}
            }
            if !keep {
                state &= !1;
            }
            b.push(c);
            ch = self.inchar();
        }
    }
    fn match_slash(&mut self, slash: i32, regex: bool) -> Option<Vec<u8>> {
        let mut b = Vec::new();
        loop {
            // what stands before the next byte that means something is taken whole
            if self.p < self.d.len() && (0..256).contains(&slash) {
                let rest = &self.d[self.p..];
                let mut n =
                    crate::bytes::memchr3(slash as u8, b'\\', b'\n', rest).unwrap_or(rest.len());
                if regex {
                    n = crate::bytes::memchr(b'[', &rest[..n]).unwrap_or(n);
                }
                b.extend_from_slice(&rest[..n]);
                self.p += n;
            }
            let mut ch = self.inchar();
            if ch == EOF || ch == b'\n' as i32 {
                if ch == b'\n' as i32 {
                    self.savchar(ch);
                }
                return None;
            }
            if ch == slash {
                return Some(b);
            } else if ch == b'\\' as i32 {
                ch = self.inchar();
                if ch == EOF {
                    return None;
                }
                if ch != b'\n' as i32 && (ch != slash || (!regex && ch == b'&' as i32)) {
                    b.push(b'\\');
                }
                if regex && ch == b'c' as i32 {
                    b.push(ch as u8);
                    let next = self.inchar();
                    if next == EOF {
                        return None;
                    }
                    b.push(next as u8);
                    continue;
                }
            } else if ch == b'[' as i32 && regex {
                b.push(ch as u8);
                ch = self.snarf_char_class(&mut b);
                if ch != b']' as i32 {
                    if ch == b'\n' as i32 {
                        self.savchar(ch);
                    }
                    return None;
                }
            }
            b.push(ch as u8);
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Text {
    Buffer,
    Replacement,
    Regex,
}

fn normalize_text(buf: &[u8], t: Text) -> Result<Vec<u8>, ParseError> {
    let mut q = Vec::with_capacity(buf.len());
    let mut p = 0;
    while p < buf.len() {
        let n = crate::bytes::memchr(b'\\', &buf[p..]).unwrap_or(buf.len() - p);
        q.extend_from_slice(&buf[p..p + n]);
        p += n;
        if p == buf.len() {
            break;
        }
        if buf[p] == b'\\' && p + 1 < buf.len() {
            p += 1;
            match buf[p] {
                b'a' => {
                    q.push(7);
                    p += 1;
                    continue;
                }
                b'f' => {
                    q.push(12);
                    p += 1;
                    continue;
                }
                b'\n' | b'n' => {
                    q.push(b'\n');
                    p += 1;
                    continue;
                }
                b'r' => {
                    q.push(13);
                    p += 1;
                    continue;
                }
                b't' => {
                    q.push(9);
                    p += 1;
                    continue;
                }
                b'v' => {
                    q.push(11);
                    p += 1;
                    continue;
                }
                b'd' | b'x' | b'o' | b'c' => {
                    return refuse("the escapes \\d \\o \\x \\c");
                }
                _ => {
                    if t != Text::Buffer {
                        q.push(b'\\');
                    }
                }
            }
        }
        q.push(buf[p]);
        p += 1;
    }
    Ok(q)
}

struct Jump {
    cmd: usize,
    name: Vec<u8>,
}

pub struct Parser {
    pub opts: Opts,
    cmds: Vec<Cmd>,
    sites: Vec<Site>,
    engines: Vec<Regex>,
    engine_map: BTreeMap<(Vec<u8>, bool, bool), usize>,
    /// per engine: has a loop with an empty body
    blocks: Vec<usize>,
    labels: Vec<(Vec<u8>, usize)>,
    jumps: Vec<Jump>,
    reads: Vec<Vec<u8>>,
}

impl Parser {
    pub fn new(opts: Opts) -> Parser {
        Parser {
            opts,
            cmds: Vec::new(),
            sites: Vec::new(),
            engines: Vec::new(),
            engine_map: BTreeMap::default(),
            blocks: Vec::new(),
            labels: Vec::new(),
            jumps: Vec::new(),
            reads: Vec::new(),
        }
    }

    fn compile_regex(
        &mut self,
        b: &[u8],
        icase: bool,
        newline: bool,
        needed_sub: usize,
    ) -> Result<usize, ParseError> {
        if b.is_empty() {
            if icase || newline {
                return bad("cannot specify modifiers on empty regexp");
            }
            self.sites.push(Site {
                engine: None,
                no_sub: needed_sub == 0,
            });
            return Ok(self.sites.len() - 1);
        }
        let re = normalize_text(b, Text::Regex)?;
        if newline && self.opts.null_data {
            return refuse("the M flag together with -z");
        }
        let key = (re, icase, newline);
        let idx = match self.engine_map.get(&key) {
            Some(&i) => i,
            None => {
                let p = match parse::parse(&key.0, self.opts.ere, icase, newline) {
                    Ok(p) => p,
                    Err(m) if m.starts_with("refused: ") => return refuse(&m[9..]),
                    Err(m) => return Err(Bad(m)),
                };
                self.engines.push(Regex::new(p, newline, icase));

                self.engine_map.insert(key, self.engines.len() - 1);
                self.engines.len() - 1
            }
        };
        if needed_sub > 1 {
            if self.engines[idx].nsub < needed_sub - 1 {
                return Err(Bad(format!(
                    "invalid reference \\{} on 's' command's RHS",
                    needed_sub - 1
                )));
            }
        }
        self.sites.push(Site {
            engine: Some(idx),
            no_sub: needed_sub == 0,
        });
        Ok(self.sites.len() - 1)
    }

    fn compile_address(&mut self, r: &mut Rd, ch: i32) -> Result<Option<Addr>, ParseError> {
        if ch == b'/' as i32 || ch == b'\\' as i32 {
            let mut ch = ch;
            if ch == b'\\' as i32 {
                ch = r.inchar();
            }
            let Some(b) = r.match_slash(ch, true) else {
                return bad("unterminated address regex");
            };
            let (mut icase, mut newline) = (false, false);
            loop {
                let ch = r.in_nonblank();
                if ch == b'I' as i32 {
                    icase = true;
                } else if ch == b'M' as i32 {
                    newline = true;
                } else {
                    r.savchar(ch);
                    let s = self.compile_regex(&b, icase, newline, 0)?;
                    return Ok(Some(Addr::Regex(s)));
                }
            }
        } else if ch >= b'0' as i32 && ch <= b'9' as i32 {
            let n = r.in_integer(ch);
            let ch = r.in_nonblank();
            if ch != b'~' as i32 {
                r.savchar(ch);
                return Ok(Some(Addr::Num(n)));
            }
            let c2 = r.in_nonblank();
            let step = r.in_integer(c2);
            if step > 0 {
                return Ok(Some(Addr::NumMod(n, step)));
            }
            Ok(Some(Addr::Num(n)))
        } else if ch == b'+' as i32 || ch == b'~' as i32 {
            let c2 = r.in_nonblank();
            let step = r.in_integer(c2);
            if step == 0 {
                Ok(Some(Addr::Null))
            } else if ch == b'+' as i32 {
                Ok(Some(Addr::Step(step)))
            } else {
                Ok(Some(Addr::StepMod(step)))
            }
        } else if ch == b'$' as i32 {
            Ok(Some(Addr::Last))
        } else {
            Ok(None)
        }
    }

    fn read_text(&mut self, r: &mut Rd, leadin: i32) -> Result<Option<Vec<u8>>, ParseError> {
        if leadin == EOF {
            return Ok(None);
        }
        let mut t = Vec::new();
        if leadin != b'\n' as i32 {
            t.push(leadin as u8);
        }
        let mut ch = r.inchar();
        while ch != EOF && ch != b'\n' as i32 {
            if ch == b'\\' as i32 {
                ch = r.inchar();
                if ch != EOF {
                    t.push(b'\\');
                }
            }
            if ch == EOF {
                return refuse("text of a, i or c ending in a backslash at the end of the script");
            }
            t.push(ch as u8);
            ch = r.inchar();
        }
        t.push(b'\n');
        Ok(Some(normalize_text(&t, Text::Buffer)?))
    }

    fn setup_replacement(&mut self, text: &[u8]) -> Result<(Vec<Rep>, usize), ParseError> {
        let base = normalize_text(text, Text::Replacement)?;
        let mut rep = Vec::new();
        let mut lit = Vec::new();
        let mut max_id = 0;
        let mut p = 0;
        while p < base.len() {
            let n = crate::bytes::memchr2(b'\\', b'&', &base[p..]).unwrap_or(base.len() - p);
            lit.extend_from_slice(&base[p..p + n]);
            p += n;
            if p == base.len() {
                break;
            }
            let c = base[p];
            if c == b'\\' {
                p += 1;
                if p == base.len() {
                    lit.push(b'\\');
                    break;
                }
                match base[p] {
                    d @ b'0'..=b'9' => {
                        if !lit.is_empty() {
                            rep.push(Rep::Lit(core::mem::take(&mut lit)));
                        }
                        let id = (d - b'0') as usize;
                        max_id = max_id.max(id);
                        rep.push(Rep::Group(id));
                    }
                    b'L' | b'U' | b'E' | b'l' | b'u' => {
                        return refuse("case conversion in the replacement (\\L \\U \\l \\u \\E)")
                    }
                    x => lit.push(x),
                }
            } else if c == b'&' {
                if !lit.is_empty() {
                    rep.push(Rep::Lit(core::mem::take(&mut lit)));
                }
                rep.push(Rep::Group(0));
            } else {
                lit.push(c);
            }
            p += 1;
        }
        if !lit.is_empty() {
            rep.push(Rep::Lit(lit));
        }
        Ok((rep, max_id))
    }

    /// One script chunk (an -e string or an -f file).  Chunks are separate
    /// in GNU sed; only the text of a/i/c runs on into the next one.
    pub fn parse_all(&mut self, chunks: &[Vec<u8>]) -> Result<bool, ParseError> {
        let mut quiet = false;
        if let Some(f) = chunks.first() {
            if f.starts_with(b"#n") {
                quiet = true;
            }
        }
        let mut all = Vec::new();
        for c in chunks {
            all.extend_from_slice(c);
            if !c.ends_with(b"\n") {
                all.push(b'\n');
            }
        }
        // a chunk that ends inside an s or y command is an error in GNU sed
        // too, because the joining newline ends it the same way
        let mut r = Rd { d: &all, p: 0 };
        self.program(&mut r)?;
        Ok(quiet)
    }

    fn program(&mut self, r: &mut Rd) -> Result<(), ParseError> {
        loop {
            let mut ch;
            loop {
                ch = r.inchar();
                if !(ch == b';' as i32
                    || (ch >= 0 && (ch as u8 == b' ' || (9..=13).contains(&(ch as u8)))))
                {
                    break;
                }
            }
            if ch == EOF {
                break;
            }
            let mut a1 = None;
            let mut a2 = None;
            if let Some(a) = self.compile_address(r, ch)? {
                if matches!(a, Addr::Step(_) | Addr::StepMod(_)) {
                    return bad("invalid usage of +N or ~N as first address");
                }
                // (GNU lets a first address ~0/+0 through as "null"; it then matches every line)
                a1 = Some(a);
                ch = r.in_nonblank();
                if ch == b',' as i32 {
                    let c2 = r.in_nonblank();
                    match self.compile_address(r, c2)? {
                        Some(a) => a2 = Some(a),
                        None => return bad("unexpected ','"),
                    }
                    ch = r.in_nonblank();
                }
                if matches!(a1, Some(Addr::Num(0)))
                    && ((a2.is_none() && ch != b'r' as i32)
                        || (a2.is_some() && !matches!(a2, Some(Addr::Regex(_)))))
                {
                    return bad("invalid usage of line address 0");
                }
            }
            let mut bang = false;
            if ch == b'!' as i32 {
                bang = true;
                ch = r.in_nonblank();
                if ch == b'!' as i32 {
                    return bad("multiple '!'s");
                }
            }
            if ch == EOF {
                return bad("missing command");
            }
            let idx = self.cmds.len();
            let kind = match ch as u8 {
                b'#' => {
                    if a1.is_some() {
                        return bad("comments don't accept any addresses");
                    }
                    let mut c = r.inchar();
                    while c != EOF && c != b'\n' as i32 {
                        c = r.inchar();
                    }
                    continue;
                }
                b'v' => {
                    let l = r.read_label();
                    if !l.is_empty() {
                        return refuse("v with a version");
                    }
                    continue;
                }
                b'{' => {
                    self.blocks.push(idx);
                    bang = !bang;
                    Kind::Block(0)
                }
                b'}' => {
                    let Some(b) = self.blocks.pop() else {
                        return bad("unexpected '}'");
                    };
                    if a1.is_some() {
                        return bad("'}' doesn't want any addresses");
                    }
                    r.read_end_of_cmd()?;
                    self.cmds[b].kind = Kind::Block(idx);
                    Kind::EndBlock
                }
                b'e' => return refuse("the e command"),
                b'R' => return refuse("the R command"),
                c @ (b'a' | b'i' | b'c') => {
                    let mut ch = r.in_nonblank();
                    if ch == EOF {
                        return bad("expected \\ after 'a', 'c' or 'i'");
                    }
                    if ch == b'\\' as i32 {
                        ch = r.inchar();
                    } else {
                        r.savchar(ch);
                        ch = b'\n' as i32;
                    }
                    let t = self.read_text(r, ch)?;
                    match c {
                        b'a' => Kind::A(t),
                        b'i' => Kind::I(t),
                        _ => Kind::C(t),
                    }
                }
                b':' => {
                    if a1.is_some() {
                        return bad(": doesn't want any addresses");
                    }
                    let l = r.read_label();
                    if l.is_empty() {
                        return bad("\":\" lacks a label");
                    }
                    self.labels.push((l, idx));
                    Kind::Label
                }
                c @ (b'T' | b'b' | b't') => {
                    let l = r.read_label();
                    self.jumps.push(Jump { cmd: idx, name: l });
                    match c {
                        b'T' => Kind::TT(0),
                        b'b' => Kind::B(0),
                        _ => Kind::T(0),
                    }
                }
                c @ (b'Q' | b'q' | b'l') => {
                    if c != b'l' && a2.is_some() {
                        return bad("command only uses one address");
                    }
                    let ch = r.in_nonblank();
                    let arg: i64 = if ch >= b'0' as i32 && ch <= b'9' as i32 {
                        r.in_integer(ch) as i64
                    } else {
                        r.savchar(ch);
                        -1
                    };
                    r.read_end_of_cmd()?;
                    let code = arg.clamp(0, i32::MAX as i64) as i32;
                    match c {
                        b'Q' => Kind::QQ(code),
                        b'q' => Kind::Q(code),
                        _ => Kind::L(arg),
                    }
                }
                c @ (b'=' | b'd' | b'D' | b'F' | b'g' | b'G' | b'h' | b'H' | b'n' | b'N' | b'p'
                | b'P' | b'z' | b'x') => {
                    r.read_end_of_cmd()?;
                    match c {
                        b'=' => Kind::Eq,
                        b'd' => Kind::D,
                        b'D' => Kind::DD,
                        b'F' => Kind::F,
                        b'g' => Kind::G,
                        b'G' => Kind::GG,
                        b'h' => Kind::H,
                        b'H' => Kind::HH,
                        b'n' => Kind::N,
                        b'N' => Kind::NN,
                        b'p' => Kind::P,
                        b'P' => Kind::PP,
                        b'z' => Kind::Z,
                        _ => Kind::X,
                    }
                }
                b'r' => {
                    let first = r.in_nonblank();
                    if first == EOF || first == b'\n' as i32 {
                        return bad("missing filename in r command");
                    }
                    let start = r.p - 1;
                    while r.p < r.d.len() && r.d[r.p] != b'\n' {
                        r.p += 1;
                    }
                    let name = &r.d[start..r.p];
                    self.reads.push(if name == b"-" { b"./-".to_vec() } else { name.to_vec() });
                    Kind::Read(self.reads.len() - 1)
                }
                b'w' | b'W' => return refuse("file I/O in scripts"),
                b's' => {
                    let slash = r.inchar();
                    let Some(b) = r.match_slash(slash, true) else {
                        return bad("unterminated 's' command");
                    };
                    let Some(b2) = r.match_slash(slash, false) else {
                        return bad("unterminated 's' command");
                    };
                    let (rep, max_id) = self.setup_replacement(&b2)?;
                    let mut s = Subst {
                        site: 0,
                        rep,
                        max_id,
                        global: false,
                        print: false,
                        numb: 0,
                    };
                    let (mut icase, mut newline) = (false, false);
                    loop {
                        let ch = r.in_nonblank();
                        if ch == EOF || ch == b'\n' as i32 || ch == b';' as i32 {
                            break;
                        }
                        match ch as u8 {
                            b'i' | b'I' => icase = true,
                            b'm' | b'M' => newline = true,
                            b'e' => return refuse("the e flag of s"),
                            b'p' => {
                                if s.print {
                                    return bad("multiple 'p' options to 's' command");
                                }
                                s.print = true;
                            }
                            b'g' => {
                                if s.global {
                                    return bad("multiple 'g' options to 's' command");
                                }
                                s.global = true;
                            }
                            b'w' => return refuse("file I/O in scripts"),
                            b'0'..=b'9' => {
                                if s.numb != 0 {
                                    return bad("multiple number options to 's' command");
                                }
                                s.numb = r.in_integer(ch);
                                if s.numb == 0 {
                                    return bad("number option to 's' command may not be zero");
                                }
                            }
                            b'}' | b'#' => {
                                r.savchar(ch);
                                break;
                            }
                            b'\r' => {
                                if r.inchar() == b'\n' as i32 {
                                    break;
                                }
                                return bad("unknown option to 's'");
                            }
                            _ => return bad("unknown option to 's'"),
                        }
                    }
                    s.site = self.compile_regex(&b, icase, newline, s.max_id + 1)?;
                    Kind::S(Box::new(s))
                }
                b'y' => {
                    let slash = r.inchar();
                    let Some(b) = r.match_slash(slash, false) else {
                        return bad("unterminated 'y' command");
                    };
                    let src = normalize_text(&b, Text::Buffer)?;
                    let Some(b2) = r.match_slash(slash, false) else {
                        return bad("unterminated 'y' command");
                    };
                    let dst = normalize_text(&b2, Text::Buffer)?;
                    if src.len() != dst.len() {
                        return bad("'y' command strings have different lengths");
                    }
                    let mut t = [0u8; 256];
                    for i in 0..256 {
                        t[i] = i as u8;
                    }
                    for (s, d) in src.iter().zip(dst.iter()) {
                        t[*s as usize] = *d;
                    }
                    r.read_end_of_cmd()?;
                    Kind::Y(Box::new(t))
                }
                c => return Err(Bad(format!("unknown command: '{}'", c as char))),
            };
            self.cmds.push(Cmd { a1, a2, bang, kind });
        }
        Ok(())
    }

    pub fn finish(mut self, quiet: bool) -> Result<Script, ParseError> {
        if !self.blocks.is_empty() {
            return bad("unmatched '{'");
        }
        let n = self.cmds.len();
        for j in &self.jumps {
            let target = if j.name.is_empty() {
                n
            } else {
                match self.labels.iter().rev().find(|(l, _)| *l == j.name) {
                    Some((_, i)) => *i,
                    None => {
                        return Err(MissingLabel(format!(
                            "can't find label for jump to '{}'",
                            String::from_utf8_lossy(&j.name)
                        )))
                    }
                }
            };
            let k = &mut self.cmds[j.cmd].kind;
            *k = match k {
                Kind::B(_) => Kind::B(target),
                Kind::T(_) => Kind::T(target),
                _ => Kind::TT(target),
            };
        }
        Ok(Script {
            cmds: self.cmds,
            reads: self.reads,
            sites: self.sites,
            engines: self.engines,
            quiet,
        })
    }
}
