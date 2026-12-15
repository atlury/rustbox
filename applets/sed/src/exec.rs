//! The interpreter, after GNU sed 4.10 execute.c: same order of effects.

use alloc::{
    format,
    string::String,
    vec,
    vec::Vec,
};
use rustbox_sedes::{
    regex::{Mode, Occ, Regs},
    runs::Runs,
    script::*,
};
use rustbox_sys::{
    stream::{Operand, Reader},
    write_fd,
};

#[derive(Clone, Copy)]
pub struct Config {
    pub quiet: bool,
    pub posix_eof: bool,
    pub separate: bool,
    pub unbuffered: bool,
    pub delim: u8,
    pub line_len: i64,
}

#[derive(Default)]
struct Line {
    buf: Vec<u8>,
    off: usize,
    chomped: bool,
}
impl Line {
    fn act(&self) -> &[u8] {
        &self.buf[self.off..]
    }
    fn clear(&mut self) {
        self.buf.clear();
        self.off = 0;
    }
    /// What was cut off the front stays in the buffer as room for the
    /// front to grow into, but not more of it than there is text: a
    /// script that takes from the front and adds at the end (`$!N;P;D`)
    /// would keep all it has ever read.  Moving the text down costs no
    /// more than the cuts that made the room.
    #[inline]
    fn cut_front(&mut self, n: usize) {
        self.off += n;
        if self.off > self.buf.len() - self.off {
            self.buf.copy_within(self.off.., 0);
            self.buf.truncate(self.buf.len() - self.off);
            self.off = 0;
        }
    }
}

struct Stream {
    fd: i32,
    buf: Vec<u8>,
    missing_newline: bool,
}
impl Stream {
    fn flush(&mut self) {
        if let Err(e) = write_fd(self.fd, &self.buf) {
            die(&e, 4);
        }
        self.buf.clear();
    }
    fn put(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 1 << 16 {
            self.flush();
        }
    }
}

struct Input {
    files: Vec<(Vec<u8>, Operand)>,
    next: usize,
    fp: Option<Reader>,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
    line_number: u64,
    bad_count: u32,
    reset_at_next_file: bool,
    unbuffered: bool,
}

impl Input {
    fn fill(&mut self) -> bool {
        if self.eof || self.fp.is_none() {
            return false;
        }
        self.pos = 0;
        self.end = 0;
        let want = if self.unbuffered { 1 } else { self.buf.len() };
        match self.fp.as_ref().unwrap().read(&mut self.buf[..want]) {
            Ok(0) => {
                self.eof = true;
                false
            }
            Ok(n) => {
                self.end = n;
                true
            }
            Err(e) => die(&e, 4),
        }
    }
    fn closedown(&mut self) {
        if let Some(f) = self.fp.take() {
            f.rewind_stdin(self.end - self.pos);
        }
        self.pos = 0;
        self.end = 0;
        self.eof = false;
    }
    fn open_next(&mut self) {
        let (name, operand) = &self.files[self.next];
        self.next += 1;
        match operand.open() {
            Ok(reader) => self.fp = Some(reader),
            Err(e) => {
                let message = format!("sed: {}: {e}\n", String::from_utf8_lossy(name));
                let _ = write_fd(2, message.as_bytes());
                self.bad_count += 1;
            }
        }
    }
    /// read_file_line: false when the file gives nothing more
    fn read_line(&mut self, line: &mut Line, delim: u8) -> bool {
        let mut got = false;
        loop {
            if self.pos < self.end {
                let s = &self.buf[self.pos..self.end];
                if let Some(i) = rustbox_sedes::bytes::memchr(delim, s) {
                    line.buf.extend_from_slice(&s[..i]);
                    self.pos += i + 1;
                    return true;
                }
                line.buf.extend_from_slice(s);
                got = true;
                self.pos = self.end;
            }
            if !self.fill() {
                if got {
                    line.chomped = false;
                }
                return got;
            }
        }
    }
    fn last_file_with_data(&mut self) -> bool {
        loop {
            self.closedown();
            if self.next >= self.files.len() {
                return true;
            }
            self.open_next();
            if self.fp.is_some() && self.fill() {
                return false;
            }
        }
    }
    fn test_eof(&mut self, separate: bool) -> bool {
        if self.pos < self.end {
            return false;
        }
        if self.fp.is_none() || !self.fill() {
            return separate || self.last_file_with_data();
        }
        false
    }
}

pub struct Exec<'a> {
    sc: &'a mut Script,
    cfg: Config,
    line: Line,
    hold: Line,
    accum: Vec<u8>,
    input: Input,
    out: Stream,
    range: Vec<(u8, u64)>,
    replaced: bool,
    append: Vec<usize>,
    reads: Vec<Operand>,
    regs: Regs,
    /// what is remembered about the pattern space as it is now: told of every change
    occ: Occ,
    last_site: Option<usize>,
    runs: Runs,
    hot: Vec<Hot>,
}

/// What the interpreter reads of a command before it does anything: a
/// long script has its commands all over memory, and most of what is
/// executed is an address that does not match, a jump, or a `t`.
#[derive(Clone, Copy)]
#[repr(C)]
struct Hot {
    op: u8,
    /// 0: no address; 1: one regex, of the site `site`; 2: anything else
    addr: u8,
    bang: bool,
    /// `Runs::kind`
    chain: u8,
    site: u32,
    /// where a jump goes: past the labels and the `}` that stand there
    j: u32,
    /// the command after this one, past labels and `}` likewise
    next: u32,
}
const OP_OTHER: u8 = 0;
const OP_JUMP: u8 = 1;
const OP_T: u8 = 2;
const OP_S: u8 = 3;

fn hot_of(sc: &Script, runs: &Runs) -> Vec<Hot> {
    let n = sc.cmds.len();
    // the first command at or after `pc` that does something
    let mut real = vec![n as u32; n + 1];
    for pc in (0..n).rev() {
        let c = &sc.cmds[pc];
        let nop = matches!(c.kind, Kind::Label | Kind::EndBlock) && c.a1.is_none() && !c.bang;
        real[pc] = if nop { real[pc + 1] } else { pc as u32 };
    }
    (0..n)
        .map(|pc| {
            let c = &sc.cmds[pc];
            let (addr, site) = match (&c.a1, &c.a2) {
                (None, _) => (0, 0),
                (Some(Addr::Regex(s)), None) => (1, *s as u32),
                _ => (2, 0),
            };
            let (op, j) = match &c.kind {
                Kind::Block(j) | Kind::B(j) => (OP_JUMP, real[*j]),
                Kind::T(j) => (OP_T, real[*j]),
                Kind::S(_) => (OP_S, 0),
                _ => (OP_OTHER, 0),
            };
            Hot {
                op,
                addr,
                bang: c.bang,
                chain: runs.kind(pc),
                site,
                j,
                next: real[pc + 1],
            }
        })
        .collect()
}

const R_INACTIVE: u8 = 0;
const R_ACTIVE: u8 = 1;
const R_CLOSED: u8 = 2;

fn die(m: &str, code: i32) -> ! {
    let _ = write_fd(2, format!("sed: {m}\n").as_bytes());
    rustbox_sys::stream::exit(code)
}

impl<'a> Exec<'a> {
    pub fn new(
        sc: &'a mut Script,
        cfg: Config,
        files: Vec<(Vec<u8>, Operand)>,
        reads: Vec<Operand>,
        output: i32,
    ) -> Exec<'a> {
        let n = sc.cmds.len();
        let runs = Runs::new(sc);
        let unbuffered = cfg.unbuffered;
        let hot = hot_of(sc, &runs);
        Exec {
            hot,
            sc,
            cfg,
            line: Line {
                chomped: true,
                ..Default::default()
            },
            hold: Line {
                chomped: true,
                ..Default::default()
            },
            accum: Vec::new(),
            input: Input {
                files,
                next: 0,
                fp: None,
                buf: vec![0; 1 << 16],
                pos: 0,
                end: 0,
                eof: false,
                line_number: 0,
                bad_count: 0,
                reset_at_next_file: true,
                unbuffered,
            },
            out: Stream {
                fd: output,
                buf: Vec::new(),
                missing_newline: false,
            },
            range: vec![(R_INACTIVE, 0); n],
            replaced: false,
            append: Vec::new(),
            reads,
            regs: Vec::new(),
            occ: Occ::new(),
            last_site: None,
            runs,
        }
    }

    fn missing_newline(&mut self) {
        if self.out.missing_newline {
            self.out.put(&[self.cfg.delim]);
            self.out.missing_newline = false;
        }
    }
    fn after_write(&mut self) {
        if self.cfg.unbuffered {
            self.out.flush();
        }
    }
    fn output_text(&mut self, text: &[u8], nl: bool) {
        self.missing_newline();
        self.out.put(text);
        if nl {
            self.out.put(&[self.cfg.delim]);
        } else {
            self.out.missing_newline = true;
        }
        self.after_write();
    }
    /// output_line of (a prefix of) the pattern space
    fn output_ps(&mut self, upto: Option<usize>) {
        self.missing_newline();
        let a = &self.line.buf[self.line.off..];
        let (text, nl) = match upto {
            Some(n) => (&a[..n], true),
            None => (a, self.line.chomped),
        };
        let st = &mut self.out;
        st.buf.extend_from_slice(text);
        if nl {
            st.buf.push(self.cfg.delim);
        } else {
            st.missing_newline = true;
        }
        if st.buf.len() >= 1 << 16 || self.cfg.unbuffered {
            st.flush();
        }
    }

    fn dump_append(&mut self) {
        self.missing_newline();
        for i in self.append.drain(..) {
            match &self.sc.cmds[i].kind {
                Kind::A(Some(t)) => self.out.put(t),
                Kind::Read(index) => {
                    let input = &self.reads[*index];
                    // GNU sed treats a missing or unreadable file as empty.
                    if !matches!(input.regular_size(), Ok(Some(_))) { continue; }
                    let Ok(file) = input.open() else { continue };
                    if file.same_regular_stdout().unwrap_or(true) {
                        die("r input is also the output", 4);
                    }
                    let mut buf = [0; 8192];
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => self.out.put(&buf[..n]),
                            Err(e) => die(&e, 4),
                        }
                    }
                }
                _ => {}
            }
        }
        self.after_write();
    }

    fn read_pattern_space(&mut self, append: bool) -> bool {
        if !self.append.is_empty() {
            self.dump_append();
        }
        self.replaced = false;
        // (a line appended changes nothing of what is known of the pattern space)
        if !append {
            self.occ.changed();
            self.line.clear();
        } else {
            self.occ.grown = true;
        }
        self.line.chomped = true;
        loop {
            if self.input.fp.is_some() && self.input.read_line(&mut self.line, self.cfg.delim) {
                break;
            }
            self.input.closedown();
            if self.input.next >= self.input.files.len() {
                return false;
            }
            if self.input.reset_at_next_file {
                self.input.line_number = 0;
                self.hold.clear();
                // reset_addresses: a range from line 0 is open before the first line
                for (r, c) in self.range.iter_mut().zip(self.sc.cmds.iter()) {
                    *r = (
                        if matches!(c.a1, Some(Addr::Num(0))) {
                            R_ACTIVE
                        } else {
                            R_INACTIVE
                        },
                        0,
                    );
                }
                self.input.reset_at_next_file = self.cfg.separate;
            }
            self.input.open_next();
        }
        self.input.line_number += 1;
        true
    }

    fn match_regex(&mut self, site: usize, from: usize, regsize: usize) -> bool {
        let site = match self.sc.sites[site].engine {
            Some(_) => {
                self.last_site = Some(site);
                site
            }
            None => match self.last_site {
                Some(s) => s,
                None => {
                    self.out.flush();
                    die("no previous regular expression", 1)
                }
            },
        };
        let st = &mut self.sc.sites[site];
        let e = st.engine.unwrap();
        if st.no_sub && regsize > 0 {
            if self.sc.engines[e].nsub < regsize - 1 {
                self.out.flush();
                die(
                    &format!("invalid reference \\{} on 's' command's RHS", regsize - 1),
                    1,
                );
            }
            st.no_sub = false;
        }
        let mode = match regsize {
            0 => Mode::Bool,
            1 => Mode::Span,
            _ => Mode::Caps,
        };

        {
            let r = self.sc.engines[e].exec(
                &self.line.buf[self.line.off..],
                from,
                mode,
                &mut self.regs,
                &mut self.occ,
            );
            if self.runs.armed {
                self.runs.armed = false;
                if r {
                    self.runs.hit();
                }
            }
            r
        }
    }

    fn match_an_address(&mut self, cmd: usize, second: bool) -> bool {
        let c = &self.sc.cmds[cmd];
        let a = if second {
            c.a2.as_ref().unwrap()
        } else {
            c.a1.as_ref().unwrap()
        };
        let l = self.input.line_number;
        match *a {
            Addr::Null => true,
            Addr::Regex(s) => self.match_regex(s, 0, 0),
            Addr::NumMod(n, step) => l >= n && (l - n) % step == 0,
            Addr::Step(_) | Addr::StepMod(_) => self.range[cmd].1 <= l,
            Addr::Last => self.input.test_eof(self.cfg.separate),
            Addr::Num(n) => n == l,
        }
    }

    fn match_address(&mut self, cmd: usize) -> bool {
        let c = &self.sc.cmds[cmd];
        if c.a1.is_none() {
            return true;
        }
        if c.a2.is_none() {
            return self.match_an_address(cmd, false);
        }
        let l = self.input.line_number;
        if self.range[cmd].0 != R_ACTIVE {
            if let Some(Addr::Num(n)) = c.a1 {
                if self.range[cmd].0 == R_CLOSED || l < n {
                    return false;
                }
            } else if !self.match_an_address(cmd, false) {
                return false;
            }
            self.range[cmd].0 = R_ACTIVE;
            match *self.sc.cmds[cmd].a2.as_ref().unwrap() {
                Addr::Regex(_) => return true,
                Addr::Num(n) => {
                    if l >= n {
                        self.range[cmd].0 = R_CLOSED;
                    }
                    return l <= n || self.match_an_address(cmd, false);
                }
                Addr::Step(step) => {
                    self.range[cmd].1 = l.saturating_add(step);
                    return true;
                }
                Addr::StepMod(step) => {
                    self.range[cmd].1 = l.saturating_add(step - l % step);
                    return true;
                }
                _ => {}
            }
        }
        if let Some(Addr::Num(n)) = self.sc.cmds[cmd].a2 {
            if l >= n {
                self.range[cmd].0 = R_CLOSED;
            }
            return l <= n;
        }
        if self.match_an_address(cmd, true) {
            self.range[cmd].0 = R_CLOSED;
        }
        true
    }

    /// the replacement of the `s` command `cmd` for the match in `regs`, appended to `accum`
    #[inline]
    fn push_replacement(&mut self, cmd: usize) {
        let off = self.line.off;
        if let Kind::S(s) = &self.sc.cmds[cmd].kind {
            for r in &s.rep {
                match r {
                    Rep::Lit(l) => self.accum.extend_from_slice(l),
                    Rep::Group(i) => {
                        if *i < self.regs.len() {
                            let (so, eo) = self.regs[*i];
                            if so >= 0 && eo > so {
                                self.accum.extend_from_slice(
                                    &self.line.buf[off + so as usize..off + eo as usize],
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn do_subst(&mut self, cmd: usize) {
        let (site, max_id, global, numb, print, norep) = match &self.sc.cmds[cmd].kind {
            Kind::S(s) => (
                s.site,
                s.max_id,
                s.global,
                s.numb,
                s.print,
                s.rep.is_empty(),
            ),
            _ => unreachable!(),
        };
        let mut start = 0usize;
        let mut last_end = 0usize;
        let mut count = 0u64;
        let mut again = true;
        if !self.match_regex(site, 0, max_id + 1) {
            return;
        }
        let len = self.line.buf.len() - self.line.off;
        let mut shortcut = false;
        if norep && numb <= 1 {
            let (so, eo) = self.regs[0];
            if so == 0 && !global {
                self.replaced = true;
                self.line.cut_front(eo as usize);
                self.occ.changed();
                shortcut = true;
            } else if eo as usize == len {
                self.replaced = true;
                let n = self.line.off + so as usize;
                self.line.buf.truncate(n);
                self.occ.changed();
                shortcut = true;
            }
        }
        if !shortcut && !global && numb <= 1 {
            // One match replaced: the replacement is made first (it is
            // made of parts of the buffer), then the shorter of the two
            // sides of the match moves to meet it, the other stays where
            // it is.  The part before the match can only move if there
            // is room before it (what earlier commands cut off the front).
            let (so, eo) = (self.regs[0].0 as usize, self.regs[0].1 as usize);
            self.accum.clear();
            self.push_replacement(cmd);
            let r = self.accum.len();
            let off = self.line.off;
            let (a, e) = (off + so, off + eo);
            let buf = &mut self.line.buf;
            if so <= len - eo && e >= r + so {
                let noff = e - r - so;
                buf.copy_within(off..a, noff);
                buf[noff + so..e].copy_from_slice(&self.accum);
                self.line.off = noff;
                self.line.cut_front(0);
            } else {
                let m = eo - so;
                let old = buf.len();
                if r > m {
                    buf.resize(old + r - m, 0);
                    buf.copy_within(e..old, a + r);
                } else if r < m {
                    buf.copy_within(e..old, a + r);
                    buf.truncate(old - (m - r));
                }
                buf[a..a + r].copy_from_slice(&self.accum);
            }
            self.replaced = true;
            self.occ.changed();
        } else if !shortcut {
            self.accum.clear();
            loop {
                let offset = self.regs[0].0 as usize;
                let mut matched = self.regs[0].1 as usize - offset;
                let off = self.line.off;
                if start < offset {
                    self.accum
                        .extend_from_slice(&self.line.buf[off + start..off + offset]);
                    start = offset;
                }
                if (matched > 0 || count == 0 || offset > last_end) && {
                    count += 1;
                    count >= numb
                } {
                    self.replaced = true;
                    self.push_replacement(cmd);
                    again = global;
                } else {
                    if matched == 0 {
                        if start < len {
                            matched = 1;
                        } else {
                            break;
                        }
                    }
                    self.accum
                        .extend_from_slice(&self.line.buf[off + offset..off + offset + matched]);
                }
                start = offset + matched;
                last_end = self.regs[0].1 as usize;
                if !(again && start <= len && self.match_regex(site, start, max_id + 1)) {
                    break;
                }
            }
            let off = self.line.off;
            if start < len {
                self.accum.extend_from_slice(&self.line.buf[off + start..]);
            }
            core::mem::swap(&mut self.line.buf, &mut self.accum);
            self.occ.changed();
            self.line.off = 0;
            if count < numb {
                return;
            }
        }
        if print {
            self.output_ps(None);
        }
    }

    fn do_list(&mut self, line_len: i64) {
        self.missing_newline();
        let mut width: i64 = 0;
        let delim = self.cfg.delim;
        for &c in &self.line.buf[self.line.off..] {
            let mut ob = [0u8; 4];
            let n;
            if (32..127).contains(&c) {
                ob[0] = c;
                if c == b'\\' {
                    ob[1] = b'\\';
                    n = 2;
                } else {
                    n = 1;
                }
            } else {
                ob[0] = b'\\';
                let e = match c {
                    7 => b'a',
                    8 => b'b',
                    12 => b'f',
                    b'\n' => b'n',
                    13 => b'r',
                    9 => b't',
                    11 => b'v',
                    _ => 0,
                };
                if e != 0 {
                    ob[1] = e;
                    n = 2;
                } else {
                    ob[1] = b'0' + (c >> 6);
                    ob[2] = b'0' + ((c >> 3) & 7);
                    ob[3] = b'0' + (c & 7);
                    n = 4;
                }
            }
            if 0 < line_len && line_len - n as i64 <= width {
                self.out.put(&[b'\\', delim]);
                width = 0;
            }
            self.out.put(&ob[..n]);
            width += n as i64;
        }
        self.out.put(&[b'$', delim]);
        self.after_write();
    }

    /// `runs` has sent chains out or let them in again: what their commands say of it
    #[cold]
    fn flips(&mut self) {
        while let Some(pc) = self.runs.flip.pop() {
            self.hot[pc as usize].chain = self.runs.kind(pc as usize);
        }
    }

    #[inline]
    fn tick(&mut self) {
        self.runs.tick();
        if !self.runs.flip.is_empty() {
            self.flips();
        }
    }

    /// one cycle; Some(status) to quit
    fn execute_program(&mut self) -> Option<i32> {
        // (time passes for the members `runs` lets be, if there are any)
        if self.runs.due != u64::MAX {
            self.tick();
        }
        let mut pc = 0;
        // (what every command needs, in 16 bytes: see `Hot`; one past the last ends the cycle)
        while let Some(&h) = self.hot.get(pc) {
            if h.chain != 0 {
                let x = self.replaced as usize;
                let m = h.chain >> x;
                if m & 1 != 0 || (m & 4 != 0 && self.runs.watching) {
                    let r = if x == 0 {
                        self.runs.enter::<0>(
                            pc,
                            &self.sc.engines,
                            &self.line.buf[self.line.off..],
                            &mut self.occ,
                        )
                    } else {
                        self.runs.enter::<1>(
                            pc,
                            &self.sc.engines,
                            &self.line.buf[self.line.off..],
                            &mut self.occ,
                        )
                    };
                    if !self.runs.flip.is_empty() {
                        self.flips();
                    }
                    if let Some((j, site)) = r {
                        self.last_site = Some(site);
                        pc = j;
                        continue;
                    }
                }
            }
            let sel = match h.addr {
                0 => true,
                1 => self.match_regex(h.site as usize, 0, 0),
                _ => self.match_address(pc),
            };
            if sel == h.bang {
                pc = h.next as usize;
                continue;
            }
            match h.op {
                OP_JUMP => {
                    // (a jump back is a round of some loop)
                    if (h.j as usize) <= pc {
                        self.tick();
                    }
                    pc = h.j as usize;
                    continue;
                }
                OP_S => {
                    self.do_subst(pc);
                    pc = h.next as usize;
                    continue;
                }
                OP_T => {
                    if self.replaced {
                        self.replaced = false;
                        if (h.j as usize) <= pc {
                            self.tick();
                        }
                        pc = h.j as usize;
                    } else {
                        pc = h.next as usize;
                    }
                    continue;
                }
                _ => {}
            }
            {
                match &self.sc.cmds[pc].kind {
                    Kind::A(_) | Kind::Read(_) => self.append.push(pc),
                    // (done above, from `h` alone)
                    Kind::Block(_) | Kind::B(_) | Kind::T(_) | Kind::S(_) => unreachable!(),
                    Kind::EndBlock | Kind::Label => {}
                    Kind::C(t) => {
                        if self.range[pc].0 != R_ACTIVE {
                            if let Some(t) = t {
                                let t = t.clone();
                                self.output_text(&t[..t.len() - 1], true);
                            }
                        }
                        return None;
                    }
                    Kind::D => return None,
                    Kind::DD => match self.line.act().iter().position(|&b| b == self.cfg.delim) {
                        None => return None,
                        Some(i) => {
                            self.line.cut_front(i + 1);
                            self.occ.changed();
                            pc = 0;
                            continue;
                        }
                    },
                    Kind::G => {
                        self.occ.changed();
                        self.line.clear();
                        self.line
                            .buf
                            .extend_from_slice(&self.hold.buf[self.hold.off..]);
                        self.line.chomped = self.hold.chomped;
                    }
                    Kind::GG => {
                        self.occ.grown = true;
                        self.line.buf.push(self.cfg.delim);
                        self.line
                            .buf
                            .extend_from_slice(&self.hold.buf[self.hold.off..]);
                        self.line.chomped = self.hold.chomped;
                    }
                    Kind::H => {
                        self.hold.clear();
                        self.hold
                            .buf
                            .extend_from_slice(&self.line.buf[self.line.off..]);
                        self.hold.chomped = self.line.chomped;
                    }
                    Kind::HH => {
                        self.hold.buf.push(self.cfg.delim);
                        self.hold
                            .buf
                            .extend_from_slice(&self.line.buf[self.line.off..]);
                        self.hold.chomped = self.line.chomped;
                    }
                    Kind::I(t) => {
                        if let Some(t) = t {
                            let t = t.clone();
                            self.output_text(&t[..t.len() - 1], true);
                        }
                    }
                    Kind::L(a) => {
                        let w = if *a == -1 { self.cfg.line_len } else { *a };
                        self.do_list(w);
                    }
                    Kind::N => {
                        if !self.cfg.quiet {
                            self.output_ps(None);
                        }
                        if self.input.test_eof(self.cfg.separate) || !self.read_pattern_space(false)
                        {
                            return None;
                        }
                    }
                    Kind::NN => {
                        self.line.buf.push(self.cfg.delim);
                        if self.input.test_eof(self.cfg.separate) || !self.read_pattern_space(true)
                        {
                            self.line.buf.pop();
                            if !self.cfg.quiet && !self.cfg.posix_eof {
                                self.output_ps(None);
                            }
                            return None;
                        }
                    }
                    Kind::P => self.output_ps(None),
                    Kind::PP => {
                        let i = self.line.act().iter().position(|&b| b == self.cfg.delim);
                        self.output_ps(i);
                    }
                    Kind::Q(code) => {
                        let code = *code;
                        if !self.cfg.quiet {
                            self.output_ps(None);
                        }
                        self.dump_append();
                        return Some(code);
                    }
                    Kind::QQ(code) => return Some(*code),
                    Kind::TT(j) => {
                        if !self.replaced {
                            pc = *j;
                            continue;
                        } else {
                            self.replaced = false;
                        }
                    }
                    Kind::X => {
                        self.occ.changed();
                        core::mem::swap(&mut self.line, &mut self.hold)
                    }
                    Kind::Y(t) => {
                        self.occ.changed();
                        let off = self.line.off;
                        for b in self.line.buf[off..].iter_mut() {
                            *b = t[*b as usize];
                        }
                    }
                    Kind::Z => {
                        self.occ.changed();
                        self.line.clear()
                    }
                    Kind::Eq => {
                        self.missing_newline();
                        let mut tmp = [0u8; 24];
                        let mut p = 23usize;
                        tmp[p] = self.cfg.delim;
                        let mut v = self.input.line_number;
                        if v == 0 {
                            p -= 1;
                            tmp[p] = b'0';
                        } else {
                            while v > 0 {
                                p -= 1;
                                tmp[p] = b'0' + (v % 10) as u8;
                                v /= 10;
                            }
                        }
                        self.out.put(&tmp[p..24]);
                        self.after_write();
                    }
                    Kind::F => {
                        self.missing_newline();
                        self.out.put(&self.input.files[self.input.next - 1].0);
                        self.out.put(&[self.cfg.delim]);
                        self.after_write();
                    }
                }
            }
            pc = h.next as usize;
        }
        if !self.cfg.quiet {
            self.output_ps(None);
        }
        None
    }

    pub fn run(&mut self) -> (Option<i32>, bool) {
        let mut quit = None;
        while self.read_pattern_space(false) {
            if let Some(s) = self.execute_program() {
                quit = Some(s);
                break;
            }
        }
        self.input.closedown();
        self.out.flush();
        (quit, self.input.bad_count != 0)
    }
}

/// Run only the substitution opcode, without invoking the script interpreter.
pub(super) fn replace(rows: &mut [Vec<u8>], command: &[u8]) -> Result<(usize, bool), String> {
    let mut parser = Parser::new(Opts {
        ere: false,
        null_data: false,
    });
    let mut sc = parser
        .parse_all(&[command.to_vec()])
        .and_then(|quiet| parser.finish(quiet))
        .map_err(|_| "invalid substitution")?;
    let [cmd] = sc.cmds.as_mut_slice() else {
        return Err("expected a single substitution".into());
    };
    let Kind::S(s) = &mut cmd.kind else {
        return Err("expected substitution".into());
    };
    if sc.sites[s.site].engine.is_none() {
        return Err("missing expression".into());
    }
    // Global matches are disjoint, with at most one empty match per boundary.
    // Bound literal expansion and repeated captures before growing the output.
    let (mut literal, mut groups) = (0, 0);
    for part in &s.rep {
        match part {
            Rep::Lit(bytes) => literal += bytes.len(),
            Rep::Group(_) => groups += 1,
        }
    }
    let global = s.global;
    let print = core::mem::take(&mut s.print);
    let cfg = Config {
        quiet: true,
        posix_eof: true,
        separate: false,
        unbuffered: false,
        delim: b'\n',
        line_len: 70,
    };
    let mut exec = Exec::new(&mut sc, cfg, Vec::new(), Vec::new(), 1);
    let mut last = None;
    let mut total = 0;
    for (i, row) in rows.iter_mut().enumerate() {
        let matches = if global { row.len() + 1 } else { 1 };
        if literal * matches + groups * row.len() > 16 << 20 {
            return Err("replacement may exceed 16 MiB".into());
        }
        exec.line.buf = core::mem::take(row);
        exec.line.off = 0;
        exec.occ.changed();
        exec.replaced = false;
        exec.do_subst(0);
        if exec.replaced {
            last = Some(i)
        }
        total += exec.line.act().len();
        if total > 16 << 20 || exec.line.act().contains(&b'\n') {
            return Err("unsupported replacement size or newline".into());
        }
        row.extend_from_slice(exec.line.act());
    }
    Ok((last.ok_or("no match")?, print))
}
