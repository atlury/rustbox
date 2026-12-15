// SPDX-License-Identifier: GPL-3.0-or-later
//! Reverse Polish front end to the same bounded decimal evaluator as bc.
use super::*;

#[derive(Clone)]
enum Item {
    N(BigDec),
    S(Rc<[u8]>),
}
use Item::*;
impl Item {
    fn print(&self, base: u32, newline: bool) -> Result<(), String> {
        match self {
            N(n) => write_fd(1, &format_bc_num(n, base))?,
            S(s) => write_fd(1, s)?,
        }
        if newline {
            write_fd(1, b"\n")?
        }
        Ok(())
    }
}

struct Machine {
    data: Vec<Item>,
    regs: alloc::boxed::Box<[Vec<Item>; 256]>,
    ibase: u32,
    obase: u32,
    scale: usize,
    steps: u64,
}
impl Default for Machine {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            regs: alloc::boxed::Box::new(core::array::from_fn(|_| Vec::new())),
            ibase: 0,
            obase: 0,
            scale: 0,
            steps: 0,
        }
    }
}
impl Machine {
    fn pop(&mut self) -> Result<Item, String> {
        self.data.pop().ok_or_else(|| "dc: empty stack".into())
    }
    fn number(&mut self) -> Result<BigDec, String> {
        let N(x) = self.pop()? else {
            return Err("dc: expected number".into());
        };
        Ok(x)
    }
    fn execute(&mut self, mut input: &[u8], depth: usize) -> Result<usize, String> {
        if depth > MAX_DEPTH {
            return Err("dc: macro depth exceeded".into());
        }
        while let Some((&op, tail)) = input.split_first() {
            if self.steps >= 200_000_000 || self.data.len() > 65536 {
                return Err("dc: execution limit".into());
            }
            self.steps += 1;
            input = tail;
            let reg = |src: &mut &[u8]| -> Result<u8, String> {
                let (&key, rest) = src.split_first().ok_or("dc: missing register")?;
                *src = rest;
                Ok(key)
            };
            let mut run = None;
            match op {
                b' ' | 9..=13 => (),
                b'#' => input = input.splitn(2, |&c| c == 10).nth(1).unwrap_or_default(),
                b'_' | b'0'..=b'9' | b'A'..=b'F' | b'.' => {
                    let negative = op == b'_';
                    let mut token = Vec::new();
                    if !negative {
                        token.push(op)
                    }
                    let mut dot = op == b'.';
                    while let Some((&c, rest)) = input.split_first() {
                        if c == b'.' && !dot {
                            dot = true
                        } else if !(c.is_ascii_digit() || matches!(c, b'A'..=b'F')) {
                            break;
                        }
                        token.push(c);
                        input = rest;
                    }
                    if token.is_empty() || token.len() > MAX_NUMBER {
                        return Err("dc: invalid literal".into());
                    }
                    let n = parse_radix_literal(&token, self.ibase);
                    self.data.push(N(if negative { n.negate() } else { n }));
                }
                b'[' => {
                    let mut level = 1;
                    let mut s = Vec::new();
                    while level > 0 {
                        let c = reg(&mut input)?;
                        match c {
                            b'[' => level += 1,
                            b']' => {
                                level -= 1;
                                if level == 0 {
                                    break;
                                }
                            }
                            b'\\' if matches!(input.first(), Some(b'[' | b']' | b'\\')) => {
                                s.push(reg(&mut input)?);
                                continue;
                            }
                            _ => (),
                        }
                        s.push(c)
                    }
                    self.data.push(S(Rc::from(s)))
                }
                b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'~' => {
                    let b = self.number()?;
                    let a = self.number()?;
                    if op == b'~' {
                        let (q, r) =
                            dec_div_rem(&a, &b, self.scale).ok_or("dc: division by zero")?;
                        if q.mag.byte_len() > MAX_NUMBER || r.mag.byte_len() > MAX_NUMBER {
                            return Err("Number too large".into());
                        }
                        self.data.push(N(q));
                        self.data.push(N(r));
                    } else {
                        let n = BcVm::eval_bin(self.scale, op, a, b)
                            .map_err(|e| String::from_utf8_lossy(e).into_owned())?;
                        self.data.push(N(n));
                    }
                }
                b'v' => {
                    let n = self.number()?;
                    self.data
                        .push(N(dec_sqrt(&n, self.scale).ok_or("negative square root")?))
                }
                b'd' | b'p' => {
                    let x = self.data.last().ok_or("dc: empty stack")?;
                    if op == b'd' {
                        self.data.push(x.clone())
                    } else {
                        x.print(self.obase, true)?
                    }
                }
                b'n' => self.pop()?.print(self.obase, false)?,
                b'P' => match self.pop()? {
                    S(s) => write_fd(1, &s)?,
                    N(n) => write_fd(1, &n.rescale(0).mag.to_be_bytes_trimmed())?,
                },
                b'f' => {
                    for x in self.data.iter().rev() {
                        x.print(self.obase, true)?
                    }
                }
                b'c' => self.data.clear(),
                b'r' => {
                    let len = self.data.len();
                    if len < 2 {
                        return Err("dc: empty stack".into());
                    }
                    self.data.swap(len - 1, len - 2)
                }
                b'z' | b'K' | b'I' | b'O' | b'X' | b'Z' => {
                    let n = match op {
                        b'z' => self.data.len(),
                        b'K' => self.scale,
                        b'I' => self.ibase as usize,
                        b'O' => self.obase as usize,
                        _ => match self.pop()? {
                            S(s) => {
                                if op == b'Z' {
                                    s.len()
                                } else {
                                    0
                                }
                            }
                            N(n) => {
                                if op == b'Z' {
                                    n.total_digits()
                                } else {
                                    n.scale
                                }
                            }
                        },
                    };
                    self.data.push(N(BigDec::from_i64(n as i64)))
                }
                b'i' | b'o' | b'k' => match (op, self.number()?.to_i64_trunc()) {
                    (b'i', v @ 2..=16) => self.ibase = v as u32,
                    (b'o', v @ 2..=999) => self.obase = v as u32,
                    (b'k', v @ 0..=100000) => self.scale = v as usize,
                    _ => return Err("dc: invalid radix or scale".into()),
                },
                b's' | b'S' | b'l' | b'L' => {
                    let key = reg(&mut input)? as usize;
                    if matches!(op, b's' | b'S') {
                        let x = self.pop()?;
                        let r = &mut self.regs[key];
                        if op == b's' {
                            r.pop();
                        }
                        if r.len() >= 65536 {
                            return Err("dc: register stack limit".into());
                        }
                        r.push(x);
                    } else {
                        let r = &mut self.regs[key];
                        self.data.push(if op == b'l' {
                            r.last().cloned().unwrap_or_else(|| N(BigDec::zero()))
                        } else {
                            r.pop().ok_or("empty register")?
                        })
                    }
                }
                b'<' | b'>' | b'=' | b'!' => {
                    let cmp = if op == b'!' { reg(&mut input)? } else { op };
                    let key = reg(&mut input)? as usize;
                    let order = match cmp {
                        b'<' => Ordering::Less,
                        b'>' => Ordering::Greater,
                        b'=' => Ordering::Equal,
                        _ => return Err("dc: unsupported comparison".into()),
                    };
                    let top = self.number()?;
                    if (dec_cmp(&top, &self.number()?) == order) != (op == b'!') {
                        run = self.regs[key].last().cloned();
                        if run.is_none() {
                            return Err("dc: empty macro register".into());
                        }
                    }
                }
                b'x' => run = Some(self.pop()?),
                b'q' => return Ok(2),
                b'Q' => {
                    let n = self.number()?.to_i64_trunc();
                    if n <= 0 {
                        return Err("dc: expected positive quit depth".into());
                    }
                    return Ok(n as usize);
                }
                _ => return Err(format!("dc: unsupported command byte {op}")),
            }
            match run {
                Some(S(s)) => {
                    let leave = self.execute(&s, depth + 1)?;
                    if leave > 1 {
                        return Ok(leave - 1);
                    }
                }
                Some(n) => self.data.push(n),
                None => (),
            }
        }
        Ok(0)
    }
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut parts = Vec::new();
    let mut files = Vec::new();
    let mut opts = true;
    let mut args = args.iter().copied();
    while let Some(a) = args.next() {
        if opts {
            match a {
                b"--" => {
                    opts = false;
                    continue;
                }
                b"--help" | b"-h" => return write_fd(1, b"dc [-e EXPR] [-f FILE] [FILE...]\n"),
                b"--version" | b"-V" => return write_fd(1, b"dc (Rustbox) 0.1.0\n"),
                b"-e" | b"--expression" => {
                    parts.push(Some(args.next().ok_or("missing expression")?));
                    continue;
                }
                b"-f" | b"--file" => files.push(args.next().ok_or("missing file")?),
                _ if a != b"-" && a.starts_with(b"-") => {
                    return Err("dc: unsupported option".into());
                }
                _ => files.push(a),
            }
        } else {
            files.push(a)
        }
        parts.push(None)
    }
    if parts.is_empty() {
        files.push(b"-");
        parts.push(None)
    }
    let mut inputs = stream::confine(&files)?.into_iter();
    let mut vm = Machine {
        ibase: 10,
        obase: 10,
        ..Default::default()
    };
    for part in parts {
        if let Some(expr) = part {
            if vm.execute(expr, 0)? != 0 {
                break;
            }
        } else {
            let mut lines = Lines::new(inputs.next().ok_or("missing input")?.open()?);
            let mut source = Vec::new();
            let mut level = 0usize;
            loop {
                let before = source.len();
                if !lines.line(&mut source)? {
                    break;
                }
                let mut escaped = false;
                let mut comment = false;
                for &c in &source[before..] {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if comment {
                        comment = c != 10;
                        continue;
                    }
                    match c {
                        b'#' if level == 0 => comment = true,
                        b'\\' if level != 0 => escaped = true,
                        b'[' => level += 1,
                        b']' => level = level.saturating_sub(1),
                        _ => (),
                    }
                }
                if level == 0 {
                    if vm.execute(&source, 0)? != 0 {
                        return Ok(());
                    }
                    source.clear()
                }
            }
            if level != 0 {
                return Err("dc: unterminated macro".into());
            }
        }
    }
    Ok(())
}
