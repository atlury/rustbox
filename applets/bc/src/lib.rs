// SPDX-License-Identifier: GPL-3.0-or-later
//! Batch arbitrary-precision decimal calculator for Linux builds.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod decimal;
mod dc;
mod parser;
use alloc::{format, rc::Rc, string::String, vec::Vec};
use core::{cell::RefCell, cmp::Ordering};
use decimal::*;
use parser::*;
use rustbox_primitive_core::fxhash::FxMap;
use rustbox_sys::{stream, write_fd};
type Array = Rc<RefCell<FxMap<i64, BigDec>>>;
const MAX_DEPTH: usize = 64;
const MAX_NUMBER: usize = 1024 * 1024;
const MAX_INPUT: usize = 16 * 1024 * 1024;
enum Flow {
    None,
    Break,
    Continue,
    Return(BigDec),
}

enum BcStop {
    Halt,
    Arity,
    Runtime(&'static [u8]),
}

impl From<&'static [u8]> for BcStop {
    fn from(message: &'static [u8]) -> Self {
        Self::Runtime(message)
    }
}

enum EvalArg {
    Val(BigDec),
    Array(Array),
}

struct BcVm {
    input: Option<Lines>,
    interner: BcInterner,
    vars: Vec<BigDec>,
    arrays: Vec<Option<Array>>,
    funcs: Vec<Option<Rc<BcFunc>>>,
    scale: usize,
    ibase: u32,
    obase: u32,
    last: BigDec,
    out: Vec<u8>,
    out_col: usize,
    call_depth: usize,
    eval_depth: usize,
    steps: u64,
}

impl BcVm {
    fn emit_char(&mut self, b: u8) {
        if b == b'\n' {
            self.out_col = 0;
        } else {
            self.out_col += 1;
            if self.out_col >= 69 {
                self.out.extend_from_slice(b"\\\n");
                self.out_col = 1;
            }
        }
        self.out.push(b);
    }

    fn emit_str(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.emit_char(b);
        }
    }

    fn emit_num(&mut self, val: &BigDec) {
        for b in format_bc_num(val, self.obase) {
            self.emit_char(b);
        }
    }

    #[inline]
    fn sync_slots(&mut self) {
        let len = self.interner.len();
        if self.vars.len() < len {
            self.vars.resize_with(len, BigDec::zero);
            self.arrays.resize_with(len, || None);
            self.funcs.resize_with(len, || None);
        }
    }

    fn array(&mut self, id: u16) -> Array {
        self.sync_slots();
        self.arrays[id as usize]
            .get_or_insert_with(Array::default)
            .clone()
    }
    fn get_array(&self, id: u16, idx: i64) -> BigDec {
        self.arrays
            .get(id as usize)
            .and_then(|slot| slot.as_ref())
            .and_then(|a| a.borrow().get(&idx).cloned())
            .unwrap_or_else(BigDec::zero)
    }
    fn set_array(&mut self, id: u16, idx: i64, val: BigDec) {
        self.array(id).borrow_mut().insert(idx, val);
    }
    fn get_var(&self, id: u16) -> BigDec {
        match id {
            ID_SCALE => BigDec::from_i64(self.scale as i64),
            ID_IBASE => BigDec::from_i64(i64::from(self.ibase)),
            ID_OBASE => BigDec::from_i64(i64::from(self.obase)),
            ID_LAST => self.last.clone(),
            _ => self
                .vars
                .get(id as usize)
                .cloned()
                .unwrap_or_else(BigDec::zero),
        }
    }

    fn set_var(&mut self, id: u16, val: BigDec) {
        match id {
            ID_SCALE => self.scale = (val.to_i64_trunc().max(0) as usize).min(100_000),
            ID_IBASE => self.ibase = val.to_i64_trunc().clamp(2, 16) as u32,
            ID_OBASE => self.obase = val.to_i64_trunc().clamp(2, 999) as u32,
            ID_LAST => self.last = val,
            _ => {
                self.sync_slots();
                self.vars[id as usize] = val;
            }
        }
    }

    fn eval_bin(scale: usize, op: u8, l: BigDec, r: BigDec) -> Result<BigDec, &'static [u8]> {
        let res = match op {
            b'+' => dec_add(&l, &r),
            b'-' => dec_sub(&l, &r),
            b'*' => {
                if l.mag.byte_len().saturating_add(r.mag.byte_len()) > MAX_NUMBER.saturating_add(16)
                {
                    return Err(b"Number too large");
                }
                dec_mul(
                    &l,
                    &r,
                    (l.scale + r.scale).min(l.scale.max(r.scale).max(scale)),
                )
            }
            b'/' => dec_div(&l, &r, scale).ok_or(b"Divide by zero".as_slice())?,
            b'%' => dec_rem(&l, &r, scale).ok_or(b"Divide by zero".as_slice())?,
            b'^' => dec_pow(&l, r.to_i64_trunc(), scale, MAX_NUMBER)?,
            b'=' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Equal)),
            b'!' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Equal)),
            b'<' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Less)),
            b'[' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Greater)),
            b'>' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) == Ordering::Greater)),
            b']' => BigDec::from_i64(i64::from(dec_cmp(&l, &r) != Ordering::Less)),
            b'&' => BigDec::from_i64(i64::from(!l.is_zero() && !r.is_zero())),
            b'|' => BigDec::from_i64(i64::from(!l.is_zero() || !r.is_zero())),
            _ => return Err(b"Unknown operator"),
        };
        if res.mag.byte_len() > MAX_NUMBER {
            return Err(b"Number too large");
        }
        Ok(res)
    }

    fn tick(&mut self) -> Result<(), &'static [u8]> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > 200_000_000 {
            return Err(b"Execution step budget exceeded");
        }
        if self.out.len() > MAX_INPUT {
            return Err(b"Output size budget exceeded");
        }
        Ok(())
    }

    fn eval_expr(&mut self, expr: &BcExpr) -> Result<BigDec, BcStop> {
        self.tick()?;
        if self.eval_depth >= MAX_DEPTH {
            return Err(BcStop::Runtime(b"Expression nesting limit exceeded"));
        }
        self.eval_depth += 1;
        let res = self.eval_expr_inner(expr);
        self.eval_depth -= 1;
        res
    }

    fn eval_expr_inner(&mut self, expr: &BcExpr) -> Result<BigDec, BcStop> {
        match expr {
            BcExpr::Paren(e) => self.eval_expr(e),
            BcExpr::Num(tok, cached10) => {
                if self.ibase == 10 || (tok.len() == 1 && tok[0].is_ascii_digit()) {
                    Ok(cached10
                        .get_or_init(|| parse_radix_literal(tok, 10))
                        .clone())
                } else {
                    Ok(parse_radix_literal(tok, self.ibase))
                }
            }
            BcExpr::Var(name) => Ok(self.get_var(*name)),
            BcExpr::Arr(name, idx_e) => {
                let idx = self.eval_expr(idx_e)?.to_i64_trunc();
                Ok(self.get_array(*name, idx))
            }
            BcExpr::Assign(name, idx_opt, op_opt, rhs) => {
                let idx = match idx_opt {
                    Some(ie) => Some(self.eval_expr(ie)?.to_i64_trunc()),
                    None => None,
                };
                let nv = if let Some(op) = op_opt {
                    let cur =
                        idx.map_or_else(|| self.get_var(*name), |k| self.get_array(*name, k));
                    let r = self.eval_expr(rhs)?;
                    Self::eval_bin(self.scale, *op, cur, r)?
                } else {
                    self.eval_expr(rhs)?
                };
                if let Some(k) = idx {
                    self.set_array(*name, k, nv.clone());
                } else {
                    self.set_var(*name, nv.clone());
                }
                Ok(nv)
            }
            BcExpr::IncDec {
                name,
                idx,
                inc,
                post,
            } => {
                let k_opt = match idx {
                    Some(ie) => Some(self.eval_expr(ie)?.to_i64_trunc()),
                    None => None,
                };
                let cur =
                    k_opt.map_or_else(|| self.get_var(*name), |k| self.get_array(*name, k));
                let one = BigDec::from_i64(1);
                let nv = if *inc {
                    dec_add(&cur, &one)
                } else {
                    dec_sub(&cur, &one)
                };
                if let Some(k) = k_opt {
                    self.set_array(*name, k, nv.clone());
                } else {
                    self.set_var(*name, nv.clone());
                }
                Ok(if *post { cur } else { nv })
            }
            BcExpr::UnaryMinus(e) => Ok(self.eval_expr(e)?.negate()),
            BcExpr::Not(e) => Ok(BigDec::from_i64(i64::from(self.eval_expr(e)?.is_zero()))),
            BcExpr::Chain(first, rest) => {
                let mut acc = self.eval_expr(first)?;
                for (op, rhs) in rest {
                    self.tick()?;
                    acc = match *op {
                        b'&' => {
                            if acc.is_zero() {
                                BigDec::zero()
                            } else {
                                BigDec::from_i64(i64::from(!self.eval_expr(rhs)?.is_zero()))
                            }
                        }
                        b'|' => {
                            if !acc.is_zero() {
                                BigDec::from_i64(1)
                            } else {
                                BigDec::from_i64(i64::from(!self.eval_expr(rhs)?.is_zero()))
                            }
                        }
                        other => {
                            let rv = self.eval_expr(rhs)?;
                            Self::eval_bin(self.scale, other, acc, rv).map_err(BcStop::Runtime)?
                        }
                    };
                }
                Ok(acc)
            }
            BcExpr::Call(name, args) => {
                let mut eval_args = Vec::with_capacity(args.len());
                for a in args {
                    match a {
                        BcCallArg::Expr(e) => eval_args.push(EvalArg::Val(self.eval_expr(e)?)),
                        BcCallArg::Array(aname) => {
                            eval_args.push(EvalArg::Array(self.array(*aname)))
                        }
                    }
                }
                self.call_func(*name, eval_args)
            }
        }
    }

    fn read_stdin_expr(&mut self) -> Result<BigDec, BcStop> {
        let mut line = Vec::new();
        let Some(input) = self.input.as_mut() else {
            return Err(BcStop::Runtime(b"read() at end of input"));
        };
        if !input
            .line(&mut line)
            .map_err(|_| BcStop::Runtime(b"read() I/O error"))?
        {
            return Err(BcStop::Runtime(b"read() at end of input"));
        }
        let expr = read_expr(&line, &mut self.interner)
            .map_err(|_| BcStop::Runtime(b"read() syntax error"))?;
        self.sync_slots();
        self.eval_expr(&expr)
    }

    fn call_func(&mut self, name: u16, eval_args: Vec<EvalArg>) -> Result<BigDec, BcStop> {
        if name == ID_READ && eval_args.is_empty() {
            return self.read_stdin_expr();
        }
        if eval_args.len() == 1
            && let EvalArg::Val(ref v) = eval_args[0]
        {
            match name {
                ID_SQRT => {
                    return dec_sqrt(v, self.scale)
                        .ok_or(BcStop::Runtime(b"Square root of a negative number"));
                }
                ID_LENGTH => return Ok(BigDec::from_i64(v.total_digits() as i64)),
                ID_SCALE => return Ok(BigDec::from_i64(v.scale as i64)),
                _ => {}
            }
        }
        if self.call_depth >= MAX_DEPTH {
            return Err(BcStop::Runtime(b"Function call recursion limit exceeded"));
        }
        let func = self
            .funcs
            .get(name as usize)
            .and_then(|slot| slot.clone())
            .ok_or(b"Function not defined".as_slice())?;
        if func.params.len() != eval_args.len() {
            return Err(BcStop::Arity);
        }

        self.sync_slots();
        let mut saved_vars = Vec::with_capacity(func.params.len() + func.autos.len());
        let mut saved_arrays = Vec::new();
        let mut save_var = |vm: &mut Self, id: u16, v: BigDec| {
            let old = match id {
                ID_SCALE | ID_IBASE | ID_OBASE | ID_LAST => {
                    let cur = vm.get_var(id);
                    vm.set_var(id, v);
                    cur
                }
                _ => core::mem::replace(&mut vm.vars[id as usize], v),
            };
            saved_vars.push((id, old));
        };

        for (&p, arg) in func.params.iter().zip(eval_args) {
            match (p, arg) {
                (BcParam::Scalar(pn), EvalArg::Val(v)) => save_var(self, pn, v),
                (BcParam::ArrayVal(pn), EvalArg::Array(a)) => saved_arrays.push((
                    pn,
                    self.arrays[pn as usize]
                        .replace(Rc::new(RefCell::new(a.borrow().clone()))),
                )),
                (BcParam::ArrayRef(pn), EvalArg::Array(a)) => {
                    saved_arrays.push((pn, self.arrays[pn as usize].replace(a)))
                }
                _ => {
                    for (k, old) in saved_vars.into_iter().rev() {
                        self.set_var(k, old);
                    }
                    for (k, old) in saved_arrays.into_iter().rev() {
                        self.arrays[k as usize] = old;
                    }
                    return Err(BcStop::Runtime(b"Parameter type mismatch"));
                }
            }
        }
        for &a in &func.autos {
            match a {
                BcAuto::Scalar(n) => save_var(self, n, BigDec::zero()),
                BcAuto::Array(n) => {
                    saved_arrays.push((n, self.arrays[n as usize].replace(Array::default())))
                }
            }
        }
        self.call_depth += 1;
        let exec_res = self.exec_stmt(&func.body);
        self.call_depth -= 1;

        for (k, old) in saved_vars.into_iter().rev() {
            match k {
                ID_SCALE | ID_IBASE | ID_OBASE | ID_LAST => self.set_var(k, old),
                _ => self.vars[k as usize] = old,
            }
        }
        for (k, old) in saved_arrays.into_iter().rev() {
            self.arrays[k as usize] = old;
        }

        match exec_res? {
            Flow::Return(v) => Ok(v),
            _ => Ok(BigDec::zero()),
        }
    }

    fn exec_stmt(&mut self, stmt: &BcStmt) -> Result<Flow, BcStop> {
        self.tick()?;
        match stmt {
            BcStmt::Halt => Err(BcStop::Halt),
            BcStmt::Break => Ok(Flow::Break),
            BcStmt::Continue => Ok(Flow::Continue),
            BcStmt::Define(name, func) => {
                self.sync_slots();
                self.funcs[*name as usize] = Some(Rc::clone(func));
                Ok(Flow::None)
            }
            BcStmt::Return(e) => {
                let v = match e {
                    Some(ex) => self.eval_expr(ex)?,
                    None => BigDec::zero(),
                };
                Ok(Flow::Return(v))
            }
            BcStmt::Str(s) => {
                self.emit_str(s);
                Ok(Flow::None)
            }
            BcStmt::Print(args) => {
                for a in args {
                    match a {
                        BcPrintArg::Str(s) => self.emit_str(&unescape_bc_str(s)),
                        BcPrintArg::Expr(e) => {
                            let v = self.eval_expr(e)?;
                            self.last = v.clone();
                            self.emit_num(&v);
                        }
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::Expr(e) => {
                let suppress = matches!(e, BcExpr::Assign(..));
                let v = self.eval_expr(e)?;
                if !suppress {
                    self.last = v.clone();
                    self.emit_num(&v);
                    self.emit_char(b'\n');
                }
                Ok(Flow::None)
            }
            BcStmt::Block(stmts) => {
                for s in stmts {
                    match self.exec_stmt(s)? {
                        Flow::None => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::If(cond, tb, fb) => {
                if !self.eval_expr(cond)?.is_zero() {
                    self.exec_stmt(tb)
                } else if let Some(f) = fb {
                    self.exec_stmt(f)
                } else {
                    Ok(Flow::None)
                }
            }
            BcStmt::While(cond, body) => {
                while !self.eval_expr(cond)?.is_zero() {
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                }
                Ok(Flow::None)
            }
            BcStmt::For(init, cond, step, body) => {
                if let Some(ie) = init {
                    self.eval_expr(ie)?;
                }
                loop {
                    if let Some(ce) = cond
                        && self.eval_expr(ce)?.is_zero()
                    {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::None | Flow::Continue => {}
                        Flow::Break => break,
                        other => return Ok(other),
                    }
                    if let Some(se) = step {
                        self.eval_expr(se)?;
                    }
                }
                Ok(Flow::None)
            }
        }
    }
}

fn unescape_bc_str(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            match s[i + 1] {
                b'a' => out.push(0x07),
                b'b' => out.push(0x08),
                b'f' => out.push(0x0c),
                b'n' => out.push(b'\n'),
                b'q' | b'"' => out.push(b'"'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                c => {
                    out.push(b'\\');
                    out.push(c);
                }
            }
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

mod input;
use input::Lines;

impl BcVm {
    fn program(&mut self, statements: Vec<BcStmt>) -> Result<bool, String> {
        self.sync_slots();
        for stmt in statements {
            let result = self.exec_stmt(&stmt);
            write_fd(1, &self.out)?;
            self.out.clear();
            match result {
                Ok(Flow::None) => {}
                Ok(_) => return Err("bc: control statement outside its enclosing context".into()),
                Err(BcStop::Halt) => return Ok(true),
                // GNU bc abandons this input unit and resumes at the next one.
                Err(BcStop::Arity) => {
                    write_fd(2, b"bc: Runtime error: Parameter number mismatch\n")?;
                    return Ok(false);
                }
                Err(BcStop::Runtime(msg)) => {
                    return Err(format!("bc: {}", String::from_utf8_lossy(msg)));
                }
            }
        }
        Ok(false)
    }
}
pub fn dispatch(argv: &[&[u8]]) -> Result<(), String> {
    let (cmd, args) = argv.split_first().ok_or("missing calculator")?;
    if cmd.rsplit(|&b| b == b'/').next() == Some(b"dc") {
        dc::run(args)
    } else {
        run(args)
    }
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut paths = Vec::new();
    let mut options = true;
    let mut math = false;
    for &arg in args {
        if options && arg == b"--" {
            options = false;
            continue;
        }
        if options && arg.starts_with(b"-") && arg.len() > 1 {
            match arg {
                b"--version" | b"-v" => return write_fd(1, b"bc (Rustbox) 0.1.0\n"),
                b"--help" | b"-h" => return write_fd(1, b"usage: bc [-ql] [file ...]\n"),
                b"--quiet" => {}
                b"--mathlib" => math = true,
                _ => {
                    for c in &arg[1..] {
                        match c {
                            b'q' => {}
                            b'l' => math = true,
                            _ => return Err("bc: unsupported option".into()),
                        }
                    }
                }
            }
        } else {
            paths.push(arg);
        }
    }
    let stdin_explicit = paths.contains(&b"-".as_slice());
    paths.push(b"-");
    let mut pinned = stream::confine(&paths)?;
    let stdin = pinned.pop().ok_or("bc: missing stdin")?.open()?;
    let mut vm = BcVm {
        input: Some(Lines::new(stdin)),
        interner: BcInterner::new(),
        vars: Vec::new(),
        arrays: Vec::new(),
        funcs: Vec::new(),
        scale: 0,
        ibase: 10,
        obase: 10,
        last: BigDec::zero(),
        out: Vec::new(),
        out_col: 0,
        call_depth: 0,
        eval_depth: 0,
        steps: 0,
    };
    if math {
        let stmts = parse(include_bytes!("math.bc"), &mut vm.interner)
            .map_err(|_| "bc: invalid math library")?;
        vm.program(stmts)?;
    }
    let mut unit = Vec::new();
    for (&name, operand) in paths.iter().zip(pinned) {
        if name == b"-" {
            while let Some(stmts) = vm
                .input
                .as_mut()
                .ok_or("bc: missing stdin")?
                .unit(&mut unit, &mut vm.interner)?
            {
                if vm.program(stmts)? {
                    return Ok(());
                }
            }
        } else {
            let mut source = Lines::new(
                operand
                    .open()
                    .map_err(|e| format!("bc: {}: {e}", String::from_utf8_lossy(name)))?,
            );
            while let Some(stmts) = source.unit(&mut unit, &mut vm.interner)? {
                if vm.program(stmts)? {
                    return Ok(());
                }
            }
        }
    }
    if !stdin_explicit {
        while let Some(stmts) = vm
            .input
            .as_mut()
            .ok_or("bc: missing stdin")?
            .unit(&mut unit, &mut vm.interner)?
        {
            if vm.program(stmts)? {
                break;
            }
        }
    }
    Ok(())
}
