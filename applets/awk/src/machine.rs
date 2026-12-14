use alloc::{
    boxed::Box,
    collections::BTreeMap,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::cell::OnceCell;

use crate::{
    format::*,
    io::{Files, Lines, encode, encode_cow},
    matcher::Matcher,
    value::{ArrayRef, Scalar, Value},
};
use rustbox_awk_syntax::ast::*;
pub enum Flow {
    Normal,
    Break,
    Continue,
    Next,
    Exit(i32),
    Return(Option<Value>),
}

enum ArgumentKind {
    Scalar,
    Array(ArrayRef),
}

pub struct Interp {
    pub globals: BTreeMap<String, Value>,
    pub fields: Vec<Scalar>,
    // Unbound variable arguments share a slot until an array operation initializes it.
    arrays: BTreeMap<String, Rc<OnceCell<ArgumentKind>>>,
    pub funcs: BTreeMap<String, Rc<FuncDef>>,
    pub rules: Rc<[Rule]>,
    stdout_buf: Vec<u8>,
    // awk specials
    pub nr: f64,
    pub fnr: f64,
    pub nf: f64,
    pub fs: String,
    rs: Option<u8>,
    rt: String,
    pub ofs: String,
    pub ors: String,
    pub filename: String,
    pub subsep: String,
    pub convfmt: String,
    pub ofmt: String,
    pub ignorecase: bool,
    pub argind: f64,
    pub argc: f64,
    pub exit_code: Option<i32>,
    pub rng_active: BTreeMap<usize, bool>,
    unwind: Option<Flow>,
    next_arg: usize,
    had_input: bool,
    files: Files,
    input: Option<Lines>,
    pub generated: crate::generated::Generated,
    sort_pipe: Option<(String, crate::sort::Pipe)>,
    getline_files: BTreeMap<String, Lines>,
    matcher: Matcher,
    depth: u8,
    nextfile: bool,
    match_start: usize,
    match_len: isize,
}
impl Interp {
    pub fn new(funcs: Vec<FuncDef>, rules: Vec<Rule>, files: Files) -> Self {
        let mut f = BTreeMap::new();
        for fd in funcs {
            f.insert(fd.name.clone(), Rc::new(fd));
        }
        Interp {
            globals: BTreeMap::new(),
            fields: alloc::vec![Scalar::empty()],
            arrays: BTreeMap::new(),
            funcs: f,
            rules: rules.into(),
            stdout_buf: Vec::with_capacity(65536),
            nr: 0.0,
            fnr: 0.0,
            nf: 0.0,
            fs: " ".into(),
            rs: Some(b'\n'),
            rt: String::new(),
            ofs: " ".into(),
            ors: "\n".into(),
            filename: String::new(),
            subsep: "\u{1c}".into(),
            convfmt: "%.6g".into(),
            ofmt: "%.6g".into(),
            ignorecase: false,
            argind: 0.0,
            argc: 1.0,

            exit_code: None,
            rng_active: BTreeMap::new(),
            unwind: None,
            next_arg: 1,
            had_input: false,
            files,
            input: None,
            matcher: Matcher::default(),
            depth: 0,
            nextfile: false,
            match_start: 0,
            match_len: 0,
            generated: Default::default(),
            sort_pipe: None,
            getline_files: BTreeMap::new(),
        }
    }

    /// Set a variable from the command line; routes special variables
    /// (CONVFMT, OFMT, IGNORECASE, FS, ...) through the normal assign path.
    pub fn set_var(&mut self, name: &str, v: Value) -> Result<(), String> {
        self.assign(&Expr::Var(name.to_string()), v)
    }

    /// Seed ARGV and ARGC from the command line. ARGV[0] is the basename of
    /// the program name, as gawk reports it.
    pub fn set_args(&mut self, argv0: &str, operands: &[String]) -> Result<(), String> {
        self.argc = (operands.len() + 1) as f64;
        let base = argv0.rsplit('/').next().unwrap_or(argv0);
        let a = self.ensure_array("ARGV")?;
        let mut a = a.borrow_mut();
        a.insert("0".into(), Value::str(base.to_string()));
        for (i, o) in operands.iter().enumerate() {
            a.insert((i + 1).to_string(), Value::str(o.clone()));
        }
        Ok(())
    }

    pub fn run(&mut self) -> Result<i32, String> {
        let result = self.run_phases();
        self.flush_stdout()?;
        result?;
        if let Some((name, pipe)) = self.sort_pipe.take() {
            self.generated.flush(&name, pipe)?;
        }
        Ok(self.exit_code.unwrap_or(0))
    }

    fn run_phases(&mut self) -> Result<(), String> {
        let result = self.run_begin();
        self.phase(result)?;
        if self.exit_code.is_none()
            && self
                .rules
                .iter()
                .any(|r| !matches!(r.pattern, Some(Pattern::Begin)))
        {
            while let Some(record) = self.main_record()? {
                self.set_record(&record)?;
                let result = self.exec_main_rules();
                match self.unwind.take() {
                    Some(Flow::Next) => {}
                    Some(Flow::Exit(code)) => self.exit_code = Some(code),
                    _ => {
                        result?;
                    }
                }
                if self.exit_code.is_some() {
                    break;
                }
                if self.nextfile {
                    self.input = None;
                    self.nextfile = false;
                }
            }
        }
        let result = self.run_end();
        self.phase(result)
    }

    fn flush_stdout(&mut self) -> Result<(), String> {
        if !self.stdout_buf.is_empty() {
            let result = rustbox_sys::write_fd(1, &self.stdout_buf);
            self.stdout_buf.clear();
            return result;
        }
        Ok(())
    }
    fn phase(&mut self, result: Result<(), String>) -> Result<(), String> {
        match self.unwind.take() {
            Some(Flow::Exit(code)) => {
                self.exit_code = Some(code);
                Ok(())
            }
            _ => result,
        }
    }
    fn main_record(&mut self) -> Result<Option<String>, String> {
        loop {
            if let Some(input) = self.input.as_mut() {
                if let Some(rec) = input.record(self.rs, &mut self.rt)? {
                    self.nr += 1.0;
                    self.fnr += 1.0;
                    return Ok(Some(rec));
                }
                self.input = None;
            }
            let name = if (self.next_arg as f64) < self.argc {
                let i = self.next_arg;
                self.next_arg += 1;
                let Some(v) = self
                    .ensure_array("ARGV")?
                    .borrow()
                    .get(&i.to_string())
                    .cloned()
                else {
                    continue;
                };
                let name = self.conv_str(&v);
                if name.is_empty() {
                    continue;
                }
                if let Some((key, val)) = operand_assign(&name) {
                    self.set_var(
                        &key,
                        Value::Scalar(Scalar::from_input(crate::value::unescape(&val))),
                    )?;
                    continue;
                }
                self.argind = i as f64;
                name
            } else if !self.had_input {
                String::from("-")
            } else {
                return Ok(None);
            };
            self.had_input = true;
            self.fnr = 0.0;
            self.input = Some(self.files.open(&name)?);
            self.filename = name;
        }
    }
    fn run_begin(&mut self) -> Result<(), String> {
        for rule in self.rules.clone().iter() {
            if matches!(rule.pattern, Some(Pattern::Begin)) {
                let default = default_print();
                let action = rule.action.as_ref().unwrap_or(&default);
                if let Flow::Exit(c) = self.exec_stmt(action)? {
                    self.exit_code = Some(c);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn run_end(&mut self) -> Result<(), String> {
        for rule in self.rules.clone().iter() {
            if matches!(rule.pattern, Some(Pattern::End)) {
                let default = default_print();
                let action = rule.action.as_ref().unwrap_or(&default);
                if let Flow::Exit(c) = self.exec_stmt(action)? {
                    self.exit_code = Some(c);
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Read main input from the shared stdin handle (same as getline).
    fn set_record(&mut self, rec: &str) -> Result<(), String> {
        // store $0
        self.set_field_str(0, rec);
        let fields = if self.rs.is_none() && self.fs != " " && self.fs.chars().count() == 1 {
            rec.split(['\n', self.fs.chars().next().unwrap()])
                .map(String::from)
                .collect()
        } else {
            self.matcher.split(rec, &self.fs, self.ignorecase)?
        };
        self.nf = fields.len() as f64;
        self.fields.truncate(1);
        self.fields.reserve(fields.len());
        for f in &fields {
            self.fields.push(Scalar::from_input(f.as_str()));
        }
        Ok(())
    }

    /// Join the current fields with OFS into $0 (after a field assignment).
    fn rebuild_record(&mut self) {
        let nf = self.nf as usize;
        let mut out = String::new();
        for i in 1..=nf {
            if i > 1 {
                out.push_str(&self.ofs);
            }
            let f = self.get_field(i);
            out.push_str(&self.conv_str(&f));
        }
        if self.fields.is_empty() {
            self.fields.push(Scalar::from_input(out));
        } else {
            self.fields[0] = Scalar::from_input(out);
        }
    }

    fn set_field_str(&mut self, i: usize, s: &str) {
        if self.fields.len() <= i {
            self.fields.resize_with(i + 1, Scalar::empty);
        }
        self.fields[i] = Scalar::from_input(s);
    }

    fn get_field(&self, i: usize) -> Value {
        self.fields
            .get(i)
            .cloned()
            .map(Value::Scalar)
            .unwrap_or_else(Value::uninit)
    }

    fn exec_main_rules(&mut self) -> Result<Flow, String> {
        for (idx, rule) in self.rules.clone().iter().enumerate() {
            if let Some(p) = &rule.pattern {
                match p {
                    Pattern::Begin | Pattern::End => continue,
                    Pattern::Expr(e) => {
                        let v = self.eval(e)?;
                        if !self.truthy(&v) {
                            continue;
                        }
                    }
                    Pattern::Range(a, b) => {
                        let active = self.rng_active.get(&idx).copied().unwrap_or(false);
                        if !active {
                            let start = self.eval(a)?;
                            if !self.truthy(&start) {
                                continue;
                            }
                            self.rng_active.insert(idx, true);
                        }

                        let end = self.eval(b)?;
                        if self.truthy(&end) {
                            self.rng_active.insert(idx, false);
                        }
                    }
                }
            }
            let default = default_print();
            let action = rule.action.as_ref().unwrap_or(&default);
            match self.exec_stmt(action)? {
                Flow::Next => return Ok(Flow::Next),
                Flow::Exit(c) => {
                    self.exit_code = Some(c);
                    return Ok(Flow::Exit(c));
                }
                Flow::Break | Flow::Continue | Flow::Return(_) => {
                    return Err("invalid control flow at top level".into());
                }
                Flow::Normal => {}
            }
        }
        Ok(Flow::Normal)
    }

    fn truthy(&self, v: &Value) -> bool {
        let Value::Scalar(s) = v else { return false };
        if crate::value::is_numlike(s) {
            s.num() != 0.0
        } else {
            !s.as_str().is_empty()
        }
    }

    fn match_re(&mut self, pattern: &str, text: &str) -> Result<bool, String> {
        Ok(self
            .matcher
            .find(pattern, text, self.ignorecase, 0)?
            .is_some())
    }
    fn exec_stmt(&mut self, st: &Stmt) -> Result<Flow, String> {
        match st {
            Stmt::Empty => Ok(Flow::Normal),
            Stmt::Block(list) => {
                for s in list {
                    match self.exec_stmt(s)? {
                        Flow::Normal => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Expr(Expr::Assign(target, value)) => {
                // Only a discarded result can reuse the destination's buffer.
                // Calls and computed subscripts may modify the left operand.
                if let (Expr::Var(name), Expr::Concat(lhs, rhs)) = (&**target, &**value)
                    && matches!(&**lhs, Expr::Var(n) if n == name)
                    && !Self::is_special_var(name)
                    && !self.arrays.contains_key(name)
                    && (matches!(&**rhs, Expr::Str(_) | Expr::Num(_) | Expr::Var(_))
                        || matches!(&**rhs, Expr::Field(i) if matches!(&**i, Expr::Num(_))))
                    && let Some(Value::Scalar(sc)) = self.globals.get(name)
                    && !sc.numval
                    && !sc.uninit
                {
                    let tail;
                    let text = match &**rhs {
                        Expr::Str(s) => alloc::borrow::Cow::Borrowed(s.as_str()),
                        _ => {
                            tail = self.eval(rhs)?;
                            self.conv_str_cow(&tail)
                        }
                    };
                    if let Some(Value::Scalar(sc)) = self.globals.get_mut(name) {
                        let mut buf = sc.s.take().unwrap_or_default();
                        buf.push_str(&text);
                        *sc = Scalar::from_str(buf);
                        return Ok(Flow::Normal);
                    }
                }
                let v = self.eval(value)?;
                self.assign(target, v)?;
                Ok(Flow::Normal)
            }
            Stmt::Expr(e) => {
                self.eval(e)?;
                Ok(Flow::Normal)
            }
            Stmt::If(c, t, f) => {
                let cv = self.eval(c)?;
                if self.truthy(&cv) {
                    self.exec_stmt(t)
                } else if let Some(f) = f {
                    self.exec_stmt(f)
                } else {
                    Ok(Flow::Normal)
                }
            }
            Stmt::While(c, body) => {
                loop {
                    let cv = self.eval(c)?;
                    if !self.truthy(&cv) {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue => continue,
                        Flow::Next => return Ok(Flow::Next),
                        Flow::Exit(ec) => return Ok(Flow::Exit(ec)),
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Normal => {}
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::DoWhile(body, c) => {
                loop {
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue => {}
                        Flow::Next => return Ok(Flow::Next),
                        Flow::Exit(c) => return Ok(Flow::Exit(c)),
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Normal => {}
                    }
                    let cv = self.eval(c)?;
                    if !self.truthy(&cv) {
                        break;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::For(init, cond, step, body) => {
                if let Some(init) = init {
                    self.exec_stmt(init)?;
                }
                loop {
                    if let Some(c) = cond {
                        let cv = self.eval(c)?;
                        if !self.truthy(&cv) {
                            break;
                        }
                    }
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue => {}
                        Flow::Next => return Ok(Flow::Next),
                        Flow::Exit(c) => return Ok(Flow::Exit(c)),
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Normal => {}
                    }
                    if let Some(step) = step {
                        self.exec_stmt(step)?;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::ForIn(vars, arr, body) => {
                let arr = self.ensure_array(arr)?;
                let mut keys: Vec<String> = arr.borrow().keys().cloned().collect();
                keys.sort();
                for k in keys {
                    for v in vars {
                        self.globals.insert(v.clone(), Value::str(k.clone()));
                    }
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue => continue,
                        Flow::Next => return Ok(Flow::Next),
                        Flow::Exit(c) => return Ok(Flow::Exit(c)),
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        Flow::Normal => {}
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Next => Ok(Flow::Next),
            Stmt::Nextfile => {
                // abandon the rest of the current input file
                self.nextfile = true;
                Ok(Flow::Next)
            }
            Stmt::Exit(e) => {
                let c = if let Some(e) = e {
                    self.eval(e)?.to_num()? as i32
                } else {
                    0
                };
                Ok(Flow::Exit(c))
            }
            Stmt::Return(e) => {
                let v = if let Some(e) = e {
                    Some(self.eval(e)?)
                } else {
                    None
                };
                Ok(Flow::Return(v))
            }
            Stmt::Delete(name, idx) => {
                if self.globals.contains_key(name) {
                    return Err(format!("attempt to delete scalar variable {}", name));
                }
                if let Some(idx) = idx {
                    let k = self.subscript_key(idx)?;
                    let a = self.ensure_array(name)?;
                    a.borrow_mut().remove(&k);
                } else if let Some(a) = self.array(name) {
                    a.borrow_mut().clear();
                } else {
                    self.ensure_array(name)?;
                }
                Ok(Flow::Normal)
            }
            Stmt::Print(args, redir) => {
                let mut out = String::new();
                if args.is_empty() {
                    let v = self.get_field(0);
                    out.push_str(&self.out_str(&v));
                } else {
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            out.push_str(&self.ofs);
                        }
                        let v = self.eval(a)?;
                        v.as_scalar()?;
                        out.push_str(&self.out_str(&v));
                    }
                }
                out.push_str(&self.ors);
                self.emit(out, redir)?;
                Ok(Flow::Normal)
            }
            Stmt::Printf(args, redir) => {
                let mut vals = Vec::new();
                for a in args {
                    vals.push(self.eval(a)?);
                }
                let out = do_printf(&vals, &self.convfmt)?;
                self.emit(out, redir)?;
                Ok(Flow::Normal)
            }
        }
    }

    fn emit(&mut self, s: String, redir: &Option<Redir>) -> Result<(), String> {
        let fd = match redir {
            None => 1,
            Some(Redir::Trunc(e) | Redir::Append(e)) => match self.eval(e)?.to_str()?.as_str() {
                "/dev/stdout" => 1,
                "/dev/stderr" => 2,
                name if matches!(redir, Some(Redir::Trunc(_))) => {
                    return self.generated.append(name, &encode_cow(&s)?);
                }
                _ => return Err("append redirection outside stdout/stderr".into()),
            },
            Some(Redir::Pipe(e)) => {
                let name = self.eval(e)?.to_str()?;
                if self.sort_pipe.is_none() {
                    let command = name.split_once(" > ").map_or(name.as_str(), |p| p.0);
                    let pipe = crate::sort::Pipe::new(command)?;
                    self.sort_pipe = Some((name.clone(), pipe));
                }
                let (_, pipe) = self.sort_pipe.as_mut().filter(|(k, _)| k == &name)
                    .ok_or("close the previous sort pipe first")?;
                return pipe.append(&encode_cow(&s)?);
            }
        };
        let bytes = encode_cow(&s)?;
        if fd == 1 {
            if self.stdout_buf.len() + bytes.len() > 65536 {
                self.flush_stdout()?;
            }
            if bytes.len() >= 65536 {
                return rustbox_sys::write_fd(1, &bytes);
            }
            self.stdout_buf.extend_from_slice(&bytes);
            Ok(())
        } else {
            self.flush_stdout()?;
            rustbox_sys::write_fd(fd, &bytes)
        }
    }
    fn eval(&mut self, e: &Expr) -> Result<Value, String> {
        match e {
            Expr::Num(n) => Ok(Value::num(*n)),
            Expr::Str(s) => Ok(Value::str(s.clone())),
            Expr::Regex(r) => {
                // a regexp constant used as a value is `$0 ~ /re/`
                let rec = self.get_field(0).to_str()?;
                Ok(Value::num(if self.match_re(r, &rec)? { 1.0 } else { 0.0 }))
            }
            Expr::Var(name) => self.get_var(name),
            Expr::Field(idx) => {
                let i = self.eval(idx)?;
                if i.is_array() {
                    return Err("field reference on array".into());
                }
                let n = i.to_num()?;
                if n < 0.0 {
                    return Err("negative field".into());
                }
                Ok(self.get_field(n as usize))
            }
            // multi subscript: parts joined with SUBSEP
            Expr::Sublist(list) => {
                let mut out = String::new();
                for (i, e) in list.iter().enumerate() {
                    if i > 0 {
                        out.push_str(&self.subsep);
                    }
                    let v = self.eval(e)?;
                    out.push_str(&self.conv_str(&v));
                }
                Ok(Value::str(out))
            }
            Expr::Index(arr, idx) => {
                let arr_name = match &**arr {
                    Expr::Var(n) => n.clone(),
                    other => {
                        let _ = other;
                        return Err("subscript of non-array".into());
                    }
                };
                let k = self.subscript_key(idx)?;
                let a = self.ensure_array(&arr_name)?;
                // any reference to an element creates it, like gawk does
                let mut b = a.borrow_mut();
                if !b.contains_key(&k) {
                    b.insert(k.clone(), Value::uninit());
                }
                let v = b.get(&k).cloned().unwrap_or_else(Value::uninit);
                Ok(v)
            }
            Expr::Assign(t, r) => {
                let v = self.eval(r)?;
                self.assign(t, v.clone())?;
                Ok(v)
            }
            Expr::PlusAssign(t, r) => self.compound_assign(t, r, |a, b| Ok(a + b)),
            Expr::MinusAssign(t, r) => self.compound_assign(t, r, |a, b| Ok(a - b)),
            Expr::MulAssign(t, r) => self.compound_assign(t, r, |a, b| Ok(a * b)),
            Expr::DivAssign(t, r) => self.compound_assign(t, r, |a, b| {
                if b == 0.0 {
                    Err("division by zero attempted".into())
                } else {
                    Ok(a / b)
                }
            }),
            Expr::ModAssign(t, r) => self.compound_assign(t, r, |a, b| {
                if b == 0.0 {
                    Err("division by zero attempted in %".into())
                } else {
                    Ok(a % b)
                }
            }),
            Expr::PowAssign(t, r) => self.compound_assign(t, r, power),
            Expr::PostInc(t) => self.inc_op(t, 1.0, false),
            Expr::PostDec(t) => self.inc_op(t, -1.0, false),
            Expr::PreInc(t) => self.inc_op(t, 1.0, true),
            Expr::PreDec(t) => self.inc_op(t, -1.0, true),
            Expr::Neg(a) => Ok(Value::num(-self.eval(a)?.to_num()?)),
            Expr::Not(a) => {
                let v = self.eval(a)?;
                Ok(Value::num(if self.truthy(&v) { 0.0 } else { 1.0 }))
            }
            Expr::Add(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                Ok(Value::num(x + y))
            }
            Expr::Sub(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                Ok(Value::num(x - y))
            }
            Expr::Mul(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                Ok(Value::num(x * y))
            }
            Expr::Div(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                if y == 0.0 {
                    return Err("division by zero attempted".into());
                }
                Ok(Value::num(x / y))
            }
            Expr::Mod(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                if y == 0.0 {
                    return Err("division by zero attempted in %".into());
                }
                Ok(Value::num(x % y))
            }
            Expr::Pow(a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                Ok(Value::num(power(x, y)?))
            }
            Expr::Concat(a, b) => {
                let x = self.eval(a)?;
                let y = self.eval(b)?;
                let sx = self.conv_str_cow(&x);
                let sy = self.conv_str_cow(&y);
                let mut s = String::with_capacity(sx.len() + sy.len());
                s.push_str(&sx);
                s.push_str(&sy);
                Ok(Value::str(s))
            }
            Expr::Lt(a, b) => self.cmp_op(a, b, |o| o == core::cmp::Ordering::Less),
            Expr::Le(a, b) => self.cmp_op(a, b, |o| o != core::cmp::Ordering::Greater),
            Expr::Gt(a, b) => self.cmp_op(a, b, |o| o == core::cmp::Ordering::Greater),
            Expr::Ge(a, b) => self.cmp_op(a, b, |o| o != core::cmp::Ordering::Less),
            Expr::Eq(a, b) => self.cmp_op(a, b, |o| o == core::cmp::Ordering::Equal),
            Expr::Ne(a, b) => self.cmp_op(a, b, |o| o != core::cmp::Ordering::Equal),
            Expr::Match(a, b) => {
                let x = self.eval(a)?;
                let s = self.conv_str(&x);
                let re = self.regex_of(b)?;
                Ok(Value::num(if self.match_re(&re, &s)? { 1.0 } else { 0.0 }))
            }
            Expr::NoMatch(a, b) => {
                let x = self.eval(a)?;
                let s = self.conv_str(&x);
                let re = self.regex_of(b)?;
                Ok(Value::num(if self.match_re(&re, &s)? { 0.0 } else { 1.0 }))
            }
            Expr::And(a, b) => {
                let x = self.eval(a)?;
                if !self.truthy(&x) {
                    return Ok(Value::num(0.0));
                }
                let y = self.eval(b)?;
                Ok(Value::num(if self.truthy(&y) { 1.0 } else { 0.0 }))
            }
            Expr::Or(a, b) => {
                let x = self.eval(a)?;
                if self.truthy(&x) {
                    return Ok(Value::num(1.0));
                }
                let y = self.eval(b)?;
                Ok(Value::num(if self.truthy(&y) { 1.0 } else { 0.0 }))
            }
            Expr::Ternary(c, a, b) => {
                let __v = self.eval(c)?;
                if self.truthy(&__v) {
                    self.eval(a)
                } else {
                    self.eval(b)
                }
            }
            Expr::InArray(idx, arr) => {
                let iv = self.eval(idx)?;
                let k = self.conv_str(&iv);
                let a = self.ensure_array(arr)?;
                Ok(Value::num(if a.borrow().contains_key(&k) {
                    1.0
                } else {
                    0.0
                }))
            }
            Expr::Call(name, args) => self.call(name, args),
        }
    }

    /// Format a number with an awk printf format string.
    fn fmt_num(&self, n: f64, fmt: &str) -> String {
        do_printf(&[Value::str(fmt), Value::num(n)], &self.convfmt).unwrap_or_else(|_| int_str(n))
    }

    fn is_special_var(name: &str) -> bool {
        matches!(
            name,
            "NR" | "NF" | "FNR" | "FS" | "RT" | "RS" | "OFS" | "ORS" | "FILENAME"
                | "SUBSEP" | "RSTART" | "RLENGTH" | "CONVFMT" | "OFMT" | "IGNORECASE"
                | "ARGIND" | "ARGC" | "ARGV" | "ENVIRON" | "length"
        )
    }

    #[inline]
    fn conv_str_cow<'a>(&self, v: &'a Value) -> alloc::borrow::Cow<'a, str> {
        sstr_cow(v, &self.convfmt)
    }

    /// String form in string contexts: integers stay integers, other
    /// numbers convert with CONVFMT.
    fn conv_str(&self, v: &Value) -> String {
        sstr(v, &self.convfmt)
    }

    /// String form for print: integers as integers, other numbers with OFMT.
    fn out_str(&self, v: &Value) -> String {
        let Value::Scalar(s) = v else {
            return String::new();
        };
        if s.uninit {
            return String::new();
        }
        if s.numval {
            let n = s.num();
            if !n.is_finite() {
                return inf_str(n);
            }
            if n == (n - n % 1.0) && n.is_finite() {
                if n == 0.0 {
                    "0".to_string()
                } else {
                    format!("{:.0}", n)
                }
            } else {
                self.fmt_num(n, &self.ofmt)
            }
        } else {
            s.as_str().to_string()
        }
    }

    fn cmp_op(
        &mut self,
        a: &Expr,
        b: &Expr,
        f: impl Fn(core::cmp::Ordering) -> bool,
    ) -> Result<Value, String> {
        let mut x = self.eval(a)?;
        let mut y = self.eval(b)?;
        if x.is_array() || y.is_array() {
            return Err("comparison with array".into());
        }
        // number against string: the number converts with CONVFMT first
        if !x.as_scalar()?.uninit && !y.as_scalar()?.uninit {
            let xn = crate::value::is_numlike(x.as_scalar()?);
            let yn = crate::value::is_numlike(y.as_scalar()?);
            if xn && !yn {
                let s = self.conv_str(&x);
                x = Value::str(s);
            } else if yn && !xn {
                let s = self.conv_str(&y);
                y = Value::str(s);
            }
        }
        let ord = crate::value::cmp_scalar(x.as_scalar()?, y.as_scalar()?);
        Ok(Value::num(if f(ord) { 1.0 } else { 0.0 }))
    }

    fn regex_of(&mut self, e: &Expr) -> Result<String, String> {
        match e {
            Expr::Regex(r) | Expr::Str(r) => Ok(r.clone()),
            other => {
                let v = self.eval(other)?;
                Ok(self.conv_str(&v))
            }
        }
    }

    fn subscript_key(&mut self, e: &Expr) -> Result<String, String> {
        let v = self.eval(e)?;
        if v.is_array() {
            return Err("array subscript".into());
        }
        Ok(self.conv_str(&v))
    }

    fn array(&self, name: &str) -> Option<&ArrayRef> {
        match self.arrays.get(name)?.get()? {
            ArgumentKind::Array(a) => Some(a),
            ArgumentKind::Scalar => None,
        }
    }
    fn ensure_array(&mut self, name: &str) -> Result<ArrayRef, String> {
        if self.globals.contains_key(name) {
            return Err(format!("used scalar {name} as array"));
        }
        match self
            .arrays
            .entry(name.into())
            .or_default()
            .get_or_init(|| ArgumentKind::Array(ArrayRef::default()))
        {
            ArgumentKind::Array(a) => Ok(a.clone()),
            ArgumentKind::Scalar => Err(format!("used scalar {name} as array")),
        }
    }
    fn get_var(&mut self, name: &str) -> Result<Value, String> {
        if name == "length" {
            // POSIX allows length without parentheses
            return self.call("length", &[]);
        }
        match name {
            "NR" => return Ok(Value::num(self.nr)),
            "NF" => return Ok(Value::num(self.nf)),
            "FNR" => return Ok(Value::num(self.fnr)),
            "FS" => return Ok(Value::str(self.fs.clone())),
            "RT" => return Ok(Value::str(self.rt.clone())),
            "RS" => {
                return Ok(Value::str(
                    self.rs.map(char::from).into_iter().collect::<String>(),
                ));
            }
            "OFS" => return Ok(Value::str(self.ofs.clone())),
            "ORS" => return Ok(Value::str(self.ors.clone())),
            "FILENAME" => return Ok(Value::str(self.filename.clone())),
            "SUBSEP" => return Ok(Value::str(self.subsep.clone())),
            "RSTART" => return Ok(Value::num(self.match_start as f64)),
            "RLENGTH" => return Ok(Value::num(self.match_len as f64)),
            "CONVFMT" => return Ok(Value::str(self.convfmt.clone())),
            "OFMT" => return Ok(Value::str(self.ofmt.clone())),
            "IGNORECASE" => {
                if let Some(v) = self.globals.get("IGNORECASE") {
                    return Ok(v.clone());
                }
                return Ok(Value::num(0.0));
            }
            "ARGIND" => return Ok(Value::num(self.argind)),
            "ARGC" => return Ok(Value::num(self.argc)),
            "ARGV" => return Ok(Value::Array(self.ensure_array("ARGV")?)),
            "ENVIRON" => return Err("environment access is unavailable".into()),
            _ => {}
        }
        if let Some(a) = self.array(name) {
            return Ok(Value::Array(a.clone()));
        }
        if let Some(v) = self.globals.get(name) {
            return Ok(v.clone());
        }
        Ok(Value::uninit())
    }


    fn resolve_target(&mut self, target: &Expr) -> Result<(Expr, f64), String> {
        match target {
            Expr::Var(name) => {
                let cur = self.get_var(name)?.to_num()?;
                Ok((Expr::Var(name.clone()), cur))
            }
            Expr::Field(idx) => {
                let i = field_index(self.eval(idx)?.to_num()?)?;
                let cur = self.get_field(i).to_num()?;
                Ok((Expr::Field(alloc::boxed::Box::new(Expr::Num(i as f64))), cur))
            }
            Expr::Index(arr, sub) => {
                let arr_name = match &**arr {
                    Expr::Var(n) => n.clone(),
                    _ => return Err("bad array assign".into()),
                };
                let k = self.subscript_key(sub)?;
                let a = self.ensure_array(&arr_name)?;
                let cur = {
                    let mut b = a.borrow_mut();
                    b.entry(k.clone()).or_insert_with(Value::uninit).to_num()?
                };
                Ok((
                    Expr::Index(
                        alloc::boxed::Box::new(Expr::Var(arr_name)),
                        alloc::boxed::Box::new(Expr::Str(k)),
                    ),
                    cur,
                ))
            }
            other => Err(format!("cannot assign to {:?}", other)),
        }
    }

    fn compound_assign(
        &mut self,
        target: &Expr,
        rhs_expr: &Expr,
        op: fn(f64, f64) -> Result<f64, String>,
    ) -> Result<Value, String> {
        let (pin, cur) = self.resolve_target(target)?;
        let rhs = self.eval(rhs_expr)?.to_num()?;
        let v = Value::num(op(cur, rhs)?);
        self.assign(&pin, v.clone())?;
        Ok(v)
    }

    fn inc_op(&mut self, target: &Expr, delta: f64, pre: bool) -> Result<Value, String> {
        let (pin, old) = self.resolve_target(target)?;
        let new_val = Value::num(old + delta);
        self.assign(&pin, new_val.clone())?;
        Ok(if pre { new_val } else { Value::num(old) })
    }

    fn assign(&mut self, target: &Expr, v: Value) -> Result<(), String> {
        v.as_scalar()?;
        match target {
            Expr::Var(name) => match name.as_str() {
                "NR" => self.nr = v.to_num()?,
                "NF" => {
                    let n = field_index(v.to_num()?)?;
                    self.nf = n as f64;
                    self.fields.truncate(n + 1);
                    if self.fields.len() < n + 1 {
                        self.fields.resize_with(n + 1, Scalar::empty);
                    }
                    self.rebuild_record();
                }
                "FNR" => self.fnr = v.to_num()?,
                "FS" => self.fs = self.conv_str(&v),
                "RT" => self.rt = self.conv_str(&v),
                "RS" => {
                    let value = encode(&self.conv_str(&v))?;
                    self.rs = match value.as_slice() {
                        [] => None,
                        [sep] => Some(*sep),
                        _ => {
                            return Err(
                                "regular-expression record separators are unsupported".into()
                            );
                        }
                    };
                }
                "OFS" => self.ofs = self.conv_str(&v),
                "ORS" => self.ors = self.conv_str(&v),
                "FILENAME" => self.filename = self.conv_str(&v),
                "SUBSEP" => self.subsep = self.conv_str(&v),
                "RSTART" => self.match_start = v.to_num()? as usize,
                "RLENGTH" => self.match_len = v.to_num()? as isize,
                "CONVFMT" => self.convfmt = self.conv_str(&v),
                "OFMT" => self.ofmt = self.conv_str(&v),
                "IGNORECASE" => {
                    let s = self.conv_str(&v);
                    let t = s.trim();
                    self.ignorecase =
                        !t.is_empty() && t.parse::<f64>().map(|n| n != 0.0).unwrap_or(true);
                    self.globals.insert(name.clone(), v);
                }
                "ARGIND" => self.argind = v.to_num()?,
                "ARGC" => self.argc = v.to_num()?,
                _ => {
                    if self.array(name).is_some() {
                        return Err(format!("used array {name} as scalar"));
                    }
                    if let Some(slot) = self.arrays.remove(name) {
                        slot.get_or_init(|| ArgumentKind::Scalar);
                    }
                    self.globals.insert(name.clone(), v);
                }
            },
            Expr::Field(idx) => {
                let i = field_index(self.eval(idx)?.to_num()?)?;
                if i == 0 {
                    let s = self.conv_str(&v);
                    self.set_record(&s)?;
                } else {
                    let sc = v.as_scalar()?.clone();
                    if self.fields.len() <= i {
                        self.fields.resize_with(i + 1, Scalar::empty);
                    }
                    self.fields[i] = sc;
                    if (i as f64) > self.nf {
                        self.nf = i as f64;
                    }
                    self.rebuild_record();
                }
            }
            Expr::Index(arr, sub) => {
                let arr_name = match &**arr {
                    Expr::Var(n) => n.clone(),
                    _ => return Err("bad array assign".into()),
                };
                let k = self.subscript_key(sub)?;
                let a = self.ensure_array(&arr_name)?;
                v.as_scalar()?;
                a.borrow_mut().insert(k, v);
            }
            other => return Err(format!("cannot assign to {:?}", other)),
        }
        Ok(())
    }

    fn call(&mut self, name: &str, args: &[Expr]) -> Result<Value, String> {
        if self.depth >= 32 {
            return Err("function nesting limit exceeded".into());
        }
        self.depth += 1;
        let result = self.call_inner(name, args);
        self.depth -= 1;
        result
    }
    fn call_inner(&mut self, name: &str, args: &[Expr]) -> Result<Value, String> {
        // user functions
        if let Some(fd) = self.funcs.get(name).cloned() {
            // Evaluate all arguments in caller scope before shadowing any parameter.
            let mut bindings = Vec::new();
            for arg in args {
                let value = self.eval(arg)?;
                let slot = match (&value, arg) {
                    (Value::Array(array), _) => {
                        Some(Rc::new(OnceCell::from(ArgumentKind::Array(array.clone()))))
                    }
                    (Value::Scalar(s), Expr::Var(n))
                        if s.uninit && !self.globals.contains_key(n) =>
                    {
                        Some(self.arrays.entry(n.clone()).or_default().clone())
                    }
                    _ => None,
                };
                bindings.push((value, slot));
            }
            let mut saved = Vec::new();
            let mut bindings = bindings.into_iter();
            for p in &fd.params {
                saved.push((p.clone(), self.globals.remove(p), self.arrays.remove(p)));
                if let Some((value, slot)) = bindings.next() {
                    if let Some(slot) = slot {
                        self.arrays.insert(p.clone(), slot);
                    } else {
                        self.globals.insert(p.clone(), value);
                    }
                }
            }
            let result = self.exec_stmt(&fd.body);
            for (name, scalar, array) in saved.into_iter().rev() {
                self.globals.remove(&name);
                self.arrays.remove(&name);
                if let Some(v) = scalar {
                    self.globals.insert(name.clone(), v);
                }
                if let Some(a) = array {
                    self.arrays.insert(name, a);
                }
            }
            return match result? {
                Flow::Return(v) => Ok(v.unwrap_or_else(Value::uninit)),
                Flow::Normal => Ok(Value::uninit()),
                flow @ (Flow::Next | Flow::Exit(_)) => {
                    self.unwind = Some(flow);
                    Err("function control transfer".into())
                }
                _ => Err("loop control outside a loop".into()),
            };
        }

        match name {
            "length" if args.len() <= 1 => {
                if args.is_empty() {
                    let v = self.get_field(0);
                    let s = self.conv_str_cow(&v);
                    let len = if s.is_ascii() { s.len() } else { s.chars().count() };
                    return Ok(Value::num(len as f64));
                }
                let v = self.eval(&args[0])?;
                if let Value::Array(a) = v {
                    return Ok(Value::num(a.borrow().len() as f64));
                }
                let s = self.conv_str_cow(&v);
                let len = if s.is_ascii() { s.len() } else { s.chars().count() };
                Ok(Value::num(len as f64))
            }
            "substr" => {
                if args.len() < 2 || args.len() > 3 {
                    return Err(format!(
                        "substr: expected 2 or 3 arguments, got {}",
                        args.len()
                    ));
                }
                let v = self.eval(&args[0])?;
                let s = self.conv_str_cow(&v);
                let start = self.eval(&args[1])?.to_num()? as i64;
                let len = if args.len() == 3 {
                    Some(self.eval(&args[2])?.to_num()? as i64)
                } else {
                    None
                };
                if s.is_ascii() {
                    let n = s.len() as i64;
                    let from = (start.saturating_sub(1)).max(0);
                    let to = match len {
                        Some(l) if l >= 0 => from.saturating_add(l).min(n),
                        Some(_) => from,
                        None => n,
                    };
                    if from >= n || to <= from {
                        return Ok(Value::str(""));
                    }
                    return Ok(Value::str(&s[from as usize..to as usize]));
                }
                let chars: Vec<char> = s.chars().collect();
                let n = chars.len() as i64;
                let from = (start.saturating_sub(1)).max(0);
                let to = match len {
                    Some(l) if l >= 0 => from.saturating_add(l).min(n),
                    Some(_) => from,
                    None => n,
                };
                if from >= n || to <= from {
                    return Ok(Value::str(""));
                }
                let out: String = chars[from as usize..to as usize].iter().collect();
                Ok(Value::str(out))
            }
            "index" if args.len() == 2 => {
                let v = self.eval(&args[0])?;
                let t = self.eval(&args[1])?;
                let s = self.conv_str_cow(&v);
                let t = self.conv_str_cow(&t);
                if t.is_empty() {
                    return Ok(Value::num(1.0));
                }
                match s.find(&*t) {
                    Some(i) => {
                        let cpos = if s.is_ascii() { i } else { s[..i].chars().count() };
                        Ok(Value::num(cpos as f64 + 1.0))
                    }
                    None => Ok(Value::num(0.0)),
                }
            }
            "split" => {
                if args.len() < 2 || args.len() > 3 {
                    return Err(format!(
                        "split: expected 2 or 3 arguments, got {}",
                        args.len()
                    ));
                }
                let v = self.eval(&args[0])?;
                let s = self.conv_str(&v);
                let arr_name = match &args[1] {
                    Expr::Var(n) => n.clone(),
                    _ => return Err("split: second arg must be array".into()),
                };
                let fs = if args.len() >= 3 {
                    // a regexp constant keeps its pattern, not its match result
                    self.regex_of(&args[2])?
                } else {
                    self.fs.clone()
                };
                let a = self.ensure_array(&arr_name)?;
                a.borrow_mut().clear();
                let parts = self.matcher.split(&s, &fs, self.ignorecase)?;
                for (i, p) in parts.iter().enumerate() {
                    a.borrow_mut().insert(
                        (i + 1).to_string(),
                        Value::Scalar(Scalar::from_input(p.clone())),
                    );
                }
                Ok(Value::num(parts.len() as f64))
            }

            "sub" | "gsub" | "gensub" => {
                let groups = name == "gensub";
                let required = if groups { 3 } else { 2 };
                if !(required..=required + 1).contains(&args.len()) {
                    return Err(format!("{name}: invalid argument count"));
                }
                let re = self.regex_of(&args[0])?;
                let repl = self.eval(&args[1])?.to_str()?;
                let occurrence = if groups {
                    let how = self.eval(&args[2])?;
                    if self.conv_str(&how).starts_with(['g', 'G']) {
                        None
                    } else {
                        let n = how.to_num()?;
                        if n <= 0.0 {
                            let message = format!(
                                "awk: warning: gensub: third argument `{}' treated as 1\n",
                                self.conv_str(&how)
                            );
                            rustbox_sys::write_fd(2, &encode(&message)?)?;
                        }
                        Some((n as usize).max(1))
                    }
                } else {
                    (name == "sub").then_some(1)
                };
                let record = Expr::Field(Box::new(Expr::Num(0.0)));
                let target = args.get(required).unwrap_or(&record);
                let value = self.eval(target)?;
                let text = self.conv_str(&value);
                let (out, count) =
                    self.matcher
                        .replace(&re, &text, &repl, self.ignorecase, occurrence, groups)?;
                if groups {
                    return Ok(Value::str(out));
                }
                if count != 0 {
                    self.assign(target, Value::str(out))?;
                }
                Ok(Value::num(count as f64))
            }
            "sprintf" => {
                let vals: Result<Vec<_>, _> = args.iter().map(|a| self.eval(a)).collect();
                let vals = vals?;
                Ok(Value::str(do_printf(&vals, &self.convfmt)?))
            }

            "int" if args.len() == 1 => {
                let n = self.eval(&args[0])?.to_num()?;
                Ok(Value::num(n - n % 1.0))
            }
            "tolower" if args.len() == 1 => {
                let v = self.eval(&args[0])?;
                Ok(Value::str(self.conv_str(&v).to_ascii_lowercase()))
            }
            "toupper" if args.len() == 1 => {
                let v = self.eval(&args[0])?;
                Ok(Value::str(self.conv_str(&v).to_ascii_uppercase()))
            }
            "match" if args.len() == 2 => {
                let text = self.eval(&args[0])?.to_str()?;
                let re = self.regex_of(&args[1])?;
                let m = self.matcher.find(&re, &text, self.ignorecase, 0)?;
                self.match_start = m.map_or(0, |(lo, _)| lo + 1);
                self.match_len = m.map_or(-1, |(lo, hi)| (hi - lo) as isize);
                Ok(Value::num(self.match_start as f64))
            }
            "system" if args.len() == 1 => {
                self.flush_stdout()?;
                let cmd = self.eval(&args[0])?.to_str()?;
                Ok(Value::num(
                    if self.generated.operation(&self.files, &cmd)? {
                        0.0
                    } else {
                        1.0
                    },
                ))
            }
            "close" if args.len() == 1 => {
                let path = self.eval(&args[0])?.to_str()?;
                if self.sort_pipe.as_ref().is_some_and(|(name, _)| name == &path)
                    && let Some((name, pipe)) = self.sort_pipe.take()
                {
                    self.generated.flush(&name, pipe)?;
                    return Ok(Value::num(0.0));
                }
                let input = self.getline_files.remove(&path).is_some();
                let output = self.generated.close(&path);
                Ok(Value::num(if input || output { 0.0 } else { -1.0 }))
            }
            "asort" | "asorti" => self.builtin_asort(name, args),
            "and" | "or" | "xor" | "lshift" | "rshift" | "compl" => {
                let valid = match name {
                    "compl" => args.len() == 1,
                    "lshift" | "rshift" => args.len() == 2,
                    _ => args.len() >= 2,
                };
                if !valid {
                    return Err(format!("{name}: invalid argument count"));
                }
                let mut bits = 0;
                for (i, arg) in args.iter().enumerate() {
                    let n = self.eval(arg)?.to_num()?;
                    if n < 0.0 {
                        return Err(format!("{name}: negative value not allowed"));
                    }
                    let v = n as u64;
                    bits = match (name, i) {
                        ("compl", _) => !v,
                        (_, 0) => v,
                        ("and", _) => bits & v,
                        ("or", _) => bits | v,
                        ("xor", _) => bits ^ v,
                        ("lshift", _) if v < 64 => bits << v,
                        ("rshift", _) if v < 64 => bits >> v,
                        _ => 0,
                    };
                }
                // gawk clears high bits until the result is exactly representable.
                let shift = bits.trailing_zeros().min(64 - f64::MANTISSA_DIGITS);
                let mask = ((1u64 << f64::MANTISSA_DIGITS) - 1) << shift;
                Ok(Value::num((bits & mask) as f64))
            }
            "strtonum" => {
                if args.len() != 1 {
                    return Err(format!("strtonum: expected 1 argument, got {}", args.len()));
                }
                let v = self.eval(&args[0])?;
                let s = self.conv_str(&v);
                Ok(Value::num(parse_strtonum(&s)))
            }
            "typeof" => {
                if args.len() != 1 {
                    return Err(format!("typeof: expected 1 argument, got {}", args.len()));
                }
                // a subscript that already holds a slot reports "unassigned"
                let existed = match &args[0] {
                    Expr::Index(arr, sub) => match &**arr {
                        Expr::Var(n) if self.array(n).is_some() => {
                            let k = self.subscript_key(sub).unwrap_or_default();
                            self.array(n).is_some_and(|a| a.borrow().contains_key(&k))
                        }
                        _ => false,
                    },
                    _ => false,
                };
                let v = self.eval(&args[0])?;
                let t = match &v {
                    Value::Array(_) => "array",
                    Value::Scalar(sc) if sc.uninit => match &args[0] {
                        Expr::Field(_) => "unassigned",
                        Expr::Var(n)
                            if matches!(
                                self.arrays.get(n).and_then(|s| s.get()),
                                Some(ArgumentKind::Scalar)
                            ) =>
                        {
                            "unassigned"
                        }
                        Expr::Index(..) if existed => "unassigned",
                        _ => "untyped",
                    },
                    Value::Scalar(sc) if sc.numval => "number",
                    Value::Scalar(sc) if sc.strnum => "strnum",
                    Value::Scalar(_) => "string",
                };
                Ok(Value::str(t))
            }
            "isarray" => {
                if args.len() != 1 {
                    return Err(format!("isarray: expected 1 argument, got {}", args.len()));
                }
                let v = self.eval(&args[0])?;
                Ok(Value::num(if v.is_array() { 1.0 } else { 0.0 }))
            }
            "getline" if !args.is_empty() => self.builtin_getline(args),
            other => Err(format!("unknown function {}", other)),
        }
    }

    /// getline [var] [< file | | cmd] - returns 1 ok, 0 EOF, -1 error.
    fn builtin_getline(&mut self, args: &[Expr]) -> Result<Value, String> {
        let target = args[0].clone();
        let (kind, src) = if args.len() > 1 {
            match &args[1] {
                Expr::Call(op, a) if op == "<" => ("file", a[0].clone()),
                Expr::Call(op, a) if op == "|" => ("cmd", a[0].clone()),
                _ => ("stdin", Expr::Num(0.0)),
            }
        } else {
            ("stdin", Expr::Num(0.0))
        };

        let line = if kind == "cmd" {
            return Err("shell pipes are unavailable".into());
        } else if kind == "file" {
            let path = self.eval(&src)?.to_str()?;
            if !self.getline_files.contains_key(&path) {
                let Ok(reader) = self
                    .generated
                    .read(&path)
                    .map_or_else(|| self.files.open(&path), Ok)
                else {
                    return Ok(Value::num(-1.0));
                };
                self.getline_files.insert(path.clone(), reader);
            }
            self.getline_files
                .get_mut(&path)
                .unwrap()
                .record(self.rs, &mut self.rt)?
        } else {
            self.flush_stdout()?;
            self.main_record()?
        };
        let Some(line) = line else {
            return Ok(Value::num(0.0));
        };
        if matches!(&target,Expr::Var(n) if n=="$0") {
            self.set_record(&line)?
        } else {
            self.assign(&target, Value::Scalar(Scalar::from_input(line)))?
        }
        Ok(Value::num(1.0))
    }
    fn builtin_asort(&mut self, name: &str, args: &[Expr]) -> Result<Value, String> {
        if args.is_empty() || args.len() > 2 {
            return Err(format!(
                "{}: expected 1 or 2 arguments, got {}",
                name,
                args.len()
            ));
        }
        let src_name = match &args[0] {
            Expr::Var(n) => n.clone(),
            _ => return Err(format!("{}: first argument must be an array", name)),
        };
        let dst_name = if args.len() == 2 {
            match &args[1] {
                Expr::Var(n) => n.clone(),
                _ => return Err(format!("{}: second argument must be an array", name)),
            }
        } else {
            src_name.clone()
        };
        let src = self.ensure_array(&src_name)?;
        let mut entries: Vec<(String, Value)> = src
            .borrow()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let n = entries.len();
        if name == "asort" {
            entries.sort_by(|a, b| match (&a.1, &b.1) {
                (Value::Scalar(x), Value::Scalar(y)) => crate::value::cmp_scalar(x, y),
                _ => core::cmp::Ordering::Equal,
            });
        } else {
            // asorti: the index strings become the values of the result
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let dst = self.ensure_array(&dst_name)?;
        dst.borrow_mut().clear();
        for (i, (k, v)) in entries.into_iter().enumerate() {
            let out = if name == "asort" { v } else { Value::str(k) };
            dst.borrow_mut().insert((i + 1).to_string(), out);
        }
        Ok(Value::num(n as f64))
    }
}

fn default_print() -> Stmt {
    Stmt::Print(vec![Expr::Field(Box::new(Expr::Num(0.0)))], None)
}
pub(super) fn operand_assign(s: &str) -> Option<(String, String)> {
    let b = s.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    if i >= b.len() || b[i] != b'=' {
        return None;
    }
    Some((s[..i].to_string(), s[i + 1..].to_string()))
}

fn power(mut base: f64, exp: f64) -> Result<f64, String> {
    if !exp.is_finite() || exp % 1.0 != 0.0 || exp.abs() > i32::MAX as f64 {
        return Err("non-integral or oversized exponent".into());
    }
    let mut n = exp.abs() as u32;
    let mut value = 1.0;
    while n != 0 {
        if n & 1 == 1 {
            value *= base
        }
        base *= base;
        n >>= 1;
    }
    Ok(if exp < 0.0 { 1.0 / value } else { value })
}

fn field_index(n: f64) -> Result<usize, String> {
    if !(0.0..=1048576.0).contains(&n) {
        return Err("field number outside supported range".into());
    }
    Ok(n as usize)
}
