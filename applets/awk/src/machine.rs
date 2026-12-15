use alloc::{
    borrow::Cow,
    boxed::Box,
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{cell::OnceCell, cmp::Ordering};

use crate::{
    format::{do_printf, parse_strtonum, sstr, sstr_cow},
    io::{Files, Lines, decode, encode, encode_cow},
    matcher::Matcher,
    value::{ArrayRef, Scalar, Value, cmp_scalar, is_numlike, unescape},
};
use rustbox_awk_syntax::ast::{self, Expr, FuncDef, Pattern, Redir, Rule, Stmt};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Special {
    Nr,
    Nf,
    Fnr,
    Fs,
    Rt,
    Rs,
    Ofs,
    Ors,
    Filename,
    Subsep,
    Rstart,
    Rlength,
    Convfmt,
    Ofmt,
    Ignorecase,
    Argind,
    Argc,
    Length,
}

impl Special {
    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "NR" => Self::Nr,
            "NF" => Self::Nf,
            "FNR" => Self::Fnr,
            "FS" => Self::Fs,
            "RT" => Self::Rt,
            "RS" => Self::Rs,
            "OFS" => Self::Ofs,
            "ORS" => Self::Ors,
            "FILENAME" => Self::Filename,
            "SUBSEP" => Self::Subsep,
            "RSTART" => Self::Rstart,
            "RLENGTH" => Self::Rlength,
            "CONVFMT" => Self::Convfmt,
            "OFMT" => Self::Ofmt,
            "IGNORECASE" => Self::Ignorecase,
            "ARGIND" => Self::Argind,
            "ARGC" => Self::Argc,
            "length" => Self::Length,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy)]
enum VarRef {
    Spec(Special),
    Slot(u16),
}

#[derive(Clone, Copy)]
enum MathOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
}

impl MathOp {
    fn apply(self, a: f64, b: f64) -> Result<f64, String> {
        match self {
            Self::Add => Ok(a + b),
            Self::Sub => Ok(a - b),
            Self::Mul => Ok(a * b),
            Self::Div if b == 0.0 => Err("division by zero attempted".into()),
            Self::Div => Ok(a / b),
            Self::Mod if b == 0.0 => Err("division by zero attempted in %".into()),
            Self::Mod => Ok(a % b),
            Self::Pow => power(a, b),
        }
    }
}

#[derive(Clone, Copy)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl CmpOp {
    fn test(self, o: Ordering) -> bool {
        match self {
            Self::Lt => o == Ordering::Less,
            Self::Le => o != Ordering::Greater,
            Self::Gt => o == Ordering::Greater,
            Self::Ge => o != Ordering::Less,
            Self::Eq => o == Ordering::Equal,
            Self::Ne => o != Ordering::Equal,
        }
    }
}

#[derive(Clone)]
enum VExpr {
    Num(f64),
    Str(String),
    Regex(String),
    Var(VarRef),
    Field(Box<VExpr>),
    Sublist(Vec<VExpr>),
    Index(VarRef, Box<VExpr>),
    BadIndex,
    Assign(Option<MathOp>, Box<VExpr>, Box<VExpr>),
    Inc { target: Box<VExpr>, delta: f64, pre: bool },
    Neg(Box<VExpr>),
    Not(Box<VExpr>),
    Math(MathOp, Box<VExpr>, Box<VExpr>),
    Concat(Box<VExpr>, Box<VExpr>),
    Cmp(CmpOp, Box<VExpr>, Box<VExpr>),
    Match { neg: bool, text: Box<VExpr>, pat: Box<VExpr> },
    Logic { is_or: bool, lhs: Box<VExpr>, rhs: Box<VExpr> },
    Ternary(Box<VExpr>, Box<VExpr>, Box<VExpr>),
    InArray(Box<VExpr>, u16),
    CallUser(u16, Vec<VExpr>),
    CallBuiltin(String, Vec<VExpr>),
}

#[derive(Clone)]
enum VRedir {
    Trunc(VExpr),
    Append(VExpr),
    Pipe(VExpr),
}

#[derive(Clone)]
enum VStmt {
    Empty,
    Block(Vec<VStmt>),
    Expr(VExpr),
    If(VExpr, Box<VStmt>, Option<Box<VStmt>>),
    While(VExpr, Box<VStmt>),
    DoWhile(Box<VStmt>, VExpr),
    For(Option<Box<VStmt>>, Option<VExpr>, Option<Box<VStmt>>, Box<VStmt>),
    ForIn(Vec<VarRef>, u16, Box<VStmt>),
    Break,
    Continue,
    Next,
    Nextfile,
    Exit(Option<VExpr>),
    Return(Option<VExpr>),
    Delete(u16, Option<VExpr>),
    Print(Vec<VExpr>, Option<VRedir>),
    Printf(Vec<VExpr>, Option<VRedir>),
}

#[derive(Clone)]
enum VPat {
    Begin,
    End,
    Always,
    Expr(VExpr),
    Range(VExpr, VExpr),
}

#[derive(Clone)]
struct VRule {
    pat: VPat,
    act: VStmt,
}

#[derive(Clone)]
struct VFunc {
    params: Rc<[u16]>,
    body: Rc<VStmt>,
}

struct Compiler {
    sym_map: rustbox_primitive_core::fxhash::FxMap<String, u16>,
    sym_names: Vec<String>,
    fn_map: rustbox_primitive_core::fxhash::FxMap<String, u16>,
}

impl Compiler {
    fn new(funcs: &[FuncDef]) -> Self {
        let mut fn_map = rustbox_primitive_core::fxhash::FxMap::with_capacity(funcs.len());
        for (idx, f) in funcs.iter().enumerate() {
            fn_map.insert(f.name.clone(), idx as u16);
        }
        let mut c = Self {
            sym_map: rustbox_primitive_core::fxhash::FxMap::new(),
            sym_names: Vec::new(),
            fn_map,
        };
        c.intern("ARGV");
        c
    }

    fn intern(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.sym_map.get(name) {
            return id;
        }
        let id = self.sym_names.len() as u16;
        self.sym_names.push(String::from(name));
        self.sym_map.insert(String::from(name), id);
        id
    }

    fn var_ref(&mut self, name: &str) -> VarRef {
        Special::from_name(name).map_or_else(|| VarRef::Slot(self.intern(name)), VarRef::Spec)
    }

    fn expr(&mut self, e: &Expr) -> VExpr {
        match e {
            Expr::Num(n) => VExpr::Num(*n),
            Expr::Str(s) => VExpr::Str(s.clone()),
            Expr::Regex(r) => VExpr::Regex(r.clone()),
            Expr::Var(n) => VExpr::Var(self.var_ref(n)),
            Expr::Field(i) => VExpr::Field(Box::new(self.expr(i))),
            Expr::Sublist(xs) => VExpr::Sublist(xs.iter().map(|x| self.expr(x)).collect()),
            Expr::Index(arr, idx) => match &**arr {
                Expr::Var(n) => VExpr::Index(self.var_ref(n), Box::new(self.expr(idx))),
                _ => VExpr::BadIndex,
            },
            Expr::Assign(t, r) => VExpr::Assign(None, Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::PlusAssign(t, r) => VExpr::Assign(Some(MathOp::Add), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::MinusAssign(t, r) => VExpr::Assign(Some(MathOp::Sub), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::MulAssign(t, r) => VExpr::Assign(Some(MathOp::Mul), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::DivAssign(t, r) => VExpr::Assign(Some(MathOp::Div), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::ModAssign(t, r) => VExpr::Assign(Some(MathOp::Mod), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::PowAssign(t, r) => VExpr::Assign(Some(MathOp::Pow), Box::new(self.expr(t)), Box::new(self.expr(r))),
            Expr::PostInc(t) => VExpr::Inc { target: Box::new(self.expr(t)), delta: 1.0, pre: false },
            Expr::PostDec(t) => VExpr::Inc { target: Box::new(self.expr(t)), delta: -1.0, pre: false },
            Expr::PreInc(t) => VExpr::Inc { target: Box::new(self.expr(t)), delta: 1.0, pre: true },
            Expr::PreDec(t) => VExpr::Inc { target: Box::new(self.expr(t)), delta: -1.0, pre: true },
            Expr::Neg(a) => VExpr::Neg(Box::new(self.expr(a))),
            Expr::Not(a) => VExpr::Not(Box::new(self.expr(a))),
            Expr::Add(a, b) => VExpr::Math(MathOp::Add, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Sub(a, b) => VExpr::Math(MathOp::Sub, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Mul(a, b) => VExpr::Math(MathOp::Mul, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Div(a, b) => VExpr::Math(MathOp::Div, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Mod(a, b) => VExpr::Math(MathOp::Mod, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Pow(a, b) => VExpr::Math(MathOp::Pow, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Concat(a, b) => VExpr::Concat(Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Lt(a, b) => VExpr::Cmp(CmpOp::Lt, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Le(a, b) => VExpr::Cmp(CmpOp::Le, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Gt(a, b) => VExpr::Cmp(CmpOp::Gt, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Ge(a, b) => VExpr::Cmp(CmpOp::Ge, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Eq(a, b) => VExpr::Cmp(CmpOp::Eq, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Ne(a, b) => VExpr::Cmp(CmpOp::Ne, Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::Match(a, b) => VExpr::Match { neg: false, text: Box::new(self.expr(a)), pat: Box::new(self.expr(b)) },
            Expr::NoMatch(a, b) => VExpr::Match { neg: true, text: Box::new(self.expr(a)), pat: Box::new(self.expr(b)) },
            Expr::And(a, b) => VExpr::Logic { is_or: false, lhs: Box::new(self.expr(a)), rhs: Box::new(self.expr(b)) },
            Expr::Or(a, b) => VExpr::Logic { is_or: true, lhs: Box::new(self.expr(a)), rhs: Box::new(self.expr(b)) },
            Expr::Ternary(c, a, b) => VExpr::Ternary(Box::new(self.expr(c)), Box::new(self.expr(a)), Box::new(self.expr(b))),
            Expr::InArray(i, arr) => VExpr::InArray(Box::new(self.expr(i)), self.intern(arr)),
            Expr::Call(name, args) => {
                let cargs: Vec<VExpr> = args.iter().map(|a| self.expr(a)).collect();
                if let Some(&fid) = self.fn_map.get(name) {
                    VExpr::CallUser(fid, cargs)
                } else {
                    VExpr::CallBuiltin(name.clone(), cargs)
                }
            }
        }
    }

    fn redir(&mut self, r: &Redir) -> VRedir {
        match r {
            Redir::Trunc(e) => VRedir::Trunc(self.expr(e)),
            Redir::Append(e) => VRedir::Append(self.expr(e)),
            Redir::Pipe(e) => VRedir::Pipe(self.expr(e)),
        }
    }

    fn stmt(&mut self, s: &Stmt) -> VStmt {
        match s {
            Stmt::Empty => VStmt::Empty,
            Stmt::Block(xs) => VStmt::Block(xs.iter().map(|x| self.stmt(x)).collect()),
            Stmt::Expr(e) => VStmt::Expr(self.expr(e)),
            Stmt::If(c, t, f) => VStmt::If(
                self.expr(c),
                Box::new(self.stmt(t)),
                f.as_ref().map(|x| Box::new(self.stmt(x))),
            ),
            Stmt::While(c, b) => VStmt::While(self.expr(c), Box::new(self.stmt(b))),
            Stmt::DoWhile(b, c) => VStmt::DoWhile(Box::new(self.stmt(b)), self.expr(c)),
            Stmt::For(i, c, st, b) => VStmt::For(
                i.as_ref().map(|x| Box::new(self.stmt(x))),
                c.as_ref().map(|x| self.expr(x)),
                st.as_ref().map(|x| Box::new(self.stmt(x))),
                Box::new(self.stmt(b)),
            ),
            Stmt::ForIn(vars, arr, b) => VStmt::ForIn(
                vars.iter().map(|v| self.var_ref(v)).collect(),
                self.intern(arr),
                Box::new(self.stmt(b)),
            ),
            Stmt::Break => VStmt::Break,
            Stmt::Continue => VStmt::Continue,
            Stmt::Next => VStmt::Next,
            Stmt::Nextfile => VStmt::Nextfile,
            Stmt::Exit(e) => VStmt::Exit(e.as_ref().map(|x| self.expr(x))),
            Stmt::Return(e) => VStmt::Return(e.as_ref().map(|x| self.expr(x))),
            Stmt::Delete(name, idx) => VStmt::Delete(self.intern(name), idx.as_ref().map(|x| self.expr(x))),
            Stmt::Print(args, r) => VStmt::Print(
                args.iter().map(|a| self.expr(a)).collect(),
                r.as_ref().map(|x| self.redir(x)),
            ),
            Stmt::Printf(args, r) => VStmt::Printf(
                args.iter().map(|a| self.expr(a)).collect(),
                r.as_ref().map(|x| self.redir(x)),
            ),
        }
    }
}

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

#[derive(Clone, Default)]
struct Slot {
    scalar: Option<Value>,
    cell: Option<Rc<OnceCell<ArgumentKind>>>,
}

enum ResolvedTarget {
    Var(VarRef),
    Field(usize),
    Index(u16, String),
}

pub struct Interp {
    sym_map: rustbox_primitive_core::fxhash::FxMap<String, u16>,
    sym_names: Vec<String>,
    slots: Vec<Slot>,
    argv_slot: u16,
    fields: Vec<Scalar>,
    funcs: Rc<[VFunc]>,
    rules: Rc<[VRule]>,
    rng_active: Vec<bool>,
    stdout_buf: Vec<u8>,
    nr: f64,
    fnr: f64,
    nf: f64,
    fs: String,
    rs: Option<u8>,
    rt: String,
    ofs: String,
    ors: String,
    filename: String,
    subsep: String,
    convfmt: String,
    ofmt: String,
    ignorecase: bool,
    ignorecase_val: Option<Value>,
    argind: f64,
    argc: f64,
    exit_code: Option<i32>,
    unwind: Option<Flow>,
    next_arg: usize,
    had_input: bool,
    files: Files,
    input: Option<Lines>,
    pub generated: crate::generated::Generated,
    sort_pipe: Option<(String, crate::sort::Pipe)>,
    input_pipe: Option<(String, Lines)>,
    seed: u32,
    random: u32,
    getline_files: rustbox_primitive_core::fxhash::FxMap<String, Lines>,
    matcher: Matcher,
    depth: u8,
    nextfile: bool,
    match_start: usize,
    match_len: isize,
}

impl Interp {
    pub fn new(funcs: Vec<FuncDef>, rules: Vec<Rule>, files: Files) -> Self {
        let mut comp = Compiler::new(&funcs);
        let argv_slot = comp.intern("ARGV");
        let cfuncs: Vec<VFunc> = funcs
            .iter()
            .map(|f| VFunc {
                params: f.params.iter().map(|p| comp.intern(p)).collect(),
                body: Rc::new(comp.stmt(&f.body)),
            })
            .collect();
        let default_act = ast::Stmt::Print(vec![Expr::Field(Box::new(Expr::Num(0.0)))], None);
        let crules: Vec<VRule> = rules
            .iter()
            .map(|r| VRule {
                pat: match &r.pattern {
                    None => VPat::Always,
                    Some(Pattern::Begin) => VPat::Begin,
                    Some(Pattern::End) => VPat::End,
                    Some(Pattern::Expr(e)) => VPat::Expr(comp.expr(e)),
                    Some(Pattern::Range(a, b)) => VPat::Range(comp.expr(a), comp.expr(b)),
                },
                act: comp.stmt(r.action.as_ref().unwrap_or(&default_act)),
            })
            .collect();
        let nrules = crules.len();
        let nslots = comp.sym_names.len();
        Self {
            sym_map: comp.sym_map,
            sym_names: comp.sym_names,
            slots: vec![Slot::default(); nslots],
            argv_slot,
            fields: vec![Scalar::empty()],
            funcs: cfuncs.into(),
            rules: crules.into(),
            rng_active: vec![false; nrules],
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
            ignorecase_val: None,
            argind: 0.0,
            argc: 1.0,
            exit_code: None,
            unwind: None,
            next_arg: 1,
            had_input: false,
            files,
            input: None,
            generated: Default::default(),
            sort_pipe: None,
            input_pipe: None,
            seed: 1,
            random: 1,
            getline_files: rustbox_primitive_core::fxhash::FxMap::new(),
            matcher: Matcher::default(),
            depth: 0,
            nextfile: false,
            match_start: 0,
            match_len: 0,
        }
    }

    fn intern_runtime(&mut self, name: &str) -> VarRef {
        if let Some(sp) = Special::from_name(name) {
            return VarRef::Spec(sp);
        }
        if let Some(&id) = self.sym_map.get(name) {
            return VarRef::Slot(id);
        }
        let id = self.sym_names.len() as u16;
        self.sym_names.push(String::from(name));
        self.sym_map.insert(String::from(name), id);
        self.slots.push(Slot::default());
        VarRef::Slot(id)
    }

    pub fn set_var(&mut self, name: &str, v: Value) -> Result<(), String> {
        if name == "ENVIRON" {
            return Err("cannot assign to ENVIRON".into());
        }
        let vr = self.intern_runtime(name);
        self.assign_var(vr, v)
    }

    pub fn set_args(&mut self, argv0: &str, operands: &[String]) -> Result<(), String> {
        // Snapshot only for programs that reference the array. AWK updates stay local.
        if let Some(&id) = self.sym_map.get("ENVIRON") {
            let env = self.ensure_array(id)?;
            let mut env = env.borrow_mut();
            rustbox_sys::primitives::Sys::for_each_env(|key, value| {
                env.insert(decode(key), Value::Scalar(Scalar::from_input(decode(value))));
            });
        }
        self.argc = (operands.len() + 1) as f64;
        let base = argv0.rsplit('/').next().unwrap_or(argv0);
        let a = self.ensure_array(self.argv_slot)?;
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
        let res = self.run_edge(false);
        self.phase(res)?;
        if self.exit_code.is_none() && self.rules.iter().any(|r| !matches!(r.pat, VPat::Begin)) {
            while let Some(record) = self.main_record()? {
                self.set_record(&record)?;
                let res = self.exec_main_rules();
                match self.unwind.take() {
                    Some(Flow::Next) => {}
                    Some(Flow::Exit(code)) => self.exit_code = Some(code),
                    _ => {
                        res?;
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
        let res = self.run_edge(true);
        self.phase(res)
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
                    .ensure_array(self.argv_slot)?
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
                    self.set_var(&key, Value::Scalar(Scalar::from_input(unescape(&val))))?;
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

    fn run_edge(&mut self, is_end: bool) -> Result<(), String> {
        for rule in self.rules.clone().iter() {
            let hit = if is_end {
                matches!(rule.pat, VPat::End)
            } else {
                matches!(rule.pat, VPat::Begin)
            };
            if hit && let Flow::Exit(c) = self.exec_stmt(&rule.act)? {
                self.exit_code = Some(c);
                return Ok(());
            }
        }
        Ok(())
    }

    fn set_record(&mut self, rec: &str) -> Result<(), String> {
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

    fn rebuild_record(&mut self) {
        let nf = self.nf as usize;
        let mut out = String::new();
        for i in 1..=nf {
            if i > 1 {
                out.push_str(&self.ofs);
            }
            let f = self.get_field(i);
            out.push_str(&self.conv_str_cow(&f));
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
            match &rule.pat {
                VPat::Begin | VPat::End => continue,
                VPat::Always => {}
                VPat::Expr(e) => {
                    let v = self.eval(e)?;
                    if !self.truthy(&v) {
                        continue;
                    }
                }
                VPat::Range(a, b) => {
                    if !self.rng_active[idx] {
                        let start = self.eval(a)?;
                        if !self.truthy(&start) {
                            continue;
                        }
                        self.rng_active[idx] = true;
                    }
                    let end = self.eval(b)?;
                    if self.truthy(&end) {
                        self.rng_active[idx] = false;
                    }
                }
            }
            match self.exec_stmt(&rule.act)? {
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
        if is_numlike(s) {
            s.num() != 0.0
        } else {
            !s.as_str().is_empty()
        }
    }

    fn match_re(&mut self, pattern: &str, text: &str) -> Result<bool, String> {
        Ok(self.matcher.find(pattern, text, self.ignorecase, 0)?.is_some())
    }

    fn exec_stmt(&mut self, st: &VStmt) -> Result<Flow, String> {
        match st {
            VStmt::Empty => Ok(Flow::Normal),
            VStmt::Block(list) => {
                for s in list {
                    match self.exec_stmt(s)? {
                        Flow::Normal => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            VStmt::Expr(VExpr::Assign(None, target, value)) => {
                if let (VExpr::Var(VarRef::Slot(sid)), VExpr::Concat(lhs, rhs)) = (&**target, &**value)
                    && matches!(&**lhs, VExpr::Var(VarRef::Slot(id)) if id == sid)
                    && self.slots[*sid as usize].cell.is_none()
                    && (matches!(&**rhs, VExpr::Str(_) | VExpr::Num(_) | VExpr::Var(_))
                        || matches!(&**rhs, VExpr::Field(i) if matches!(&**i, VExpr::Num(_))))
                    && let Some(Value::Scalar(sc)) = &self.slots[*sid as usize].scalar
                    && !sc.numval
                    && !sc.uninit
                {
                    let tail;
                    let text = match &**rhs {
                        VExpr::Str(s) => Cow::Borrowed(s.as_str()),
                        _ => {
                            tail = self.eval(rhs)?;
                            self.conv_str_cow(&tail)
                        }
                    };
                    if let Some(Value::Scalar(sc)) = &mut self.slots[*sid as usize].scalar {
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
            VStmt::Expr(e) => {
                self.eval(e)?;
                Ok(Flow::Normal)
            }
            VStmt::If(c, t, f) => {
                let cv = self.eval(c)?;
                if self.truthy(&cv) {
                    self.exec_stmt(t)
                } else if let Some(f) = f {
                    self.exec_stmt(f)
                } else {
                    Ok(Flow::Normal)
                }
            }
            VStmt::While(c, body) => {
                loop {
                    let cv = self.eval(c)?;
                    if !self.truthy(&cv) {
                        break;
                    }
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::Normal => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            VStmt::DoWhile(body, c) => {
                loop {
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::Normal => {}
                        other => return Ok(other),
                    }
                    let cv = self.eval(c)?;
                    if !self.truthy(&cv) {
                        break;
                    }
                }
                Ok(Flow::Normal)
            }
            VStmt::For(init, cond, step, body) => {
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
                        Flow::Continue | Flow::Normal => {}
                        other => return Ok(other),
                    }
                    if let Some(step) = step {
                        self.exec_stmt(step)?;
                    }
                }
                Ok(Flow::Normal)
            }
            VStmt::ForIn(vars, arr_id, body) => {
                let arr = self.ensure_array(*arr_id)?;
                let mut keys: Vec<String> = arr.borrow().keys().cloned().collect();
                keys.sort();
                for k in keys {
                    for &vr in vars {
                        self.assign_var(vr, Value::str(k.clone()))?;
                    }
                    match self.exec_stmt(body)? {
                        Flow::Break => break,
                        Flow::Continue | Flow::Normal => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            VStmt::Break => Ok(Flow::Break),
            VStmt::Continue => Ok(Flow::Continue),
            VStmt::Next => Ok(Flow::Next),
            VStmt::Nextfile => {
                self.nextfile = true;
                Ok(Flow::Next)
            }
            VStmt::Exit(e) => {
                let c = if let Some(e) = e { self.eval(e)?.to_num()? as i32 } else { 0 };
                Ok(Flow::Exit(c))
            }
            VStmt::Return(e) => {
                let v = if let Some(e) = e { Some(self.eval(e)?) } else { None };
                Ok(Flow::Return(v))
            }
            VStmt::Delete(sid, idx) => {
                if self.slots[*sid as usize].scalar.is_some() {
                    return Err(format!("attempt to delete scalar variable {}", self.sym_names[*sid as usize]));
                }
                if let Some(idx) = idx {
                    let k = self.subscript_key(idx)?;
                    let a = self.ensure_array(*sid)?;
                    a.borrow_mut().remove(&k);
                } else if let Some(a) = self.array(*sid) {
                    a.borrow_mut().clear();
                } else {
                    self.ensure_array(*sid)?;
                }
                Ok(Flow::Normal)
            }
            VStmt::Print(args, redir) => {
                let mut out = String::new();
                if args.is_empty() {
                    let v = self.get_field(0);
                    out.push_str(&sstr_cow(&v, &self.ofmt));
                } else {
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            out.push_str(&self.ofs);
                        }
                        let v = self.eval(a)?;
                        v.as_scalar()?;
                        out.push_str(&sstr_cow(&v, &self.ofmt));
                    }
                }
                out.push_str(&self.ors);
                self.emit(out, redir)?;
                Ok(Flow::Normal)
            }
            VStmt::Printf(args, redir) => {
                let vals: Result<Vec<_>, _> = args.iter().map(|a| self.eval(a)).collect();
                let out = do_printf(&vals?, &self.convfmt)?;
                self.emit(out, redir)?;
                Ok(Flow::Normal)
            }
        }
    }

    fn emit(&mut self, s: String, redir: &Option<VRedir>) -> Result<(), String> {
        let fd = match redir {
            None => 1,
            Some(VRedir::Trunc(e) | VRedir::Append(e)) => match self.eval(e)?.to_str()?.as_str() {
                "/dev/stdout" => 1,
                "/dev/stderr" => 2,
                name if matches!(redir, Some(VRedir::Trunc(_))) => {
                    return self.generated.append(name, &encode_cow(&s)?);
                }
                _ => return Err("append redirection outside stdout/stderr".into()),
            },
            Some(VRedir::Pipe(e)) => {
                let name = self.eval(e)?.to_str()?;
                if self.sort_pipe.is_none() {
                    let command = name.split_once(" > ").map_or(name.as_str(), |p| p.0);
                    let pipe = crate::sort::Pipe::new(command)?;
                    self.sort_pipe = Some((name.clone(), pipe));
                }
                let (_, pipe) = self
                    .sort_pipe
                    .as_mut()
                    .filter(|(k, _)| k == &name)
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

    fn eval(&mut self, e: &VExpr) -> Result<Value, String> {
        match e {
            VExpr::Num(n) => Ok(Value::num(*n)),
            VExpr::Str(s) => Ok(Value::str(s.clone())),
            VExpr::Regex(r) => {
                let rec = self.get_field(0).to_str()?;
                Ok(Value::num(if self.match_re(r, &rec)? { 1.0 } else { 0.0 }))
            }
            VExpr::Var(vr) => self.get_var(*vr),
            VExpr::Field(idx) => {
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
            VExpr::Sublist(list) => {
                let mut out = String::new();
                for (i, e) in list.iter().enumerate() {
                    if i > 0 {
                        out.push_str(&self.subsep);
                    }
                    let v = self.eval(e)?;
                    out.push_str(&self.conv_str_cow(&v));
                }
                Ok(Value::str(out))
            }
            VExpr::BadIndex => Err("subscript of non-array".into()),
            VExpr::Index(vr, idx) => {
                let VarRef::Slot(sid) = *vr else {
                    return Err("used special scalar as array".into());
                };
                let k = self.subscript_key(idx)?;
                let a = self.ensure_array(sid)?;
                let mut b = a.borrow_mut();
                Ok(b.get_or_insert_with(k, Value::uninit).clone())
            }
            VExpr::Assign(None, t, r) => {
                let v = self.eval(r)?;
                self.assign(t, v.clone())?;
                Ok(v)
            }
            VExpr::Assign(Some(op), t, r) => {
                let (pin, cur) = self.resolve_target(t)?;
                let rhs = self.eval(r)?.to_num()?;
                let v = Value::num(op.apply(cur, rhs)?);
                self.assign_resolved(pin, v.clone())?;
                Ok(v)
            }
            VExpr::Inc { target, delta, pre } => {
                let (pin, old) = self.resolve_target(target)?;
                let new_val = Value::num(old + *delta);
                self.assign_resolved(pin, new_val.clone())?;
                Ok(if *pre { new_val } else { Value::num(old) })
            }
            VExpr::Neg(a) => Ok(Value::num(-self.eval(a)?.to_num()?)),
            VExpr::Not(a) => {
                let v = self.eval(a)?;
                Ok(Value::num(if self.truthy(&v) { 0.0 } else { 1.0 }))
            }
            VExpr::Math(op, a, b) => {
                let x = self.eval(a)?.to_num()?;
                let y = self.eval(b)?.to_num()?;
                Ok(Value::num(op.apply(x, y)?))
            }
            VExpr::Concat(a, b) => {
                let x = self.eval(a)?;
                let y = self.eval(b)?;
                let sx = self.conv_str_cow(&x);
                let sy = self.conv_str_cow(&y);
                let mut s = String::with_capacity(sx.len() + sy.len());
                s.push_str(&sx);
                s.push_str(&sy);
                Ok(Value::str(s))
            }
            VExpr::Cmp(cop, a, b) => {
                let mut x = self.eval(a)?;
                let mut y = self.eval(b)?;
                if x.is_array() || y.is_array() {
                    return Err("comparison with array".into());
                }
                if !x.as_scalar()?.uninit && !y.as_scalar()?.uninit {
                    let xn = is_numlike(x.as_scalar()?);
                    let yn = is_numlike(y.as_scalar()?);
                    if xn && !yn {
                        x = Value::str(self.conv_str(&x));
                    } else if yn && !xn {
                        y = Value::str(self.conv_str(&y));
                    }
                }
                let ord = cmp_scalar(x.as_scalar()?, y.as_scalar()?);
                Ok(Value::num(if cop.test(ord) { 1.0 } else { 0.0 }))
            }
            VExpr::Match { neg, text, pat } => {
                let x = self.eval(text)?;
                let s = self.conv_str(&x);
                let re = self.regex_of(pat)?;
                let hit = self.match_re(&re, &s)?;
                Ok(Value::num(if hit ^ *neg { 1.0 } else { 0.0 }))
            }
            VExpr::Logic { is_or, lhs, rhs } => {
                let x = self.eval(lhs)?;
                if self.truthy(&x) == *is_or {
                    return Ok(Value::num(if *is_or { 1.0 } else { 0.0 }));
                }
                let y = self.eval(rhs)?;
                Ok(Value::num(if self.truthy(&y) { 1.0 } else { 0.0 }))
            }
            VExpr::Ternary(c, a, b) => {
                let v = self.eval(c)?;
                if self.truthy(&v) { self.eval(a) } else { self.eval(b) }
            }
            VExpr::InArray(idx, sid) => {
                let iv = self.eval(idx)?;
                let k = self.conv_str(&iv);
                let a = self.ensure_array(*sid)?;
                Ok(Value::num(if a.borrow().contains_key(&k) { 1.0 } else { 0.0 }))
            }
            VExpr::CallUser(fid, args) => self.call_user(*fid, args),
            VExpr::CallBuiltin(name, args) => self.call_builtin(name, args),
        }
    }

    #[inline]
    fn conv_str_cow<'a>(&self, v: &'a Value) -> Cow<'a, str> {
        sstr_cow(v, &self.convfmt)
    }

    fn conv_str(&self, v: &Value) -> String {
        sstr(v, &self.convfmt)
    }

    fn regex_of(&mut self, e: &VExpr) -> Result<String, String> {
        match e {
            VExpr::Regex(r) | VExpr::Str(r) => Ok(r.clone()),
            other => {
                let v = self.eval(other)?;
                Ok(self.conv_str(&v))
            }
        }
    }

    fn subscript_key(&mut self, e: &VExpr) -> Result<String, String> {
        let v = self.eval(e)?;
        if v.is_array() {
            return Err("array subscript".into());
        }
        Ok(self.conv_str(&v))
    }

    fn array(&self, sid: u16) -> Option<&ArrayRef> {
        match self.slots[sid as usize].cell.as_ref()?.get()? {
            ArgumentKind::Array(a) => Some(a),
            ArgumentKind::Scalar => None,
        }
    }

    fn ensure_array(&mut self, sid: u16) -> Result<ArrayRef, String> {
        if self.slots[sid as usize].scalar.is_some() {
            return Err(format!("used scalar {} as array", self.sym_names[sid as usize]));
        }
        match self.slots[sid as usize]
            .cell
            .get_or_insert_with(Default::default)
            .get_or_init(|| ArgumentKind::Array(ArrayRef::default()))
        {
            ArgumentKind::Array(a) => Ok(a.clone()),
            ArgumentKind::Scalar => Err(format!("used scalar {} as array", self.sym_names[sid as usize])),
        }
    }

    fn get_var(&mut self, vr: VarRef) -> Result<Value, String> {
        match vr {
            VarRef::Spec(sp) => match sp {
                Special::Length => self.call_builtin("length", &[]),
                Special::Nr => Ok(Value::num(self.nr)),
                Special::Nf => Ok(Value::num(self.nf)),
                Special::Fnr => Ok(Value::num(self.fnr)),
                Special::Fs => Ok(Value::str(self.fs.clone())),
                Special::Rt => Ok(Value::str(self.rt.clone())),
                Special::Rs => Ok(Value::str(self.rs.map(char::from).into_iter().collect::<String>())),
                Special::Ofs => Ok(Value::str(self.ofs.clone())),
                Special::Ors => Ok(Value::str(self.ors.clone())),
                Special::Filename => Ok(Value::str(self.filename.clone())),
                Special::Subsep => Ok(Value::str(self.subsep.clone())),
                Special::Rstart => Ok(Value::num(self.match_start as f64)),
                Special::Rlength => Ok(Value::num(self.match_len as f64)),
                Special::Convfmt => Ok(Value::str(self.convfmt.clone())),
                Special::Ofmt => Ok(Value::str(self.ofmt.clone())),
                Special::Ignorecase => Ok(self.ignorecase_val.clone().unwrap_or_else(|| Value::num(0.0))),
                Special::Argind => Ok(Value::num(self.argind)),
                Special::Argc => Ok(Value::num(self.argc)),
            },
            VarRef::Slot(sid) => {
                if sid == self.argv_slot {
                    return Ok(Value::Array(self.ensure_array(sid)?));
                }
                if let Some(a) = self.array(sid) {
                    return Ok(Value::Array(a.clone()));
                }
                Ok(self.slots[sid as usize]
                    .scalar
                    .clone()
                    .unwrap_or_else(Value::uninit))
            }
        }
    }

    fn resolve_target(&mut self, target: &VExpr) -> Result<(ResolvedTarget, f64), String> {
        match target {
            VExpr::Var(vr) => {
                let cur = self.get_var(*vr)?.to_num()?;
                Ok((ResolvedTarget::Var(*vr), cur))
            }
            VExpr::Field(idx) => {
                let i = field_index(self.eval(idx)?.to_num()?)?;
                let cur = self.get_field(i).to_num()?;
                Ok((ResolvedTarget::Field(i), cur))
            }
            VExpr::Index(VarRef::Slot(sid), sub) => {
                let k = self.subscript_key(sub)?;
                let a = self.ensure_array(*sid)?;
                let cur = a
                    .borrow_mut()
                    .get_or_insert_with(k.clone(), Value::uninit)
                    .to_num()?;
                Ok((ResolvedTarget::Index(*sid, k), cur))
            }
            _ => Err("invalid assignment target".into()),
        }
    }

    fn assign(&mut self, target: &VExpr, v: Value) -> Result<(), String> {
        match target {
            VExpr::Var(vr) => self.assign_var(*vr, v),
            VExpr::Field(idx) => {
                let i = field_index(self.eval(idx)?.to_num()?)?;
                self.assign_field(i, v)
            }
            VExpr::Index(VarRef::Slot(sid), sub) => {
                let k = self.subscript_key(sub)?;
                self.assign_index(*sid, k, v)
            }
            _ => Err("invalid assignment target".into()),
        }
    }

    fn assign_resolved(&mut self, target: ResolvedTarget, v: Value) -> Result<(), String> {
        match target {
            ResolvedTarget::Var(vr) => self.assign_var(vr, v),
            ResolvedTarget::Field(i) => self.assign_field(i, v),
            ResolvedTarget::Index(sid, k) => self.assign_index(sid, k, v),
        }
    }

    fn assign_field(&mut self, i: usize, v: Value) -> Result<(), String> {
        v.as_scalar()?;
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
        Ok(())
    }

    fn assign_index(&mut self, sid: u16, k: String, v: Value) -> Result<(), String> {
        v.as_scalar()?;
        let a = self.ensure_array(sid)?;
        a.borrow_mut().insert(k, v);
        Ok(())
    }

    fn assign_var(&mut self, vr: VarRef, v: Value) -> Result<(), String> {
        v.as_scalar()?;
        match vr {
            VarRef::Spec(sp) => match sp {
                Special::Nr => self.nr = v.to_num()?,
                Special::Nf => {
                    let n = field_index(v.to_num()?)?;
                    self.nf = n as f64;
                    self.fields.truncate(n + 1);
                    if self.fields.len() < n + 1 {
                        self.fields.resize_with(n + 1, Scalar::empty);
                    }
                    self.rebuild_record();
                }
                Special::Fnr => self.fnr = v.to_num()?,
                Special::Fs => self.fs = self.conv_str(&v),
                Special::Rt => self.rt = self.conv_str(&v),
                Special::Rs => {
                    let value = encode(&self.conv_str(&v))?;
                    self.rs = match value.as_slice() {
                        [] => None,
                        [sep] => Some(*sep),
                        _ => return Err("regular-expression record separators are unsupported".into()),
                    };
                }
                Special::Ofs => self.ofs = self.conv_str(&v),
                Special::Ors => self.ors = self.conv_str(&v),
                Special::Filename => self.filename = self.conv_str(&v),
                Special::Subsep => self.subsep = self.conv_str(&v),
                Special::Rstart => self.match_start = v.to_num()? as usize,
                Special::Rlength => self.match_len = v.to_num()? as isize,
                Special::Convfmt => self.convfmt = self.conv_str(&v),
                Special::Ofmt => self.ofmt = self.conv_str(&v),
                Special::Ignorecase => {
                    let s = self.conv_str(&v);
                    let t = s.trim();
                    self.ignorecase = !t.is_empty() && t.parse::<f64>().map(|n| n != 0.0).unwrap_or(true);
                    self.ignorecase_val = Some(v);
                }
                Special::Argind => self.argind = v.to_num()?,
                Special::Argc => self.argc = v.to_num()?,
                Special::Length => return Err("cannot assign to special".into()),
            },
            VarRef::Slot(sid) => {
                if self.array(sid).is_some() {
                    return Err(format!("used array {} as scalar", self.sym_names[sid as usize]));
                }
                if let Some(cell) = self.slots[sid as usize].cell.take() {
                    cell.get_or_init(|| ArgumentKind::Scalar);
                }
                self.slots[sid as usize].scalar = Some(v);
            }
        }
        Ok(())
    }

    fn call_user(&mut self, fid: u16, args: &[VExpr]) -> Result<Value, String> {
        if self.depth >= 32 {
            return Err("function nesting limit exceeded".into());
        }
        self.depth += 1;
        let fd = self.funcs[fid as usize].clone();
        let mut bindings = Vec::with_capacity(args.len());
        for arg in args {
            let value = match self.eval(arg) {
                Ok(v) => v,
                Err(e) => {
                    self.depth -= 1;
                    return Err(e);
                }
            };
            let cell = match (&value, arg) {
                (Value::Array(array), _) => Some(Rc::new(OnceCell::from(ArgumentKind::Array(array.clone())))),
                (Value::Scalar(s), VExpr::Var(VarRef::Slot(sid)))
                    if s.uninit && self.slots[*sid as usize].scalar.is_none() =>
                {
                    Some(
                        self.slots[*sid as usize]
                            .cell
                            .get_or_insert_with(Default::default)
                            .clone(),
                    )
                }
                _ => None,
            };
            bindings.push((value, cell));
        }
        let mut saved = Vec::with_capacity(fd.params.len());
        let mut bindings = bindings.into_iter();
        for &pid in fd.params.iter() {
            saved.push((pid, core::mem::take(&mut self.slots[pid as usize])));
            if let Some((value, cell)) = bindings.next() {
                if let Some(cell) = cell {
                    self.slots[pid as usize].cell = Some(cell);
                } else {
                    self.slots[pid as usize].scalar = Some(value);
                }
            }
        }
        let result = self.exec_stmt(&fd.body);
        for (pid, slot) in saved.into_iter().rev() {
            self.slots[pid as usize] = slot;
        }
        self.depth -= 1;
        match result? {
            Flow::Return(v) => Ok(v.unwrap_or_else(Value::uninit)),
            Flow::Normal => Ok(Value::uninit()),
            flow @ (Flow::Next | Flow::Exit(_)) => {
                self.unwind = Some(flow);
                Err("function control transfer".into())
            }
            _ => Err("loop control outside a loop".into()),
        }
    }

    fn call_builtin(&mut self, name: &str, args: &[VExpr]) -> Result<Value, String> {
        if self.depth >= 32 {
            return Err("function nesting limit exceeded".into());
        }
        self.depth += 1;
        let res = self.call_builtin_inner(name, args);
        self.depth -= 1;
        res
    }

    fn call_builtin_inner(&mut self, name: &str, args: &[VExpr]) -> Result<Value, String> {
        use rustbox_sys::math;
        match name {
            "rand" if args.is_empty() =>
                Ok(Value::num(f64::from(math::rand_r(&mut self.random)) / 2147483648.0)),
            "srand" if args.len() <= 1 => {
                self.random = match args.first() {
                    Some(x) => self.eval(x)?.to_num()? as i64 as u32,
                    None => rustbox_sys::unix_time()? as u32,
                };
                Ok(Value::num(core::mem::replace(&mut self.seed, self.random) as f64))
            }
            "atan2" if args.len() == 2 => {
                let y = self.eval(&args[0])?.to_num()?;
                Ok(Value::num(math::atan2(y, self.eval(&args[1])?.to_num()?)))
            }
            "cos" | "sin" | "exp" | "log" | "sqrt" if args.len() == 1 => {
                let x = self.eval(&args[0])?.to_num()?;
                Ok(Value::num(match name {
                    "cos" => math::cos(x),
                    "sin" => math::sin(x),
                    "exp" => math::exp(x),
                    "log" => math::log(x),
                    _ => math::sqrt(x),
                }))
            }
            "length" if args.len() <= 1 => {
                let v = if args.is_empty() { self.get_field(0) } else { self.eval(&args[0])? };
                if let Value::Array(a) = v {
                    return Ok(Value::num(a.borrow().len() as f64));
                }
                let s = self.conv_str_cow(&v);
                let len = if s.is_ascii() { s.len() } else { s.chars().count() };
                Ok(Value::num(len as f64))
            }
            "substr" => {
                if !(2..=3).contains(&args.len()) {
                    return Err(format!("substr: expected 2 or 3 arguments, got {}", args.len()));
                }
                let v = self.eval(&args[0])?;
                let s = self.conv_str_cow(&v);
                let start = (self.eval(&args[1])?.to_num()? as i64).saturating_sub(1).max(0) as usize;
                let max_len = if args.len() == 3 {
                    let l = self.eval(&args[2])?.to_num()? as i64;
                    if l <= 0 {
                        return Ok(Value::str(""));
                    }
                    Some(l as usize)
                } else {
                    None
                };
                if s.is_ascii() {
                    let from = start.min(s.len());
                    let to = max_len.map_or(s.len(), |l| from.saturating_add(l).min(s.len()));
                    Ok(Value::str(&s[from..to]))
                } else {
                    let out: String = match max_len {
                        Some(l) => s.chars().skip(start).take(l).collect(),
                        None => s.chars().skip(start).collect(),
                    };
                    Ok(Value::str(out))
                }
            }
            "index" if args.len() == 2 => {
                let v = self.eval(&args[0])?;
                let t = self.eval(&args[1])?;
                let s = self.conv_str_cow(&v);
                let t = self.conv_str_cow(&t);
                if t.is_empty() {
                    return Ok(Value::num(1.0));
                }
                Ok(Value::num(match s.find(&*t) {
                    Some(i) => (if s.is_ascii() { i } else { s[..i].chars().count() }) as f64 + 1.0,
                    None => 0.0,
                }))
            }
            "split" => {
                if !(2..=3).contains(&args.len()) {
                    return Err(format!("split: expected 2 or 3 arguments, got {}", args.len()));
                }
                let v = self.eval(&args[0])?;
                let s = self.conv_str(&v);
                let VExpr::Var(VarRef::Slot(sid)) = &args[1] else {
                    return Err("split: second arg must be array".into());
                };
                let fs = if args.len() == 3 { self.regex_of(&args[2])? } else { self.fs.clone() };
                let a = self.ensure_array(*sid)?;
                a.borrow_mut().clear();
                let parts = self.matcher.split(&s, &fs, self.ignorecase)?;
                for (i, p) in parts.iter().enumerate() {
                    a.borrow_mut().insert((i + 1).to_string(), Value::Scalar(Scalar::from_input(p.clone())));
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
                            let msg = format!(
                                "awk: warning: gensub: third argument `{}' treated as 1\n",
                                self.conv_str(&how)
                            );
                            rustbox_sys::write_fd(2, &encode(&msg)?)?;
                        }
                        Some((n as usize).max(1))
                    }
                } else {
                    (name == "sub").then_some(1)
                };
                let rec_expr = VExpr::Field(Box::new(VExpr::Num(0.0)));
                let target = args.get(required).unwrap_or(&rec_expr);
                let val = self.eval(target)?;
                let text = self.conv_str(&val);
                let (out, count) = self
                    .matcher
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
                Ok(Value::str(do_printf(&vals?, &self.convfmt)?))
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
            "fflush" if args.is_empty() => {
                self.flush_stdout()?;
                Ok(Value::num(0.0))
            }
            "system" if args.len() == 1 => {
                self.flush_stdout()?;
                let cmd = self.eval(&args[0])?.to_str()?;
                if let Some((status, data)) = crate::generated::builtin(&cmd) {
                    rustbox_sys::write_fd(1, &data)?;
                    return Ok(Value::num(f64::from(status) * 256.0));
                }
                Ok(Value::num(if self.generated.operation(&self.files, &cmd)? { 0.0 } else { 1.0 }))
            }
            "close" if args.len() == 1 => {
                let path = self.eval(&args[0])?.to_str()?;
                if self.input_pipe.as_ref().is_some_and(|(name, _)| *name == path) {
                    self.input_pipe = None;
                    return Ok(Value::num(0.0));
                }
                if self.sort_pipe.as_ref().is_some_and(|(n, _)| n == &path)
                    && let Some((n, pipe)) = self.sort_pipe.take()
                {
                    self.flush_stdout()?;
                    self.generated.flush(&n, pipe)?;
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
                let mut bits = 0u64;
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
                let shift = bits.trailing_zeros().min(64 - f64::MANTISSA_DIGITS);
                let mask = ((1u64 << f64::MANTISSA_DIGITS) - 1) << shift;
                Ok(Value::num((bits & mask) as f64))
            }
            "strtonum" => {
                if args.len() != 1 {
                    return Err(format!("strtonum: expected 1 argument, got {}", args.len()));
                }
                let v = self.eval(&args[0])?;
                Ok(Value::num(parse_strtonum(&self.conv_str_cow(&v))))
            }
            "typeof" => {
                if args.len() != 1 {
                    return Err(format!("typeof: expected 1 argument, got {}", args.len()));
                }
                let existed = match &args[0] {
                    VExpr::Index(VarRef::Slot(sid), sub) if self.array(*sid).is_some() => {
                        let k = self.subscript_key(sub).unwrap_or_default();
                        self.array(*sid).is_some_and(|a| a.borrow().contains_key(&k))
                    }
                    _ => false,
                };
                let v = self.eval(&args[0])?;
                let t = match &v {
                    Value::Array(_) => "array",
                    Value::Scalar(sc) if sc.uninit => match &args[0] {
                        VExpr::Field(_) => "unassigned",
                        VExpr::Var(VarRef::Slot(sid))
                            if matches!(
                                self.slots[*sid as usize].cell.as_ref().and_then(|s| s.get()),
                                Some(ArgumentKind::Scalar)
                            ) =>
                        {
                            "unassigned"
                        }
                        VExpr::Index(..) if existed => "unassigned",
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
                Ok(Value::num(if self.eval(&args[0])?.is_array() { 1.0 } else { 0.0 }))
            }
            "getline" if !args.is_empty() => self.builtin_getline(args),
            other => Err(format!("unknown function {}", other)),
        }
    }

    fn builtin_getline(&mut self, args: &[VExpr]) -> Result<Value, String> {
        let target = &args[0];
        let line = match args.get(1) {
            Some(VExpr::CallBuiltin(op, a)) if op == "|" => {
                let cmd = self.eval(&a[0])?.to_str()?;
                let input = match &mut self.input_pipe {
                    Some((name, input)) if *name == cmd => input,
                    Some(_) => return Err("close the previous input pipe first".into()),
                    slot @ None => {
                        let (_, bytes) = crate::generated::builtin(&cmd)
                            .ok_or("shell pipes are unavailable")?;
                        &mut slot.insert((cmd, Lines::memory(bytes))).1
                    }
                };
                input.record(self.rs, &mut self.rt)?
            }
            Some(VExpr::CallBuiltin(op, a)) if op == "<" => {
                let path = self.eval(&a[0])?.to_str()?;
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
                self.getline_files.get_mut(&path).unwrap().record(self.rs, &mut self.rt)?
            }
            _ => {
                self.flush_stdout()?;
                self.main_record()?
            }
        };
        let Some(line) = line else {
            return Ok(Value::num(0.0));
        };
        let is_rec0 = matches!(target, VExpr::Var(VarRef::Slot(sid)) if self.sym_names[*sid as usize] == "$0");
        if is_rec0 {
            self.set_record(&line)?;
        } else {
            self.assign(target, Value::Scalar(Scalar::from_input(line)))?;
        }
        Ok(Value::num(1.0))
    }

    fn builtin_asort(&mut self, name: &str, args: &[VExpr]) -> Result<Value, String> {
        if args.is_empty() || args.len() > 2 {
            return Err(format!("{name}: expected 1 or 2 arguments, got {}", args.len()));
        }
        let VExpr::Var(VarRef::Slot(src_id)) = &args[0] else {
            return Err(format!("{name}: first argument must be an array"));
        };
        let dst_id = if args.len() == 2 {
            let VExpr::Var(VarRef::Slot(did)) = &args[1] else {
                return Err(format!("{name}: second argument must be an array"));
            };
            *did
        } else {
            *src_id
        };
        let src = self.ensure_array(*src_id)?;
        let mut entries: Vec<(String, Value)> = src.borrow().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        let n = entries.len();
        if name == "asort" {
            entries.sort_by(|a, b| match (&a.1, &b.1) {
                (Value::Scalar(x), Value::Scalar(y)) => cmp_scalar(x, y),
                _ => Ordering::Equal,
            });
        } else {
            entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let dst = self.ensure_array(dst_id)?;
        dst.borrow_mut().clear();
        for (i, (k, v)) in entries.into_iter().enumerate() {
            dst.borrow_mut()
                .insert((i + 1).to_string(), if name == "asort" { v } else { Value::str(k) });
        }
        Ok(Value::num(n as f64))
    }
}

pub(super) fn operand_assign(s: &str) -> Option<(String, String)> {
    let b = s.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return None;
    }
    let i = 1 + b[1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
    (b.get(i) == Some(&b'=')).then(|| (s[..i].to_string(), s[i + 1..].to_string()))
}

fn power(mut base: f64, exp: f64) -> Result<f64, String> {
    if !exp.is_finite() || exp % 1.0 != 0.0 || exp.abs() > i32::MAX as f64 {
        return Err("non-integral or oversized exponent".into());
    }
    let mut n = exp.abs() as u32;
    let mut value = 1.0;
    while n != 0 {
        if n & 1 == 1 {
            value *= base;
        }
        base *= base;
        n >>= 1;
    }
    Ok(if exp < 0.0 { 1.0 / value } else { value })
}

fn field_index(n: f64) -> Result<usize, String> {
    if !(0.0..=1_048_576.0).contains(&n) {
        return Err("field number outside supported range".into());
    }
    Ok(n as usize)
}
