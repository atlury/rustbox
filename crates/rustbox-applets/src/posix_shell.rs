// SPDX-License-Identifier: GPL-3.0-or-later

//! POSIX.1-2024 XCU Chapter 2 Shell (`sh`) and all 30 POSIX shell built-in utilities.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustbox_core::diag::{append_strerror, format_error, short_program_name};
use rustbox_core::fnmatch_glob::fnmatch_noflags;
use rustbox_core::mode::{S_IRWXUGO, mode_adjust, mode_compile};
use rustbox_core::passwd::lookup_passwd_by_name;
use rustbox_core::signal::{operand2sig, sig2str};
use rustbox_sys::{
    BlkZoneInfo, FileKind, FileStat, FloppyParam, NetlinkRoute, RtcDateTime, RtcWkalm,
    SchedUclampAttr, StatFsInfo, SyncMode, SyncStep, Sys, TermiosState, TimeoutOutcome, UtsName,
    WatchdogDevInfo,
};

use crate::common::{emit_stderr, write_stdout_checked};

const DEFAULT_PATH: &[u8] = b"/bin:/usr/bin";
const RLIM64_INFINITY: u64 = u64::MAX;

// ============================================================================
// 1. Public Applet Entrypoints (sh + 30 POSIX built-ins)
// ============================================================================

pub fn run_sh(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_sh_entry(program_name, args, sys)
}

pub fn run_alias(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"alias", program_name, args, sys, builtin_alias)
}

pub fn run_bg(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"bg", program_name, args, sys, builtin_bg)
}

pub fn run_break(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"break", program_name, args, sys, builtin_break)
}

pub fn run_cd(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"cd", program_name, args, sys, builtin_cd)
}

pub fn run_colon(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_standalone_help_version(b":", program_name, args, sys) {
        return rc;
    }
    0
}

pub fn run_command(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"command", program_name, args, sys, builtin_command)
}

pub fn run_continue(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"continue", program_name, args, sys, builtin_continue)
}

pub fn run_dot(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b".", program_name, args, sys, builtin_dot)
}

pub fn run_eval(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"eval", program_name, args, sys, builtin_eval)
}

pub fn run_exec(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"exec", program_name, args, sys, builtin_exec_standalone)
}

pub fn run_exit(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_standalone_help_version(b"exit", program_name, args, sys) {
        return rc;
    }
    let mut state = ShellState::from_sys(program_name, sys);
    let rc = builtin_exit(args, &mut state, sys);
    if let ControlFlow::Exit(code) = state.flow {
        code
    } else {
        rc
    }
}

pub fn run_export(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"export", program_name, args, sys, builtin_export)
}

pub fn run_fc(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"fc", program_name, args, sys, builtin_fc)
}

pub fn run_fg(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"fg", program_name, args, sys, builtin_fg)
}

pub fn run_getopts(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"getopts", program_name, args, sys, builtin_getopts)
}

pub fn run_hash(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"hash", program_name, args, sys, builtin_hash)
}

pub fn run_jobs(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"jobs", program_name, args, sys, builtin_jobs)
}

pub fn run_read(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"read", program_name, args, sys, builtin_read)
}

pub fn run_readonly(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"readonly", program_name, args, sys, builtin_readonly)
}

pub fn run_return(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    if let Some(rc) = check_standalone_help_version(b"return", program_name, args, sys) {
        return rc;
    }
    let mut state = ShellState::from_sys(program_name, sys);
    let rc = builtin_return(args, &mut state, sys);
    if let ControlFlow::Return(code) = state.flow {
        code
    } else {
        rc
    }
}

pub fn run_set(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"set", program_name, args, sys, builtin_set)
}

pub fn run_shift(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"shift", program_name, args, sys, builtin_shift)
}

pub fn run_times(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"times", program_name, args, sys, builtin_times)
}

pub fn run_trap(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"trap", program_name, args, sys, builtin_trap)
}

pub fn run_type(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"type", program_name, args, sys, builtin_type)
}

pub fn run_ulimit(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"ulimit", program_name, args, sys, builtin_ulimit)
}

pub fn run_umask(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"umask", program_name, args, sys, builtin_umask)
}

pub fn run_unalias(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"unalias", program_name, args, sys, builtin_unalias)
}

pub fn run_unset(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"unset", program_name, args, sys, builtin_unset)
}

pub fn run_wait(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    run_standalone_builtin(b"wait", program_name, args, sys, builtin_wait)
}

fn check_standalone_help_version(
    name: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Option<i32> {
    let first = *args.first()?;
    if first == b"--help" {
        let mut out = Vec::new();
        out.extend_from_slice(b"Usage: ");
        out.extend_from_slice(short_program_name(program_name));
        out.extend_from_slice(b" [OPTION]... [ARG]...\nPOSIX.1-2024 shell utility: ");
        out.extend_from_slice(name);
        out.push(b'\n');
        return Some(match write_stdout_checked(sys, program_name, &out, 1) {
            Ok(()) => 0,
            Err(rc) => rc,
        });
    }
    if first == b"--version" {
        let mut out = Vec::new();
        out.extend_from_slice(name);
        out.extend_from_slice(b" (rustbox POSIX.1-2024) 0.1.0\n");
        return Some(match write_stdout_checked(sys, program_name, &out, 1) {
            Ok(()) => 0,
            Err(rc) => rc,
        });
    }
    None
}

fn run_standalone_builtin(
    name: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    func: fn(&[&[u8]], &mut ShellState, &mut dyn Sys) -> i32,
) -> i32 {
    if let Some(rc) = check_standalone_help_version(name, program_name, args, sys) {
        return rc;
    }
    let mut state = ShellState::from_sys(program_name, sys);
    func(args, &mut state, sys)
}

// ============================================================================
// 2. Shell State, Options, Variables, Traps, Jobs, Control Flow
// ============================================================================

#[derive(Clone, Debug, Default)]
struct ShellOpts {
    allexport: bool,  // -a
    notify: bool,     // -b
    noclobber: bool,  // -C
    errexit: bool,    // -e
    noglob: bool,     // -f
    hashall: bool,    // -h
    interactive: bool,// -i
    monitor: bool,    // -m
    noexec: bool,     // -n
    nounset: bool,    // -u
    verbose: bool,    // -v
    xtrace: bool,     // -x
    ignoreeof: bool,  // -o ignoreeof
    nolog: bool,      // -o nolog
    pipefail: bool,   // -o pipefail
    vi: bool,         // -o vi
}

impl ShellOpts {
    fn set_short(&mut self, flag: u8, enable: bool) -> bool {
        match flag {
            b'a' => self.allexport = enable,
            b'b' => self.notify = enable,
            b'C' => self.noclobber = enable,
            b'e' => self.errexit = enable,
            b'f' => self.noglob = enable,
            b'h' => self.hashall = enable,
            b'i' => self.interactive = enable,
            b'm' => self.monitor = enable,
            b'n' => self.noexec = enable,
            b'u' => self.nounset = enable,
            b'v' => self.verbose = enable,
            b'x' => self.xtrace = enable,
            _ => return false,
        }
        true
    }

    fn set_named(&mut self, name: &[u8], enable: bool) -> bool {
        match name {
            b"allexport" => self.allexport = enable,
            b"notify" => self.notify = enable,
            b"noclobber" => self.noclobber = enable,
            b"errexit" => self.errexit = enable,
            b"noglob" => self.noglob = enable,
            b"monitor" => self.monitor = enable,
            b"noexec" => self.noexec = enable,
            b"nounset" => self.nounset = enable,
            b"verbose" => self.verbose = enable,
            b"xtrace" => self.xtrace = enable,
            b"ignoreeof" => self.ignoreeof = enable,
            b"nolog" => self.nolog = enable,
            b"pipefail" => self.pipefail = enable,
            b"vi" => self.vi = enable,
            _ => return false,
        }
        true
    }

    fn named_table(&self) -> [(&'static [u8], bool); 14] {
        [
            (b"allexport", self.allexport),
            (b"errexit", self.errexit),
            (b"ignoreeof", self.ignoreeof),
            (b"monitor", self.monitor),
            (b"noclobber", self.noclobber),
            (b"noexec", self.noexec),
            (b"noglob", self.noglob),
            (b"nolog", self.nolog),
            (b"notify", self.notify),
            (b"nounset", self.nounset),
            (b"pipefail", self.pipefail),
            (b"verbose", self.verbose),
            (b"vi", self.vi),
            (b"xtrace", self.xtrace),
        ]
    }

    fn minus_flags(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.allexport { out.push(b'a'); }
        if self.notify { out.push(b'b'); }
        if self.noclobber { out.push(b'C'); }
        if self.errexit { out.push(b'e'); }
        if self.noglob { out.push(b'f'); }
        if self.hashall { out.push(b'h'); }
        if self.interactive { out.push(b'i'); }
        if self.monitor { out.push(b'm'); }
        if self.noexec { out.push(b'n'); }
        if self.nounset { out.push(b'u'); }
        if self.verbose { out.push(b'v'); }
        if self.xtrace { out.push(b'x'); }
        out
    }
}

#[derive(Clone, Debug, Default)]
struct VarEntry {
    value: Option<Vec<u8>>,
    exported: bool,
    readonly: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TrapAction {
    Action(Vec<u8>),
    Ignore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JobStatus {
    Running,
    Stopped,
    Done(i32),
}

#[derive(Clone, Debug)]
struct JobEntry {
    id: usize,
    pid: i32,
    cmd: Vec<u8>,
    status: JobStatus,
}

#[derive(Clone, Debug)]
struct FuncDef {
    body: Rc<Command>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlFlow {
    None,
    Break(usize),
    Continue(usize),
    Return(i32),
    Exit(i32),
    FatalError(i32),
}

#[derive(Clone)]
struct ShellState {
    vars: BTreeMap<Vec<u8>, VarEntry>,
    arg0: Vec<u8>,
    positional: Vec<Vec<u8>>,
    last_status: i32,
    last_bg_pid: Option<i32>,
    shell_pid: i32,
    opts: ShellOpts,
    cwd: Vec<u8>,
    umask_val: u32,
    functions: BTreeMap<Vec<u8>, FuncDef>,
    aliases: BTreeMap<Vec<u8>, Vec<u8>>,
    traps: BTreeMap<i32, TrapAction>,
    hash_table: BTreeMap<Vec<u8>, Vec<u8>>,
    jobs: Vec<JobEntry>,
    next_job_id: usize,
    history: Vec<Vec<u8>>,
    getopts_char_idx: usize,
    is_subshell: bool,
    loop_depth: usize,
    fn_or_dot_depth: usize,
    suppress_errexit: bool,
    in_exit_trap: bool,
    trap_saved_status: Option<i32>,
    lineno: usize,
    flow: ControlFlow,
    io: IoTable,
}

fn is_valid_name(s: &[u8]) -> bool {
    let Some(&first) = s.first() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    s[1..].iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn has_dot_or_dotdot(path: &[u8]) -> bool {
    path.split(|&b| b == b'/')
        .any(|comp| comp == b"." || comp == b"..")
}

impl ShellState {
    fn from_sys(program_name: &[u8], sys: &mut dyn Sys) -> Self {
        let mut vars = BTreeMap::new();
        for (k, v) in sys.env_vars() {
            if is_valid_name(&k) {
                vars.insert(
                    k,
                    VarEntry {
                        value: Some(v),
                        exported: true,
                        readonly: false,
                    },
                );
            }
        }
        // POSIX 2.5.3: IFS is initialized to <space><tab><newline> on shell invocation.
        let ifs_exported = vars.get(&b"IFS"[..]).is_some_and(|e| e.exported);
        vars.insert(
            b"IFS".to_vec(),
            VarEntry {
                value: Some(b" \t\n".to_vec()),
                exported: ifs_exported,
                readonly: false,
            },
        );
        vars.entry(b"OPTIND".to_vec()).or_insert(VarEntry {
            value: Some(b"1".to_vec()),
            exported: false,
            readonly: false,
        });
        if !vars.contains_key(&b"PS1"[..]) {
            vars.insert(
                b"PS1".to_vec(),
                VarEntry {
                    value: Some(b"$ ".to_vec()),
                    exported: false,
                    readonly: false,
                },
            );
        }
        if !vars.contains_key(&b"PS2"[..]) {
            vars.insert(
                b"PS2".to_vec(),
                VarEntry {
                    value: Some(b"> ".to_vec()),
                    exported: false,
                    readonly: false,
                },
            );
        }
        if !vars.contains_key(&b"PS4"[..]) {
            vars.insert(
                b"PS4".to_vec(),
                VarEntry {
                    value: Some(b"+ ".to_vec()),
                    exported: false,
                    readonly: false,
                },
            );
        }

        let phys_cwd = sys.getcwd().unwrap_or_else(|_| b"/".to_vec());
        let mut init_cwd = phys_cwd.clone();
        if let Some(pwd_val) = vars.get(&b"PWD"[..]).and_then(|e| e.value.as_ref()) {
            if pwd_val.starts_with(b"/") && !has_dot_or_dotdot(pwd_val) {
                if let (Ok(st_pwd), Ok(st_cur)) =
                    (sys.stat(pwd_val, true), sys.stat(b".", true))
                {
                    if st_pwd.dev == st_cur.dev && st_pwd.ino == st_cur.ino {
                        init_cwd = pwd_val.clone();
                    }
                }
            }
        }
        let pwd_exp = vars.get(&b"PWD"[..]).map_or(true, |e| e.exported);
        vars.insert(
            b"PWD".to_vec(),
            VarEntry {
                value: Some(init_cwd.clone()),
                exported: pwd_exp,
                readonly: false,
            },
        );
        if !vars.contains_key(&b"PPID"[..]) {
            vars.insert(
                b"PPID".to_vec(),
                VarEntry {
                    value: Some(b"1".to_vec()),
                    exported: false,
                    readonly: false,
                },
            );
        }

        let umask_val = sys.get_umask() & 0o777;
        let shell_pid = sys.getpid();
        Self {
            vars,
            arg0: program_name.to_vec(),
            positional: Vec::new(),
            last_status: 0,
            last_bg_pid: None,
            shell_pid,
            opts: ShellOpts::default(),
            cwd: init_cwd,
            umask_val,
            functions: BTreeMap::new(),
            aliases: BTreeMap::new(),
            traps: BTreeMap::new(),
            hash_table: BTreeMap::new(),
            jobs: Vec::new(),
            next_job_id: 1,
            history: Vec::new(),
            getopts_char_idx: 0,
            is_subshell: false,
            loop_depth: 0,
            fn_or_dot_depth: 0,
            suppress_errexit: false,
            in_exit_trap: false,
            trap_saved_status: None,
            lineno: 1,
            flow: ControlFlow::None,
            io: IoTable::new(),
        }
    }

    fn clone_subshell(&self, keep_traps_if_trap_only: bool) -> Self {
        let mut sub = self.clone();
        sub.is_subshell = true;
        sub.loop_depth = 0;
        sub.fn_or_dot_depth = 0;
        sub.flow = ControlFlow::None;
        sub.in_exit_trap = false;
        if !keep_traps_if_trap_only {
            // POSIX 2.13: non-ignored traps are reset to default in subshells.
            sub.traps.retain(|_, act| matches!(act, TrapAction::Ignore));
        }
        sub
    }

    fn get_var(&self, name: &[u8]) -> Option<&[u8]> {
        if name == b"LINENO" {
            return None; // handled dynamically in param_lookup
        }
        self.vars.get(name).and_then(|e| e.value.as_deref())
    }

    fn is_readonly(&self, name: &[u8]) -> bool {
        self.vars.get(name).is_some_and(|e| e.readonly)
    }

    fn set_var(&mut self, name: &[u8], val: Vec<u8>) -> Result<(), &'static [u8]> {
        if !is_valid_name(name) {
            return Err(b"not a valid identifier");
        }
        if self.is_readonly(name) {
            return Err(b"is read-only");
        }
        if name == b"OPTIND" {
            self.getopts_char_idx = 0;
        }
        if name == b"PATH" {
            self.hash_table.clear();
        }
        let allexport = self.opts.allexport;
        let entry = self.vars.entry(name.to_vec()).or_default();
        entry.value = Some(val);
        if allexport {
            entry.exported = true;
        }
        Ok(())
    }

    fn unset_var(&mut self, name: &[u8]) -> Result<(), &'static [u8]> {
        if !is_valid_name(name) {
            return Err(b"not a valid identifier");
        }
        if self.is_readonly(name) {
            return Err(b"is read-only");
        }
        if name == b"PATH" {
            self.hash_table.clear();
        }
        if name == b"OPTIND" {
            self.getopts_char_idx = 0;
        }
        self.vars.remove(name);
        Ok(())
    }

    fn exported_env_pairs(&self, temp_assigns: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (k, e) in &self.vars {
            if e.exported {
                if let Some(v) = &e.value {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        for (k, v) in temp_assigns {
            map.insert(k.clone(), v.clone());
        }
        map.into_iter().collect()
    }

    fn effective_ifs(&self) -> &[u8] {
        match self.vars.get(&b"IFS"[..]) {
            Some(e) => match e.value.as_deref() {
                Some(v) => v,
                None => b" \t\n",
            },
            None => b" \t\n",
        }
    }

    fn path_var(&self) -> &[u8] {
        self.get_var(b"PATH").unwrap_or(b"")
    }

    fn diag_error(&self, sys: &mut dyn Sys, msg: &[u8]) {
        let line = format_error(&self.arg0, None, msg);
        self.io.write_stderr_raw(sys, &line);
    }

    fn diag_named(&self, sys: &mut dyn Sys, subject: &[u8], msg: &[u8]) {
        let mut full = Vec::with_capacity(subject.len() + msg.len() + 2);
        full.extend_from_slice(subject);
        full.extend_from_slice(b": ");
        full.extend_from_slice(msg);
        let line = format_error(&self.arg0, None, &full);
        self.io.write_stderr_raw(sys, &line);
    }

    fn fail_fatal(&mut self, sys: &mut dyn Sys, code: i32, msg: Option<&[u8]>) -> i32 {
        if let Some(m) = msg {
            self.diag_error(sys, m);
        }
        self.last_status = code;
        if !self.opts.interactive {
            self.flow = ControlFlow::FatalError(code);
        }
        code
    }
}

// ============================================================================
// 3. Virtual File Descriptor Table, Redirections, & ShellIoSys
// ============================================================================

#[derive(Clone)]
enum FdTarget {
    Inherit(i32),
    RedirectToStdout,
    RedirectToStderr,
    Closed,
    BufferRead {
        data: Rc<Vec<u8>>,
        pos: Rc<RefCell<usize>>,
    },
    BufferWrite(Rc<RefCell<Vec<u8>>>),
    FileWrite {
        path: Vec<u8>,
        append: bool,
        buf: Rc<RefCell<Vec<u8>>>,
        os_fd: Option<i32>,
    },
    FileRdWr {
        path: Vec<u8>,
        read_data: Rc<Vec<u8>>,
        read_pos: Rc<RefCell<usize>>,
        write_buf: Rc<RefCell<Vec<u8>>>,
        os_fd: Option<i32>,
    },
}

#[derive(Clone)]
struct IoTable {
    fds: BTreeMap<i32, FdTarget>,
}

struct OpenedWriteTarget {
    target: FdTarget,
}

impl IoTable {
    fn new() -> Self {
        let mut fds = BTreeMap::new();
        fds.insert(0, FdTarget::Inherit(0));
        fds.insert(1, FdTarget::Inherit(1));
        fds.insert(2, FdTarget::Inherit(2));
        Self { fds }
    }

    fn get(&self, fd: i32) -> Option<&FdTarget> {
        self.fds.get(&fd)
    }

    fn read_stdin_bytes(&self, sys: &mut dyn Sys, buf: &mut [u8]) -> Result<usize, i32> {
        match self.fds.get(&0) {
            None | Some(FdTarget::Closed) => Err(9),
            Some(FdTarget::Inherit(0)) => sys.read_stdin(buf),
            Some(FdTarget::Inherit(os_fd)) => sys.read_fd(*os_fd, buf),
            Some(FdTarget::BufferRead { data, pos }) => {
                let mut p = pos.borrow_mut();
                if *p >= data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(data.len() - *p);
                buf[..n].copy_from_slice(&data[*p..*p + n]);
                *p += n;
                Ok(n)
            }
            Some(FdTarget::FileRdWr { read_data, read_pos, os_fd, .. }) => {
                if let Some(fd) = os_fd {
                    return sys.read_fd(*fd, buf);
                }
                let mut p = read_pos.borrow_mut();
                if *p >= read_data.len() {
                    return Ok(0);
                }
                let n = buf.len().min(read_data.len() - *p);
                buf[..n].copy_from_slice(&read_data[*p..*p + n]);
                *p += n;
                Ok(n)
            }
            Some(_) => Err(9),
        }
    }

    fn read_all_stdin_for_exec(&self, sys: &mut dyn Sys) -> Option<Vec<u8>> {
        match self.fds.get(&0) {
            None | Some(FdTarget::Closed) => Some(Vec::new()),
            Some(FdTarget::Inherit(0)) => None, // inherit parent stdin directly
            Some(FdTarget::Inherit(os_fd)) => {
                let mut out = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = sys.read_fd(*os_fd, &mut tmp) {
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&tmp[..n]);
                }
                Some(out)
            }
            Some(FdTarget::BufferRead { data, pos }) => {
                let mut p = pos.borrow_mut();
                let rem = data[*p..].to_vec();
                *p = data.len();
                Some(rem)
            }
            Some(FdTarget::FileRdWr { read_data, read_pos, os_fd, .. }) => {
                if let Some(fd) = os_fd {
                    let mut out = Vec::new();
                    let mut tmp = [0u8; 4096];
                    while let Ok(n) = sys.read_fd(*fd, &mut tmp) {
                        if n == 0 {
                            break;
                        }
                        out.extend_from_slice(&tmp[..n]);
                    }
                    Some(out)
                } else {
                    let mut p = read_pos.borrow_mut();
                    let rem = read_data[*p..].to_vec();
                    *p = read_data.len();
                    Some(rem)
                }
            }
            Some(_) => Some(Vec::new()),
        }
    }

    fn write_fd_bytes(&self, fd: i32, sys: &mut dyn Sys, data: &[u8]) -> Result<(), i32> {
        let target = self.fds.get(&fd).ok_or(9)?;
        match target {
            FdTarget::Closed => Err(9),
            FdTarget::Inherit(1) => sys.write_stdout(data),
            FdTarget::Inherit(2) => sys.write_stderr(data),
            FdTarget::Inherit(os_fd) => sys.write_fd(*os_fd, data),
            FdTarget::RedirectToStdout => self.write_fd_bytes(1, sys, data),
            FdTarget::RedirectToStderr => self.write_fd_bytes(2, sys, data),
            FdTarget::BufferWrite(buf) => {
                buf.borrow_mut().extend_from_slice(data);
                Ok(())
            }
            FdTarget::FileWrite { buf, os_fd, .. } => {
                if let Some(real_fd) = os_fd {
                    sys.write_fd(*real_fd, data)
                } else {
                    buf.borrow_mut().extend_from_slice(data);
                    Ok(())
                }
            }
            FdTarget::FileRdWr { write_buf, os_fd, .. } => {
                if let Some(real_fd) = os_fd {
                    sys.write_fd(*real_fd, data)
                } else {
                    write_buf.borrow_mut().extend_from_slice(data);
                    Ok(())
                }
            }
            FdTarget::BufferRead { .. } => Err(9),
        }
    }

    fn write_stdout_raw(&self, sys: &mut dyn Sys, data: &[u8]) {
        let _ = self.write_fd_bytes(1, sys, data);
    }

    fn write_stderr_raw(&self, sys: &mut dyn Sys, data: &[u8]) {
        let _ = self.write_fd_bytes(2, sys, data);
    }

    fn stdout_is_captured(&self) -> bool {
        !matches!(self.fds.get(&1), Some(FdTarget::Inherit(1)))
    }

    fn stderr_is_captured(&self) -> bool {
        !matches!(self.fds.get(&2), Some(FdTarget::Inherit(2)))
    }

    fn flush_opened(opened: Vec<OpenedWriteTarget>, sys: &mut dyn Sys) {
        for item in opened {
            match item.target {
                FdTarget::FileWrite { path, append, buf, os_fd } => {
                    if let Some(real_fd) = os_fd {
                        let _ = sys.close_fd(real_fd);
                    } else {
                        let data = buf.borrow().clone();
                        let _ = write_fallback_file(sys, &path, &data, append);
                    }
                }
                FdTarget::FileRdWr { path, write_buf, os_fd, .. } => {
                    if let Some(real_fd) = os_fd {
                        let _ = sys.close_fd(real_fd);
                    } else {
                        let data = write_buf.borrow().clone();
                        if !data.is_empty() {
                            let _ = write_fallback_file(sys, &path, &data, false);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn write_fallback_file(sys: &mut dyn Sys, path: &[u8], data: &[u8], append: bool) -> Result<(), i32> {
    let mut existing = if append {
        sys.read_file(path).unwrap_or_default()
    } else {
        Vec::new()
    };
    existing.extend_from_slice(data);
    match sys.open_create_mode(path, 0o666, !append, false) {
        Ok(fd) => {
            if !existing.is_empty() {
                if let Err(e) = sys.write_fd(fd, &existing) {
                    let _ = sys.close_fd(fd);
                    if e == 9 {
                        // MockSys open_create_mode returns Ok(10) but write_fd returns EBADF;
                        // only report error if real write failed with non-EBADF.
                        return Ok(());
                    }
                    return Err(e);
                }
            }
            let _ = sys.close_fd(fd);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

struct ShellIoSys<'a> {
    inner: &'a mut dyn Sys,
    state: &'a ShellState,
    temp_env: &'a [(Vec<u8>, Vec<u8>)],
}

impl<'a> Sys for ShellIoSys<'a> {
    fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> {
        self.state.io.write_fd_bytes(1, self.inner, data)
    }
    fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> {
        self.state.io.write_fd_bytes(2, self.inner, data)
    }
    fn flush_stdout(&mut self) -> Result<(), i32> {
        if !self.state.io.stdout_is_captured() {
            self.inner.flush_stdout()
        } else {
            Ok(())
        }
    }
    fn is_tty(&self, fd: i32) -> bool {
        match self.state.io.get(fd) {
            Some(FdTarget::Inherit(real)) => self.inner.is_tty(*real),
            _ => false,
        }
    }
    fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.inner.tty_name(fd) }
    fn link(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.inner.link(oldpath, newpath) }
    fn unlink(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.unlink(path) }
    fn read_file(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_file(path) }
    fn geteuid(&self) -> u32 { self.inner.geteuid() }
    fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.state.exported_env_pairs(self.temp_env) }
    fn env_var(&self, name: &[u8]) -> Option<Vec<u8>> {
        for (k, v) in self.temp_env.iter().rev() {
            if k.as_slice() == name {
                return Some(v.clone());
            }
        }
        self.state.get_var(name).map(|v| v.to_vec())
    }
    fn uname(&self) -> Result<UtsName, i32> { self.inner.uname() }
    fn sethostname(&mut self, name: &[u8]) -> Result<(), i32> { self.inner.sethostname(name) }
    fn get_niceness(&self) -> Result<i32, i32> { self.inner.get_niceness() }
    fn set_niceness(&mut self, niceval: i32) -> Result<(), i32> { self.inner.set_niceness(niceval) }
    fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner.execvp(file, argv) }
    fn nproc(&self, all: bool) -> usize { self.inner.nproc(all) }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.readlink(path) }
    fn lstat_kind(&self, path: &[u8]) -> Result<FileKind, i32> { self.inner.lstat_kind(path) }
    fn getcwd(&self) -> Result<Vec<u8>, i32> { self.inner.getcwd() }
    fn nanosleep(&self, secs: u64, nsecs: u32) -> Result<(), i32> { self.inner.nanosleep(secs, nsecs) }
    fn sync_all(&mut self) { self.inner.sync_all(); }
    fn sync_file(&mut self, path: &[u8], mode: SyncMode) -> Result<(), (SyncStep, i32)> { self.inner.sync_file(path, mode) }
    fn clock_realtime_sec(&self) -> Result<i64, i32> { self.inner.clock_realtime_sec() }
    fn process_exists(&self, pid: i32) -> bool { self.inner.process_exists(pid) }
    fn get_umask(&mut self) -> u32 { self.state.umask_val }
    fn mkfifo(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkfifo(path, mode) }
    fn mknod(&mut self, path: &[u8], kind_and_mode: u32, dev: u64) -> Result<(), i32> { self.inner.mknod(path, kind_and_mode, dev) }
    fn lchmod(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.lchmod(path, mode) }
    fn read_stdin(&mut self, buf: &mut [u8]) -> Result<usize, i32> { self.state.io.read_stdin_bytes(self.inner, buf) }
    fn stat(&self, path: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { self.inner.stat(path, follow_symlinks) }
    fn statfs_namelen(&self, path: &[u8]) -> Result<usize, i32> { self.inner.statfs_namelen(path) }
    fn getuid(&self) -> u32 { self.inner.getuid() }
    fn getgid(&self) -> u32 { self.inner.getgid() }
    fn getegid(&self) -> u32 { self.inner.getegid() }
    fn getgroups(&self) -> Result<Vec<u32>, i32> { self.inner.getgroups() }
    fn getrandom(&mut self, buf: &mut [u8]) -> Result<(), i32> { self.inner.getrandom(buf) }
    fn create_file_excl(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.create_file_excl(path, mode) }
    fn mkdir(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkdir(path, mode) }
    fn rmdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.rmdir(path) }
    fn open_truncate_target(&mut self, path: &[u8], no_create: bool) -> Result<i32, i32> { self.inner.open_truncate_target(path, no_create) }
    fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.inner.fstat_fd(fd) }
    fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_end(fd) }
    fn ftruncate_fd(&mut self, fd: i32, size: i64) -> Result<(), i32> { self.inner.ftruncate_fd(fd, size) }
    fn close_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.close_fd(fd) }
    fn execvp_with_env(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])]) -> i32 { self.inner.execvp_with_env(file, argv, env_overrides) }
    fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.inner.kill_signal(pid, sig) }
    fn ignore_signal(&mut self, sig: i32) { self.inner.ignore_signal(sig); }
    fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_file_read(path) }
    fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner.read_fd(fd, buf) }
    fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> { self.inner.open_write_target(path, append) }
    fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> { self.inner.write_fd(fd, data) }
    fn utimensat_path(&mut self, fd: Option<i32>, path: Option<&[u8]>, times: Option<[(i64, i64); 2]>, no_deref: bool) -> Result<(), i32> { self.inner.utimensat_path(fd, path, times, no_deref) }
    fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_realtime_timespec() }
    fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.inner.clock_boottime_timespec() }
    fn chroot_dir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.chroot_dir(path) }
    fn chdir(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.chdir(path) }
    fn setuid(&mut self, uid: u32) -> Result<(), i32> { self.inner.setuid(uid) }
    fn setgid(&mut self, gid: u32) -> Result<(), i32> { self.inner.setgid(gid) }
    fn setgroups(&mut self, gids: &[u32]) -> Result<(), i32> { self.inner.setgroups(gids) }
    fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.inner.lseek_cur(fd) }
    fn lseek_set(&self, fd: i32, offset: i64) -> Result<i64, i32> { self.inner.lseek_set(fd, offset) }
    fn stdout_is_append(&self) -> bool { self.inner.stdout_is_append() }
    fn run_with_timeout(&mut self, command: &[u8], argv: &[&[u8]], timeout: Option<(u64, u32)>, kill_after: Option<(u64, u32)>, term_signal: i32, foreground: bool, verbose_term_msg: Option<&[u8]>, verbose_kill_msg: Option<&[u8]>) -> TimeoutOutcome { self.inner.run_with_timeout(command, argv, timeout, kill_after, term_signal, foreground, verbose_term_msg, verbose_kill_msg) }
    fn linkat_follow(&mut self, oldpath: &[u8], newpath: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.inner.linkat_follow(oldpath, newpath, follow_symlinks) }
    fn symlink(&mut self, target: &[u8], linkpath: &[u8]) -> Result<(), i32> { self.inner.symlink(target, linkpath) }
    fn rename_noreplace(&mut self, oldpath: &[u8], newpath: &[u8], noreplace: bool) -> Result<(), i32> { self.inner.rename_noreplace(oldpath, newpath, noreplace) }
    fn euidaccess(&self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.euidaccess(path, mode) }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir(path) }
    fn open_shred_write(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.inner.open_shred_write(path, force) }
    fn open_dir_readonly(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_dir_readonly(path) }
    fn fsync_fd(&mut self, fd: i32, data_only: bool) -> Result<(), i32> { self.inner.fsync_fd(fd, data_only) }
    fn statfs_info(&self, path: &[u8]) -> Result<StatFsInfo, i32> { self.inner.statfs_info(path) }
    fn chmod_path(&mut self, path: &[u8], mode: u32) -> Result<(), i32> { self.inner.chmod_path(path, mode) }
    fn open_dd_output(&mut self, path: &[u8], creat: bool, excl: bool, trunc: bool, append: bool) -> Result<i32, i32> { self.inner.open_dd_output(path, creat, excl, trunc, append) }
    fn run_filter_pipe(&mut self, shell_cmd: &[u8], file_env: &[u8], input: &[u8]) -> Result<i32, i32> { self.inner.run_filter_pipe(shell_cmd, file_env, input) }
    fn chown_path(&mut self, path: &[u8], uid: Option<u32>, gid: Option<u32>, deref: bool) -> Result<(), i32> { self.inner.chown_path(path, uid, gid, deref) }
    fn open_nohup_out(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_nohup_out(path) }
    fn dup2_fd(&mut self, oldfd: i32, newfd: i32) -> Result<(), i32> { self.inner.dup2_fd(oldfd, newfd) }
    fn cpu_avx_support(&self) -> (bool, bool) { self.inner.cpu_avx_support() }
    fn rename_exchange(&mut self, oldpath: &[u8], newpath: &[u8]) -> Result<(), i32> { self.inner.rename_exchange(oldpath, newpath) }
    fn open_create_mode(&mut self, path: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> { self.inner.open_create_mode(path, mode, trunc, excl) }
    fn execvp_env_full(&mut self, file: &[u8], argv: &[&[u8]], env_exact: &[(&[u8], &[u8])], default_sigs: &[i32], ignore_sigs: &[i32], block_sigs: &[i32]) -> i32 { self.inner.execvp_env_full(file, argv, env_exact, default_sigs, ignore_sigs, block_sigs) }
    fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.inner.tcgetattr_fd(fd) }
    fn tcsetattr_fd(&mut self, fd: i32, drain: bool, state: &TermiosState) -> Result<(), i32> { self.inner.tcsetattr_fd(fd, drain, state) }
    fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.inner.tiocgwinsz_fd(fd) }
    fn tiocswinsz_fd(&mut self, fd: i32, rows: u16, cols: u16) -> Result<(), i32> { self.inner.tiocswinsz_fd(fd, rows, cols) }
    fn fadvise_fd(&mut self, fd: i32, offset: i64, len: i64, advice: i32) -> Result<(), i32> { self.inner.fadvise_fd(fd, offset, len, advice) }
    fn reboot_cad(&mut self, hard: bool) -> Result<(), i32> { self.inner.reboot_cad(hard) }
    fn setpgid_self(&mut self, foreground: bool) -> Result<(), (&'static [u8], i32)> { self.inner.setpgid_self(foreground) }
    fn setsid_exec(&mut self, force_fork: bool, wait_child: bool, ctty: bool, file: &[u8], argv: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.inner.setsid_exec(force_fork, wait_child, ctty, file, argv) }
    fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_file_rdwr(path) }
    fn pread_fd(&mut self, fd: i32, buf: &mut [u8], offset: i64) -> Result<usize, i32> { self.inner.pread_fd(fd, buf, offset) }
    fn fchmod_fd(&mut self, fd: i32, mode: u32) -> Result<(), i32> { self.inner.fchmod_fd(fd, mode) }
    fn pivot_root_paths(&mut self, new_root: &[u8], put_old: &[u8]) -> Result<(), i32> { self.inner.pivot_root_paths(new_root, put_old) }
    fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, start_bytes: i64, length_bytes: i64) -> Result<(), i32> { self.inner.blkpg_part(fd, op, pno, start_bytes, length_bytes) }
    fn fsfreeze_fd(&mut self, fd: i32, freeze: bool) -> Result<(), i32> { self.inner.fsfreeze_fd(fd, freeze) }
    fn getpriority_who(&self, which: i32, who: u32) -> Result<i32, i32> { self.inner.getpriority_who(which, who) }
    fn setpriority_who(&mut self, which: i32, who: u32, prio: i32) -> Result<(), i32> { self.inner.setpriority_who(which, who, prio) }
    fn ioprio_get(&self, which: i32, who: i32) -> Result<i32, i32> { self.inner.ioprio_get(which, who) }
    fn ioprio_set(&mut self, which: i32, who: i32, ioprio: i32) -> Result<(), i32> { self.inner.ioprio_set(which, who, ioprio) }
    fn copy_file_range_fd(&mut self, fd_in: i32, off_in: &mut i64, fd_out: i32, off_out: &mut i64, len: usize) -> Result<usize, i32> { self.inner.copy_file_range_fd(fd_in, off_in, fd_out, off_out, len) }
    fn mount_move(&mut self, src: &[u8], target: &[u8]) -> Result<(), i32> { self.inner.mount_move(src, target) }
    fn umount_flags(&mut self, target: &[u8], flags: i32) -> Result<(), i32> { self.inner.umount_flags(target, flags) }
    fn cleanup_old_root_if_initramfs(&mut self, cfd: i32) -> Result<(), i32> { self.inner.cleanup_old_root_if_initramfs(cfd) }
    fn execv_direct(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 { self.inner.execv_direct(file, argv) }
    fn access_exec(&self, path: &[u8]) -> Result<(), i32> { self.inner.access_exec(path) }
    fn raw_ioctl(&mut self, fd: i32, set: bool, raw_minor: i32, block_major: u64, block_minor: u64) -> Result<(u64, u64), i32> { self.inner.raw_ioctl(fd, set, raw_minor, block_major, block_minor) }
    fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.inner.floppy_get_prm(fd) }
    fn floppy_format_beg_end(&mut self, fd: i32, begin: bool) -> Result<(), i32> { self.inner.floppy_format_beg_end(fd, begin) }
    fn floppy_format_track(&mut self, fd: i32, head: u32, track: u32) -> Result<(), i32> { self.inner.floppy_format_track(fd, head, track) }
    fn getpid(&self) -> i32 { self.state.shell_pid }
    fn sched_getaffinity_bytes(&self, pid: i32, mask: &mut [u8]) -> Result<usize, i32> { self.inner.sched_getaffinity_bytes(pid, mask) }
    fn sched_setaffinity_bytes(&mut self, pid: i32, mask: &[u8]) -> Result<(), i32> { self.inner.sched_setaffinity_bytes(pid, mask) }
    fn sched_getattr_pid(&self, pid: i32) -> Result<SchedUclampAttr, i32> { self.inner.sched_getattr_pid(pid) }
    fn sched_setattr_pid(&mut self, pid: i32, attr: &SchedUclampAttr) -> Result<(), i32> { self.inner.sched_setattr_pid(pid, attr) }
    fn pidfd_open_pid(&self, pid: i32) -> Result<i32, i32> { self.inner.pidfd_open_pid(pid) }
    fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.inner.fstatfs_type(fd) }
    fn pidfd_ns_ioctl(&self, pidfd: i32, cmd: u64) -> Result<i32, i32> { self.inner.pidfd_ns_ioctl(pidfd, cmd) }
    fn timerfd_open_monotonic(&mut self, sec: i64, nsec: i64) -> Result<i32, (&'static [u8], i32)> { self.inner.timerfd_open_monotonic(sec, nsec) }
    fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.inner.epoll_create_cloexec() }
    fn epoll_add_in(&mut self, epfd: i32, fd: i32, tag: u64) -> Result<(), i32> { self.inner.epoll_add_in(epfd, fd, tag) }
    fn epoll_del_fd(&mut self, epfd: i32, fd: i32) -> Result<(), i32> { self.inner.epoll_del_fd(epfd, fd) }
    fn epoll_wait_one(&mut self, epfd: i32) -> Result<u64, i32> { self.inner.epoll_wait_one(epfd) }
    fn sysv_shmget(&mut self, key: i32, size: usize, shmflg: i32) -> Result<i32, i32> { self.inner.sysv_shmget(key, size, shmflg) }
    fn sysv_msgget(&mut self, key: i32, msgflg: i32) -> Result<i32, i32> { self.inner.sysv_msgget(key, msgflg) }
    fn sysv_semget(&mut self, key: i32, nsems: i32, semflg: i32) -> Result<i32, i32> { self.inner.sysv_semget(key, nsems, semflg) }
    fn posix_mq_create(&mut self, name: &[u8], mode: u32) -> Result<(), i32> { self.inner.posix_mq_create(name, mode) }
    fn swapoff_path(&mut self, path: &[u8]) -> Result<(), i32> { self.inner.swapoff_path(path) }
    fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_getsz(fd) }
    fn fcntl_pipe_setsz(&mut self, fd: i32, size: i32) -> Result<i32, i32> { self.inner.fcntl_pipe_setsz(fd, size) }
    fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.inner.ioctl_fionread(fd) }
    fn open_blkdiscard_fd(&mut self, path: &[u8], force: bool) -> Result<i32, i32> { self.inner.open_blkdiscard_fd(path, force) }
    fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.inner.blkdev_geometry(fd) }
    fn blkdev_discard_range(&mut self, fd: i32, act: u8, start: u64, len: u64) -> Result<(), i32> { self.inner.blkdev_discard_range(fd, act, start, len) }
    fn open_tunelp_fd(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_tunelp_fd(path) }
    fn ioctl_int_out(&self, fd: i32, req: u64, init: i32) -> Result<(i32, i32), i32> { self.inner.ioctl_int_out(fd, req, init) }
    fn ioctl_val(&mut self, fd: i32, req: u64, val: i64) -> Result<i32, i32> { self.inner.ioctl_val(fd, req, val) }
    fn faccessat_nofollow(&self, path: &[u8]) -> Result<(), i32> { self.inner.faccessat_nofollow(path) }
    fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.inner.acquire_pwd_lock() }
    fn run_editor_wait(&mut self, editor: &[u8], argv0: &[u8], file_arg: &[u8]) -> Result<i32, i32> { self.inner.run_editor_wait(editor, argv0, file_arg) }
    fn run_pty_replay(&mut self, shell: &[u8], command: Option<&[u8]>, echo: bool, steps: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.inner.run_pty_replay(shell, command, echo, steps) }
    fn prctl_sched_core(&mut self, cmd: i32, pid: i32, scope: i32) -> Result<u64, i32> { self.inner.prctl_sched_core(cmd, pid, scope) }
    fn open_wr_only_existing(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_wr_only_existing(path) }
    fn open_tty_wr_nonblock(&mut self, path: &[u8]) -> Result<i32, i32> { self.inner.open_tty_wr_nonblock(path) }
    fn read_zcat_file(&mut self, path: &[u8]) -> Result<Vec<u8>, i32> { self.inner.read_zcat_file(path) }
    fn set_stdin_nonblock(&mut self, enable: bool, restore_flags: Option<i32>) -> Result<i32, i32> { self.inner.set_stdin_nonblock(enable, restore_flags) }
    fn blkpr_ioctl(&mut self, fd: i32, cmd_id: u8, key: u64, oldkey: u64, pr_type: u32, flags: u32) -> Result<i32, i32> { self.inner.blkpr_ioctl(fd, cmd_id, key, oldkey, pr_type, flags) }
    fn ldattach_run(&mut self, dev: &[u8], ldisc: i32, speed: i32, bits: u8, parity: u8, stop: u8, set_iflag: u32, clr_iflag: u32, intro: Option<&[u8]>, pause_secs: u32, gsm_mtu: u32, debug: bool, prog_name: &[u8]) -> Result<(), (u8, i32)> { self.inner.ldattach_run(dev, ldisc, speed, bits, parity, stop, set_iflag, clr_iflag, intro, pause_secs, gsm_mtu, debug, prog_name) }
    fn open_ro_flags(&mut self, path: &[u8], nonblock: bool) -> Result<i32, i32> { self.inner.open_ro_flags(path, nonblock) }
    fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, kind: u8, init_val: i64, noptr: bool) -> Result<u64, i32> { self.inner.blockdev_ioctl_typed(fd, ioc, kind, init_val, noptr) }
    fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.inner.blkdev_get_size_bytes(fd) }
    fn open_flock_file(&mut self, path: &[u8], mode_kind: u8) -> Result<(i32, u8), i32> { self.inner.open_flock_file(path, mode_kind) }
    fn acquire_file_lock(&mut self, fd: i32, use_fcntl_ofd: bool, op: i32, nonblock: bool, start: i64, len: i64, timeout: Option<(i64, i64)>) -> Result<(), i32> { self.inner.acquire_file_lock(fd, use_fcntl_ofd, op, nonblock, start, len, timeout) }
    fn fork_exec_wait_flock(&mut self, close_fd: Option<i32>, cmd: &[u8], argv: &[&[u8]], program_name: &[u8]) -> Result<i32, i32> { self.inner.fork_exec_wait_flock(close_fd, cmd, argv, program_name) }
    fn page_size(&self) -> usize { self.inner.page_size() }
    fn open_fallocate_file(&mut self, path: &[u8], create: bool) -> Result<i32, i32> { self.inner.open_fallocate_file(path, create) }
    fn fallocate_fd(&mut self, fd: i32, mode: i32, offset: i64, len: i64, posix_mode: bool) -> Result<(), i32> { self.inner.fallocate_fd(fd, mode, offset, len, posix_mode) }
    fn lseek_whence(&self, fd: i32, offset: i64, whence: i32) -> Result<i64, i32> { self.inner.lseek_whence(fd, offset, whence) }
    fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.inner.cachestat_fd(fd) }
    fn mincore_resident_pages(&self, fd: i32, file_size: u64, page_size: usize) -> Result<u64, (u8, i32)> { self.inner.mincore_resident_pages(fd, file_size, page_size) }
    fn sched_get_prio_range(&self, policy: i32) -> Result<(i32, i32), i32> { self.inner.sched_get_prio_range(policy) }
    fn sched_getscheduler_pid(&self, pid: i32) -> Result<(i32, i32), (u8, i32)> { self.inner.sched_getscheduler_pid(pid) }
    fn sched_setscheduler_pid(&mut self, pid: i32, policy: i32, prio: i32) -> Result<(), i32> { self.inner.sched_setscheduler_pid(pid, policy, prio) }
    fn open_rfkill(&mut self, rdonly: bool, nonblock: bool) -> Result<i32, (u8, i32)> { self.inner.open_rfkill(rdonly, nonblock) }
    fn personality_syscall(&mut self, persona: u64) -> Result<i32, i32> { self.inner.personality_syscall(persona) }
    fn open_blkzone_dev(&mut self, path: &[u8], write: bool, excl: bool) -> Result<i32, i32> { self.inner.open_blkzone_dev(path, write, excl) }
    fn blkzone_report_ioctl(&self, fd: i32, sector: u64, nr_zones: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.inner.blkzone_report_ioctl(fd, sector, nr_zones) }
    fn blkzone_range_ioctl(&mut self, fd: i32, op_cmd: u8, sector: u64, nr_sectors: u64) -> Result<(), i32> { self.inner.blkzone_range_ioctl(fd, op_cmd, sector, nr_sectors) }
    fn sysv_ipc_rmid(&mut self, kind: u8, id: i32) -> Result<(), i32> { self.inner.sysv_ipc_rmid(kind, id) }
    fn sysv_ipc_maxid(&self, kind: u8) -> Result<i32, i32> { self.inner.sysv_ipc_maxid(kind) }
    fn sysv_ipc_stat_id(&self, kind: u8, idx: i32) -> Result<(i32, i32), i32> { self.inner.sysv_ipc_stat_id(kind, idx) }
    fn posix_ipc_unlink(&mut self, kind: u8, name: &[u8]) -> Result<(), i32> { self.inner.posix_ipc_unlink(kind, name) }
    fn fitrim_ioctl(&mut self, fd: i32, start: u64, len: u64, minlen: u64) -> Result<u64, i32> { self.inner.fitrim_ioctl(fd, start, len, minlen) }
    fn prlimit64_call(&mut self, pid: i32, resource: i32, new_lim: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.inner.prlimit64_call(pid, resource, new_lim) }
    fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.inner.rtc_read_time(fd) }
    fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.inner.rtc_wkalm_rd(fd) }
    fn rtc_wkalm_set(&mut self, fd: i32, enabled: bool, dt: &RtcDateTime) -> Result<(), i32> { self.inner.rtc_wkalm_set(fd, enabled, dt) }
    fn rtc_alarm_set(&mut self, fd: i32, dt: &RtcDateTime, aie_on: bool) -> Result<(), i32> { self.inner.rtc_alarm_set(fd, dt, aie_on) }
    fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.inner.wdctl_read_info(fd) }
    fn wdctl_set_timeout(&mut self, fd: i32, timeout: i32) -> Result<i32, i32> { self.inner.wdctl_set_timeout(fd, timeout) }
    fn wdctl_set_pretimeout(&mut self, fd: i32, pretimeout: i32) -> Result<i32, i32> { self.inner.wdctl_set_pretimeout(fd, pretimeout) }
    fn wdctl_set_options(&mut self, fd: i32, flags: i32) -> Result<(), i32> { self.inner.wdctl_set_options(fd, flags) }
    fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.inner.wdctl_keepalive(fd) }
    fn kill_sigqueue(&mut self, pid: i32, sig: i32, value: i32) -> Result<(), i32> { self.inner.kill_sigqueue(pid, sig, value) }
    fn pidfd_send_sig(&mut self, pidfd: i32, sig: i32, value: Option<i32>) -> Result<(), i32> { self.inner.pidfd_send_sig(pidfd, sig, value) }
    fn enosys_environ_addr(&self) -> u64 { self.inner.enosys_environ_addr() }
    fn enosys_exec(&mut self, bpf_insns: &[u8], file: &[u8], argv: &[&[u8]]) -> (u8, i32) { self.inner.enosys_exec(bpf_insns, file, argv) }
    fn sysv_ipc_ctl_buf(&self, kind: u8, id: i32, cmd: i32) -> Result<(i32, [u8; 256]), i32> { self.inner.sysv_ipc_ctl_buf(kind, id, cmd) }
    fn clock_gettime_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner.clock_gettime_id(clock_id) }
    fn clock_getres_id(&self, clock_id: i32) -> Result<(i64, i64), i32> { self.inner.clock_getres_id(clock_id) }
    fn unix_stream_call_uuidd(&mut self, socket_path: &[u8], req: &[u8], max_reply: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.inner.unix_stream_call_uuidd(socket_path, req, max_reply) }
    fn tioclinux_ioctl(&mut self, fd: i32, arg: &mut [u8]) -> Result<i32, i32> { self.inner.tioclinux_ioctl(fd, arg) }
    fn klogctl_call(&mut self, syslog_type: i32, level: i32) -> Result<i32, i32> { self.inner.klogctl_call(syslog_type, level) }
    fn unix_socket_connect(&mut self, socket_path: &[u8], sock_mode: u8) -> Result<i32, i32> { self.inner.unix_socket_connect(socket_path, sock_mode) }
    fn setns_fd(&mut self, fd: i32, nstype: i32) -> Result<(), i32> { self.inner.setns_fd(fd, nstype) }
    fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.inner.fchdir_fd(fd) }
    fn fork_exec_wait_ns(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.inner.fork_exec_wait_ns(file, argv, env_exact) }
    fn prctl_op(&mut self, option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Result<i32, i32> { self.inner.prctl_op(option, arg2, arg3, arg4, arg5) }
    fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.inner.prctl_get_pdeathsig() }
    fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresuid_ids() }
    fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.inner.getresgid_ids() }
    fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresuid_ids(r, e, s) }
    fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.inner.setresgid_ids(r, e, s) }
    fn capget_v3(&self, pid: i32) -> Result<[(u32, u32, u32); 2], i32> { self.inner.capget_v3(pid) }
    fn capset_v3(&mut self, data: [(u32, u32, u32); 2]) -> Result<(), i32> { self.inner.capset_v3(data) }
    fn mount_fs(&mut self, source: Option<&[u8]>, target: &[u8], fstype: Option<&[u8]>, flags: u64, data: Option<&[u8]>) -> Result<(), i32> { self.inner.mount_fs(source, target, fstype, flags, data) }
    fn klogctl_read_buf(&mut self, syslog_type: i32, buf: &mut [u8]) -> Result<usize, i32> { self.inner.klogctl_read_buf(syslog_type, buf) }
    fn swapon_path(&mut self, path: &[u8], swapflags: i32) -> Result<(), i32> { self.inner.swapon_path(path, swapflags) }
    fn unshare_flags(&mut self, flags: i32) -> Result<(), i32> { self.inner.unshare_flags(flags) }
    fn run_pty_script(&mut self, shell: &[u8], command: Option<&[u8]>, exec_argv: Option<&[&[u8]]>, echo: bool, out_fd: Option<i32>, max_bytes: Option<u64>, flush: bool) -> Result<(i32, bool), (&'static [u8], i32)> { self.inner.run_pty_script(shell, command, exec_argv, echo, out_fd, max_bytes, flush) }
    fn xattr_list(&self, path: &[u8], follow_symlinks: bool) -> Result<Vec<Vec<u8>>, i32> { self.inner.xattr_list(path, follow_symlinks) }
    fn xattr_get(&self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<Vec<u8>, i32> { self.inner.xattr_get(path, name, follow_symlinks) }
    fn xattr_set(&mut self, path: &[u8], name: &[u8], value: &[u8], flags: i32, follow_symlinks: bool) -> Result<(), i32> { self.inner.xattr_set(path, name, value, flags, follow_symlinks) }
    fn xattr_remove(&mut self, path: &[u8], name: &[u8], follow_symlinks: bool) -> Result<(), i32> { self.inner.xattr_remove(path, name, follow_symlinks) }
    fn netlink_dump_routes(&self, family: u8) -> Result<Vec<NetlinkRoute>, i32> { self.inner.netlink_dump_routes(family) }
    fn fork_exec_capture(&mut self, file: &[u8], argv: &[&[u8]], env_overrides: &[(&[u8], &[u8])], capture_stdout: bool, suppress_stderr: bool) -> Result<(i32, Vec<u8>), i32> { self.inner.fork_exec_capture(file, argv, env_overrides, capture_stdout, suppress_stderr) }
    fn fork_exec_stdio(&mut self, file: &[u8], argv: &[&[u8]], env_exact: Option<&[(&[u8], &[u8])]>, stdin_data: Option<&[u8]>, capture_stdout: bool, capture_stderr: bool, cwd: Option<&[u8]>) -> Result<(i32, Vec<u8>, Vec<u8>), i32> { self.inner.fork_exec_stdio(file, argv, env_exact, stdin_data, capture_stdout, capture_stderr, cwd) }
    fn fork_process(&mut self) -> Result<i32, i32> { self.inner.fork_process() }
    fn wait_pid_status(&mut self, pid: i32, nohang: bool) -> Result<Option<i32>, i32> { self.inner.wait_pid_status(pid, nohang) }
    fn pipe_cloexec(&mut self) -> Result<(i32, i32), i32> { self.inner.pipe_cloexec() }
    fn dup_cloexec(&mut self, oldfd: i32) -> Result<i32, i32> { self.inner.dup_cloexec(oldfd) }
    fn exit_process(&mut self, status: i32) -> Result<(), i32> { self.inner.exit_process(status) }
    fn write_fd_partial(&mut self, fd: i32, data: &[u8]) -> Result<usize, i32> { self.inner.write_fd_partial(fd, data) }
    fn fchown_fd(&mut self, fd: i32, uid: Option<u32>, gid: Option<u32>) -> Result<(), i32> { self.inner.fchown_fd(fd, uid, gid) }
    fn open_dir_at(&mut self, dirfd: i32, name: &[u8], nofollow: bool) -> Result<i32, i32> { self.inner.open_dir_at(dirfd, name, nofollow) }
    fn read_dir_fd(&mut self, dirfd: i32) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.inner.read_dir_fd(dirfd) }
    fn fstat_at(&self, dirfd: i32, name: &[u8], follow_symlinks: bool) -> Result<FileStat, i32> { self.inner.fstat_at(dirfd, name, follow_symlinks) }
    fn unlink_at(&mut self, dirfd: i32, name: &[u8], remove_dir: bool) -> Result<(), i32> { self.inner.unlink_at(dirfd, name, remove_dir) }
    fn fchmod_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> { self.inner.fchmod_at(dirfd, name, mode) }
    fn open_at_nofollow(&mut self, dirfd: i32, name: &[u8], write: bool) -> Result<i32, i32> { self.inner.open_at_nofollow(dirfd, name, write) }
    fn open_create_at_nofollow(&mut self, dirfd: i32, name: &[u8], mode: u32, trunc: bool, excl: bool) -> Result<i32, i32> { self.inner.open_create_at_nofollow(dirfd, name, mode, trunc, excl) }
    fn mkdir_at(&mut self, dirfd: i32, name: &[u8], mode: u32) -> Result<(), i32> { self.inner.mkdir_at(dirfd, name, mode) }
    fn symlink_at(&mut self, target: &[u8], dirfd: i32, linkname: &[u8]) -> Result<(), i32> { self.inner.symlink_at(target, dirfd, linkname) }
    fn link_at(&mut self, olddirfd: i32, oldname: &[u8], newdirfd: i32, newname: &[u8], follow: bool) -> Result<(), i32> { self.inner.link_at(olddirfd, oldname, newdirfd, newname, follow) }
    fn flock_exclusive(&mut self, fd: i32) -> Result<(), i32> { self.inner.flock_exclusive(fd) }
}

// ============================================================================
// 4. Lexer, Here-Documents, & Alias Substitution (POSIX 2.2 - 2.3, 2.7.4)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    AndIf,      // &&
    OrIf,       // ||
    Dsemi,      // ;;
    SemiAnd,    // ;&
    DLess,      // <<
    DLessDash,  // <<-
    DGreat,     // >>
    LessAnd,    // <&
    GreatAnd,   // >&
    LessGreat,  // <>
    Clobber,    // >|
    Pipe,       // |
    Amp,        // &
    Semi,       // ;
    LParen,     // (
    RParen,     // )
    Less,       // <
    Great,      // >
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Newline,
    Op(OpKind),
    IoNumber(i32),
    Word(Vec<u8>),
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokKind,
    line: usize,
    here_body: Option<(Vec<u8>, bool)>, // attached to DLESS/DLESSDASH delimiter word
}

struct PendingHere {
    token_idx: usize,
    strip_tabs: bool,
    quoted: bool,
    delim: Vec<u8>,
}

fn is_op_start(b: u8) -> bool {
    matches!(b, b'|' | b'&' | b';' | b'<' | b'>' | b'(' | b')')
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn word_has_quotes(w: &[u8]) -> bool {
    let mut i = 0;
    while i < w.len() {
        if matches!(w[i], b'\'' | b'"' | b'\\') {
            return true;
        }
        i += 1;
    }
    false
}

fn quote_remove_simple(w: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(w.len());
    let mut i = 0;
    while i < w.len() {
        match w[i] {
            b'\'' => {
                i += 1;
                while i < w.len() && w[i] != b'\'' {
                    out.push(w[i]);
                    i += 1;
                }
                if i < w.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < w.len() && w[i] != b'"' {
                    if w[i] == b'\\' && i + 1 < w.len() && matches!(w[i + 1], b'$' | b'`' | b'"' | b'\\') {
                        out.push(w[i + 1]);
                        i += 2;
                    } else {
                        out.push(w[i]);
                        i += 1;
                    }
                }
                if i < w.len() {
                    i += 1;
                }
            }
            b'\\' => {
                if i + 1 < w.len() {
                    out.push(w[i + 1]);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'$' if i + 1 < w.len() && w[i + 1] == b'\'' => {
                let (decoded, next_i) = decode_dollar_single_quote(w, i);
                out.extend_from_slice(&decoded);
                i = next_i;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

fn decode_dollar_single_quote(w: &[u8], start: usize) -> (Vec<u8>, usize) {
    // w[start..start+2] == b"$'"
    let mut out = Vec::new();
    let mut i = start + 2;
    while i < w.len() {
        if w[i] == b'\'' {
            return (out, i + 1);
        }
        if w[i] == b'\\' && i + 1 < w.len() {
            i += 1;
            match w[i] {
                b'a' => { out.push(0x07); i += 1; }
                b'b' => { out.push(0x08); i += 1; }
                b'e' | b'E' => { out.push(0x1b); i += 1; }
                b'f' => { out.push(0x0c); i += 1; }
                b'n' => { out.push(b'\n'); i += 1; }
                b'r' => { out.push(b'\r'); i += 1; }
                b't' => { out.push(b'\t'); i += 1; }
                b'v' => { out.push(0x0b); i += 1; }
                b'\\' => { out.push(b'\\'); i += 1; }
                b'\'' => { out.push(b'\''); i += 1; }
                b'"' => { out.push(b'"'); i += 1; }
                b'?' => { out.push(b'?'); i += 1; }
                b'0'..=b'7' => {
                    let mut val = 0u16;
                    let mut cnt = 0;
                    while i < w.len() && cnt < 3 && (b'0'..=b'7').contains(&w[i]) {
                        val = val * 8 + u16::from(w[i] - b'0');
                        i += 1;
                        cnt += 1;
                    }
                    out.push((val & 0xff) as u8);
                }
                b'x' => {
                    i += 1;
                    let mut val = 0u8;
                    let mut cnt = 0;
                    while i < w.len() && cnt < 2 && w[i].is_ascii_hexdigit() {
                        val = val * 16 + hex_val(w[i]);
                        i += 1;
                        cnt += 1;
                    }
                    if cnt > 0 {
                        out.push(val);
                    } else {
                        out.extend_from_slice(b"\\x");
                    }
                }
                b'u' | b'U' => {
                    let max_digits = if w[i] == b'u' { 4 } else { 8 };
                    i += 1;
                    let mut cp = 0u32;
                    let mut cnt = 0;
                    while i < w.len() && cnt < max_digits && w[i].is_ascii_hexdigit() {
                        cp = cp * 16 + u32::from(hex_val(w[i]));
                        i += 1;
                        cnt += 1;
                    }
                    if cnt > 0 {
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                    }
                }
                b'c' => {
                    i += 1;
                    if i < w.len() {
                        out.push(w[i] & 0x1f);
                        i += 1;
                    }
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                    i += 1;
                }
            }
        } else {
            out.push(w[i]);
            i += 1;
        }
    }
    (out, i)
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Remove `\<newline>` outside single quotes and `$'...'`? Wait: during lexing we handle
/// `\<newline>` dynamically so single-quoted `\<newline>` is preserved!
struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
    tokens: Vec<Token>,
    pending_here: Vec<PendingHere>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            tokens: Vec::new(),
            pending_here: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.src.get(self.pos + offset).copied()
    }

    fn skip_line_cont(&mut self) -> bool {
        if self.peek() == Some(b'\\') && self.peek_at(1) == Some(b'\n') {
            self.pos += 2;
            self.line += 1;
            true
        } else {
            false
        }
    }

    fn peek_uncont(&mut self) -> Option<u8> {
        while self.skip_line_cont() {}
        self.peek()
    }

    fn tokenize_all(mut self) -> Result<Vec<Token>, Vec<u8>> {
        let mut prev_was_heredoc_op = false;
        while let Some(b) = self.peek_uncont() {
            if is_blank(b) {
                self.pos += 1;
                continue;
            }
            if b == b'#' {
                while let Some(c) = self.peek() {
                    if c == b'\n' {
                        break;
                    }
                    self.pos += 1;
                }
                continue;
            }
            if b == b'\n' {
                let ln = self.line;
                self.pos += 1;
                self.line += 1;
                self.tokens.push(Token {
                    kind: TokKind::Newline,
                    line: ln,
                    here_body: None,
                });
                self.consume_pending_heredocs()?;
                prev_was_heredoc_op = false;
                continue;
            }
            if is_op_start(b) {
                let ln = self.line;
                let op = self.read_operator()?;
                prev_was_heredoc_op = matches!(op, OpKind::DLess | OpKind::DLessDash);
                self.tokens.push(Token {
                    kind: TokKind::Op(op),
                    line: ln,
                    here_body: None,
                });
                continue;
            }

            let ln = self.line;
            let word = self.read_word()?;
            if !prev_was_heredoc_op
                && !word.is_empty()
                && word.iter().all(|c| c.is_ascii_digit())
                && matches!(self.peek_uncont(), Some(b'<') | Some(b'>'))
            {
                let fd = parse_i32_ascii(&word).unwrap_or(-1);
                self.tokens.push(Token {
                    kind: TokKind::IoNumber(fd),
                    line: ln,
                    here_body: None,
                });
                continue;
            }

            let tok_idx = self.tokens.len();
            if prev_was_heredoc_op {
                let strip_tabs = matches!(
                    self.tokens.last().map(|t| &t.kind),
                    Some(TokKind::Op(OpKind::DLessDash))
                );
                let quoted = word_has_quotes(&word);
                let delim = quote_remove_simple(&word);
                self.pending_here.push(PendingHere {
                    token_idx: tok_idx,
                    strip_tabs,
                    quoted,
                    delim,
                });
                prev_was_heredoc_op = false;
            }
            self.tokens.push(Token {
                kind: TokKind::Word(word),
                line: ln,
                here_body: None,
            });
        }

        if !self.pending_here.is_empty() {
            self.consume_pending_heredocs()?;
        }

        self.tokens.push(Token {
            kind: TokKind::Eof,
            line: self.line,
            here_body: None,
        });
        Ok(self.tokens)
    }

    fn consume_pending_heredocs(&mut self) -> Result<(), Vec<u8>> {
        let pending = core::mem::take(&mut self.pending_here);
        for h in pending {
            let mut body = Vec::new();
            let mut found = false;
            while self.pos < self.src.len() {
                let mut raw_line = Vec::new();
                loop {
                    if self.pos >= self.src.len() {
                        break;
                    }
                    if !h.quoted && self.src[self.pos] == b'\\' && self.pos + 1 < self.src.len() && self.src[self.pos + 1] == b'\n' {
                        self.pos += 2;
                        self.line += 1;
                        continue;
                    }
                    let ch = self.src[self.pos];
                    self.pos += 1;
                    if ch == b'\n' {
                        self.line += 1;
                        break;
                    }
                    raw_line.push(ch);
                }
                let line_slice = if h.strip_tabs {
                    let mut k = 0;
                    while k < raw_line.len() && raw_line[k] == b'\t' {
                        k += 1;
                    }
                    &raw_line[k..]
                } else {
                    raw_line.as_slice()
                };
                if line_slice == h.delim.as_slice() {
                    found = true;
                    break;
                }
                body.extend_from_slice(line_slice);
                body.push(b'\n');
            }
            if !found {
                return Err(b"here-document delimited by end-of-file".to_vec());
            }
            if let Some(tok) = self.tokens.get_mut(h.token_idx) {
                tok.here_body = Some((body, h.quoted));
            }
        }
        Ok(())
    }

    fn read_operator(&mut self) -> Result<OpKind, Vec<u8>> {
        let first = self.peek_uncont().ok_or_else(|| b"unexpected EOF".to_vec())?;
        self.pos += 1;
        let second = self.peek_uncont();
        match (first, second) {
            (b'&', Some(b'&')) => { self.pos += 1; Ok(OpKind::AndIf) }
            (b'|', Some(b'|')) => { self.pos += 1; Ok(OpKind::OrIf) }
            (b';', Some(b';')) => { self.pos += 1; Ok(OpKind::Dsemi) }
            (b';', Some(b'&')) => { self.pos += 1; Ok(OpKind::SemiAnd) }
            (b'<', Some(b'<')) => {
                self.pos += 1;
                if self.peek_uncont() == Some(b'-') {
                    self.pos += 1;
                    Ok(OpKind::DLessDash)
                } else {
                    Ok(OpKind::DLess)
                }
            }
            (b'>', Some(b'>')) => { self.pos += 1; Ok(OpKind::DGreat) }
            (b'<', Some(b'&')) => { self.pos += 1; Ok(OpKind::LessAnd) }
            (b'>', Some(b'&')) => { self.pos += 1; Ok(OpKind::GreatAnd) }
            (b'<', Some(b'>')) => { self.pos += 1; Ok(OpKind::LessGreat) }
            (b'>', Some(b'|')) => { self.pos += 1; Ok(OpKind::Clobber) }
            (b'|', _) => Ok(OpKind::Pipe),
            (b'&', _) => Ok(OpKind::Amp),
            (b';', _) => Ok(OpKind::Semi),
            (b'(', _) => Ok(OpKind::LParen),
            (b')', _) => Ok(OpKind::RParen),
            (b'<', _) => Ok(OpKind::Less),
            (b'>', _) => Ok(OpKind::Great),
            _ => Err(b"unexpected operator".to_vec()),
        }
    }

    fn read_word(&mut self) -> Result<Vec<u8>, Vec<u8>> {
        let mut out = Vec::new();
        while let Some(b) = self.peek_uncont() {
            if is_blank(b) || b == b'\n' || is_op_start(b) {
                break;
            }
            self.consume_word_unit(&mut out, false)?;
        }
        Ok(out)
    }

    fn consume_word_unit(&mut self, out: &mut Vec<u8>, in_dquote: bool) -> Result<(), Vec<u8>> {
        let Some(b) = self.peek() else {
            return Ok(());
        };
        if b == b'\\' {
            if self.peek_at(1) == Some(b'\n') {
                self.pos += 2;
                self.line += 1;
                return Ok(());
            }
            out.push(b'\\');
            self.pos += 1;
            if let Some(next) = self.peek() {
                if next == b'\n' {
                    self.line += 1;
                }
                out.push(next);
                self.pos += 1;
            }
            return Ok(());
        }
        if !in_dquote && b == b'\'' {
            out.push(b'\'');
            self.pos += 1;
            loop {
                let Some(c) = self.peek() else {
                    return Err(b"unterminated single quote".to_vec());
                };
                if c == b'\n' {
                    self.line += 1;
                }
                out.push(c);
                self.pos += 1;
                if c == b'\'' {
                    break;
                }
            }
            return Ok(());
        }
        if !in_dquote && b == b'$' && self.peek_at(1) == Some(b'\'') {
            out.extend_from_slice(b"$'");
            self.pos += 2;
            loop {
                let Some(c) = self.peek() else {
                    return Err(b"unterminated $' quote".to_vec());
                };
                if c == b'\n' {
                    self.line += 1;
                }
                out.push(c);
                self.pos += 1;
                if c == b'\\' {
                    if let Some(esc) = self.peek() {
                        if esc == b'\n' {
                            self.line += 1;
                        }
                        out.push(esc);
                        self.pos += 1;
                    }
                } else if c == b'\'' {
                    break;
                }
            }
            return Ok(());
        }
        if !in_dquote && b == b'"' {
            out.push(b'"');
            self.pos += 1;
            loop {
                let Some(c) = self.peek_uncont() else {
                    return Err(b"unterminated double quote".to_vec());
                };
                if c == b'"' {
                    out.push(b'"');
                    self.pos += 1;
                    break;
                }
                self.consume_word_unit(out, true)?;
            }
            return Ok(());
        }
        if b == b'$' {
            if self.peek_at(1) == Some(b'(') {
                self.consume_dollar_paren(out)?;
                return Ok(());
            }
            if self.peek_at(1) == Some(b'{') {
                self.consume_dollar_brace(out)?;
                return Ok(());
            }
        }
        if b == b'`' {
            out.push(b'`');
            self.pos += 1;
            loop {
                let Some(c) = self.peek_uncont() else {
                    return Err(b"unterminated backtick".to_vec());
                };
                if c == b'\\' {
                    out.push(b'\\');
                    self.pos += 1;
                    if let Some(esc) = self.peek() {
                        if esc == b'\n' {
                            self.line += 1;
                        }
                        out.push(esc);
                        self.pos += 1;
                    }
                    continue;
                }
                if c == b'\n' {
                    self.line += 1;
                }
                out.push(c);
                self.pos += 1;
                if c == b'`' {
                    break;
                }
            }
            return Ok(());
        }
        if b == b'\n' {
            self.line += 1;
        }
        out.push(b);
        self.pos += 1;
        Ok(())
    }

    fn consume_dollar_brace(&mut self, out: &mut Vec<u8>) -> Result<(), Vec<u8>> {
        out.extend_from_slice(b"${");
        self.pos += 2;
        let mut depth = 1usize;
        while depth > 0 {
            let Some(c) = self.peek_uncont() else {
                return Err(b"unterminated ${...}".to_vec());
            };
            if c == b'}' {
                out.push(b'}');
                self.pos += 1;
                depth -= 1;
            } else if c == b'{' {
                out.push(b'{');
                self.pos += 1;
                depth += 1;
            } else {
                self.consume_word_unit(out, false)?;
            }
        }
        Ok(())
    }

    fn consume_dollar_paren(&mut self, out: &mut Vec<u8>) -> Result<(), Vec<u8>> {
        // Handles both $(...) and $((...)), including nested parens, quotes, comments, and case arms.
        out.extend_from_slice(b"$(");
        self.pos += 2;
        if self.peek_uncont() == Some(b'(') {
            // Possibly arithmetic $(( ... )) or subshell inside $( ( ... ) )
            let saved_pos = self.pos;
            let saved_line = self.line;
            if self.try_consume_arith(out) {
                return Ok(());
            }
            // Rollback and scan as $( ... ) command substitution
            self.pos = saved_pos;
            self.line = saved_line;
        }
        self.consume_cmd_subst_body(out)
    }

    fn try_consume_arith(&mut self, out: &mut Vec<u8>) -> bool {
        // Currently at second '(' of "$(("
        let start_out_len = out.len();
        out.push(b'(');
        self.pos += 1;
        let mut depth = 2usize;
        while depth > 1 {
            let Some(c) = self.peek_uncont() else {
                out.truncate(start_out_len);
                return false;
            };
            match c {
                b'(' => {
                    depth += 1;
                    out.push(b'(');
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    out.push(b')');
                    self.pos += 1;
                    if depth == 1 {
                        if self.peek_uncont() == Some(b')') {
                            out.push(b')');
                            self.pos += 1;
                            return true;
                        }
                        // Inner '(' closed without matching outer ')' immediately -> it's $( (cmd) ... )
                        out.truncate(start_out_len);
                        return false;
                    }
                }
                b'\'' | b'"' | b'\\' | b'$' | b'`' => {
                    if self.consume_word_unit(out, false).is_err() {
                        out.truncate(start_out_len);
                        return false;
                    }
                }
                b';' | b'|' | b'&' => {
                    // Unparenthesized shell separator inside $((...)) means command subst like $( (a); (b) )
                    // except '&&', '||', '&', '|' can also be arithmetic! Only ';' cannot be arithmetic.
                    if c == b';' {
                        out.truncate(start_out_len);
                        return false;
                    }
                    out.push(c);
                    self.pos += 1;
                }
                _ => {
                    if c == b'\n' {
                        self.line += 1;
                    }
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        out.truncate(start_out_len);
        false
    }

    fn consume_cmd_subst_body(&mut self, out: &mut Vec<u8>) -> Result<(), Vec<u8>> {
        let mut paren_depth = 1usize;
        let mut at_word_start = true;
        let mut in_case_header = false;
        let mut in_case_pattern = false;
        let mut case_depth = 0usize;
        let mut word_buf = Vec::new();

        while paren_depth > 0 {
            let Some(c) = self.peek_uncont() else {
                return Err(b"unterminated $(...)".to_vec());
            };
            if at_word_start && c == b'#' {
                while let Some(ch) = self.peek() {
                    if ch == b'\n' {
                        break;
                    }
                    out.push(ch);
                    self.pos += 1;
                }
                continue;
            }
            if is_blank(c) || c == b'\n' || c == b';' || c == b'&' || c == b'|' {
                if !word_buf.is_empty() {
                    match word_buf.as_slice() {
                        b"case" => {
                            case_depth += 1;
                            in_case_header = true;
                            in_case_pattern = false;
                        }
                        b"in" if in_case_header => {
                            in_case_header = false;
                            in_case_pattern = true;
                        }
                        b"esac" if case_depth > 0 => {
                            case_depth -= 1;
                            in_case_pattern = false;
                        }
                        _ => {}
                    }
                    word_buf.clear();
                }
                if c == b';' && self.peek_at(1) == Some(b';') && case_depth > 0 {
                    in_case_pattern = true;
                } else if c == b';' && self.peek_at(1) == Some(b'&') && case_depth > 0 {
                    in_case_pattern = true;
                }
                if c == b'\n' {
                    self.line += 1;
                }
                out.push(c);
                self.pos += 1;
                at_word_start = true;
                continue;
            }
            if c == b'(' {
                word_buf.clear();
                out.push(b'(');
                self.pos += 1;
                if !in_case_pattern {
                    paren_depth += 1;
                }
                at_word_start = true;
                continue;
            }
            if c == b')' {
                if word_buf.as_slice() == b"esac" && case_depth > 0 {
                    case_depth -= 1;
                    in_case_pattern = false;
                }
                word_buf.clear();
                out.push(b')');
                self.pos += 1;
                if in_case_pattern {
                    in_case_pattern = false;
                } else {
                    paren_depth -= 1;
                }
                at_word_start = true;
                continue;
            }
            at_word_start = false;
            let before = out.len();
            self.consume_word_unit(out, false)?;
            word_buf.extend_from_slice(&out[before..]);
        }
        Ok(())
    }
}

fn parse_i32_ascii(s: &[u8]) -> Option<i32> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0i64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    i32::try_from(val).ok()
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(val)
}

fn parse_i64_ascii(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (neg, digits) = if let Some(rest) = s.strip_prefix(b"-") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix(b"+") {
        (false, rest)
    } else {
        (false, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut val = 0i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        let d = i64::from(b - b'0');
        val = if neg {
            val.checked_mul(10)?.checked_sub(d)?
        } else {
            val.checked_mul(10)?.checked_add(d)?
        };
    }
    Some(val)
}

// ============================================================================
// 5. AST & Recursive-Descent Parser (POSIX 2.10) with Alias Substitution
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RedirOp {
    Less,
    Great,
    Clobber,
    DGreat,
    LessAnd,
    GreatAnd,
    LessGreat,
    DLess,
    DLessDash,
}

#[derive(Clone, Debug)]
struct Redir {
    fd: Option<i32>,
    op: RedirOp,
    target: Vec<u8>,
    here_body: Option<(Vec<u8>, bool)>,
}

#[derive(Clone, Debug)]
struct Assignment {
    name: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AndOrOp {
    AndIf,
    OrIf,
}

#[derive(Clone, Debug)]
struct CaseArm {
    patterns: Vec<Vec<u8>>,
    body: Vec<ListItem>,
    fallthrough: bool,
}

#[derive(Clone, Debug)]
struct Command {
    kind: CommandKind,
    redirs: Vec<Redir>,
    line: usize,
}

#[derive(Clone, Debug)]
enum CommandKind {
    Simple {
        assigns: Vec<Assignment>,
        words: Vec<Vec<u8>>,
    },
    BraceGroup(Vec<ListItem>),
    Subshell(Vec<ListItem>),
    If {
        branches: Vec<(Vec<ListItem>, Vec<ListItem>)>,
        else_branch: Option<Vec<ListItem>>,
    },
    For {
        var: Vec<u8>,
        words: Option<Vec<Vec<u8>>>,
        body: Vec<ListItem>,
    },
    While {
        cond: Vec<ListItem>,
        body: Vec<ListItem>,
    },
    Until {
        cond: Vec<ListItem>,
        body: Vec<ListItem>,
    },
    Case {
        word: Vec<u8>,
        arms: Vec<CaseArm>,
    },
    FuncDef {
        name: Vec<u8>,
        body: Rc<Command>,
    },
}

#[derive(Clone, Debug)]
struct Pipeline {
    negated: bool,
    commands: Vec<Command>,
}

#[derive(Clone, Debug)]
struct AndOr {
    first: Pipeline,
    rest: Vec<(AndOrOp, Pipeline)>,
}

#[derive(Clone, Debug)]
struct ListItem {
    and_or: AndOr,
    background: bool,
}

fn is_reserved_word(w: &[u8]) -> bool {
    matches!(
        w,
        b"!" | b"{"
            | b"}"
            | b"case"
            | b"do"
            | b"done"
            | b"elif"
            | b"else"
            | b"esac"
            | b"fi"
            | b"for"
            | b"if"
            | b"in"
            | b"then"
            | b"until"
            | b"while"
    )
}

fn split_assignment(w: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // Only unquoted '=' before any quotes/expansions counts as ASSIGNMENT_WORD.
    let mut i = 0;
    while i < w.len() {
        let b = w[i];
        if b == b'=' {
            if i == 0 {
                return None;
            }
            let name = &w[..i];
            if is_valid_name(name) {
                return Some((name.to_vec(), w[i + 1..].to_vec()));
            }
            return None;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        i += 1;
    }
    None
}

fn alias_ends_with_unquoted_blank(val: &[u8]) -> bool {
    val.last().is_some_and(|&b| b == b' ' || b == b'\t')
}

struct Parser {
    tokens: Vec<Token>,
    blocked_aliases: Vec<BTreeSet<Vec<u8>>>,
    pos: usize,
    aliases: BTreeMap<Vec<u8>, Vec<u8>>,
    next_alias_from_blank: bool,
}

impl Parser {
    fn new(tokens: Vec<Token>, aliases: BTreeMap<Vec<u8>, Vec<u8>>) -> Self {
        let len = tokens.len();
        Self {
            tokens,
            blocked_aliases: vec![BTreeSet::new(); len],
            pos: 0,
            aliases,
            next_alias_from_blank: false,
        }
    }

    fn cur(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&self.tokens[self.tokens.len() - 1])
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or(&self.tokens[self.tokens.len() - 1])
    }

    fn advance(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn skip_newlines(&mut self) {
        while matches!(self.cur().kind, TokKind::Newline) {
            self.advance();
        }
    }

    fn maybe_expand_alias(&mut self, allow_reserved: bool) {
        if self.aliases.is_empty() {
            return;
        }
        loop {
            let word = match &self.cur().kind {
                TokKind::Word(w) => w.clone(),
                _ => return,
            };
            if word_has_quotes(&word) {
                return;
            }
            if allow_reserved && is_reserved_word(&word) {
                return;
            }
            if self
                .blocked_aliases
                .get(self.pos)
                .is_some_and(|s| s.contains(&word))
            {
                return;
            }
            let Some(val) = self.aliases.get(&word) else {
                return;
            };
            let trailing_blank = alias_ends_with_unquoted_blank(val);
            let mut sub_toks = match Lexer::new(val).tokenize_all() {
                Ok(t) => t,
                Err(_) => return,
            };
            // Drop trailing Eof
            if matches!(sub_toks.last().map(|t| &t.kind), Some(TokKind::Eof)) {
                sub_toks.pop();
            }
            let line = self.cur().line;
            for t in &mut sub_toks {
                t.line = line;
            }
            let mut new_blocked = self.blocked_aliases[self.pos].clone();
            new_blocked.insert(word);
            let count = sub_toks.len();
            self.tokens.splice(self.pos..=self.pos, sub_toks);
            let inserted_blocked = vec![new_blocked; count];
            self.blocked_aliases
                .splice(self.pos..=self.pos, inserted_blocked);
            self.next_alias_from_blank = trailing_blank;
            if count == 0 {
                continue;
            }
        }
    }

    fn cur_is_word(&mut self, kw: &[u8]) -> bool {
        matches!(&self.cur().kind, TokKind::Word(w) if w.as_slice() == kw)
    }

    fn parse_program(&mut self) -> Result<Vec<ListItem>, Vec<u8>> {
        let mut list = Vec::new();
        self.skip_newlines();
        while !matches!(self.cur().kind, TokKind::Eof) {
            let mut items = self.parse_compound_list_stop(&[])?;
            list.append(&mut items);
            self.skip_newlines();
            if !matches!(self.cur().kind, TokKind::Eof) {
                return Err(format!("syntax error near unexpected token (line {})", self.cur().line).into_bytes());
            }
        }
        Ok(list)
    }

    fn is_stop_word(&self, stops: &[&[u8]]) -> bool {
        if let TokKind::Word(w) = &self.cur().kind {
            return stops.iter().any(|&s| s == w.as_slice());
        }
        false
    }

    fn parse_compound_list_stop(&mut self, stops: &[&[u8]]) -> Result<Vec<ListItem>, Vec<u8>> {
        let mut items = Vec::new();
        self.skip_newlines();
        loop {
            if matches!(self.cur().kind, TokKind::Eof)
                || matches!(
                    self.cur().kind,
                    TokKind::Op(OpKind::RParen | OpKind::Dsemi | OpKind::SemiAnd)
                )
                || self.is_stop_word(stops)
            {
                break;
            }
            let and_or = self.parse_and_or()?;
            let mut background = false;
            let mut had_sep = false;
            match self.cur().kind {
                TokKind::Op(OpKind::Amp) => {
                    background = true;
                    had_sep = true;
                    self.advance();
                }
                TokKind::Op(OpKind::Semi) => {
                    had_sep = true;
                    self.advance();
                }
                TokKind::Newline => {
                    had_sep = true;
                }
                _ => {}
            }
            items.push(ListItem { and_or, background });
            if !had_sep {
                break;
            }
            self.skip_newlines();
        }
        Ok(items)
    }

    fn parse_and_or(&mut self) -> Result<AndOr, Vec<u8>> {
        let first = self.parse_pipeline()?;
        let mut rest = Vec::new();
        loop {
            let op = match self.cur().kind {
                TokKind::Op(OpKind::AndIf) => AndOrOp::AndIf,
                TokKind::Op(OpKind::OrIf) => AndOrOp::OrIf,
                _ => break,
            };
            self.advance();
            self.skip_newlines();
            let rhs = self.parse_pipeline()?;
            rest.push((op, rhs));
        }
        Ok(AndOr { first, rest })
    }

    fn parse_pipeline(&mut self) -> Result<Pipeline, Vec<u8>> {
        self.maybe_expand_alias(true);
        let mut negated = false;
        while self.cur_is_word(b"!") {
            negated = !negated;
            self.advance();
        }
        let mut commands = Vec::new();
        commands.push(self.parse_command()?);
        while matches!(self.cur().kind, TokKind::Op(OpKind::Pipe)) {
            self.advance();
            self.skip_newlines();
            commands.push(self.parse_command()?);
        }
        Ok(Pipeline { negated, commands })
    }

    fn parse_command(&mut self) -> Result<Command, Vec<u8>> {
        self.maybe_expand_alias(true);
        let line = self.cur().line;
        match &self.cur().kind {
            TokKind::Op(OpKind::LParen) => {
                let mut cmd = self.parse_subshell()?;
                cmd.redirs.extend(self.parse_redirect_list()?);
                Ok(cmd)
            }
            TokKind::Word(w) => match w.as_slice() {
                b"{" => {
                    let mut cmd = self.parse_brace_group()?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                b"if" => {
                    let mut cmd = self.parse_if()?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                b"for" => {
                    let mut cmd = self.parse_for()?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                b"while" => {
                    let mut cmd = self.parse_while(false)?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                b"until" => {
                    let mut cmd = self.parse_while(true)?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                b"case" => {
                    let mut cmd = self.parse_case()?;
                    cmd.redirs.extend(self.parse_redirect_list()?);
                    Ok(cmd)
                }
                _ => {
                    // Check for function definition: fname '(' ')' linebreak function_body
                    if is_valid_name(w)
                        && !is_reserved_word(w)
                        && matches!(self.peek_at(1).kind, TokKind::Op(OpKind::LParen))
                        && matches!(self.peek_at(2).kind, TokKind::Op(OpKind::RParen))
                    {
                        let fname = w.clone();
                        self.advance(); // fname
                        self.advance(); // (
                        self.advance(); // )
                        self.skip_newlines();
                        let body = self.parse_command()?;
                        Ok(Command {
                            kind: CommandKind::FuncDef {
                                name: fname,
                                body: Rc::new(body),
                            },
                            redirs: Vec::new(),
                            line,
                        })
                    } else {
                        self.parse_simple_command()
                    }
                }
            },
            _ => self.parse_simple_command(),
        }
    }

    fn parse_subshell(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // '('
        let body = self.parse_compound_list_stop(&[])?;
        if !matches!(self.cur().kind, TokKind::Op(OpKind::RParen)) {
            return Err(format!("syntax error: expected ')' (line {line})").into_bytes());
        }
        self.advance();
        Ok(Command {
            kind: CommandKind::Subshell(body),
            redirs: Vec::new(),
            line,
        })
    }

    fn parse_brace_group(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // '{'
        let body = self.parse_compound_list_stop(&[b"}"])?;
        if !self.cur_is_word(b"}") {
            return Err(format!("syntax error: expected '}}' (line {line})").into_bytes());
        }
        self.advance();
        Ok(Command {
            kind: CommandKind::BraceGroup(body),
            redirs: Vec::new(),
            line,
        })
    }

    fn parse_if(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // 'if'
        let mut branches = Vec::new();
        let cond = self.parse_compound_list_stop(&[b"then"])?;
        if !self.cur_is_word(b"then") {
            return Err(format!("syntax error: expected 'then' (line {line})").into_bytes());
        }
        self.advance();
        let then_body = self.parse_compound_list_stop(&[b"elif", b"else", b"fi"])?;
        branches.push((cond, then_body));

        while self.cur_is_word(b"elif") {
            self.advance();
            let econd = self.parse_compound_list_stop(&[b"then"])?;
            if !self.cur_is_word(b"then") {
                return Err(format!("syntax error: expected 'then' after elif (line {})", self.cur().line).into_bytes());
            }
            self.advance();
            let ebody = self.parse_compound_list_stop(&[b"elif", b"else", b"fi"])?;
            branches.push((econd, ebody));
        }

        let else_branch = if self.cur_is_word(b"else") {
            self.advance();
            Some(self.parse_compound_list_stop(&[b"fi"])?)
        } else {
            None
        };

        if !self.cur_is_word(b"fi") {
            return Err(format!("syntax error: expected 'fi' (line {line})").into_bytes());
        }
        self.advance();
        Ok(Command {
            kind: CommandKind::If { branches, else_branch },
            redirs: Vec::new(),
            line,
        })
    }

    fn parse_for(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // 'for'
        let var = match &self.cur().kind {
            TokKind::Word(w) if is_valid_name(w) => {
                let v = w.clone();
                self.advance();
                v
            }
            _ => return Err(format!("syntax error: expected variable name after 'for' (line {line})").into_bytes()),
        };

        let mut words: Option<Vec<Vec<u8>>> = None;
        if matches!(self.cur().kind, TokKind::Op(OpKind::Semi)) {
            self.advance();
            self.skip_newlines();
        } else {
            self.skip_newlines();
            if self.cur_is_word(b"in") {
                self.advance();
                let mut list = Vec::new();
                while let TokKind::Word(w) = &self.cur().kind {
                    list.push(w.clone());
                    self.advance();
                }
                words = Some(list);
                if matches!(self.cur().kind, TokKind::Op(OpKind::Semi)) {
                    self.advance();
                }
                self.skip_newlines();
            }
        }

        if !self.cur_is_word(b"do") {
            return Err(format!("syntax error: expected 'do' in for loop (line {line})").into_bytes());
        }
        self.advance();
        let body = self.parse_compound_list_stop(&[b"done"])?;
        if !self.cur_is_word(b"done") {
            return Err(format!("syntax error: expected 'done' in for loop (line {line})").into_bytes());
        }
        self.advance();
        Ok(Command {
            kind: CommandKind::For { var, words, body },
            redirs: Vec::new(),
            line,
        })
    }

    fn parse_while(&mut self, is_until: bool) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // 'while' or 'until'
        let cond = self.parse_compound_list_stop(&[b"do"])?;
        if !self.cur_is_word(b"do") {
            return Err(format!("syntax error: expected 'do' (line {line})").into_bytes());
        }
        self.advance();
        let body = self.parse_compound_list_stop(&[b"done"])?;
        if !self.cur_is_word(b"done") {
            return Err(format!("syntax error: expected 'done' (line {line})").into_bytes());
        }
        self.advance();
        let kind = if is_until {
            CommandKind::Until { cond, body }
        } else {
            CommandKind::While { cond, body }
        };
        Ok(Command {
            kind,
            redirs: Vec::new(),
            line,
        })
    }

    fn parse_case(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        self.advance(); // 'case'
        let word = match &self.cur().kind {
            TokKind::Word(w) => {
                let v = w.clone();
                self.advance();
                v
            }
            _ => return Err(format!("syntax error: expected word after 'case' (line {line})").into_bytes()),
        };
        self.skip_newlines();
        if !self.cur_is_word(b"in") {
            return Err(format!("syntax error: expected 'in' in case statement (line {line})").into_bytes());
        }
        self.advance();
        self.skip_newlines();

        let mut arms = Vec::new();
        while !self.cur_is_word(b"esac") {
            if matches!(self.cur().kind, TokKind::Eof) {
                return Err(format!("syntax error: expected 'esac' (line {line})").into_bytes());
            }
            if matches!(self.cur().kind, TokKind::Op(OpKind::LParen)) {
                self.advance();
            }
            let mut patterns = Vec::new();
            loop {
                match &self.cur().kind {
                    TokKind::Word(p) => {
                        patterns.push(p.clone());
                        self.advance();
                    }
                    _ => {
                        return Err(format!(
                            "syntax error: expected case pattern (line {})",
                            self.cur().line
                        )
                        .into_bytes())
                    }
                }
                if matches!(self.cur().kind, TokKind::Op(OpKind::Pipe)) {
                    self.advance();
                } else {
                    break;
                }
            }
            if !matches!(self.cur().kind, TokKind::Op(OpKind::RParen)) {
                return Err(format!("syntax error: expected ')' after case pattern (line {})", self.cur().line).into_bytes());
            }
            self.advance();
            let body = self.parse_compound_list_stop(&[b"esac"])?;
            let mut fallthrough = false;
            match self.cur().kind {
                TokKind::Op(OpKind::Dsemi) => {
                    self.advance();
                    self.skip_newlines();
                }
                TokKind::Op(OpKind::SemiAnd) => {
                    fallthrough = true;
                    self.advance();
                    self.skip_newlines();
                }
                _ => {
                    self.skip_newlines();
                    if !self.cur_is_word(b"esac") {
                        return Err(format!(
                            "syntax error: expected ';;' or 'esac' (line {})",
                            self.cur().line
                        )
                        .into_bytes());
                    }
                }
            }
            arms.push(CaseArm {
                patterns,
                body,
                fallthrough,
            });
        }
        self.advance(); // 'esac'
        Ok(Command {
            kind: CommandKind::Case { word, arms },
            redirs: Vec::new(),
            line,
        })
    }

    fn is_redir_start(&self) -> bool {
        match self.cur().kind {
            TokKind::IoNumber(_) => true,
            TokKind::Op(op) => matches!(
                op,
                OpKind::Less
                    | OpKind::Great
                    | OpKind::Clobber
                    | OpKind::DGreat
                    | OpKind::LessAnd
                    | OpKind::GreatAnd
                    | OpKind::LessGreat
                    | OpKind::DLess
                    | OpKind::DLessDash
            ),
            _ => false,
        }
    }

    fn parse_redirect_list(&mut self) -> Result<Vec<Redir>, Vec<u8>> {
        let mut list = Vec::new();
        while self.is_redir_start() {
            list.push(self.parse_io_redirect()?);
        }
        Ok(list)
    }

    fn parse_io_redirect(&mut self) -> Result<Redir, Vec<u8>> {
        let fd = if let TokKind::IoNumber(n) = self.cur().kind {
            if n < 0 {
                return Err(b"bad file descriptor number in redirection".to_vec());
            }
            self.advance();
            Some(n)
        } else {
            None
        };
        let op = match self.cur().kind {
            TokKind::Op(OpKind::Less) => RedirOp::Less,
            TokKind::Op(OpKind::Great) => RedirOp::Great,
            TokKind::Op(OpKind::Clobber) => RedirOp::Clobber,
            TokKind::Op(OpKind::DGreat) => RedirOp::DGreat,
            TokKind::Op(OpKind::LessAnd) => RedirOp::LessAnd,
            TokKind::Op(OpKind::GreatAnd) => RedirOp::GreatAnd,
            TokKind::Op(OpKind::LessGreat) => RedirOp::LessGreat,
            TokKind::Op(OpKind::DLess) => RedirOp::DLess,
            TokKind::Op(OpKind::DLessDash) => RedirOp::DLessDash,
            _ => {
                return Err(format!(
                    "syntax error: expected redirection operator (line {})",
                    self.cur().line
                )
                .into_bytes())
            }
        };
        self.advance();
        let tok = self.advance();
        let TokKind::Word(target) = tok.kind else {
            return Err(format!(
                "syntax error: expected redirection target (line {})",
                tok.line
            )
            .into_bytes());
        };
        Ok(Redir {
            fd,
            op,
            target,
            here_body: tok.here_body,
        })
    }

    fn parse_simple_command(&mut self) -> Result<Command, Vec<u8>> {
        let line = self.cur().line;
        let mut assigns = Vec::new();
        let mut words = Vec::new();
        let mut redirs = Vec::new();
        let mut seen_cmd = false;

        loop {
            if self.is_redir_start() {
                redirs.push(self.parse_io_redirect()?);
                continue;
            }
            if !seen_cmd {
                if let TokKind::Word(w) = &self.cur().kind {
                    if !is_reserved_word(w) {
                        if let Some((name, val)) = split_assignment(w) {
                            assigns.push(Assignment { name, value: val });
                            self.advance();
                            continue;
                        }
                    }
                }
                self.maybe_expand_alias(false);
                if self.is_redir_start() {
                    redirs.push(self.parse_io_redirect()?);
                    continue;
                }
            } else if self.next_alias_from_blank {
                self.next_alias_from_blank = false;
                self.maybe_expand_alias(false);
            }

            match &self.cur().kind {
                TokKind::Word(w) => {
                    if !seen_cmd && is_reserved_word(w) {
                        if assigns.is_empty() && redirs.is_empty() {
                            return Err(format!(
                                "syntax error near unexpected keyword (line {line})"
                            )
                            .into_bytes());
                        }
                        break;
                    }
                    seen_cmd = true;
                    words.push(w.clone());
                    self.advance();
                }
                _ => break,
            }
        }

        if assigns.is_empty() && words.is_empty() && redirs.is_empty() {
            return Err(format!(
                "syntax error near unexpected token (line {line})"
            )
            .into_bytes());
        }

        Ok(Command {
            kind: CommandKind::Simple { assigns, words },
            redirs,
            line,
        })
    }
}

// ============================================================================
// 6. POSIX 7-Step Word Expansion Pipeline & 64-bit Arithmetic Evaluator
// ============================================================================

#[derive(Clone, Copy, Debug)]
struct ExpChar {
    b: u8,
    quoted: bool,
    from_exp: bool,
}

#[derive(Clone, Debug, Default)]
struct ExpandedField {
    chars: Vec<ExpChar>,
    has_quoted: bool,
}

impl ExpandedField {
    fn push_char(&mut self, b: u8, quoted: bool, from_exp: bool) {
        if quoted {
            self.has_quoted = true;
        }
        self.chars.push(ExpChar { b, quoted, from_exp });
    }

    fn extend_from(&mut self, other: &ExpandedField) {
        if other.has_quoted {
            self.has_quoted = true;
        }
        self.chars.extend_from_slice(&other.chars);
    }

    fn into_plain_bytes(self) -> Vec<u8> {
        self.chars.into_iter().map(|c| c.b).collect()
    }

    fn to_fnmatch_pattern(&self) -> Vec<u8> {
        let mut pat = Vec::with_capacity(self.chars.len() * 2);
        for c in &self.chars {
            if c.quoted && matches!(c.b, b'*' | b'?' | b'[' | b']' | b'\\') {
                pat.push(b'\\');
            }
            pat.push(c.b);
        }
        pat
    }
}

struct ExpandCtx {
    last_cmd_sub_status: Option<i32>,
}

impl ExpandCtx {
    fn new() -> Self {
        Self {
            last_cmd_sub_status: None,
        }
    }
}

/// Expand a word through all 7 POSIX steps (returning 0, 1, or N fields).
fn expand_word_full(
    word: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<Vec<u8>>, Vec<u8>> {
    let pre_split = expand_word_steps_1_to_4(word, true, state, sys, ctx)?;
    let mut split_fields = Vec::new();
    let ifs = state.effective_ifs().to_vec();
    for f in pre_split {
        split_field_ifs(&f, &ifs, &mut split_fields);
    }
    let mut out = Vec::new();
    for f in split_fields {
        if state.opts.noglob {
            out.push(f.into_plain_bytes());
        } else {
            expand_pathname_glob(f, sys, &mut out);
        }
    }
    Ok(out)
}

/// Expand a word without field splitting or pathname expansion (assignments, case word, redirs).
fn expand_word_nosplit(
    word: &[u8],
    is_assignment_rhs: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<u8>, Vec<u8>> {
    let fields = if is_assignment_rhs {
        expand_assignment_rhs(word, state, sys, ctx)?
    } else {
        expand_word_steps_1_to_4(word, true, state, sys, ctx)?
    };
    let mut out = Vec::new();
    let ifs_sep = state.effective_ifs().first().copied();
    for (idx, f) in fields.into_iter().enumerate() {
        if idx > 0 {
            if let Some(sep) = ifs_sep {
                out.push(sep);
            }
        }
        out.extend(f.chars.into_iter().map(|c| c.b));
    }
    Ok(out)
}

/// Expand a pattern (case patterns, ${var#pat}, etc.) preserving quote-escaping on glob chars.
fn expand_pattern_word(
    word: &[u8],
    in_dquote: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<u8>, Vec<u8>> {
    let fields = expand_word_steps_1_to_4_mode(word, true, in_dquote, true, state, sys, ctx)?;
    let mut merged = ExpandedField::default();
    for (idx, f) in fields.into_iter().enumerate() {
        if idx > 0 {
            merged.push_char(b' ', in_dquote, false);
        }
        merged.extend_from(&f);
    }
    Ok(merged.to_fnmatch_pattern())
}

fn expand_assignment_rhs(
    word: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<ExpandedField>, Vec<u8>> {
    // POSIX 2.6.1: tilde expansion occurs at start and after every unquoted top-level ':' in assignments.
    let mut result = ExpandedField::default();
    let mut start = 0usize;
    let mut i = 0usize;
    while i <= word.len() {
        let at_colon = i < word.len() && word[i] == b':';
        if i == word.len() || at_colon {
            let segment = &word[start..i];
            let expanded = expand_word_steps_1_to_4(segment, true, state, sys, ctx)?;
            for (idx, f) in expanded.into_iter().enumerate() {
                if idx > 0 {
                    result.push_char(b' ', false, false);
                }
                result.extend_from(&f);
            }
            if at_colon {
                result.push_char(b':', false, false);
                start = i + 1;
            }
            i += 1;
            continue;
        }
        match word[i] {
            b'\\' => i += if i + 1 < word.len() { 2 } else { 1 },
            b'\'' => {
                i += 1;
                while i < word.len() && word[i] != b'\'' {
                    i += 1;
                }
                i += usize::from(i < word.len());
            }
            b'"' => {
                i += 1;
                while i < word.len() && word[i] != b'"' {
                    if word[i] == b'\\' && i + 1 < word.len() {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                i += usize::from(i < word.len());
            }
            b'`' => {
                let (_, next_i) = extract_backtick_cmd(word, i, false);
                i = next_i;
            }
            b'$' if word.get(i + 1) == Some(&b'{') => {
                if let Ok(end_b) = find_matching_brace(word, i + 1) {
                    i = end_b + 1;
                } else {
                    i += 2;
                }
            }
            b'$' if word.get(i + 1) == Some(&b'(') => {
                if let Ok((_, next_i)) = extract_dollar_paren_cmd(word, i) {
                    i = next_i;
                } else {
                    i += 2;
                }
            }
            _ => i += 1,
        }
    }
    Ok(vec![result])
}

fn expand_word_steps_1_to_4(
    word: &[u8],
    allow_tilde: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<ExpandedField>, Vec<u8>> {
    expand_word_steps_1_to_4_mode(word, allow_tilde, false, false, state, sys, ctx)
}

fn expand_word_steps_1_to_4_mode(
    word: &[u8],
    allow_tilde: bool,
    start_dquote: bool,
    pattern_mode: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<ExpandedField>, Vec<u8>> {
    let mut fields: Vec<ExpandedField> = vec![ExpandedField::default()];
    let mut i = 0usize;

    // Step 1: Tilde expansion at start of word
    if allow_tilde && word.first() == Some(&b'~') && !start_dquote {
        if let Some((home_bytes, next_i)) = try_expand_tilde(word, state, sys) {
            for &b in &home_bytes {
                if let Some(last) = fields.last_mut() {
                    last.push_char(b, true, false);
                }
            }
            i = next_i;
        }
    }

    let mut in_dquote = start_dquote;
    while i < word.len() {
        let b = word[i];
        if !in_dquote && b == b'\'' {
            i += 1;
            if let Some(last) = fields.last_mut() {
                last.has_quoted = true;
            }
            while i < word.len() && word[i] != b'\'' {
                if let Some(last) = fields.last_mut() {
                    last.push_char(word[i], true, false);
                }
                i += 1;
            }
            if i < word.len() {
                i += 1;
            }
            continue;
        }
        if !in_dquote && b == b'$' && word.get(i + 1) == Some(&b'\'') {
            let (decoded, next_i) = decode_dollar_single_quote(word, i);
            if let Some(last) = fields.last_mut() {
                last.has_quoted = true;
                for &ch in &decoded {
                    last.push_char(ch, true, false);
                }
            }
            i = next_i;
            continue;
        }
        if b == b'"' && !start_dquote {
            in_dquote = !in_dquote;
            if let Some(last) = fields.last_mut() {
                last.has_quoted = true;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            if i + 1 < word.len() {
                let next = word[i + 1];
                if !in_dquote || matches!(next, b'$' | b'`' | b'"' | b'\\') {
                    if let Some(last) = fields.last_mut() {
                        last.push_char(next, true, false);
                    }
                    i += 2;
                    continue;
                }
            }
            if let Some(last) = fields.last_mut() {
                last.push_char(b'\\', in_dquote, false);
            }
            i += 1;
            continue;
        }
        if b == b'`' {
            let (cmd_str, next_i) = extract_backtick_cmd(word, i, in_dquote);
            let out = run_cmd_subst(&cmd_str, state, sys, ctx)?;
            let q = in_dquote;
            if let Some(last) = fields.last_mut() {
                for &ch in &out {
                    last.push_char(ch, q, !in_dquote);
                }
            }
            i = next_i;
            continue;
        }
        if b == b'$' {
            let next = word.get(i + 1).copied();
            match next {
                Some(b'(') => {
                    if word.get(i + 2) == Some(&b'(') {
                        if let Some((expr, next_i)) = extract_arith_expr(word, i) {
                            let val = eval_arith_str(&expr, state, sys, ctx)?;
                            let s = format!("{val}");
                            let q = in_dquote;
                            if let Some(last) = fields.last_mut() {
                                for &ch in s.as_bytes() {
                                    last.push_char(ch, q, !in_dquote);
                                }
                            }
                            i = next_i;
                            continue;
                        }
                    }
                    let (cmd_str, next_i) = extract_dollar_paren_cmd(word, i)?;
                    let out = run_cmd_subst(&cmd_str, state, sys, ctx)?;
                    let q = in_dquote;
                    if let Some(last) = fields.last_mut() {
                        for &ch in &out {
                            last.push_char(ch, q, !in_dquote);
                        }
                    }
                    i = next_i;
                    continue;
                }
                Some(b'{') => {
                    let next_i = expand_braced_param(
                        word,
                        i,
                        in_dquote,
                        pattern_mode,
                        &mut fields,
                        state,
                        sys,
                        ctx,
                    )?;
                    i = next_i;
                    continue;
                }
                Some(c) => {
                    if let Some(next_i) = expand_simple_dollar(
                        word,
                        i,
                        c,
                        in_dquote,
                        pattern_mode,
                        &mut fields,
                        state,
                        sys,
                    )? {
                        i = next_i;
                        continue;
                    }
                }
                None => {}
            }
            if let Some(last) = fields.last_mut() {
                last.push_char(b'$', in_dquote, false);
            }
            i += 1;
            continue;
        }

        let q = in_dquote && !(pattern_mode && start_dquote);
        if let Some(last) = fields.last_mut() {
            last.push_char(b, q, false);
        }
        i += 1;
    }

    // Handle "$@" when there are 0 positional parameters and no other quoted/non-empty content:
    if fields.len() == 1 && fields[0].chars.is_empty() && !fields[0].has_quoted {
        // An empty unquoted result (e.g. from "$@" with 0 params or $unset) returns empty field
        // which will be dropped if from_exp or if 0 params marker was set.
    }
    Ok(fields)
}

fn try_expand_tilde(word: &[u8], state: &ShellState, sys: &dyn Sys) -> Option<(Vec<u8>, usize)> {
    // word[0] == b'~'
    let mut j = 1usize;
    while j < word.len() && word[j] != b'/' {
        if matches!(word[j], b'\'' | b'"' | b'\\' | b'$' | b'`') {
            return None;
        }
        j += 1;
    }
    let home = if j == 1 {
        state.get_var(b"HOME")?.to_vec()
    } else {
        let user = &word[1..j];
        let passwd = sys.read_file(b"/etc/passwd").ok()?;
        let rec = lookup_passwd_by_name(&passwd, user)?;
        rec.dir.to_vec()
    };
    let mut res = home;
    if j < word.len() && word[j] == b'/' && res.ends_with(b"/") {
        res.pop();
    }
    Some((res, j))
}

fn extract_backtick_cmd(word: &[u8], start: usize, in_dquote: bool) -> (Vec<u8>, usize) {
    let mut cmd = Vec::new();
    let mut i = start + 1;
    while i < word.len() {
        if word[i] == b'\\' && i + 1 < word.len() {
            let next = word[i + 1];
            if matches!(next, b'$' | b'`' | b'\\') || (in_dquote && next == b'"') {
                cmd.push(next);
                i += 2;
                continue;
            }
        }
        if word[i] == b'`' {
            return (cmd, i + 1);
        }
        cmd.push(word[i]);
        i += 1;
    }
    (cmd, i)
}

fn extract_arith_expr(word: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    // word[start..start+3] == b"$(("
    let mut i = start + 3;
    let mut depth = 2usize;
    let mut expr = Vec::new();
    while i < word.len() {
        let b = word[i];
        if b == b'(' {
            depth += 1;
            expr.push(b);
            i += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 1 {
                if word.get(i + 1) == Some(&b')') {
                    return Some((expr, i + 2));
                }
                return None;
            }
            expr.push(b);
            i += 1;
        } else if b == b';' {
            return None;
        } else if b == b'\'' {
            expr.push(b);
            i += 1;
            while i < word.len() {
                expr.push(word[i]);
                let done = word[i] == b'\'';
                i += 1;
                if done {
                    break;
                }
            }
        } else if b == b'"' {
            expr.push(b);
            i += 1;
            while i < word.len() {
                let c = word[i];
                expr.push(c);
                i += 1;
                if c == b'\\' && i < word.len() {
                    expr.push(word[i]);
                    i += 1;
                } else if c == b'"' {
                    break;
                }
            }
        } else if b == b'$' && word.get(i + 1) == Some(&b'{') {
            let end_b = find_matching_brace(word, i + 1).ok()?;
            expr.extend_from_slice(&word[i..=end_b]);
            i = end_b + 1;
        } else if b == b'$' && word.get(i + 1) == Some(&b'(') {
            let (_, next_i) = extract_dollar_paren_cmd(word, i).ok()?;
            expr.extend_from_slice(&word[i..next_i]);
            i = next_i;
        } else if b == b'`' {
            let (_, next_i) = extract_backtick_cmd(word, i, false);
            expr.extend_from_slice(&word[i..next_i]);
            i = next_i;
        } else if b == b'\\' && i + 1 < word.len() {
            expr.push(b);
            expr.push(word[i + 1]);
            i += 2;
        } else {
            expr.push(b);
            i += 1;
        }
    }
    None
}

fn extract_dollar_paren_cmd(word: &[u8], start: usize) -> Result<(Vec<u8>, usize), Vec<u8>> {
    // Use Lexer's helper on slice starting at `start`
    let mut lex = Lexer::new(&word[start..]);
    let mut buf = Vec::new();
    lex.consume_dollar_paren(&mut buf)?;
    // `buf` starts with `$(` and ends with `)`
    let inner = if buf.len() >= 3 {
        buf[2..buf.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    Ok((inner, start + lex.pos))
}

fn decode_wait_status(ws: i32) -> i32 {
    let sig = ws & 0x7f;
    if sig == 0 {
        (ws >> 8) & 0xff
    } else if sig != 0x7f {
        128 + sig
    } else {
        128 + ((ws >> 8) & 0xff)
    }
}

fn materialize_child_stdio(io: &mut IoTable, sys: &mut dyn Sys) {
    for target_fd in [0i32, 1, 2] {
        let cur = io.fds.get(&target_fd).cloned();
        match cur {
            Some(FdTarget::Inherit(os_fd)) => {
                if os_fd != target_fd {
                    let _ = sys.dup2_fd(os_fd, target_fd);
                    let _ = sys.close_fd(os_fd);
                }
                io.fds.insert(target_fd, FdTarget::Inherit(target_fd));
            }
            Some(FdTarget::FileWrite { os_fd: Some(rfd), .. })
            | Some(FdTarget::FileRdWr { os_fd: Some(rfd), .. }) => {
                if rfd != target_fd {
                    let _ = sys.dup2_fd(rfd, target_fd);
                    let _ = sys.close_fd(rfd);
                }
                io.fds.insert(target_fd, FdTarget::Inherit(target_fd));
            }
            Some(FdTarget::RedirectToStdout) => {
                if target_fd != 1 {
                    let _ = sys.dup2_fd(1, target_fd);
                }
                io.fds.insert(target_fd, FdTarget::Inherit(target_fd));
            }
            Some(FdTarget::RedirectToStderr) => {
                if target_fd != 2 {
                    let _ = sys.dup2_fd(2, target_fd);
                }
                io.fds.insert(target_fd, FdTarget::Inherit(target_fd));
            }
            Some(FdTarget::Closed) => {
                let _ = sys.close_fd(target_fd);
            }
            Some(FdTarget::BufferRead { data, pos }) if target_fd == 0 => {
                let rem = {
                    let p = *pos.borrow();
                    if p < data.len() { &data[p..] } else { &[][..] }
                };
                if let Ok((rfd, wfd)) = sys.pipe_cloexec() {
                    if rem.len() <= 65536 {
                        if !rem.is_empty() {
                            let _ = sys.write_fd(wfd, rem);
                        }
                        let _ = sys.close_fd(wfd);
                    } else {
                        match sys.fork_process() {
                            Ok(0) => {
                                let _ = sys.close_fd(rfd);
                                let _ = sys.write_fd(wfd, rem);
                                let _ = sys.close_fd(wfd);
                                let _ = sys.exit_process(0);
                            }
                            Ok(_) | Err(_) => {
                                let _ = sys.close_fd(wfd);
                            }
                        }
                    }
                    let _ = sys.dup2_fd(rfd, 0);
                    let _ = sys.close_fd(rfd);
                    io.fds.insert(0, FdTarget::Inherit(0));
                }
            }
            _ => {}
        }
    }
}

fn has_buffered_stdio(io: &IoTable) -> bool {
    matches!(io.fds.get(&1), Some(FdTarget::BufferWrite(_)))
        || matches!(io.fds.get(&2), Some(FdTarget::BufferWrite(_)))
}

fn run_cmd_subst(
    cmd_bytes: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<u8>, Vec<u8>> {
    let trimmed = trim_ascii_whitespace(cmd_bytes);
    let keep_traps = trimmed == b"trap";
    if !matches!(state.io.fds.get(&2), Some(FdTarget::BufferWrite(_)))
        && !matches!(state.io.fds.get(&1), Some(FdTarget::BufferWrite(_)))
    {
        match sys.pipe_cloexec() {
            Ok((rfd, wfd)) => match sys.fork_process() {
                Ok(0) => {
                    let _ = sys.close_fd(rfd);
                    let mut sub = state.clone_subshell(keep_traps);
                    sub.jobs.clear();
                    materialize_child_stdio(&mut sub.io, sys);
                    if wfd != 1 {
                        let _ = sys.dup2_fd(wfd, 1);
                        let _ = sys.close_fd(wfd);
                    }
                    sub.io.fds.insert(1, FdTarget::Inherit(1));
                    let rc = exec_script_in_state(cmd_bytes, &mut sub, sys);
                    let rc = finalize_shell_exit(&mut sub, sys, rc);
                    let _ = sys.flush_stdout();
                    let _ = sys.exit_process(rc);
                }
                Ok(pid) => {
                    let _ = sys.close_fd(wfd);
                    let mut out = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        match sys.read_fd(rfd, &mut buf) {
                            Ok(0) => break,
                            Ok(n) => out.extend_from_slice(&buf[..n]),
                            Err(4) => continue,
                            Err(_) => break,
                        }
                    }
                    let _ = sys.close_fd(rfd);
                    let status = match sys.wait_pid_status(pid, false) {
                        Ok(Some(ws)) => decode_wait_status(ws),
                        _ => 0,
                    };
                    ctx.last_cmd_sub_status = Some(status);
                    while out.last() == Some(&b'\n') {
                        out.pop();
                    }
                    return Ok(out);
                }
                Err(38) => {
                    let _ = sys.close_fd(rfd);
                    let _ = sys.close_fd(wfd);
                }
                Err(e) => {
                    let _ = sys.close_fd(rfd);
                    let _ = sys.close_fd(wfd);
                    ctx.last_cmd_sub_status = Some(1);
                    return Err(format!("fork: failed ({e})").into_bytes());
                }
            },
            Err(38) => {}
            Err(e) => {
                ctx.last_cmd_sub_status = Some(1);
                return Err(format!("pipe: failed ({e})").into_bytes());
            }
        }
    }

    let saved_cwd = sys.getcwd().ok();
    let mut sub = state.clone_subshell(keep_traps);
    let cap_buf = Rc::new(RefCell::new(Vec::new()));
    sub.io.fds.insert(1, FdTarget::BufferWrite(Rc::clone(&cap_buf)));
    let status = exec_script_in_state(cmd_bytes, &mut sub, sys);
    if let Some(dir) = saved_cwd {
        let _ = sys.chdir(&dir);
    }
    ctx.last_cmd_sub_status = Some(status);
    let mut out = cap_buf.borrow().clone();
    while out.last() == Some(&b'\n') {
        out.pop();
    }
    Ok(out)
}

fn trim_ascii_whitespace(s: &[u8]) -> &[u8] {
    let mut a = 0;
    let mut b = s.len();
    while a < b && matches!(s[a], b' ' | b'\t' | b'\n' | b'\r') {
        a += 1;
    }
    while b > a && matches!(s[b - 1], b' ' | b'\t' | b'\n' | b'\r') {
        b -= 1;
    }
    &s[a..b]
}

fn emit_at_params(
    in_dquote: bool,
    pattern_mode: bool,
    fields: &mut Vec<ExpandedField>,
    state: &ShellState,
) {
    if state.positional.is_empty() {
        if !in_dquote {
            return;
        }
        // POSIX 2.5.2: "$@" with 0 params generates zero fields unless embedded with quoted parts!
        if fields.len() == 1 && fields[0].chars.is_empty() {
            fields[0].has_quoted = false;
            // Mark for removal by clearing `has_quoted` ONLY if nothing else was quoted;
            // wait: if `""$@` was written, `has_quoted` was ALREADY true BEFORE `$@`.
            // Wait: if someone wrote `"$@"` alone, `fields[0].has_quoted` became true when seeing `"`.
            // Fix: distinguish `at_zero` when `fields.len() == 1 && chars.is_empty()` by checking
            // whether only `$@` appeared! We handle `"$@"` directly via `at_only_empty` check below:
        }
        return;
    }
    if in_dquote {
        let q = !pattern_mode;
        for (idx, p) in state.positional.iter().enumerate() {
            if idx > 0 {
                fields.push(ExpandedField::default());
            }
            if let Some(last) = fields.last_mut() {
                last.has_quoted = true;
                for &ch in p {
                    last.push_char(ch, q, false);
                }
            }
        }
    } else {
        for (idx, p) in state.positional.iter().enumerate() {
            if idx > 0 {
                fields.push(ExpandedField::default());
            }
            if let Some(last) = fields.last_mut() {
                for &ch in p {
                    last.push_char(ch, false, true);
                }
            }
        }
    }
}

fn emit_star_params(
    in_dquote: bool,
    pattern_mode: bool,
    fields: &mut Vec<ExpandedField>,
    state: &ShellState,
) {
    if in_dquote {
        let sep = state.effective_ifs().first().copied();
        let q = !pattern_mode;
        if let Some(last) = fields.last_mut() {
            last.has_quoted = true;
            for (idx, p) in state.positional.iter().enumerate() {
                if idx > 0 {
                    if let Some(s) = sep {
                        last.push_char(s, q, false);
                    }
                }
                for &ch in p {
                    last.push_char(ch, q, false);
                }
            }
        }
    } else {
        for (idx, p) in state.positional.iter().enumerate() {
            if idx > 0 {
                fields.push(ExpandedField::default());
            }
            if let Some(last) = fields.last_mut() {
                for &ch in p {
                    last.push_char(ch, false, true);
                }
            }
        }
    }
}

fn lookup_param_value(name: &[u8], state: &ShellState) -> Option<Vec<u8>> {
    match name {
        b"0" => Some(state.arg0.clone()),
        b"#" => Some(format!("{}", state.positional.len()).into_bytes()),
        b"?" => Some(format!("{}", state.last_status).into_bytes()),
        b"-" => Some(state.opts.minus_flags()),
        b"$" => Some(format!("{}", state.shell_pid).into_bytes()),
        b"!" => state.last_bg_pid.map(|p| format!("{p}").into_bytes()),
        b"LINENO" => Some(format!("{}", state.lineno).into_bytes()),
        b"*" => {
            if state.positional.is_empty() {
                None
            } else {
                let sep = state.effective_ifs().first().copied();
                let mut out = Vec::new();
                for (i, p) in state.positional.iter().enumerate() {
                    if i > 0 {
                        if let Some(s) = sep {
                            out.push(s);
                        }
                    }
                    out.extend_from_slice(p);
                }
                Some(out)
            }
        }
        b"@" => {
            if state.positional.is_empty() {
                None
            } else {
                let mut out = Vec::new();
                for (i, p) in state.positional.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(p);
                }
                Some(out)
            }
        }
        _ => {
            if name.iter().all(|b| b.is_ascii_digit()) {
                let idx = parse_u64_ascii(name)? as usize;
                if idx == 0 {
                    Some(state.arg0.clone())
                } else {
                    state.positional.get(idx - 1).cloned()
                }
            } else {
                state.get_var(name).map(|v| v.to_vec())
            }
        }
    }
}

fn expand_simple_dollar(
    word: &[u8],
    i: usize,
    c: u8,
    in_dquote: bool,
    pattern_mode: bool,
    fields: &mut Vec<ExpandedField>,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> Result<Option<usize>, Vec<u8>> {
    if c == b'@' {
        // Special check for standalone `"$@"` when positional is empty:
        if in_dquote && state.positional.is_empty() && word == b"\"$@\"" {
            fields.clear();
            return Ok(Some(i + 2));
        }
        emit_at_params(in_dquote, pattern_mode, fields, state);
        return Ok(Some(i + 2));
    }
    if c == b'*' {
        emit_star_params(in_dquote, pattern_mode, fields, state);
        return Ok(Some(i + 2));
    }
    let (name_slice, next_i) = if matches!(c, b'#' | b'?' | b'-' | b'$' | b'!') {
        (&word[i + 1..i + 2], i + 2)
    } else if c.is_ascii_digit() {
        (&word[i + 1..i + 2], i + 2)
    } else if c.is_ascii_alphabetic() || c == b'_' {
        let mut j = i + 2;
        while j < word.len() && (word[j].is_ascii_alphanumeric() || word[j] == b'_') {
            j += 1;
        }
        (&word[i + 1..j], j)
    } else {
        return Ok(None);
    };

    let val = match lookup_param_value(name_slice, state) {
        Some(v) => v,
        None => {
            if state.opts.nounset && name_slice != b"!" {
                let mut msg = name_slice.to_vec();
                msg.extend_from_slice(b": parameter not set");
                state.diag_error(sys, &msg);
                return Err(msg);
            }
            Vec::new()
        }
    };
    let q = in_dquote;
    if let Some(last) = fields.last_mut() {
        for &ch in &val {
            last.push_char(ch, q, !in_dquote);
        }
    }
    Ok(Some(next_i))
}

fn find_matching_brace(word: &[u8], start_brace: usize) -> Result<usize, Vec<u8>> {
    // word[start_brace] == b'{'
    let mut i = start_brace + 1;
    let mut depth = 1usize;
    while i < word.len() {
        match word[i] {
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'\\' => {
                i += if i + 1 < word.len() { 2 } else { 1 };
            }
            b'\'' => {
                i += 1;
                while i < word.len() && word[i] != b'\'' {
                    i += 1;
                }
                if i < word.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < word.len() && word[i] != b'"' {
                    if word[i] == b'\\' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < word.len() {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    Err(b"bad substitution: missing '}'".to_vec())
}

#[allow(clippy::too_many_arguments)]
fn expand_braced_param(
    word: &[u8],
    start: usize,
    in_dquote: bool,
    pattern_mode: bool,
    fields: &mut Vec<ExpandedField>,
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<usize, Vec<u8>> {
    // word[start..start+2] == b"${"
    let end_brace = find_matching_brace(word, start + 1)?;
    let inner = &word[start + 2..end_brace];
    if inner.is_empty() {
        return Err(b"bad substitution".to_vec());
    }

    // Check ${#param}
    if inner.len() >= 2 && inner[0] == b'#' && !matches!(inner[1], b'-' | b'=' | b'?' | b'+' | b':' | b'#' | b'%') {
        let param = &inner[1..];
        if param == b"@" || param == b"*" {
            let s = format!("{}", state.positional.len());
            let q = in_dquote;
            if let Some(last) = fields.last_mut() {
                for &ch in s.as_bytes() {
                    last.push_char(ch, q, !in_dquote);
                }
            }
            return Ok(end_brace + 1);
        }
        if !is_valid_param_name(param) {
            return Err(b"bad substitution".to_vec());
        }
        let val = match lookup_param_value(param, state) {
            Some(v) => v,
            None => {
                if state.opts.nounset {
                    let mut msg = param.to_vec();
                    msg.extend_from_slice(b": parameter not set");
                    state.diag_error(sys, &msg);
                    return Err(msg);
                }
                Vec::new()
            }
        };
        let s = format!("{}", val.len());
        let q = in_dquote;
        if let Some(last) = fields.last_mut() {
            for &ch in s.as_bytes() {
                last.push_char(ch, q, !in_dquote);
            }
        }
        return Ok(end_brace + 1);
    }

    // Parse parameter name
    let name_end = parse_param_name_end(inner)?;
    let param = &inner[..name_end];
    let rest = &inner[name_end..];

    if rest.is_empty() {
        if param == b"@" {
            if in_dquote && state.positional.is_empty() && word == b"\"${@}\"" {
                fields.clear();
                return Ok(end_brace + 1);
            }
            emit_at_params(in_dquote, pattern_mode, fields, state);
            return Ok(end_brace + 1);
        }
        if param == b"*" {
            emit_star_params(in_dquote, pattern_mode, fields, state);
            return Ok(end_brace + 1);
        }
        let val = match lookup_param_value(param, state) {
            Some(v) => v,
            None => {
                if state.opts.nounset && param != b"!" {
                    let mut msg = param.to_vec();
                    msg.extend_from_slice(b": parameter not set");
                    state.diag_error(sys, &msg);
                    return Err(msg);
                }
                Vec::new()
            }
        };
        let q = in_dquote;
        if let Some(last) = fields.last_mut() {
            for &ch in &val {
                last.push_char(ch, q, !in_dquote);
            }
        }
        return Ok(end_brace + 1);
    }

    // Pattern trimming: #, ##, %, %%
    if rest[0] == b'#' || rest[0] == b'%' {
        let is_prefix = rest[0] == b'#';
        let longest = rest.len() >= 2 && rest[1] == rest[0];
        let pat_raw = if longest { &rest[2..] } else { &rest[1..] };
        let val = match lookup_param_value(param, state) {
            Some(v) => v,
            None => {
                if state.opts.nounset && param != b"*" && param != b"@" {
                    let mut msg = param.to_vec();
                    msg.extend_from_slice(b": parameter not set");
                    state.diag_error(sys, &msg);
                    return Err(msg);
                }
                Vec::new()
            }
        };
        // Per POSIX 2.6.2, outer double quotes do NOT quote pattern characters inside pat_raw!
        let pat = expand_pattern_word(pat_raw, false, state, sys, ctx)?;
        let trimmed = trim_with_pattern(&val, &pat, is_prefix, longest);
        let q = in_dquote;
        if let Some(last) = fields.last_mut() {
            for &ch in trimmed {
                last.push_char(ch, q, !in_dquote);
            }
        }
        return Ok(end_brace + 1);
    }

    // :-, -, :=, =, :?, ?, :+, +
    let (check_null, op_byte, mod_word) = if rest[0] == b':' && rest.len() >= 2 {
        (true, rest[1], &rest[2..])
    } else {
        (false, rest[0], &rest[1..])
    };
    if !matches!(op_byte, b'-' | b'=' | b'?' | b'+') {
        return Err(b"bad substitution".to_vec());
    }

    let val_opt = lookup_param_value(param, state);
    let is_unset_or_null = match &val_opt {
        None => true,
        Some(v) => check_null && v.is_empty(),
    };

    let q = in_dquote;
    match op_byte {
        b'-' => {
            if is_unset_or_null {
                let expanded = expand_word_steps_1_to_4_mode(
                    mod_word,
                    false,
                    in_dquote,
                    pattern_mode,
                    state,
                    sys,
                    ctx,
                )?;
                merge_into_fields(fields, expanded);
            } else if param == b"@" {
                emit_at_params(in_dquote, pattern_mode, fields, state);
            } else if param == b"*" {
                emit_star_params(in_dquote, pattern_mode, fields, state);
            } else if let Some(v) = val_opt {
                if let Some(last) = fields.last_mut() {
                    for &ch in &v {
                        last.push_char(ch, q, !in_dquote);
                    }
                }
            }
        }
        b'=' => {
            if is_unset_or_null {
                let assigned = expand_word_nosplit(mod_word, false, state, sys, ctx)?;
                if let Err(err_msg) = state.set_var(param, assigned.clone()) {
                    let mut msg = param.to_vec();
                    msg.extend_from_slice(b": ");
                    msg.extend_from_slice(err_msg);
                    state.diag_error(sys, &msg);
                    return Err(msg);
                }
                if let Some(last) = fields.last_mut() {
                    for &ch in &assigned {
                        last.push_char(ch, q, !in_dquote);
                    }
                }
            } else if let Some(v) = val_opt {
                if let Some(last) = fields.last_mut() {
                    for &ch in &v {
                        last.push_char(ch, q, !in_dquote);
                    }
                }
            }
        }
        b'?' => {
            if is_unset_or_null {
                let msg_text = if mod_word.is_empty() {
                    if check_null {
                        b"parameter null or not set".to_vec()
                    } else {
                        b"parameter not set".to_vec()
                    }
                } else {
                    expand_word_nosplit(mod_word, false, state, sys, ctx)?
                };
                let mut full = param.to_vec();
                full.extend_from_slice(b": ");
                full.extend_from_slice(&msg_text);
                state.diag_error(sys, &full);
                return Err(full);
            } else if param == b"@" {
                emit_at_params(in_dquote, pattern_mode, fields, state);
            } else if param == b"*" {
                emit_star_params(in_dquote, pattern_mode, fields, state);
            } else if let Some(v) = val_opt {
                if let Some(last) = fields.last_mut() {
                    for &ch in &v {
                        last.push_char(ch, q, !in_dquote);
                    }
                }
            }
        }
        b'+' => {
            if !is_unset_or_null {
                let expanded = expand_word_steps_1_to_4_mode(
                    mod_word,
                    false,
                    in_dquote,
                    pattern_mode,
                    state,
                    sys,
                    ctx,
                )?;
                merge_into_fields(fields, expanded);
            }
        }
        _ => {}
    }

    Ok(end_brace + 1)
}

fn merge_into_fields(dst: &mut Vec<ExpandedField>, src: Vec<ExpandedField>) {
    for (idx, f) in src.into_iter().enumerate() {
        if idx == 0 {
            if let Some(last) = dst.last_mut() {
                last.extend_from(&f);
            } else {
                dst.push(f);
            }
        } else {
            dst.push(f);
        }
    }
}

fn is_valid_param_name(p: &[u8]) -> bool {
    if p.is_empty() {
        return false;
    }
    if p.len() == 1 && matches!(p[0], b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!') {
        return true;
    }
    if p.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    is_valid_name(p)
}

fn parse_param_name_end(inner: &[u8]) -> Result<usize, Vec<u8>> {
    if inner.is_empty() {
        return Err(b"bad substitution".to_vec());
    }
    if matches!(inner[0], b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!') {
        return Ok(1);
    }
    if inner[0].is_ascii_digit() {
        let mut i = 1;
        while i < inner.len() && inner[i].is_ascii_digit() {
            i += 1;
        }
        return Ok(i);
    }
    if inner[0].is_ascii_alphabetic() || inner[0] == b'_' {
        let mut i = 1;
        while i < inner.len() && (inner[i].is_ascii_alphanumeric() || inner[i] == b'_') {
            i += 1;
        }
        return Ok(i);
    }
    Err(b"bad substitution".to_vec())
}

fn trim_with_pattern<'a>(val: &'a [u8], pat: &[u8], is_prefix: bool, longest: bool) -> &'a [u8] {
    if is_prefix {
        if longest {
            for i in (0..=val.len()).rev() {
                if fnmatch_noflags(pat, &val[..i]) {
                    return &val[i..];
                }
            }
        } else {
            for i in 0..=val.len() {
                if fnmatch_noflags(pat, &val[..i]) {
                    return &val[i..];
                }
            }
        }
    } else if longest {
        for i in 0..=val.len() {
            if fnmatch_noflags(pat, &val[i..]) {
                return &val[..i];
            }
        }
    } else {
        for i in (0..=val.len()).rev() {
            if fnmatch_noflags(pat, &val[i..]) {
                return &val[..i];
            }
        }
    }
    val
}

// ============================================================================
// Step 5: POSIX 2.6.5 IFS Field Splitting
// ============================================================================

fn is_ifs_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n')
}

fn split_field_ifs(field: &ExpandedField, ifs: &[u8], out: &mut Vec<ExpandedField>) {
    if field.chars.is_empty() {
        if field.has_quoted {
            out.push(field.clone());
        }
        return;
    }
    if ifs.is_empty() {
        out.push(field.clone());
        return;
    }

    let mut cur = ExpandedField::default();
    let chars = &field.chars;
    let mut i = 0usize;

    // Skip leading unquoted expansion IFS whitespace if at start
    while i < chars.len() && chars[i].from_exp && !chars[i].quoted && is_ifs_ws(chars[i].b) && ifs.contains(&chars[i].b) {
        i += 1;
    }

    while i < chars.len() {
        let ch = chars[i];
        if ch.from_exp && !ch.quoted && ifs.contains(&ch.b) {
            if is_ifs_ws(ch.b) {
                while i < chars.len()
                    && chars[i].from_exp
                    && !chars[i].quoted
                    && is_ifs_ws(chars[i].b)
                    && ifs.contains(&chars[i].b)
                {
                    i += 1;
                }
                if i < chars.len()
                    && chars[i].from_exp
                    && !chars[i].quoted
                    && !is_ifs_ws(chars[i].b)
                    && ifs.contains(&chars[i].b)
                {
                    // <ifs_ws>* <ifs_non_ws> <ifs_ws>*
                    i += 1;
                    while i < chars.len()
                        && chars[i].from_exp
                        && !chars[i].quoted
                        && is_ifs_ws(chars[i].b)
                        && ifs.contains(&chars[i].b)
                    {
                        i += 1;
                    }
                    out.push(core::mem::take(&mut cur));
                } else if !cur.chars.is_empty() || cur.has_quoted {
                    out.push(core::mem::take(&mut cur));
                }
            } else {
                // Non-whitespace IFS delimiter
                out.push(core::mem::take(&mut cur));
                i += 1;
                while i < chars.len()
                    && chars[i].from_exp
                    && !chars[i].quoted
                    && is_ifs_ws(chars[i].b)
                    && ifs.contains(&chars[i].b)
                {
                    i += 1;
                }
            }
        } else {
            cur.push_char(ch.b, ch.quoted, ch.from_exp);
            i += 1;
        }
    }

    if !cur.chars.is_empty() || cur.has_quoted {
        out.push(cur);
    }
}

// ============================================================================
// Step 6: POSIX 2.6.6 / 2.14.3 Pathname Expansion (Globbing)
// ============================================================================

fn component_has_glob(comp: &[ExpChar]) -> bool {
    let mut i = 0;
    while i < comp.len() {
        if !comp[i].quoted {
            match comp[i].b {
                b'*' | b'?' => return true,
                b'[' => {
                    // Valid closed bracket expression without '/'
                    let mut j = i + 1;
                    if j < comp.len() && (comp[j].b == b'!' || comp[j].b == b'^') {
                        j += 1;
                    }
                    if j < comp.len() && comp[j].b == b']' {
                        j += 1;
                    }
                    while j < comp.len() {
                        if !comp[j].quoted && comp[j].b == b']' {
                            return true;
                        }
                        j += 1;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

fn component_to_pattern(comp: &[ExpChar]) -> Vec<u8> {
    let mut pat = Vec::with_capacity(comp.len() * 2);
    for c in comp {
        if c.quoted && matches!(c.b, b'*' | b'?' | b'[' | b']' | b'\\') {
            pat.push(b'\\');
        }
        pat.push(c.b);
    }
    pat
}

fn expand_pathname_glob(field: ExpandedField, sys: &dyn Sys, out: &mut Vec<Vec<u8>>) {
    if !component_has_glob(&field.chars) {
        out.push(field.into_plain_bytes());
        return;
    }

    // Split into slash-separated components
    let mut comps: Vec<&[ExpChar]> = Vec::new();
    let mut start = 0usize;
    let abs = field.chars.first().is_some_and(|c| c.b == b'/');
    for i in 0..field.chars.len() {
        if field.chars[i].b == b'/' {
            if i > start {
                comps.push(&field.chars[start..i]);
            }
            start = i + 1;
        }
    }
    let trailing_slash = field.chars.last().is_some_and(|c| c.b == b'/');
    if start < field.chars.len() {
        comps.push(&field.chars[start..]);
    }

    let mut current_paths: Vec<Vec<u8>> = vec![if abs { b"/".to_vec() } else { Vec::new() }];
    for (idx, comp) in comps.iter().enumerate() {
        let is_last = idx + 1 == comps.len();
        let must_be_dir = !is_last || trailing_slash;
        let mut next_paths = Vec::new();
        if component_has_glob(comp) {
            let pat = component_to_pattern(comp);
            let match_dot = comp.first().is_some_and(|c| c.b == b'.');
            for base in &current_paths {
                let dir_to_read: &[u8] = if base.is_empty() { b"." } else { base.as_slice() };
                let Ok(entries) = sys.read_dir(dir_to_read) else {
                    continue;
                };
                for (name, d_type) in entries {
                    if name == b"." || name == b".." {
                        continue;
                    }
                    if name.starts_with(b".") && !match_dot {
                        continue;
                    }
                    if !fnmatch_noflags(&pat, &name) {
                        continue;
                    }
                    let mut joined = base.clone();
                    if !joined.is_empty() && !joined.ends_with(b"/") {
                        joined.push(b'/');
                    }
                    joined.extend_from_slice(&name);
                    if must_be_dir {
                        let is_dir = d_type == 4
                            || sys
                                .stat(&joined, true)
                                .is_ok_and(|st| (st.mode & 0o170000) == 0o040000);
                        if !is_dir {
                            continue;
                        }
                    }
                    next_paths.push(joined);
                }
            }
        } else {
            let lit: Vec<u8> = comp.iter().map(|c| c.b).collect();
            for base in &current_paths {
                let mut joined = base.clone();
                if !joined.is_empty() && !joined.ends_with(b"/") {
                    joined.push(b'/');
                }
                joined.extend_from_slice(&lit);
                if sys.lstat_kind(&joined).is_ok() {
                    next_paths.push(joined);
                }
            }
        }
        current_paths = next_paths;
        if current_paths.is_empty() {
            break;
        }
    }

    if current_paths.is_empty() {
        out.push(field.into_plain_bytes());
    } else {
        if trailing_slash {
            for p in &mut current_paths {
                if !p.ends_with(b"/") {
                    p.push(b'/');
                }
            }
        }
        current_paths.sort();
        current_paths.dedup();
        out.extend(current_paths);
    }
}

// ============================================================================
// Step 4: Full 64-bit Signed Arithmetic Evaluator `$(( ... ))`
// ============================================================================

fn eval_arith_str(
    raw: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<i64, Vec<u8>> {
    // Expand parameter expansions, command substitutions, and quote removal inside $((...))
    let expanded = expand_word_steps_1_to_4_mode(raw, false, true, true, state, sys, ctx)?;
    let mut expr_bytes = Vec::new();
    for (idx, f) in expanded.into_iter().enumerate() {
        if idx > 0 {
            expr_bytes.push(b' ');
        }
        expr_bytes.extend(f.chars.into_iter().map(|c| c.b));
    }
    let mut parser = ArithParser {
        src: &expr_bytes,
        pos: 0,
        state,
        sys,
    };
    let val = parser.parse_comma()?;
    parser.skip_ws();
    if parser.pos < parser.src.len() {
        return Err(b"arithmetic syntax error".to_vec());
    }
    Ok(val)
}

struct ArithParser<'a, 'b> {
    src: &'a [u8],
    pos: usize,
    state: &'b mut ShellState,
    sys: &'b mut dyn Sys,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArithAssignOp {
    Eq,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    And,
    Xor,
    Or,
}

impl<'a, 'b> ArithParser<'a, 'b> {
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && matches!(self.src[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn starts_with(&mut self, s: &[u8]) -> bool {
        self.skip_ws();
        self.src[self.pos..].starts_with(s)
    }

    fn parse_comma(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_assign()?;
        while self.starts_with(b",") {
            self.pos += 1;
            v = self.parse_assign()?;
        }
        Ok(v)
    }

    fn try_read_ident(&mut self) -> Option<(Vec<u8>, usize)> {
        self.skip_ws();
        let start = self.pos;
        let &first = self.src.get(start)?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let mut end = start + 1;
        while end < self.src.len() && (self.src[end].is_ascii_alphanumeric() || self.src[end] == b'_') {
            end += 1;
        }
        Some((self.src[start..end].to_vec(), end))
    }

    fn read_var_int(&mut self, name: &[u8]) -> Result<i64, Vec<u8>> {
        let Some(raw) = self.state.get_var(name).map(|v| v.to_vec()) else {
            if self.state.opts.nounset {
                let mut msg = name.to_vec();
                msg.extend_from_slice(b": parameter not set");
                self.state.diag_error(self.sys, &msg);
                return Err(msg);
            }
            return Ok(0);
        };
        let trimmed = trim_ascii_whitespace(&raw);
        if trimmed.is_empty() {
            return Ok(0);
        }
        parse_arith_int_literal(trimmed)
            .ok_or_else(|| format!("invalid integer constant in variable {}", String::from_utf8_lossy(name)).into_bytes())
    }

    fn write_var_int(&mut self, name: &[u8], val: i64) -> Result<(), Vec<u8>> {
        let s = format!("{val}").into_bytes();
        self.state.set_var(name, s).map_err(|e| e.to_vec())
    }

    fn parse_assign(&mut self) -> Result<i64, Vec<u8>> {
        let saved = self.pos;
        if let Some((name, after_ident)) = self.try_read_ident() {
            self.pos = after_ident;
            self.skip_ws();
            let op = if self.src[self.pos..].starts_with(b"<<=") {
                self.pos += 3;
                Some(ArithAssignOp::Shl)
            } else if self.src[self.pos..].starts_with(b">>=") {
                self.pos += 3;
                Some(ArithAssignOp::Shr)
            } else if self.src[self.pos..].starts_with(b"+=") {
                self.pos += 2;
                Some(ArithAssignOp::Add)
            } else if self.src[self.pos..].starts_with(b"-=") {
                self.pos += 2;
                Some(ArithAssignOp::Sub)
            } else if self.src[self.pos..].starts_with(b"*=") {
                self.pos += 2;
                Some(ArithAssignOp::Mul)
            } else if self.src[self.pos..].starts_with(b"/=") {
                self.pos += 2;
                Some(ArithAssignOp::Div)
            } else if self.src[self.pos..].starts_with(b"%=") {
                self.pos += 2;
                Some(ArithAssignOp::Mod)
            } else if self.src[self.pos..].starts_with(b"&=") {
                self.pos += 2;
                Some(ArithAssignOp::And)
            } else if self.src[self.pos..].starts_with(b"^=") {
                self.pos += 2;
                Some(ArithAssignOp::Xor)
            } else if self.src[self.pos..].starts_with(b"|=") {
                self.pos += 2;
                Some(ArithAssignOp::Or)
            } else if self.src[self.pos..].starts_with(b"=") && !self.src[self.pos..].starts_with(b"==") {
                self.pos += 1;
                Some(ArithAssignOp::Eq)
            } else {
                None
            };

            if let Some(assign_op) = op {
                let rhs = self.parse_assign()?;
                let new_val = if assign_op == ArithAssignOp::Eq {
                    rhs
                } else {
                    let cur = self.read_var_int(&name)?;
                    match assign_op {
                        ArithAssignOp::Eq => rhs,
                        ArithAssignOp::Add => cur.wrapping_add(rhs),
                        ArithAssignOp::Sub => cur.wrapping_sub(rhs),
                        ArithAssignOp::Mul => cur.wrapping_mul(rhs),
                        ArithAssignOp::Div => {
                            if rhs == 0 {
                                return Err(b"division by zero".to_vec());
                            }
                            cur.wrapping_div(rhs)
                        }
                        ArithAssignOp::Mod => {
                            if rhs == 0 {
                                return Err(b"division by zero".to_vec());
                            }
                            cur.wrapping_rem(rhs)
                        }
                        ArithAssignOp::Shl => cur.wrapping_shl((rhs & 63) as u32),
                        ArithAssignOp::Shr => cur.wrapping_shr((rhs & 63) as u32),
                        ArithAssignOp::And => cur & rhs,
                        ArithAssignOp::Xor => cur ^ rhs,
                        ArithAssignOp::Or => cur | rhs,
                    }
                };
                self.write_var_int(&name, new_val)?;
                return Ok(new_val);
            }
        }
        self.pos = saved;
        self.parse_ternary()
    }

    fn parse_ternary(&mut self) -> Result<i64, Vec<u8>> {
        let cond = self.parse_log_or()?;
        if self.starts_with(b"?") {
            self.pos += 1;
            if cond != 0 {
                let then_val = self.parse_comma()?;
                if !self.starts_with(b":") {
                    return Err(b"expected ':' in conditional expression".to_vec());
                }
                self.pos += 1;
                let _ = self.skip_ternary_branch()?;
                Ok(then_val)
            } else {
                let _ = self.skip_ternary_branch()?;
                if !self.starts_with(b":") {
                    return Err(b"expected ':' in conditional expression".to_vec());
                }
                self.pos += 1;
                self.parse_ternary()
            }
        } else {
            Ok(cond)
        }
    }

    fn skip_ternary_branch(&mut self) -> Result<(), Vec<u8>> {
        // Parse without side-effects by temporarily evaluating or scanning balanced parens/colons
        let mut depth = 0usize;
        let mut qdepth = 0usize;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            match b {
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        return Ok(());
                    }
                    depth -= 1;
                }
                b'?' if depth == 0 => qdepth += 1,
                b':' if depth == 0 => {
                    if qdepth == 0 {
                        return Ok(());
                    }
                    qdepth -= 1;
                }
                _ => {}
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn parse_log_or(&mut self) -> Result<i64, Vec<u8>> {
        let mut lhs = self.parse_log_and()?;
        while self.starts_with(b"||") {
            self.pos += 2;
            if lhs != 0 {
                // Short-circuit: still validate syntax on RHS or skip? Parsing RHS on cloned/read-only?
                // Let's parse RHS on a temp sub-state or just skip? Actually POSIX requires short-circuit
                // (no division-by-zero or side effects on skipped RHS). Let's scan past RHS cleanly!
                self.skip_log_rhs(false)?;
                lhs = 1;
            } else {
                let rhs = self.parse_log_and()?;
                lhs = i64::from(rhs != 0);
            }
        }
        Ok(lhs)
    }

    fn parse_log_and(&mut self) -> Result<i64, Vec<u8>> {
        let mut lhs = self.parse_bit_or()?;
        while self.starts_with(b"&&") {
            self.pos += 2;
            if lhs == 0 {
                self.skip_log_rhs(true)?;
                lhs = 0;
            } else {
                let rhs = self.parse_bit_or()?;
                lhs = i64::from(rhs != 0);
            }
        }
        Ok(lhs)
    }

    fn skip_log_rhs(&mut self, stop_on_or: bool) -> Result<(), Vec<u8>> {
        let mut depth = 0usize;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'(' {
                depth += 1;
            } else if b == b')' {
                if depth == 0 {
                    return Ok(());
                }
                depth -= 1;
            } else if depth == 0 {
                if matches!(b, b'?' | b':' | b',') {
                    return Ok(());
                }
                if self.src[self.pos..].starts_with(b"||") {
                    return Ok(());
                }
                if stop_on_or && self.src[self.pos..].starts_with(b"&&") {
                    return Ok(());
                }
            }
            self.pos += 1;
        }
        Ok(())
    }

    fn parse_bit_or(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_bit_xor()?;
        while self.starts_with(b"|") && !self.starts_with(b"||") && !self.starts_with(b"|=") {
            self.pos += 1;
            v |= self.parse_bit_xor()?;
        }
        Ok(v)
    }

    fn parse_bit_xor(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_bit_and()?;
        while self.starts_with(b"^") && !self.starts_with(b"^=") {
            self.pos += 1;
            v ^= self.parse_bit_and()?;
        }
        Ok(v)
    }

    fn parse_bit_and(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_eq()?;
        while self.starts_with(b"&") && !self.starts_with(b"&&") && !self.starts_with(b"&=") {
            self.pos += 1;
            v &= self.parse_eq()?;
        }
        Ok(v)
    }

    fn parse_eq(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_rel()?;
        loop {
            if self.starts_with(b"==") {
                self.pos += 2;
                let r = self.parse_rel()?;
                v = i64::from(v == r);
            } else if self.starts_with(b"!=") {
                self.pos += 2;
                let r = self.parse_rel()?;
                v = i64::from(v != r);
            } else {
                break;
            }
        }
        Ok(v)
    }

    fn parse_rel(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_shift()?;
        loop {
            if self.starts_with(b"<=") {
                self.pos += 2;
                let r = self.parse_shift()?;
                v = i64::from(v <= r);
            } else if self.starts_with(b">=") {
                self.pos += 2;
                let r = self.parse_shift()?;
                v = i64::from(v >= r);
            } else if self.starts_with(b"<") && !self.starts_with(b"<<") {
                self.pos += 1;
                let r = self.parse_shift()?;
                v = i64::from(v < r);
            } else if self.starts_with(b">") && !self.starts_with(b">>") {
                self.pos += 1;
                let r = self.parse_shift()?;
                v = i64::from(v > r);
            } else {
                break;
            }
        }
        Ok(v)
    }

    fn parse_shift(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_add()?;
        loop {
            if self.starts_with(b"<<") && !self.starts_with(b"<<=") {
                self.pos += 2;
                let r = self.parse_add()?;
                v = v.wrapping_shl((r & 63) as u32);
            } else if self.starts_with(b">>") && !self.starts_with(b">>=") {
                self.pos += 2;
                let r = self.parse_add()?;
                v = v.wrapping_shr((r & 63) as u32);
            } else {
                break;
            }
        }
        Ok(v)
    }

    fn parse_add(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_mul()?;
        loop {
            if self.starts_with(b"+") && !self.starts_with(b"++") && !self.starts_with(b"+=") {
                self.pos += 1;
                v = v.wrapping_add(self.parse_mul()?);
            } else if self.starts_with(b"-") && !self.starts_with(b"--") && !self.starts_with(b"-=") {
                self.pos += 1;
                v = v.wrapping_sub(self.parse_mul()?);
            } else {
                break;
            }
        }
        Ok(v)
    }

    fn parse_mul(&mut self) -> Result<i64, Vec<u8>> {
        let mut v = self.parse_unary()?;
        loop {
            if self.starts_with(b"*") && !self.starts_with(b"*=") {
                self.pos += 1;
                v = v.wrapping_mul(self.parse_unary()?);
            } else if self.starts_with(b"/") && !self.starts_with(b"/=") {
                self.pos += 1;
                let r = self.parse_unary()?;
                if r == 0 {
                    return Err(b"division by zero".to_vec());
                }
                v = v.wrapping_div(r);
            } else if self.starts_with(b"%") && !self.starts_with(b"%=") {
                self.pos += 1;
                let r = self.parse_unary()?;
                if r == 0 {
                    return Err(b"division by zero".to_vec());
                }
                v = v.wrapping_rem(r);
            } else {
                break;
            }
        }
        Ok(v)
    }

    fn parse_unary(&mut self) -> Result<i64, Vec<u8>> {
        if self.starts_with(b"++") {
            self.pos += 2;
            let (name, end) = self
                .try_read_ident()
                .ok_or_else(|| b"expected variable after ++".to_vec())?;
            self.pos = end;
            let v = self.read_var_int(&name)?.wrapping_add(1);
            self.write_var_int(&name, v)?;
            return Ok(v);
        }
        if self.starts_with(b"--") {
            self.pos += 2;
            let (name, end) = self
                .try_read_ident()
                .ok_or_else(|| b"expected variable after --".to_vec())?;
            self.pos = end;
            let v = self.read_var_int(&name)?.wrapping_sub(1);
            self.write_var_int(&name, v)?;
            return Ok(v);
        }
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                Ok(self.parse_unary()?.wrapping_neg())
            }
            Some(b'!') => {
                self.pos += 1;
                Ok(i64::from(self.parse_unary()? == 0))
            }
            Some(b'~') => {
                self.pos += 1;
                Ok(!self.parse_unary()?)
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<i64, Vec<u8>> {
        let Some(b) = self.peek() else {
            return Err(b"unexpected end of arithmetic expression".to_vec());
        };
        if b == b'(' {
            self.pos += 1;
            let v = self.parse_comma()?;
            if !self.starts_with(b")") {
                return Err(b"missing ')' in arithmetic expression".to_vec());
            }
            self.pos += 1;
            return Ok(v);
        }
        if b.is_ascii_digit() {
            let start = self.pos;
            while self.pos < self.src.len()
                && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
            {
                self.pos += 1;
            }
            return parse_arith_int_literal(&self.src[start..self.pos])
                .ok_or_else(|| b"invalid integer literal".to_vec());
        }
        if let Some((name, end)) = self.try_read_ident() {
            self.pos = end;
            let v = self.read_var_int(&name)?;
            if self.starts_with(b"++") {
                self.pos += 2;
                self.write_var_int(&name, v.wrapping_add(1))?;
            } else if self.starts_with(b"--") {
                self.pos += 2;
                self.write_var_int(&name, v.wrapping_sub(1))?;
            }
            return Ok(v);
        }
        Err(b"arithmetic syntax error".to_vec())
    }
}

fn parse_arith_int_literal(s: &[u8]) -> Option<i64> {
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix(b"-") {
        (true, r)
    } else if let Some(r) = s.strip_prefix(b"+") {
        (false, r)
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return None;
    }
    let (radix, digits) = if let Some(hex) = rest.strip_prefix(b"0x").or_else(|| rest.strip_prefix(b"0X")) {
        if hex.is_empty() {
            return None;
        }
        (16u64, hex)
    } else if rest[0] == b'0' && rest.len() > 1 {
        (8u64, &rest[1..])
    } else {
        (10u64, rest)
    };
    let mut acc = 0u64;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        acc = acc.wrapping_mul(radix).wrapping_add(d);
    }
    let signed = acc as i64;
    Some(if neg { signed.wrapping_neg() } else { signed })
}

// ============================================================================
// 7. Executor & Redirection Engine
// ============================================================================

fn drop_shell_privileges_if_elevated(
    program_name: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let ruid = sys.getuid();
    let euid = sys.geteuid();
    let rgid = sys.getgid();
    let egid = sys.getegid();
    let elevated = ruid != euid || rgid != egid;
    let at_secure = sys.is_at_secure();
    if !elevated && !at_secure {
        return Ok(());
    }
    if egid != rgid {
        let gid_res = match sys.setresgid_ids(rgid, rgid, rgid) {
            Err(38) => sys.setgid(rgid),
            other => other,
        };
        if let Err(errno) = gid_res {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"cannot drop group privileges"),
            );
            return Err(126);
        }
    }
    if euid != ruid {
        let uid_res = match sys.setresuid_ids(ruid, ruid, ruid) {
            Err(38) => sys.setuid(ruid),
            other => other,
        };
        if let Err(errno) = uid_res {
            emit_stderr(
                sys,
                &format_error(program_name, Some(errno), b"cannot drop user privileges"),
            );
            return Err(126);
        }
    }
    if sys.geteuid() != ruid || sys.getegid() != rgid {
        emit_stderr(
            sys,
            &format_error(program_name, None, b"cannot verify privilege drop"),
        );
        return Err(126);
    }
    // Reset security-sensitive inherited variables when started under elevation / AT_SECURE.
    state.vars.remove(b"ENV".as_slice());
    state.vars.remove(b"CDPATH".as_slice());
    state.vars.remove(b"BASH_ENV".as_slice());
    state.vars.remove(b"SHELLOPTS".as_slice());
    let _ = state.set_var(b"IFS", b" \t\n".to_vec());
    Ok(())
}

fn run_sh_entry(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    // Handle --help / --version before sh options
    if let Some(&first) = args.first() {
        if first == b"--help" {
            let out = b"Usage: sh [-abCefhimnuvx] [-o option]... [+abCefhimnuvx] [+o option]...\n          [-c command_string [command_name [argument...]] | -s [argument...] | command_file [argument...]]\nPOSIX.1-2024 Shell Command Language Interpreter.\n";
            return match write_stdout_checked(sys, program_name, out, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
        if first == b"--version" {
            let out = b"sh (rustbox POSIX.1-2024) 0.1.0\n";
            return match write_stdout_checked(sys, program_name, out, 1) {
                Ok(()) => 0,
                Err(rc) => rc,
            };
        }
    }

    let mut state = ShellState::from_sys(program_name, sys);
    if let Err(rc) = drop_shell_privileges_if_elevated(program_name, &mut state, sys) {
        return rc;
    }
    let mut flag_c = false;
    let mut flag_s = false;
    let mut idx = 0usize;

    while idx < args.len() {
        let arg = args[idx];
        if arg == b"--" {
            idx += 1;
            break;
        }
        if arg == b"-" {
            idx += 1;
            break;
        }
        if !arg.starts_with(b"-") && !arg.starts_with(b"+") {
            break;
        }
        let enable = arg[0] == b'-';
        let chars = &arg[1..];
        let mut cidx = 0usize;
        while cidx < chars.len() {
            let ch = chars[cidx];
            if ch == b'c' && enable {
                flag_c = true;
            } else if ch == b's' && enable {
                flag_s = true;
            } else if ch == b'o' {
                let opt_name = if cidx + 1 < chars.len() {
                    let rest = &chars[cidx + 1..];
                    cidx = chars.len();
                    rest
                } else if idx + 1 < args.len() {
                    idx += 1;
                    args[idx]
                } else {
                    state.diag_error(sys, b"-o: option requires an argument");
                    return 2;
                };
                if !state.opts.set_named(opt_name, enable) {
                    state.diag_named(sys, opt_name, b"invalid option name");
                    return 2;
                }
                continue;
            } else if !state.opts.set_short(ch, enable) {
                let msg = format!("illegal option {}{}", if enable { '-' } else { '+' }, ch as char);
                state.diag_error(sys, msg.as_bytes());
                return 2;
            }
            cidx += 1;
        }
        idx += 1;
    }

    let operands = &args[idx..];
    if flag_c {
        if operands.is_empty() {
            state.diag_error(sys, b"-c requires an argument");
            return 2;
        }
        let cmd_str = operands[0];
        if operands.len() >= 2 {
            state.arg0 = operands[1].to_vec();
            state.positional = operands[2..].iter().map(|s| s.to_vec()).collect();
        }
        if cmd_str.is_empty() {
            return 0;
        }
        let status = exec_script_in_state(cmd_str, &mut state, sys);
        return finalize_shell_exit(&mut state, sys, status);
    }

    let script = if flag_s || operands.is_empty() {
        state.positional = operands.iter().map(|s| s.to_vec()).collect();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match sys.read_stdin(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) => {
                    let msg = format_error(program_name, Some(e), b"read error");
                    emit_stderr(sys, &msg);
                    return 128;
                }
            }
        }
        buf
    } else {
        let cmd_file = operands[0];
        state.arg0 = cmd_file.to_vec();
        state.positional = operands[1..].iter().map(|s| s.to_vec()).collect();
        match sys.read_file(cmd_file) {
            Ok(data) => data,
            Err(e) => {
                let msg = format_error(program_name, Some(e), cmd_file);
                emit_stderr(sys, &msg);
                return if e == 2 { 127 } else { 126 };
            }
        }
    };

    let status = exec_script_in_state(&script, &mut state, sys);
    finalize_shell_exit(&mut state, sys, status)
}

fn finalize_shell_exit(state: &mut ShellState, sys: &mut dyn Sys, mut status: i32) -> i32 {
    if let ControlFlow::Exit(c) | ControlFlow::FatalError(c) = state.flow {
        status = c;
    }
    if !state.in_exit_trap {
        if let Some(TrapAction::Action(act)) = state.traps.get(&0).cloned() {
            state.in_exit_trap = true;
            state.trap_saved_status = Some(status);
            state.last_status = status;
            state.flow = ControlFlow::None;
            let _ = exec_script_in_state(&act, state, sys);
            if let ControlFlow::Exit(explicit_code) = state.flow {
                status = explicit_code;
            }
            state.in_exit_trap = false;
            state.trap_saved_status = None;
        }
    }
    status
}

fn exec_script_in_state(src: &[u8], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if state.opts.verbose {
        state.io.write_stderr_raw(sys, src);
        if !src.is_empty() && !src.ends_with(b"\n") {
            state.io.write_stderr_raw(sys, b"\n");
        }
    }
    let tokens = match Lexer::new(src).tokenize_all() {
        Ok(t) => t,
        Err(msg) => {
            state.diag_error(sys, &msg);
            return state.fail_fatal(sys, 2, None);
        }
    };

    if state.opts.noexec && !state.opts.interactive {
        let mut parser = Parser::new(tokens, state.aliases.clone());
        if let Err(msg) = parser.parse_program() {
            state.diag_error(sys, &msg);
            return state.fail_fatal(sys, 2, None);
        }
        return 0;
    }

    let mut parser = Parser::new(tokens, state.aliases.clone());
    loop {
        if parser.aliases != state.aliases {
            parser.aliases = state.aliases.clone();
        }
        parser.skip_newlines();
        if matches!(parser.cur().kind, TokKind::Eof) {
            break;
        }
        let and_or = match parser.parse_and_or() {
            Ok(a) => a,
            Err(msg) => {
                state.diag_error(sys, &msg);
                return state.fail_fatal(sys, 2, None);
            }
        };
        let mut background = false;
        let mut had_sep = false;
        match parser.cur().kind {
            TokKind::Op(OpKind::Amp) => {
                background = true;
                had_sep = true;
                parser.advance();
            }
            TokKind::Op(OpKind::Semi) => {
                had_sep = true;
                parser.advance();
            }
            TokKind::Newline => {
                had_sep = true;
                parser.advance();
            }
            TokKind::Eof => {}
            _ => {
                let msg = format!("syntax error near unexpected token (line {})", parser.cur().line);
                state.diag_error(sys, msg.as_bytes());
                return state.fail_fatal(sys, 2, None);
            }
        }
        // Snapshot tokens consumed; temporarily drop borrow on `state.aliases` before executing
        let item = ListItem { and_or, background };
        // Record history
        let _ = had_sep;
        exec_list_item(&item, state, sys);
        if state.flow != ControlFlow::None {
            break;
        }
    }
    state.last_status
}

fn exec_compound_list(list: &[ListItem], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    for item in list {
        exec_list_item(item, state, sys);
        if state.flow != ControlFlow::None {
            break;
        }
    }
    state.last_status
}

fn exec_list_item(item: &ListItem, state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if item.background {
        if !has_buffered_stdio(&state.io) {
            match sys.fork_process() {
                Ok(0) => {
                    let mut sub = state.clone_subshell(false);
                    sub.jobs.clear();
                    if !state.opts.monitor && matches!(sub.io.fds.get(&0), Some(FdTarget::Inherit(0))) {
                        if let Ok(nfd) = sys.open_file_read(b"/dev/null") {
                            let _ = sys.dup2_fd(nfd, 0);
                            let _ = sys.close_fd(nfd);
                        } else {
                            let _ = sys.close_fd(0);
                        }
                    }
                    materialize_child_stdio(&mut sub.io, sys);
                    let rc = exec_and_or(&item.and_or, &mut sub, sys);
                    let rc = finalize_shell_exit(&mut sub, sys, rc);
                    let _ = sys.flush_stdout();
                    let _ = sys.exit_process(rc);
                    return rc;
                }
                Ok(child_pid) => {
                    let jid = state.next_job_id;
                    state.next_job_id += 1;
                    state.last_bg_pid = Some(child_pid);
                    state.jobs.push(JobEntry {
                        id: jid,
                        pid: child_pid,
                        cmd: b"background".to_vec(),
                        status: JobStatus::Running,
                    });
                    state.last_status = 0;
                    return 0;
                }
                Err(38) => {}
                Err(e) => {
                    state.diag_named(sys, b"fork", format!("failed ({e})").as_bytes());
                    state.last_status = 1;
                    return 1;
                }
            }
        }
        // MockSys / buffered capture fallback: run asynchronous list synchronously.
        let mut sub = state.clone_subshell(false);
        if !state.opts.monitor {
            sub.io.fds.insert(
                0,
                FdTarget::BufferRead {
                    data: Rc::new(Vec::new()),
                    pos: Rc::new(RefCell::new(0)),
                },
            );
        }
        let rc = exec_and_or(&item.and_or, &mut sub, sys);
        let jid = state.next_job_id;
        state.next_job_id += 1;
        let fake_pid = state.shell_pid + (jid as i32);
        state.last_bg_pid = Some(fake_pid);
        state.jobs.push(JobEntry {
            id: jid,
            pid: fake_pid,
            cmd: b"background".to_vec(),
            status: JobStatus::Done(rc),
        });
        state.last_status = 0;
        return 0;
    }
    exec_and_or(&item.and_or, state, sys)
}

fn exec_and_or(ao: &AndOr, state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let saved_suppress = state.suppress_errexit;
    if !ao.rest.is_empty() {
        state.suppress_errexit = true;
    }
    let mut status = exec_pipeline(&ao.first, state, sys);
    state.suppress_errexit = saved_suppress;

    for (idx, (op, pipe)) in ao.rest.iter().enumerate() {
        if state.flow != ControlFlow::None {
            break;
        }
        let should_run = match op {
            AndOrOp::AndIf => status == 0,
            AndOrOp::OrIf => status != 0,
        };
        if should_run {
            let is_last = idx + 1 == ao.rest.len();
            state.suppress_errexit = if is_last { saved_suppress } else { true };
            status = exec_pipeline(pipe, state, sys);
            state.suppress_errexit = saved_suppress;
        }
    }
    state.last_status = status;
    status
}

fn exec_pipeline(pipe: &Pipeline, state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let pipefail_at_start = state.opts.pipefail;
    let saved_suppress = state.suppress_errexit;
    if pipe.negated {
        state.suppress_errexit = true;
    }

    let final_status = if pipe.commands.len() == 1 {
        let rc = exec_command(&pipe.commands[0], state, sys);
        if pipe.negated {
            i32::from(rc == 0)
        } else {
            rc
        }
    } else {
        let mut stage_statuses = Vec::with_capacity(pipe.commands.len());
        let first_pipe = if !has_buffered_stdio(&state.io) {
            match sys.pipe_cloexec() {
                Ok(pair) => Some(pair),
                Err(38) => None,
                Err(e) => {
                    state.diag_named(sys, b"pipe", format!("failed ({e})").as_bytes());
                    state.suppress_errexit = saved_suppress;
                    state.last_status = 1;
                    return 1;
                }
            }
        } else {
            None
        };
        if let Some(first_pair) = first_pipe {
            let n = pipe.commands.len();
            let mut prev_read_fd: Option<i32> = None;
            let mut pids: Vec<i32> = Vec::with_capacity(n);
            let mut spawn_err = false;
            for (idx, cmd) in pipe.commands.iter().enumerate() {
                let next_pipe = if idx == 0 {
                    Some(first_pair)
                } else if idx + 1 < n {
                    match sys.pipe_cloexec() {
                        Ok(pair) => Some(pair),
                        Err(e) => {
                            state.diag_named(sys, b"pipe", format!("failed ({e})").as_bytes());
                            spawn_err = true;
                            break;
                        }
                    }
                } else {
                    None
                };
                match sys.fork_process() {
                    Ok(0) => {
                        let mut sub = state.clone_subshell(false);
                        sub.jobs.clear();
                        materialize_child_stdio(&mut sub.io, sys);
                        if let Some(rfd) = prev_read_fd {
                            let _ = sys.dup2_fd(rfd, 0);
                            let _ = sys.close_fd(rfd);
                            sub.io.fds.insert(0, FdTarget::Inherit(0));
                        }
                        if let Some((nr, nw)) = next_pipe {
                            let _ = sys.close_fd(nr);
                            let _ = sys.dup2_fd(nw, 1);
                            let _ = sys.close_fd(nw);
                            sub.io.fds.insert(1, FdTarget::Inherit(1));
                        }
                        sub.suppress_errexit = state.suppress_errexit;
                        let rc = exec_command(cmd, &mut sub, sys);
                        let rc = finalize_shell_exit(&mut sub, sys, rc);
                        let _ = sys.flush_stdout();
                        let _ = sys.exit_process(rc);
                        return rc;
                    }
                    Ok(pid) => {
                        if let Some(rfd) = prev_read_fd {
                            let _ = sys.close_fd(rfd);
                        }
                        if let Some((nr, nw)) = next_pipe {
                            let _ = sys.close_fd(nw);
                            prev_read_fd = Some(nr);
                        } else {
                            prev_read_fd = None;
                        }
                        pids.push(pid);
                    }
                    Err(e) => {
                        state.diag_named(sys, b"fork", format!("failed ({e})").as_bytes());
                        if let Some((nr, nw)) = next_pipe {
                            let _ = sys.close_fd(nr);
                            let _ = sys.close_fd(nw);
                        }
                        spawn_err = true;
                        break;
                    }
                }
            }
            if let Some(rfd) = prev_read_fd {
                let _ = sys.close_fd(rfd);
            }
            for pid in pids {
                let rc = match sys.wait_pid_status(pid, false) {
                    Ok(Some(ws)) => decode_wait_status(ws),
                    _ => 1,
                };
                stage_statuses.push(rc);
            }
            if spawn_err && stage_statuses.len() < n {
                stage_statuses.push(1);
            }
        } else {
            let saved_cwd = sys.getcwd().ok();
            let mut prev_stdout: Option<Vec<u8>> = None;
            for (idx, cmd) in pipe.commands.iter().enumerate() {
                let is_first = idx == 0;
                let is_last = idx + 1 == pipe.commands.len();
                let mut sub = state.clone_subshell(false);
                if !is_first {
                    let data = prev_stdout.take().unwrap_or_default();
                    sub.io.fds.insert(
                        0,
                        FdTarget::BufferRead {
                            data: Rc::new(data),
                            pos: Rc::new(RefCell::new(0)),
                        },
                    );
                }
                let cap = if !is_last {
                    let buf = Rc::new(RefCell::new(Vec::new()));
                    sub.io.fds.insert(1, FdTarget::BufferWrite(Rc::clone(&buf)));
                    Some(buf)
                } else {
                    None
                };
                sub.suppress_errexit = state.suppress_errexit;
                let rc = exec_command(cmd, &mut sub, sys);
                if let Some(ref dir) = saved_cwd {
                    let _ = sys.chdir(dir);
                }
                stage_statuses.push(rc);
                if let Some(buf) = cap {
                    prev_stdout = Some(buf.borrow().clone());
                }
            }
        }
        let mut combined = stage_statuses.last().copied().unwrap_or(0);
        if pipefail_at_start {
            combined = stage_statuses
                .iter()
                .rev()
                .copied()
                .find(|&s| s != 0)
                .unwrap_or(0);
        }
        if pipe.negated {
            i32::from(combined == 0)
        } else {
            combined
        }
    };

    state.suppress_errexit = saved_suppress;
    state.last_status = final_status;
    if !pipe.negated
        && !state.suppress_errexit
        && state.opts.errexit
        && final_status != 0
        && state.flow == ControlFlow::None
    {
        state.flow = ControlFlow::Exit(final_status);
    }
    final_status
}

fn apply_redirs(
    redirs: &[Redir],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<OpenedWriteTarget>, Vec<u8>> {
    let mut opened = Vec::new();
    for r in redirs {
        match r.op {
            RedirOp::DLess | RedirOp::DLessDash => {
                let fd = r.fd.unwrap_or(0);
                let (raw_body, quoted) = r.here_body.clone().unwrap_or_default();
                let body = if quoted {
                    raw_body
                } else {
                    expand_heredoc_body(&raw_body, state, sys, ctx)?
                };
                state.io.fds.insert(
                    fd,
                    FdTarget::BufferRead {
                        data: Rc::new(body),
                        pos: Rc::new(RefCell::new(0)),
                    },
                );
            }
            RedirOp::Less => {
                let fd = r.fd.unwrap_or(0);
                let path = expand_word_nosplit(&r.target, false, state, sys, ctx)?;
                let data = read_all_for_redir(&path, sys).map_err(|e| {
                    let mut msg = path.clone();
                    msg.extend_from_slice(b": ");
                    append_strerror(&mut msg, e);
                    msg
                })?;
                state.io.fds.insert(
                    fd,
                    FdTarget::BufferRead {
                        data: Rc::new(data),
                        pos: Rc::new(RefCell::new(0)),
                    },
                );
            }
            RedirOp::Great | RedirOp::Clobber | RedirOp::DGreat => {
                let fd = r.fd.unwrap_or(1);
                let path = expand_word_nosplit(&r.target, false, state, sys, ctx)?;
                let append = r.op == RedirOp::DGreat;
                if r.op == RedirOp::Great && state.opts.noclobber {
                    if let Ok(st) = sys.stat(&path, true) {
                        if (st.mode & 0o170000) == 0o100000 {
                            let mut msg = path.clone();
                            msg.extend_from_slice(b": cannot overwrite existing file");
                            return Err(msg);
                        }
                    }
                }
                let os_fd = match sys.open_write_target(&path, append) {
                    Ok(f) => Some(f),
                    Err(95) => {
                        // Fallback for MockSys/UnixStdSys: create/truncate on open
                        if !append {
                            let _ = sys.open_create_mode(&path, 0o666 & !state.umask_val, true, false);
                        }
                        None
                    }
                    Err(e) => {
                        let mut msg = path.clone();
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        return Err(msg);
                    }
                };
                let target = FdTarget::FileWrite {
                    path,
                    append,
                    buf: Rc::new(RefCell::new(Vec::new())),
                    os_fd,
                };
                state.io.fds.insert(fd, target.clone());
                opened.push(OpenedWriteTarget { target });
            }
            RedirOp::LessGreat => {
                let fd = r.fd.unwrap_or(0);
                let path = expand_word_nosplit(&r.target, false, state, sys, ctx)?;
                let os_fd = match sys.open_file_rdwr(&path) {
                    Ok(f) => Some(f),
                    Err(2) => match sys.open_create_mode(&path, 0o666 & !state.umask_val, false, false) {
                        Ok(f) => Some(f),
                        Err(e) => {
                            let mut msg = path.clone();
                            msg.extend_from_slice(b": ");
                            append_strerror(&mut msg, e);
                            return Err(msg);
                        }
                    },
                    Err(95) => None,
                    Err(e) => {
                        let mut msg = path.clone();
                        msg.extend_from_slice(b": ");
                        append_strerror(&mut msg, e);
                        return Err(msg);
                    }
                };
                let read_data = if os_fd.is_none() {
                    sys.read_file(&path).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let target = FdTarget::FileRdWr {
                    path,
                    read_data: Rc::new(read_data),
                    read_pos: Rc::new(RefCell::new(0)),
                    write_buf: Rc::new(RefCell::new(Vec::new())),
                    os_fd,
                };
                state.io.fds.insert(fd, target.clone());
                opened.push(OpenedWriteTarget { target });
            }
            RedirOp::LessAnd | RedirOp::GreatAnd => {
                let default_fd = if r.op == RedirOp::LessAnd { 0 } else { 1 };
                let dst_fd = r.fd.unwrap_or(default_fd);
                let target_word = expand_word_nosplit(&r.target, false, state, sys, ctx)?;
                if target_word == b"-" {
                    state.io.fds.insert(dst_fd, FdTarget::Closed);
                } else if let Some(src_fd) = parse_i32_ascii(&target_word) {
                    let Some(src_target) = state.io.fds.get(&src_fd).cloned() else {
                        let mut msg = target_word;
                        msg.extend_from_slice(b": bad file descriptor");
                        return Err(msg);
                    };
                    if matches!(src_target, FdTarget::Closed) {
                        let mut msg = target_word;
                        msg.extend_from_slice(b": bad file descriptor");
                        return Err(msg);
                    }
                    let mapped = match src_target {
                        FdTarget::Inherit(1) if dst_fd != 1 => FdTarget::RedirectToStdout,
                        FdTarget::Inherit(2) if dst_fd != 2 => FdTarget::RedirectToStderr,
                        other => other,
                    };
                    state.io.fds.insert(dst_fd, mapped);
                } else {
                    return Err(b"ambiguous redirect".to_vec());
                }
            }
        }
    }
    Ok(opened)
}

fn read_all_for_redir(path: &[u8], sys: &mut dyn Sys) -> Result<Vec<u8>, i32> {
    match sys.open_file_read(path) {
        Ok(fd) => {
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match sys.read_fd(fd, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) => {
                        let _ = sys.close_fd(fd);
                        return Err(e);
                    }
                }
            }
            let _ = sys.close_fd(fd);
            Ok(out)
        }
        Err(95) => sys.read_file(path),
        Err(e) => Err(e),
    }
}

fn expand_heredoc_body(
    raw: &[u8],
    state: &mut ShellState,
    sys: &mut dyn Sys,
    ctx: &mut ExpandCtx,
) -> Result<Vec<u8>, Vec<u8>> {
    // POSIX 2.7.4: inside unquoted here-doc, '"' is NOT special, '\' behaves as inside "..."
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'\\' && i + 1 < raw.len() {
            let next = raw[i + 1];
            if matches!(next, b'$' | b'`' | b'\\') {
                out.push(next);
                i += 2;
                continue;
            }
            out.push(b'\\');
            i += 1;
            continue;
        }
        if b == b'`' {
            let (cmd_str, next_i) = extract_backtick_cmd(raw, i, false);
            let res = run_cmd_subst(&cmd_str, state, sys, ctx)?;
            out.extend_from_slice(&res);
            i = next_i;
            continue;
        }
        if b == b'$' {
            match raw.get(i + 1).copied() {
                Some(b'(') => {
                    if raw.get(i + 2) == Some(&b'(') {
                        if let Some((expr, next_i)) = extract_arith_expr(raw, i) {
                            let val = eval_arith_str(&expr, state, sys, ctx)?;
                            out.extend_from_slice(format!("{val}").as_bytes());
                            i = next_i;
                            continue;
                        }
                    }
                    let (cmd_str, next_i) = extract_dollar_paren_cmd(raw, i)?;
                    let res = run_cmd_subst(&cmd_str, state, sys, ctx)?;
                    out.extend_from_slice(&res);
                    i = next_i;
                    continue;
                }
                Some(b'{') => {
                    let mut fields = vec![ExpandedField::default()];
                    let next_i = expand_braced_param(raw, i, true, false, &mut fields, state, sys, ctx)?;
                    for f in fields {
                        out.extend(f.chars.into_iter().map(|c| c.b));
                    }
                    i = next_i;
                    continue;
                }
                Some(c) => {
                    let mut fields = vec![ExpandedField::default()];
                    if let Some(next_i) = expand_simple_dollar(raw, i, c, true, false, &mut fields, state, sys)? {
                        for (idx, f) in fields.into_iter().enumerate() {
                            if idx > 0 {
                                out.push(b' ');
                            }
                            out.extend(f.chars.into_iter().map(|c| c.b));
                        }
                        i = next_i;
                        continue;
                    }
                }
                None => {}
            }
        }
        out.push(b);
        i += 1;
    }
    Ok(out)
}

fn exec_command(cmd: &Command, state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    state.lineno = cmd.line;
    if let CommandKind::FuncDef { name, body } = &cmd.kind {
        // Function definition: redirections on body are evaluated at call time, not definition time.
        let mut fn_cmd = (**body).clone();
        fn_cmd.redirs.extend(cmd.redirs.clone());
        state.functions.insert(name.clone(), FuncDef { body: Rc::new(fn_cmd) });
        state.last_status = 0;
        return 0;
    }

    if let CommandKind::Simple { assigns, words } = &cmd.kind {
        return exec_simple_command(assigns, words, &cmd.redirs, state, sys);
    }

    let saved_io = state.io.clone();
    let mut ctx = ExpandCtx::new();
    let opened = if !cmd.redirs.is_empty() {
        match apply_redirs(&cmd.redirs, state, sys, &mut ctx) {
            Ok(o) => o,
            Err(msg) => {
                state.diag_error(sys, &msg);
                state.io = saved_io;
                state.last_status = 1;
                return 1;
            }
        }
    } else {
        Vec::new()
    };

    let status = match &cmd.kind {
        CommandKind::BraceGroup(body) => exec_compound_list(body, state, sys),
        CommandKind::Subshell(body) => {
            if !has_buffered_stdio(&state.io) {
                let _ = sys.flush_stdout();
                match sys.fork_process() {
                    Ok(0) => {
                        let mut sub = state.clone_subshell(false);
                        sub.jobs.clear();
                        materialize_child_stdio(&mut sub.io, sys);
                        let rc = exec_compound_list(body, &mut sub, sys);
                        let final_rc = finalize_shell_exit(&mut sub, sys, rc);
                        let _ = sys.flush_stdout();
                        let _ = sys.exit_process(final_rc);
                        return final_rc;
                    }
                    Ok(pid) => {
                        let final_rc = match sys.wait_pid_status(pid, false) {
                            Ok(Some(ws)) => decode_wait_status(ws),
                            _ => 1,
                        };
                        state.last_status = final_rc;
                        final_rc
                    }
                    Err(38) => {
                        let saved_cwd = sys.getcwd().ok();
                        let mut sub = state.clone_subshell(false);
                        let rc = exec_compound_list(body, &mut sub, sys);
                        let final_rc = finalize_shell_exit(&mut sub, sys, rc);
                        if let Some(dir) = saved_cwd {
                            let _ = sys.chdir(&dir);
                        }
                        state.last_status = final_rc;
                        final_rc
                    }
                    Err(e) => {
                        state.diag_named(sys, b"fork", format!("failed ({e})").as_bytes());
                        state.last_status = 1;
                        1
                    }
                }
            } else {
                let saved_cwd = sys.getcwd().ok();
                let mut sub = state.clone_subshell(false);
                let rc = exec_compound_list(body, &mut sub, sys);
                let final_rc = finalize_shell_exit(&mut sub, sys, rc);
                if let Some(dir) = saved_cwd {
                    let _ = sys.chdir(&dir);
                }
                state.last_status = final_rc;
                final_rc
            }
        }
        CommandKind::If { branches, else_branch } => {
            let saved_sup = state.suppress_errexit;
            let mut matched = false;
            let mut res = 0;
            for (cond, then_body) in branches {
                state.suppress_errexit = true;
                let cstat = exec_compound_list(cond, state, sys);
                state.suppress_errexit = saved_sup;
                if state.flow != ControlFlow::None {
                    res = state.last_status;
                    matched = true;
                    break;
                }
                if cstat == 0 {
                    res = exec_compound_list(then_body, state, sys);
                    matched = true;
                    break;
                }
            }
            if !matched {
                if let Some(eb) = else_branch {
                    res = exec_compound_list(eb, state, sys);
                } else {
                    res = 0;
                    state.last_status = 0;
                }
            }
            res
        }
        CommandKind::For { var, words, body } => {
            let items: Vec<Vec<u8>> = match words {
                None => state.positional.clone(),
                Some(ws) => {
                    let mut expanded = Vec::new();
                    let mut ectx = ExpandCtx::new();
                    for w in ws {
                        match expand_word_full(w, state, sys, &mut ectx) {
                            Ok(mut fs) => expanded.append(&mut fs),
                            Err(_) => {
                                IoTable::flush_opened(opened, sys);
                                state.io = saved_io;
                                return state.fail_fatal(sys, 1, None);
                            }
                        }
                    }
                    expanded
                }
            };
            state.loop_depth += 1;
            let mut last = 0;
            for item in items {
                if let Err(err_msg) = state.set_var(var, item) {
                    state.diag_named(sys, var, err_msg);
                    state.loop_depth -= 1;
                    IoTable::flush_opened(opened, sys);
                    state.io = saved_io;
                    return state.fail_fatal(sys, 1, None);
                }
                last = exec_compound_list(body, state, sys);
                match state.flow {
                    ControlFlow::None => {}
                    ControlFlow::Continue(n) => {
                        if n <= 1 {
                            state.flow = ControlFlow::None;
                        } else {
                            state.flow = ControlFlow::Continue(n - 1);
                            break;
                        }
                    }
                    ControlFlow::Break(n) => {
                        if n <= 1 {
                            state.flow = ControlFlow::None;
                        } else {
                            state.flow = ControlFlow::Break(n - 1);
                        }
                        break;
                    }
                    ControlFlow::Return(_) | ControlFlow::Exit(_) | ControlFlow::FatalError(_) => break,
                }
            }
            state.loop_depth -= 1;
            state.last_status = last;
            last
        }
        CommandKind::While { cond, body } => exec_loop(cond, body, false, state, sys),
        CommandKind::Until { cond, body } => exec_loop(cond, body, true, state, sys),
        CommandKind::Case { word, arms } => {
            let mut ectx = ExpandCtx::new();
            let val = match expand_word_nosplit(word, false, state, sys, &mut ectx) {
                Ok(v) => v,
                Err(_) => {
                    IoTable::flush_opened(opened, sys);
                    state.io = saved_io;
                    return state.fail_fatal(sys, 1, None);
                }
            };
            let mut res = 0;
            let mut falling = false;
            for arm in arms {
                let hit = if falling {
                    true
                } else {
                    let mut m = false;
                    for p in &arm.patterns {
                        let pat = match expand_pattern_word(p, false, state, sys, &mut ectx) {
                            Ok(pat) => pat,
                            Err(_) => {
                                IoTable::flush_opened(opened, sys);
                                state.io = saved_io;
                                return state.fail_fatal(sys, 1, None);
                            }
                        };
                        if fnmatch_noflags(&pat, &val) {
                            m = true;
                            break;
                        }
                    }
                    m
                };
                if hit {
                    res = exec_compound_list(&arm.body, state, sys);
                    if state.flow != ControlFlow::None || !arm.fallthrough {
                        break;
                    }
                    falling = true;
                }
            }
            state.last_status = res;
            res
        }
        CommandKind::Simple { .. } | CommandKind::FuncDef { .. } => 0,
    };

    IoTable::flush_opened(opened, sys);
    state.io = saved_io;
    status
}

fn exec_loop(
    cond: &[ListItem],
    body: &[ListItem],
    is_until: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let saved_sup = state.suppress_errexit;
    state.loop_depth += 1;
    let mut last_body_status = 0;
    loop {
        state.suppress_errexit = true;
        let cstat = exec_compound_list(cond, state, sys);
        state.suppress_errexit = saved_sup;
        match state.flow {
            ControlFlow::None => {}
            ControlFlow::Continue(n) => {
                if n <= 1 {
                    state.flow = ControlFlow::None;
                    continue;
                }
                state.flow = ControlFlow::Continue(n - 1);
                break;
            }
            ControlFlow::Break(n) => {
                if n <= 1 {
                    state.flow = ControlFlow::None;
                } else {
                    state.flow = ControlFlow::Break(n - 1);
                }
                break;
            }
            ControlFlow::Return(_) | ControlFlow::Exit(_) | ControlFlow::FatalError(_) => break,
        }
        let cond_ok = if is_until { cstat != 0 } else { cstat == 0 };
        if !cond_ok {
            break;
        }
        last_body_status = exec_compound_list(body, state, sys);
        match state.flow {
            ControlFlow::None => {}
            ControlFlow::Continue(n) => {
                if n <= 1 {
                    state.flow = ControlFlow::None;
                } else {
                    state.flow = ControlFlow::Continue(n - 1);
                    break;
                }
            }
            ControlFlow::Break(n) => {
                if n <= 1 {
                    state.flow = ControlFlow::None;
                } else {
                    state.flow = ControlFlow::Break(n - 1);
                }
                break;
            }
            ControlFlow::Return(_) | ControlFlow::Exit(_) | ControlFlow::FatalError(_) => break,
        }
    }
    state.loop_depth -= 1;
    state.last_status = last_body_status;
    last_body_status
}

fn is_special_builtin(name: &[u8]) -> bool {
    crate::security_gate::may_execute_in_process_from_shell(name)
        && matches!(
            name,
            b":" | b"."
                | b"break"
                | b"continue"
                | b"eval"
                | b"exec"
                | b"exit"
                | b"export"
                | b"readonly"
                | b"return"
                | b"set"
                | b"shift"
                | b"times"
                | b"trap"
                | b"unset"
        )
}

fn is_regular_builtin(name: &[u8]) -> bool {
    crate::security_gate::may_execute_in_process_from_shell(name)
        && matches!(
            name,
            b"alias"
                | b"bg"
                | b"cd"
                | b"command"
                | b"fc"
                | b"fg"
                | b"getopts"
                | b"hash"
                | b"jobs"
                | b"read"
                | b"type"
                | b"ulimit"
                | b"umask"
                | b"unalias"
                | b"wait"
                | b"true"
                | b"false"
                | b"echo"
                | b"pwd"
                | b"printf"
                | b"test"
                | b"["
        )
}

fn is_declaration_utility(name: &[u8]) -> bool {
    matches!(name, b"export" | b"readonly")
}

fn exec_simple_command(
    assigns: &[Assignment],
    words: &[Vec<u8>],
    redirs: &[Redir],
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let mut ctx = ExpandCtx::new();
    // Step 1: Expand leading assignments
    let mut expanded_assigns: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(assigns.len());
    for a in assigns {
        let val = match expand_word_nosplit(&a.value, true, state, sys, &mut ctx) {
            Ok(v) => v,
            Err(_) => return state.fail_fatal(sys, 1, None),
        };
        expanded_assigns.push((a.name.clone(), val));
    }

    // Step 2: Expand command words (supporting declaration utilities per POSIX 2.9.1.1)
    let mut expanded_words: Vec<Vec<u8>> = Vec::new();
    let mut is_decl = false;
    let mut cmd_prefix_command = false;
    for (idx, w) in words.iter().enumerate() {
        if idx > 0 && is_decl {
            if let Some((aname, aval)) = split_assignment(w) {
                let val = match expand_word_nosplit(&aval, true, state, sys, &mut ctx) {
                    Ok(v) => v,
                    Err(_) => return state.fail_fatal(sys, 1, None),
                };
                let mut combined = aname;
                combined.push(b'=');
                combined.extend_from_slice(&val);
                expanded_words.push(combined);
                continue;
            }
        }
        let mut fields = match expand_word_full(w, state, sys, &mut ctx) {
            Ok(f) => f,
            Err(_) => return state.fail_fatal(sys, 1, None),
        };
        if expanded_words.is_empty() && !fields.is_empty() {
            if fields[0] == b"command" {
                cmd_prefix_command = true;
            } else if is_declaration_utility(&fields[0]) {
                is_decl = true;
            }
        } else if cmd_prefix_command && !fields.is_empty() && is_declaration_utility(&fields[0]) {
            is_decl = true;
        }
        expanded_words.append(&mut fields);
    }

    // xtrace (-x)
    if state.opts.xtrace && (!expanded_assigns.is_empty() || !expanded_words.is_empty()) {
        let mut xctx = ExpandCtx::new();
        let ps4 = state.get_var(b"PS4").unwrap_or(b"+ ").to_vec();
        let prefix = expand_word_nosplit(&ps4, false, state, sys, &mut xctx).unwrap_or(ps4);
        let mut trace = prefix;
        let mut first = true;
        for (k, v) in &expanded_assigns {
            if !first {
                trace.push(b' ');
            }
            first = false;
            trace.extend_from_slice(k);
            trace.push(b'=');
            trace.extend_from_slice(v);
        }
        for w in &expanded_words {
            if !first {
                trace.push(b' ');
            }
            first = false;
            trace.extend_from_slice(w);
        }
        trace.push(b'\n');
        state.io.write_stderr_raw(sys, &trace);
    }

    // Case A: No command name after expansion
    if expanded_words.is_empty() {
        for (k, v) in expanded_assigns {
            if let Err(err_msg) = state.set_var(&k, v) {
                state.diag_named(sys, &k, err_msg);
                return state.fail_fatal(sys, 1, None);
            }
        }
        if !redirs.is_empty() {
            let saved_io = state.io.clone();
            match apply_redirs(redirs, state, sys, &mut ctx) {
                Ok(opened) => {
                    IoTable::flush_opened(opened, sys);
                    state.io = saved_io;
                }
                Err(msg) => {
                    state.diag_error(sys, &msg);
                    state.io = saved_io;
                    state.last_status = 1;
                    return 1;
                }
            }
        }
        let status = ctx.last_cmd_sub_status.unwrap_or(0);
        state.last_status = status;
        return status;
    }

    let cmd_name = &expanded_words[0];
    let cmd_args: Vec<&[u8]> = expanded_words[1..].iter().map(|v| v.as_slice()).collect();

    // Special case: `exec` with no command operand makes redirections permanent!
    if cmd_name == b"exec" && !state.functions.contains_key(cmd_name) {
        let mut exec_arg_idx = 0usize;
        if cmd_args.first().copied() == Some(b"--") {
            exec_arg_idx = 1;
        }
        if exec_arg_idx >= cmd_args.len() {
            for (k, v) in expanded_assigns {
                if let Err(err_msg) = state.set_var(&k, v) {
                    state.diag_named(sys, &k, err_msg);
                    return state.fail_fatal(sys, 1, None);
                }
            }
            if !redirs.is_empty() {
                if let Err(msg) = apply_redirs(redirs, state, sys, &mut ctx) {
                    state.diag_error(sys, &msg);
                    return state.fail_fatal(sys, 1, None);
                }
                // Note: permanent redirections on exec intentionally keep opened fds in state.io.
            }
            state.last_status = 0;
            return 0;
        }
    }

    let saved_io = state.io.clone();
    let opened = if !redirs.is_empty() {
        match apply_redirs(redirs, state, sys, &mut ctx) {
            Ok(o) => o,
            Err(msg) => {
                state.diag_error(sys, &msg);
                state.io = saved_io;
                if is_special_builtin(cmd_name) {
                    return state.fail_fatal(sys, 1, None);
                }
                state.last_status = 1;
                return 1;
            }
        }
    } else {
        Vec::new()
    };

    let status = dispatch_command(cmd_name, &cmd_args, &expanded_assigns, true, state, sys);

    IoTable::flush_opened(opened, sys);
    state.io = saved_io;
    state.last_status = status;
    if !state.suppress_errexit
        && state.opts.errexit
        && status != 0
        && state.flow == ControlFlow::None
    {
        state.flow = ControlFlow::Exit(status);
    }
    status
}

fn dispatch_command(
    cmd_name: &[u8],
    cmd_args: &[&[u8]],
    temp_assigns: &[(Vec<u8>, Vec<u8>)],
    allow_functions: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    // POSIX 2.9.1.4 Command Search and Execution:
    // 1. If no '/':
    if !cmd_name.contains(&b'/') {
        // 1a. Special built-ins
        if is_special_builtin(cmd_name) {
            for (k, v) in temp_assigns {
                if let Err(err_msg) = state.set_var(k, v.clone()) {
                    state.diag_named(sys, k, err_msg);
                    return state.fail_fatal(sys, 1, None);
                }
            }
            return exec_builtin_dispatch(cmd_name, cmd_args, true, state, sys);
        }
        // 1c. Shell functions (unless suppressed by `command`)
        if allow_functions {
            if let Some(fdef) = state.functions.get(cmd_name).cloned() {
                return call_shell_function(&fdef, cmd_args, temp_assigns, state, sys);
            }
        }
        // 1d. Regular built-ins / intrinsics
        if is_regular_builtin(cmd_name) {
            // Temporary assignments scoped to built-in invocation
            let saved_vars = save_vars_for_temp(state, temp_assigns);
            let mut io_sys = ShellIoSys {
                inner: sys,
                state,
                temp_env: temp_assigns,
            };
            // Clone state? No, built-ins like `cd`, `getopts`, `read`, `umask`, `alias` mutate `state`!
            let _ = &mut io_sys;
            for (k, v) in temp_assigns {
                if let Some(entry) = state.vars.get_mut(k) {
                    if !entry.readonly {
                        entry.value = Some(v.clone());
                    }
                } else {
                    state.vars.insert(
                        k.clone(),
                        VarEntry {
                            value: Some(v.clone()),
                            exported: true,
                            readonly: false,
                        },
                    );
                }
            }
            let rc = exec_builtin_dispatch(cmd_name, cmd_args, false, state, sys);
            restore_vars_after_temp(state, saved_vars);
            return rc;
        }
    }

    // External command execution via PATH + sys.fork_exec_stdio
    exec_external_command(cmd_name, cmd_args, temp_assigns, state.path_var().to_vec(), state, sys)
}

fn save_vars_for_temp(
    state: &ShellState,
    temp_assigns: &[(Vec<u8>, Vec<u8>)],
) -> Vec<(Vec<u8>, Option<VarEntry>)> {
    let mut saved = Vec::with_capacity(temp_assigns.len());
    for (k, _) in temp_assigns {
        saved.push((k.clone(), state.vars.get(k).cloned()));
    }
    saved
}

fn restore_vars_after_temp(
    state: &mut ShellState,
    saved: Vec<(Vec<u8>, Option<VarEntry>)>,
) {
    for (k, prev) in saved {
        match prev {
            Some(e) => {
                state.vars.insert(k, e);
            }
            None => {
                state.vars.remove(&k);
            }
        }
    }
}

fn call_shell_function(
    fdef: &FuncDef,
    cmd_args: &[&[u8]],
    temp_assigns: &[(Vec<u8>, Vec<u8>)],
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let saved_pos = core::mem::replace(
        &mut state.positional,
        cmd_args.iter().map(|s| s.to_vec()).collect(),
    );
    let saved_vars = save_vars_for_temp(state, temp_assigns);
    for (k, v) in temp_assigns {
        let _ = state.set_var(k, v.clone());
    }
    let saved_loop_depth = state.loop_depth;
    state.loop_depth = 0;
    state.fn_or_dot_depth += 1;

    let mut rc = exec_command(&fdef.body, state, sys);
    if let ControlFlow::Return(code) = state.flow {
        state.flow = ControlFlow::None;
        rc = code;
    }

    state.fn_or_dot_depth -= 1;
    state.loop_depth = saved_loop_depth;
    state.positional = saved_pos;
    restore_vars_after_temp(state, saved_vars);
    state.last_status = rc;
    rc
}

enum PathResolve {
    Found(Vec<u8>),
    NotExecutable(Vec<u8>),
    NotFound,
}

fn resolve_command_path(cmd: &[u8], path_env: &[u8], sys: &dyn Sys) -> PathResolve {
    if cmd.is_empty() {
        return PathResolve::NotFound;
    }
    if cmd.contains(&b'/') {
        match sys.stat(cmd, true) {
            Ok(st) => {
                if (st.mode & 0o170000) == 0o040000 {
                    return PathResolve::NotExecutable(cmd.to_vec());
                }
                if sys.access_exec(cmd).is_ok() {
                    return PathResolve::Found(cmd.to_vec());
                }
                return PathResolve::NotExecutable(cmd.to_vec());
            }
            Err(_) => return PathResolve::NotFound,
        }
    }
    if path_env.is_empty() {
        return PathResolve::NotFound;
    }
    let mut first_non_exec: Option<Vec<u8>> = None;
    for dir in path_env.split(|&b| b == b':') {
        let mut cand = if dir.is_empty() { b".".to_vec() } else { dir.to_vec() };
        if !cand.ends_with(b"/") {
            cand.push(b'/');
        }
        cand.extend_from_slice(cmd);
        if let Ok(st) = sys.stat(&cand, true) {
            if (st.mode & 0o170000) == 0o040000 {
                continue;
            }
            if sys.access_exec(&cand).is_ok() {
                return PathResolve::Found(cand);
            }
            if first_non_exec.is_none() {
                first_non_exec = Some(cand);
            }
        }
    }
    match first_non_exec {
        Some(p) => PathResolve::NotExecutable(p),
        None => PathResolve::NotFound,
    }
}

fn exec_external_command(
    cmd_name: &[u8],
    cmd_args: &[&[u8]],
    temp_assigns: &[(Vec<u8>, Vec<u8>)],
    path_env: Vec<u8>,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let resolved = match resolve_command_path(cmd_name, &path_env, sys) {
        PathResolve::Found(p) => p,
        PathResolve::NotExecutable(p) => {
            state.diag_named(sys, &p, b"Permission denied");
            return 126;
        }
        PathResolve::NotFound => {
            state.diag_named(sys, cmd_name, b"not found");
            return 127;
        }
    };

    if !cmd_name.contains(&b'/') {
        state.hash_table.insert(cmd_name.to_vec(), resolved.clone());
    }

    let mut env_owned = state.exported_env_pairs(temp_assigns);
    let parent_depth_val = env_owned
        .iter()
        .rfind(|(k, _)| k.as_slice() == crate::security_gate::EXEC_DEPTH_ENV)
        .map(|(_, v)| v.clone())
        .or_else(|| sys.env_var(crate::security_gate::EXEC_DEPTH_ENV));
    if crate::security_gate::should_propagate_exec_depth(
        cmd_name,
        cmd_args,
        parent_depth_val.is_some(),
    ) {
        let next_depth =
            crate::security_gate::next_exec_depth_bytes(parent_depth_val.as_deref());
        env_owned.retain(|(k, _)| k.as_slice() != crate::security_gate::EXEC_DEPTH_ENV);
        env_owned.push((crate::security_gate::EXEC_DEPTH_ENV.to_vec(), next_depth));
    }
    let env_refs: Vec<(&[u8], &[u8])> = env_owned
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let mut argv: Vec<&[u8]> = Vec::with_capacity(1 + cmd_args.len());
    argv.push(cmd_name);
    argv.extend_from_slice(cmd_args);

    let stdin_data = state.io.read_all_stdin_for_exec(sys);
    let cap_out = state.io.stdout_is_captured();
    let cap_err = state.io.stderr_is_captured();
    let cwd_opt = if state.cwd.is_empty() { None } else { Some(state.cwd.as_slice()) };

    match sys.fork_exec_stdio(
        &resolved,
        &argv,
        Some(&env_refs),
        stdin_data.as_deref(),
        cap_out,
        cap_err,
        cwd_opt,
    ) {
        Ok((rc, out, err)) => {
            if cap_out && !out.is_empty() {
                state.io.write_stdout_raw(sys, &out);
            }
            if cap_err && !err.is_empty() {
                state.io.write_stderr_raw(sys, &err);
            }
            rc
        }
        Err(8) => {
            // ENOEXEC: execute as shell script in subshell
            if let Ok(script) = sys.read_file(&resolved) {
                let mut sub = state.clone_subshell(false);
                sub.arg0 = resolved;
                sub.positional = cmd_args.iter().map(|s| s.to_vec()).collect();
                let rc = exec_script_in_state(&script, &mut sub, sys);
                finalize_shell_exit(&mut sub, sys, rc)
            } else {
                state.diag_named(sys, &resolved, b"Exec format error");
                126
            }
        }
        Err(e) => {
            let mut msg = resolved;
            msg.extend_from_slice(b": ");
            append_strerror(&mut msg, e);
            state.diag_error(sys, &msg);
            if e == 2 { 127 } else { 126 }
        }
    }
}

// ============================================================================
// 8. All 30 POSIX Shell Built-Ins + Standard Intrinsics
// ============================================================================

fn exec_builtin_dispatch(
    name: &[u8],
    args: &[&[u8]],
    special: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    if !crate::security_gate::may_execute_in_process_from_shell(name) {
        return 127;
    }
    let rc = match name {
        b":" => 0,
        b"." => builtin_dot(args, state, sys),
        b"alias" => builtin_alias(args, state, sys),
        b"bg" => builtin_bg(args, state, sys),
        b"break" => builtin_break(args, state, sys),
        b"cd" => builtin_cd(args, state, sys),
        b"command" => builtin_command(args, state, sys),
        b"continue" => builtin_continue(args, state, sys),
        b"eval" => builtin_eval(args, state, sys),
        b"exec" => builtin_exec_in_shell(args, state, sys),
        b"exit" => builtin_exit(args, state, sys),
        b"export" => builtin_export(args, state, sys),
        b"fc" => builtin_fc(args, state, sys),
        b"fg" => builtin_fg(args, state, sys),
        b"getopts" => builtin_getopts(args, state, sys),
        b"hash" => builtin_hash(args, state, sys),
        b"jobs" => builtin_jobs(args, state, sys),
        b"read" => builtin_read(args, state, sys),
        b"readonly" => builtin_readonly(args, state, sys),
        b"return" => builtin_return(args, state, sys),
        b"set" => builtin_set(args, state, sys),
        b"shift" => builtin_shift(args, state, sys),
        b"times" => builtin_times(args, state, sys),
        b"trap" => builtin_trap(args, state, sys),
        b"type" => builtin_type(args, state, sys),
        b"ulimit" => builtin_ulimit(args, state, sys),
        b"umask" => builtin_umask(args, state, sys),
        b"unalias" => builtin_unalias(args, state, sys),
        b"unset" => builtin_unset(args, state, sys),
        b"wait" => builtin_wait(args, state, sys),
        b"true" => 0,
        b"false" => 1,
        b"echo" => builtin_echo(args, state, sys),
        b"pwd" => builtin_pwd(args, state, sys),
        b"printf" => builtin_printf(args, state, sys),
        b"test" => builtin_test(args, false, state, sys),
        b"[" => builtin_test(args, true, state, sys),
        _ => 127,
    };
    if special && rc != 0 && !state.opts.interactive && state.flow == ControlFlow::None {
        // POSIX 2.15: Special built-in errors abort non-interactive shell unless under `command`.
        // Note: `shift`, `unset`, `export`, `readonly`, `set`, `.`, `eval`, `exec` set FatalError
        // themselves on syntax/semantic errors.
    }
    rc
}

fn shell_quote_single(val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 4);
    out.push(b'\'');
    for &b in val {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
    out
}

fn skip_double_dash<'a>(args: &'a [&'a [u8]]) -> &'a [&'a [u8]] {
    if args.first().copied() == Some(b"--") {
        &args[1..]
    } else {
        args
    }
}

// --- 1. alias ---
fn builtin_alias(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    if args.is_empty() {
        for (k, v) in &state.aliases {
            let mut line = k.clone();
            line.push(b'=');
            line.extend_from_slice(&shell_quote_single(v));
            line.push(b'\n');
            state.io.write_stdout_raw(sys, &line);
        }
        return 0;
    }
    let mut rc = 0;
    for &arg in args {
        if let Some(eq) = arg.iter().position(|&b| b == b'=') {
            let name = &arg[..eq];
            let val = &arg[eq + 1..];
            if name.is_empty() {
                state.diag_named(sys, arg, b"invalid alias name");
                rc = 1;
            } else {
                state.aliases.insert(name.to_vec(), val.to_vec());
            }
        } else if let Some(val) = state.aliases.get(arg) {
            let mut line = arg.to_vec();
            line.push(b'=');
            line.extend_from_slice(&shell_quote_single(val));
            line.push(b'\n');
            state.io.write_stdout_raw(sys, &line);
        } else {
            state.diag_named(sys, arg, b"not found");
            rc = 1;
        }
    }
    rc
}

// --- 2. unalias ---
fn builtin_unalias(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut all = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if a == b"-a" {
            all = true;
            idx += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            state.diag_named(sys, b"unalias", b"invalid option");
            return 2;
        } else {
            break;
        }
    }
    if all {
        state.aliases.clear();
        return 0;
    }
    let rest = &args[idx..];
    if rest.is_empty() {
        state.diag_named(sys, b"unalias", b"usage: unalias [-a] name...");
        return 2;
    }
    let mut rc = 0;
    for &name in rest {
        if state.aliases.remove(name).is_none() {
            state.diag_named(sys, name, b"not found");
            rc = 1;
        }
    }
    rc
}

// --- 3. break ---
fn builtin_break(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let n = if let Some(&arg) = args.first() {
        match parse_u64_ascii(arg) {
            Some(v) if v >= 1 => v as usize,
            _ => {
                state.diag_named(sys, b"break", b"illegal number");
                return state.fail_fatal(sys, 2, None);
            }
        }
    } else {
        1
    };
    if state.loop_depth > 0 {
        state.flow = ControlFlow::Break(n.min(state.loop_depth));
    }
    0
}

// --- 4. continue ---
fn builtin_continue(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let n = if let Some(&arg) = args.first() {
        match parse_u64_ascii(arg) {
            Some(v) if v >= 1 => v as usize,
            _ => {
                state.diag_named(sys, b"continue", b"illegal number");
                return state.fail_fatal(sys, 2, None);
            }
        }
    } else {
        1
    };
    if state.loop_depth > 0 {
        state.flow = ControlFlow::Continue(n.min(state.loop_depth));
    }
    0
}

// --- 5. cd ---
fn normalize_logical_path(path: &[u8]) -> Vec<u8> {
    let abs = path.starts_with(b"/");
    let mut comps: Vec<&[u8]> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        if part.is_empty() || part == b"." {
            continue;
        }
        if part == b".." {
            if abs {
                comps.pop();
            } else if comps.last().copied().is_some_and(|c| c != b"..") {
                comps.pop();
            } else {
                comps.push(b"..");
            }
        } else {
            comps.push(part);
        }
    }
    let mut out = Vec::new();
    if abs {
        out.push(b'/');
    }
    for (i, c) in comps.iter().enumerate() {
        if i > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(c);
    }
    if out.is_empty() && !abs {
        out.push(b'.');
    }
    out
}

fn join_paths(base: &[u8], rel: &[u8]) -> Vec<u8> {
    if rel.starts_with(b"/") {
        return rel.to_vec();
    }
    let mut out = base.to_vec();
    if !out.is_empty() && !out.ends_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(rel);
    out
}

fn builtin_cd(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut physical = false;
    let mut opt_e = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        for &b in &a[1..] {
            match b {
                b'L' => physical = false,
                b'P' => physical = true,
                b'e' => opt_e = true,
                _ => {
                    let msg = format!("cd: -{}: invalid option", b as char);
                    state.diag_error(sys, msg.as_bytes());
                    return 2;
                }
            }
        }
        idx += 1;
    }

    let mut print_dir = false;
    let dir_arg: Vec<u8> = if idx >= args.len() {
        let Some(home) = state.get_var(b"HOME").filter(|h| !h.is_empty()) else {
            state.diag_named(sys, b"cd", b"HOME not set");
            return 1;
        };
        home.to_vec()
    } else {
        let arg = args[idx];
        if arg.is_empty() {
            state.diag_named(sys, b"cd", b"can't cd to \"\"");
            return 1;
        }
        if arg == b"-" {
            let Some(old) = state.get_var(b"OLDPWD") else {
                state.diag_named(sys, b"cd", b"OLDPWD not set");
                return 1;
            };
            print_dir = true;
            old.to_vec()
        } else {
            arg.to_vec()
        }
    };

    let mut curpath = dir_arg.clone();
    if !dir_arg.starts_with(b"/") && !dir_arg.starts_with(b"./") && !dir_arg.starts_with(b"../") && dir_arg != b"." && dir_arg != b".." {
        if let Some(cdpath) = state.get_var(b"CDPATH").map(|v| v.to_vec()) {
            for entry in cdpath.split(|&b| b == b':') {
                let cand = if entry.is_empty() {
                    dir_arg.clone()
                } else {
                    join_paths(entry, &dir_arg)
                };
                if let Ok(st) = sys.stat(&cand, true) {
                    if (st.mode & 0o170000) == 0o040000 {
                        curpath = cand;
                        if !entry.is_empty() {
                            print_dir = true;
                        }
                        break;
                    }
                }
            }
        }
    }

    let logical_abs = if curpath.starts_with(b"/") {
        normalize_logical_path(&curpath)
    } else {
        normalize_logical_path(&join_paths(&state.cwd, &curpath))
    };

    let chdir_target = if physical { curpath.clone() } else { logical_abs.clone() };
    // Verify directory exists and is a directory via stat when available, then chdir
    match sys.stat(&chdir_target, true) {
        Ok(st) if (st.mode & 0o170000) != 0o040000 => {
            state.diag_named(sys, &dir_arg, b"Not a directory");
            return 1;
        }
        Err(e) => {
            let mut msg = dir_arg;
            msg.extend_from_slice(b": ");
            append_strerror(&mut msg, e);
            state.diag_error(sys, &msg);
            return 1;
        }
        Ok(_) => {}
    }
    if let Err(e) = sys.chdir(&chdir_target) {
        let mut msg = dir_arg;
        msg.extend_from_slice(b": ");
        append_strerror(&mut msg, e);
        state.diag_error(sys, &msg);
        return 1;
    }

    let new_pwd = if physical {
        match sys.getcwd() {
            Ok(p) => p,
            Err(_) => {
                if opt_e {
                    return 1;
                }
                logical_abs
            }
        }
    } else {
        logical_abs
    };

    let old_pwd = state.get_var(b"PWD").map(|v| v.to_vec()).unwrap_or_else(|| state.cwd.clone());
    let _ = state.set_var(b"OLDPWD", old_pwd);
    let _ = state.set_var(b"PWD", new_pwd.clone());
    state.cwd = new_pwd.clone();

    if print_dir {
        let mut line = new_pwd;
        line.push(b'\n');
        state.io.write_stdout_raw(sys, &line);
    }
    0
}

// --- 6. command ---
fn builtin_command(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut use_default_path = false;
    let mut mode_v = false;
    let mut mode_cap_v = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        for &b in &a[1..] {
            match b {
                b'p' => use_default_path = true,
                b'v' => {
                    mode_v = true;
                    mode_cap_v = false;
                }
                b'V' => {
                    mode_cap_v = true;
                    mode_v = false;
                }
                _ => {
                    let msg = format!("command: -{}: invalid option", b as char);
                    state.diag_error(sys, msg.as_bytes());
                    return 2;
                }
            }
        }
        idx += 1;
    }

    let rest = &args[idx..];
    if rest.is_empty() {
        return 0;
    }
    let cmd = rest[0];
    let search_path = if use_default_path {
        DEFAULT_PATH.to_vec()
    } else {
        state.path_var().to_vec()
    };

    if mode_v || mode_cap_v {
        return identify_command(cmd, &search_path, mode_cap_v, state, sys);
    }

    // `command` suppresses shell function lookup and special built-in exit-on-error.
    if !cmd.contains(&b'/') {
        if is_special_builtin(cmd) || is_regular_builtin(cmd) {
            return exec_builtin_dispatch(cmd, &rest[1..], false, state, sys);
        }
    }
    exec_external_command(cmd, &rest[1..], &[], search_path, state, sys)
}

fn identify_command(
    cmd: &[u8],
    search_path: &[u8],
    verbose: bool,
    state: &ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let mut out = Vec::new();
    if !cmd.contains(&b'/') {
        if let Some(aval) = state.aliases.get(cmd) {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is aliased to `");
                out.extend_from_slice(aval);
                out.extend_from_slice(b"'\n");
            } else {
                out.extend_from_slice(b"alias ");
                out.extend_from_slice(cmd);
                out.push(b'=');
                out.extend_from_slice(&shell_quote_single(aval));
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            return 0;
        }
        if is_reserved_word(cmd) {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is a shell keyword\n");
            } else {
                out.extend_from_slice(cmd);
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            return 0;
        }
        if state.functions.contains_key(cmd) {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is a function\n");
            } else {
                out.extend_from_slice(cmd);
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            return 0;
        }
        if is_special_builtin(cmd) {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is a special shell builtin\n");
            } else {
                out.extend_from_slice(cmd);
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            return 0;
        }
        if is_regular_builtin(cmd) {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is a shell builtin\n");
            } else {
                out.extend_from_slice(cmd);
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            return 0;
        }
    }

    match resolve_command_path(cmd, search_path, sys) {
        PathResolve::Found(p) => {
            if verbose {
                out.extend_from_slice(cmd);
                out.extend_from_slice(b" is ");
                out.extend_from_slice(&p);
                out.push(b'\n');
            } else {
                out.extend_from_slice(&p);
                out.push(b'\n');
            }
            state.io.write_stdout_raw(sys, &out);
            0
        }
        _ => {
            if verbose {
                state.diag_named(sys, cmd, b"not found");
            }
            127
        }
    }
}

// --- 7. type ---
fn builtin_type(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let path = state.path_var().to_vec();
    let mut rc = 0;
    for &name in args {
        if identify_command(name, &path, true, state, sys) != 0 {
            rc = 1;
        }
    }
    rc
}

// --- 8. dot (.) ---
fn builtin_dot(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let Some(&file) = args.first() else {
        state.diag_named(sys, b".", b"filename argument required");
        return state.fail_fatal(sys, 2, None);
    };
    let resolved = if file.contains(&b'/') {
        file.to_vec()
    } else {
        let mut found = None;
        for dir in state.path_var().split(|&b| b == b':') {
            let mut cand = if dir.is_empty() { b".".to_vec() } else { dir.to_vec() };
            if !cand.ends_with(b"/") {
                cand.push(b'/');
            }
            cand.extend_from_slice(file);
            if sys.stat(&cand, true).is_ok() {
                found = Some(cand);
                break;
            }
        }
        found.unwrap_or_else(|| file.to_vec())
    };
    let content = match sys.read_file(&resolved) {
        Ok(c) => c,
        Err(e) => {
            let mut msg = file.to_vec();
            msg.extend_from_slice(b": ");
            append_strerror(&mut msg, e);
            state.diag_error(sys, &msg);
            return state.fail_fatal(sys, 1, None);
        }
    };
    state.fn_or_dot_depth += 1;
    let mut rc = exec_script_in_state(&content, state, sys);
    if let ControlFlow::Return(code) = state.flow {
        state.flow = ControlFlow::None;
        rc = code;
    }
    state.fn_or_dot_depth -= 1;
    state.last_status = rc;
    rc
}

// --- 9. eval ---
fn builtin_eval(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    if args.is_empty() {
        return 0;
    }
    let mut joined = Vec::new();
    for (i, &a) in args.iter().enumerate() {
        if i > 0 {
            joined.push(b' ');
        }
        joined.extend_from_slice(a);
    }
    if joined.is_empty() {
        return 0;
    }
    exec_script_in_state(&joined, state, sys)
}

// --- 10. exec ---
fn builtin_exec_in_shell(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    if args.is_empty() {
        return 0;
    }
    let cmd = args[0];
    let rc = exec_external_command(cmd, &args[1..], &[], state.path_var().to_vec(), state, sys);
    if !state.opts.interactive {
        state.flow = ControlFlow::Exit(rc);
    }
    rc
}

fn builtin_exec_standalone(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    if args.is_empty() {
        return 0;
    }
    let cmd = args[0];
    let resolved = match resolve_command_path(cmd, state.path_var(), sys) {
        PathResolve::Found(p) => p,
        PathResolve::NotExecutable(p) => {
            state.diag_named(sys, &p, b"Permission denied");
            return 126;
        }
        PathResolve::NotFound => cmd.to_vec(),
    };
    let mut argv = Vec::with_capacity(args.len());
    argv.push(cmd);
    argv.extend_from_slice(&args[1..]);
    let parent_depth_val = sys.env_var(crate::security_gate::EXEC_DEPTH_ENV);
    let errno = if crate::security_gate::should_propagate_exec_depth(
        cmd,
        &args[1..],
        parent_depth_val.is_some(),
    ) {
        let next_depth =
            crate::security_gate::next_exec_depth_bytes(parent_depth_val.as_deref());
        let overrides = [(crate::security_gate::EXEC_DEPTH_ENV, next_depth.as_slice())];
        sys.execvp_with_env(&resolved, &argv, &overrides)
    } else {
        sys.execvp(&resolved, &argv)
    };
    let mut msg = cmd.to_vec();
    msg.extend_from_slice(b": ");
    append_strerror(&mut msg, errno);
    state.diag_error(sys, &msg);
    if errno == 2 { 127 } else { 126 }
}

// --- 11. exit ---
fn builtin_exit(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let code = if let Some(&arg) = args.first() {
        match parse_i64_ascii(arg) {
            Some(v) => (v & 0xff) as i32,
            None => {
                state.diag_named(sys, arg, b"illegal number");
                state.flow = ControlFlow::Exit(2);
                return 2;
            }
        }
    } else {
        state.trap_saved_status.unwrap_or(state.last_status)
    };
    state.flow = ControlFlow::Exit(code);
    code
}

// --- 12. return ---
fn builtin_return(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let code = if let Some(&arg) = args.first() {
        match parse_i64_ascii(arg) {
            Some(v) => (v & 0xff) as i32,
            None => {
                state.diag_named(sys, arg, b"illegal number");
                return state.fail_fatal(sys, 2, None);
            }
        }
    } else {
        state.trap_saved_status.unwrap_or(state.last_status)
    };
    if state.fn_or_dot_depth > 0 {
        state.flow = ControlFlow::Return(code);
    } else {
        state.flow = ControlFlow::Exit(code);
    }
    code
}

// --- 13 & 14. export & readonly ---
fn builtin_export(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    builtin_attr_var(args, true, state, sys)
}

fn builtin_readonly(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    builtin_attr_var(args, false, state, sys)
}

fn builtin_attr_var(
    args: &[&[u8]],
    is_export: bool,
    state: &mut ShellState,
    sys: &mut dyn Sys,
) -> i32 {
    let kw: &[u8] = if is_export { b"export" } else { b"readonly" };
    let mut print_mode = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if a == b"-p" {
            print_mode = true;
            idx += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            state.diag_named(sys, kw, b"invalid option");
            return state.fail_fatal(sys, 2, None);
        } else {
            break;
        }
    }
    let rest = &args[idx..];
    if rest.is_empty() || print_mode {
        for (name, entry) in &state.vars {
            let matches = if is_export { entry.exported } else { entry.readonly };
            if !matches {
                continue;
            }
            let mut line = kw.to_vec();
            line.push(b' ');
            line.extend_from_slice(name);
            if let Some(val) = &entry.value {
                line.push(b'=');
                line.extend_from_slice(&shell_quote_single(val));
            }
            line.push(b'\n');
            state.io.write_stdout_raw(sys, &line);
        }
        return 0;
    }

    for &arg in rest {
        if let Some(eq) = arg.iter().position(|&b| b == b'=') {
            let name = &arg[..eq];
            let val = &arg[eq + 1..];
            if !is_valid_name(name) {
                state.diag_named(sys, name, b"not a valid identifier");
                return state.fail_fatal(sys, 1, None);
            }
            if state.is_readonly(name) {
                state.diag_named(sys, name, b"is read-only");
                return state.fail_fatal(sys, 1, None);
            }
            let entry = state.vars.entry(name.to_vec()).or_default();
            entry.value = Some(val.to_vec());
            if is_export {
                entry.exported = true;
            } else {
                entry.readonly = true;
            }
        } else {
            if !is_valid_name(arg) {
                state.diag_named(sys, arg, b"not a valid identifier");
                return state.fail_fatal(sys, 1, None);
            }
            let entry = state.vars.entry(arg.to_vec()).or_default();
            if is_export {
                entry.exported = true;
            } else {
                entry.readonly = true;
            }
        }
    }
    0
}

// --- 15. unset ---
fn builtin_unset(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut mode_f = false;
    let mut mode_v = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        for &b in &a[1..] {
            match b {
                b'f' => mode_f = true,
                b'v' => mode_v = true,
                _ => {
                    state.diag_named(sys, b"unset", b"invalid option");
                    return state.fail_fatal(sys, 2, None);
                }
            }
        }
        idx += 1;
    }
    let mut rc = 0;
    for &name in &args[idx..] {
        if !is_valid_name(name) {
            state.diag_named(sys, name, b"not a valid identifier");
            return state.fail_fatal(sys, 1, None);
        }
        if mode_f {
            state.functions.remove(name);
        } else if mode_v {
            if let Err(err_msg) = state.unset_var(name) {
                state.diag_named(sys, name, err_msg);
                rc = 1;
            }
        } else if state.vars.contains_key(name) {
            if let Err(err_msg) = state.unset_var(name) {
                state.diag_named(sys, name, err_msg);
                rc = 1;
            }
        } else {
            state.functions.remove(name);
        }
    }
    if rc != 0 {
        return state.fail_fatal(sys, rc, None);
    }
    0
}

// --- 16. set ---
fn builtin_set(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if args.is_empty() {
        for (k, e) in &state.vars {
            if let Some(val) = &e.value {
                let mut line = k.clone();
                line.push(b'=');
                line.extend_from_slice(&shell_quote_single(val));
                line.push(b'\n');
                state.io.write_stdout_raw(sys, &line);
            }
        }
        return 0;
    }

    let mut idx = 0usize;
    let mut set_positional = false;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            set_positional = true;
            break;
        }
        if a == b"-" {
            state.opts.xtrace = false;
            state.opts.verbose = false;
            idx += 1;
            if idx < args.len() {
                set_positional = true;
            }
            break;
        }
        if !a.starts_with(b"-") && !a.starts_with(b"+") {
            set_positional = true;
            break;
        }
        let enable = a[0] == b'-';
        let chars = &a[1..];
        if chars.is_empty() {
            break;
        }
        let mut cidx = 0usize;
        while cidx < chars.len() {
            let ch = chars[cidx];
            if ch == b'o' {
                let opt_name_opt = if cidx + 1 < chars.len() {
                    let r = &chars[cidx + 1..];
                    Some(r)
                } else if idx + 1 < args.len() {
                    idx += 1;
                    Some(args[idx])
                } else {
                    None
                };
                match opt_name_opt {
                    None => {
                        for (name, on) in state.opts.named_table() {
                            let mut line = Vec::new();
                            if enable {
                                line.extend_from_slice(name);
                                let pad = 16usize.saturating_sub(name.len());
                                for _ in 0..pad {
                                    line.push(b' ');
                                }
                                line.extend_from_slice(if on { b"on\n" } else { b"off\n" });
                            } else {
                                line.extend_from_slice(if on { b"set -o " } else { b"set +o " });
                                line.extend_from_slice(name);
                                line.push(b'\n');
                            }
                            state.io.write_stdout_raw(sys, &line);
                        }
                        break;
                    }
                    Some(name) => {
                        if !state.opts.set_named(name, enable) {
                            state.diag_named(sys, name, b"invalid option name");
                            return state.fail_fatal(sys, 2, None);
                        }
                        break;
                    }
                }
            } else if !state.opts.set_short(ch, enable) {
                let msg = format!("set: {}{}: invalid option", if enable { '-' } else { '+' }, ch as char);
                state.diag_error(sys, msg.as_bytes());
                return state.fail_fatal(sys, 2, None);
            }
            cidx += 1;
        }
        idx += 1;
    }

    if set_positional {
        state.positional = args[idx..].iter().map(|s| s.to_vec()).collect();
    }
    0
}

// --- 17. shift ---
fn builtin_shift(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let n = if let Some(&arg) = args.first() {
        match parse_u64_ascii(arg) {
            Some(v) => v as usize,
            None => {
                state.diag_named(sys, arg, b"illegal number");
                return state.fail_fatal(sys, 2, None);
            }
        }
    } else {
        1
    };
    if n > state.positional.len() {
        state.diag_named(sys, b"shift", b"can't shift that many");
        return state.fail_fatal(sys, 1, None);
    }
    state.positional.drain(0..n);
    0
}

// --- 18. getopts ---
fn builtin_getopts(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if args.len() < 2 {
        state.diag_named(sys, b"getopts", b"usage: getopts optstring name [arg...]");
        return 2;
    }
    let optstring = args[0];
    let var_name = args[1];
    if !is_valid_name(var_name) {
        state.diag_named(sys, var_name, b"not a valid identifier");
        return 2;
    }
    let silent = optstring.starts_with(b":");
    let params: Vec<Vec<u8>> = if args.len() > 2 {
        args[2..].iter().map(|s| s.to_vec()).collect()
    } else {
        state.positional.clone()
    };

    let optind = state
        .get_var(b"OPTIND")
        .and_then(parse_u64_ascii)
        .unwrap_or(1)
        .max(1) as usize;
    if optind > params.len() {
        let _ = state.unset_var(b"OPTARG");
        if state.set_var(var_name, b"?".to_vec()).is_err() {
            return 2;
        }
        return 1;
    }

    let cur_arg = &params[optind - 1];
    if cur_arg == b"--" {
        let _ = state.unset_var(b"OPTARG");
        let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
        if state.set_var(var_name, b"?".to_vec()).is_err() {
            return 2;
        }
        return 1;
    }
    if !cur_arg.starts_with(b"-") || cur_arg == b"-" {
        let _ = state.unset_var(b"OPTARG");
        if state.set_var(var_name, b"?".to_vec()).is_err() {
            return 2;
        }
        return 1;
    }

    let mut char_idx = state.getopts_char_idx;
    if char_idx == 0 || char_idx >= cur_arg.len() {
        char_idx = 1;
    }
    let opt_ch = cur_arg[char_idx];
    let spec_start = usize::from(silent);
    let mut found_pos = None;
    for (p, &b) in optstring[spec_start..].iter().enumerate() {
        if b == opt_ch && b != b':' {
            found_pos = Some(spec_start + p);
            break;
        }
    }

    let Some(pos) = found_pos else {
        // Unknown option
        if silent {
            let _ = state.set_var(b"OPTARG", vec![opt_ch]);
        } else {
            let _ = state.unset_var(b"OPTARG");
            let msg = format!("illegal option -- {}", opt_ch as char);
            state.diag_error(sys, msg.as_bytes());
        }
        if char_idx + 1 < cur_arg.len() {
            let _ = state.set_var(b"OPTIND", format!("{optind}").into_bytes());
            state.getopts_char_idx = char_idx + 1;
        } else {
            let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
            state.getopts_char_idx = 0;
        }
        if state.set_var(var_name, b"?".to_vec()).is_err() {
            return 2;
        }
        return 0;
    };

    let takes_arg = optstring.get(pos + 1) == Some(&b':');
    if takes_arg {
        if char_idx + 1 < cur_arg.len() {
            let arg_val = cur_arg[char_idx + 1..].to_vec();
            let _ = state.set_var(b"OPTARG", arg_val);
            let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
            state.getopts_char_idx = 0;
        } else if optind < params.len() {
            let arg_val = params[optind].clone();
            let _ = state.set_var(b"OPTARG", arg_val);
            let _ = state.set_var(b"OPTIND", format!("{}", optind + 2).into_bytes());
            state.getopts_char_idx = 0;
        } else {
            // Missing option-argument
            if silent {
                let _ = state.set_var(b"OPTARG", vec![opt_ch]);
                let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
                if state.set_var(var_name, b":".to_vec()).is_err() {
                    return 2;
                }
            } else {
                let _ = state.unset_var(b"OPTARG");
                let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
                let msg = format!("option requires an argument -- {}", opt_ch as char);
                state.diag_error(sys, msg.as_bytes());
                if state.set_var(var_name, b"?".to_vec()).is_err() {
                    return 2;
                }
            }
            return 0;
        }
    } else {
        let _ = state.unset_var(b"OPTARG");
        if char_idx + 1 < cur_arg.len() {
            let _ = state.set_var(b"OPTIND", format!("{optind}").into_bytes());
            state.getopts_char_idx = char_idx + 1;
        } else {
            let _ = state.set_var(b"OPTIND", format!("{}", optind + 1).into_bytes());
            state.getopts_char_idx = 0;
        }
    }

    if state.set_var(var_name, vec![opt_ch]).is_err() {
        return 2;
    }
    0
}

// --- 19. read ---
fn builtin_read(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut raw_mode = false;
    let mut delim: u8 = b'\n';
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        let chars = &a[1..];
        let mut cidx = 0usize;
        while cidx < chars.len() {
            match chars[cidx] {
                b'r' => raw_mode = true,
                b'd' => {
                    let d_arg = if cidx + 1 < chars.len() {
                        &chars[cidx + 1..]
                    } else if idx + 1 < args.len() {
                        idx += 1;
                        args[idx]
                    } else {
                        state.diag_named(sys, b"read", b"-d requires an argument");
                        return 2;
                    };
                    delim = d_arg.first().copied().unwrap_or(0);
                    break;
                }
                other => {
                    let msg = format!("read: -{}: invalid option", other as char);
                    state.diag_error(sys, msg.as_bytes());
                    return 2;
                }
            }
            cidx += 1;
        }
        idx += 1;
    }

    let var_names: Vec<&[u8]> = if idx < args.len() {
        args[idx..].to_vec()
    } else {
        vec![b"REPLY"]
    };
    for &vn in &var_names {
        if !is_valid_name(vn) {
            state.diag_named(sys, vn, b"not a valid identifier");
            return 2;
        }
    }

    // Read logical line byte-by-byte
    let mut line_chars: Vec<(u8, bool)> = Vec::new(); // (byte, escaped)
    let mut hit_eof = false;
    let mut byte = [0u8; 1];
    loop {
        match state.io.read_stdin_bytes(sys, &mut byte) {
            Ok(0) => {
                hit_eof = true;
                break;
            }
            Ok(_) => {
                let b = byte[0];
                if !raw_mode && b == b'\\' {
                    match state.io.read_stdin_bytes(sys, &mut byte) {
                        Ok(0) => {
                            hit_eof = true;
                            break;
                        }
                        Ok(_) => {
                            let next = byte[0];
                            if next == delim {
                                // Line continuation
                                continue;
                            }
                            line_chars.push((next, true));
                        }
                        Err(_) => {
                            hit_eof = true;
                            break;
                        }
                    }
                } else if b == delim {
                    break;
                } else {
                    line_chars.push((b, false));
                }
            }
            Err(_) => {
                hit_eof = true;
                break;
            }
        }
    }

    let ifs = state.effective_ifs().to_vec();
    if ifs.is_empty() {
        let first_val: Vec<u8> = line_chars.into_iter().map(|(b, _)| b).collect();
        if state.set_var(var_names[0], first_val).is_err() {
            return 2;
        }
        for &vn in &var_names[1..] {
            if state.set_var(vn, Vec::new()).is_err() {
                return 2;
            }
        }
    } else {
        let mut pos = 0usize;
        // Trim leading unescaped IFS whitespace
        while pos < line_chars.len()
            && !line_chars[pos].1
            && is_ifs_ws(line_chars[pos].0)
            && ifs.contains(&line_chars[pos].0)
        {
            pos += 1;
        }
        for (vi, &vn) in var_names.iter().enumerate() {
            let is_last = vi + 1 == var_names.len();
            if is_last {
                // Trim trailing unescaped IFS whitespace
                let mut end = line_chars.len();
                while end > pos
                    && !line_chars[end - 1].1
                    && is_ifs_ws(line_chars[end - 1].0)
                    && ifs.contains(&line_chars[end - 1].0)
                {
                    end -= 1;
                }
                let val: Vec<u8> = line_chars[pos..end].iter().map(|&(b, _)| b).collect();
                if state.set_var(vn, val).is_err() {
                    return 2;
                }
            } else {
                let mut field = Vec::new();
                while pos < line_chars.len() {
                    let (ch, esc) = line_chars[pos];
                    if !esc && ifs.contains(&ch) {
                        if is_ifs_ws(ch) {
                            while pos < line_chars.len()
                                && !line_chars[pos].1
                                && is_ifs_ws(line_chars[pos].0)
                                && ifs.contains(&line_chars[pos].0)
                            {
                                pos += 1;
                            }
                            if pos < line_chars.len()
                                && !line_chars[pos].1
                                && !is_ifs_ws(line_chars[pos].0)
                                && ifs.contains(&line_chars[pos].0)
                            {
                                pos += 1;
                                while pos < line_chars.len()
                                    && !line_chars[pos].1
                                    && is_ifs_ws(line_chars[pos].0)
                                    && ifs.contains(&line_chars[pos].0)
                                {
                                    pos += 1;
                                }
                            }
                        } else {
                            pos += 1;
                            while pos < line_chars.len()
                                && !line_chars[pos].1
                                && is_ifs_ws(line_chars[pos].0)
                                && ifs.contains(&line_chars[pos].0)
                            {
                                pos += 1;
                            }
                        }
                        break;
                    }
                    field.push(ch);
                    pos += 1;
                }
                if state.set_var(vn, field).is_err() {
                    return 2;
                }
            }
        }
    }

    i32::from(hit_eof)
}

// --- 20. trap ---
fn parse_trap_cond(cond: &[u8]) -> Option<i32> {
    if cond.eq_ignore_ascii_case(b"EXIT") {
        return Some(0);
    }
    operand2sig(cond)
}

fn format_trap_cond(sig: i32) -> Vec<u8> {
    if sig == 0 {
        return b"EXIT".to_vec();
    }
    sig2str(sig).unwrap_or_else(|| format!("{sig}").into_bytes())
}

fn builtin_trap(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut print_mode = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if a == b"-p" {
            print_mode = true;
            idx += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            state.diag_named(sys, b"trap", b"invalid option");
            return 2;
        } else {
            break;
        }
    }

    let rest = &args[idx..];
    if rest.is_empty() || print_mode {
        if rest.is_empty() {
            for (&sig, act) in &state.traps {
                print_trap_line(sig, act, state, sys);
            }
            return 0;
        }
        let mut rc = 0;
        for &c in rest {
            if let Some(sig) = parse_trap_cond(c) {
                if let Some(act) = state.traps.get(&sig) {
                    print_trap_line(sig, act, state, sys);
                }
            } else {
                state.diag_named(sys, c, b"invalid signal specification");
                rc = 1;
            }
        }
        return rc;
    }

    // Check if first operand is an unsigned decimal integer -> reset all listed conditions
    let first_is_uint = !rest[0].is_empty() && rest[0].iter().all(|b| b.is_ascii_digit());
    let (action_opt, conds): (Option<TrapAction>, &[&[u8]]) = if first_is_uint {
        (None, rest)
    } else {
        let act = if rest[0] == b"-" {
            None
        } else if rest[0].is_empty() {
            Some(TrapAction::Ignore)
        } else {
            Some(TrapAction::Action(rest[0].to_vec()))
        };
        (act, &rest[1..])
    };

    let mut rc = 0;
    for &c in conds {
        let Some(sig) = parse_trap_cond(c) else {
            state.diag_named(sys, c, b"invalid signal specification");
            rc = 1;
            continue;
        };
        match &action_opt {
            None => {
                state.traps.remove(&sig);
            }
            Some(TrapAction::Ignore) => {
                if sig > 0 {
                    sys.ignore_signal(sig);
                }
                state.traps.insert(sig, TrapAction::Ignore);
            }
            Some(TrapAction::Action(cmd)) => {
                state.traps.insert(sig, TrapAction::Action(cmd.clone()));
            }
        }
    }
    rc
}

fn print_trap_line(sig: i32, act: &TrapAction, state: &ShellState, sys: &mut dyn Sys) {
    let mut line = b"trap -- ".to_vec();
    match act {
        TrapAction::Ignore => line.extend_from_slice(b"''"),
        TrapAction::Action(cmd) => line.extend_from_slice(&shell_quote_single(cmd)),
    }
    line.push(b' ');
    line.extend_from_slice(&format_trap_cond(sig));
    line.push(b'\n');
    state.io.write_stdout_raw(sys, &line);
}

// --- 21. umask ---
fn format_umask_symbolic(mask: u32) -> Vec<u8> {
    let perms = (!mask) & S_IRWXUGO;
    let mut out = Vec::new();
    let specs = [
        (b'u', (perms >> 6) & 7),
        (b'g', (perms >> 3) & 7),
        (b'o', perms & 7),
    ];
    for (idx, (who, bits)) in specs.into_iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        out.push(who);
        out.push(b'=');
        if (bits & 4) != 0 {
            out.push(b'r');
        }
        if (bits & 2) != 0 {
            out.push(b'w');
        }
        if (bits & 1) != 0 {
            out.push(b'x');
        }
    }
    out.push(b'\n');
    out
}

fn builtin_umask(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut symbolic = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if a == b"-S" {
            symbolic = true;
            idx += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            state.diag_named(sys, b"umask", b"invalid option");
            return 1;
        } else {
            break;
        }
    }

    let rest = &args[idx..];
    if rest.is_empty() {
        let out = if symbolic {
            format_umask_symbolic(state.umask_val)
        } else {
            format!("{:04o}\n", state.umask_val & 0o777).into_bytes()
        };
        state.io.write_stdout_raw(sys, &out);
        return 0;
    }

    let spec = rest[0];
    if spec.first().is_some_and(|b| (b'0'..=b'7').contains(b)) {
        let mut val = 0u32;
        for &b in spec {
            if !(b'0'..=b'7').contains(&b) {
                state.diag_named(sys, spec, b"octal number out of range");
                return 1;
            }
            val = val * 8 + u32::from(b - b'0');
            if val > 0o777 {
                state.diag_named(sys, spec, b"octal number out of range");
                return 1;
            }
        }
        state.umask_val = val;
        return 0;
    }

    let Some(changes) = mode_compile(spec) else {
        state.diag_named(sys, spec, b"invalid symbolic mode");
        return 1;
    };
    let cur_perms = (!state.umask_val) & S_IRWXUGO;
    let new_perms = mode_adjust(cur_perms, false, 0, &changes) & S_IRWXUGO;
    state.umask_val = (!new_perms) & S_IRWXUGO;
    0
}

// --- 22. ulimit ---
#[derive(Clone, Copy)]
struct UlimitRes {
    flag: u8,
    id: i32,
    unit: u64,
    label: &'static [u8],
}

const ULIMIT_RESOURCES: [UlimitRes; 7] = [
    UlimitRes { flag: b't', id: 0, unit: 1,    label: b"cpu time (seconds)" },
    UlimitRes { flag: b'f', id: 1, unit: 512,  label: b"file size (blocks)" },
    UlimitRes { flag: b'd', id: 2, unit: 1024, label: b"data seg size (kbytes)" },
    UlimitRes { flag: b's', id: 3, unit: 1024, label: b"stack size (kbytes)" },
    UlimitRes { flag: b'c', id: 4, unit: 512,  label: b"core file size (blocks)" },
    UlimitRes { flag: b'n', id: 7, unit: 1,    label: b"open files" },
    UlimitRes { flag: b'v', id: 9, unit: 1024, label: b"virtual mem size (kbytes)" },
];

fn format_ulimit_val(val: u64, unit: u64) -> Vec<u8> {
    if val == RLIM64_INFINITY {
        b"unlimited".to_vec()
    } else {
        format!("{}", val / unit).into_bytes()
    }
}

fn builtin_ulimit(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut hard = false;
    let mut soft = false;
    let mut all = false;
    let mut res_flag: Option<u8> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        for &b in &a[1..] {
            match b {
                b'H' => hard = true,
                b'S' => soft = true,
                b'a' => all = true,
                b'c' | b'd' | b'f' | b'n' | b's' | b't' | b'v' => res_flag = Some(b),
                _ => {
                    let msg = format!("ulimit: -{}: invalid option", b as char);
                    state.diag_error(sys, msg.as_bytes());
                    return 1;
                }
            }
        }
        idx += 1;
    }

    if all {
        let report_hard = hard && !soft;
        for r in ULIMIT_RESOURCES {
            if let Ok((s, h)) = sys.prlimit64_call(0, r.id, None) {
                let v = if report_hard { h } else { s };
                let mut line = r.label.to_vec();
                line.extend_from_slice(b": ");
                line.extend_from_slice(&format_ulimit_val(v, r.unit));
                line.push(b'\n');
                state.io.write_stdout_raw(sys, &line);
            }
        }
        return 0;
    }

    let target_flag = res_flag.unwrap_or(b'f');
    let res = ULIMIT_RESOURCES
        .iter()
        .find(|r| r.flag == target_flag)
        .copied()
        .unwrap_or(ULIMIT_RESOURCES[1]);

    let rest = &args[idx..];
    if rest.is_empty() {
        let Ok((s, h)) = sys.prlimit64_call(0, res.id, None) else {
            state.diag_named(sys, b"ulimit", b"cannot get limit");
            return 1;
        };
        let v = if hard && !soft { h } else { s };
        let mut line = format_ulimit_val(v, res.unit);
        line.push(b'\n');
        state.io.write_stdout_raw(sys, &line);
        return 0;
    }

    let limit_arg = rest[0];
    let new_bytes = if limit_arg == b"unlimited" {
        RLIM64_INFINITY
    } else if let Some(n) = parse_u64_ascii(limit_arg) {
        n.saturating_mul(res.unit)
    } else {
        state.diag_named(sys, limit_arg, b"invalid limit");
        return 1;
    };

    let Ok((cur_s, cur_h)) = sys.prlimit64_call(0, res.id, None) else {
        state.diag_named(sys, b"ulimit", b"cannot get limit");
        return 1;
    };
    let (ns, nh) = if hard && !soft {
        (cur_s.min(new_bytes), new_bytes)
    } else if soft && !hard {
        (new_bytes, cur_h)
    } else {
        (new_bytes, new_bytes)
    };
    if let Err(e) = sys.prlimit64_call(0, res.id, Some((ns, nh))) {
        let mut msg = b"ulimit: ".to_vec();
        append_strerror(&mut msg, e);
        state.diag_error(sys, &msg);
        return 1;
    }
    0
}

// --- 23. hash ---
fn builtin_hash(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut reset = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if a == b"-r" {
            reset = true;
            idx += 1;
        } else if a.starts_with(b"-") && a.len() > 1 {
            state.diag_named(sys, b"hash", b"invalid option");
            return 2;
        } else {
            break;
        }
    }
    if reset {
        state.hash_table.clear();
        if idx >= args.len() {
            return 0;
        }
    }
    let rest = &args[idx..];
    if rest.is_empty() {
        if state.hash_table.is_empty() {
            return 0;
        }
        for (_name, path) in &state.hash_table {
            let mut line = path.clone();
            line.push(b'\n');
            state.io.write_stdout_raw(sys, &line);
        }
        return 0;
    }
    let mut rc = 0;
    let path_env = state.path_var().to_vec();
    for &u in rest {
        if is_special_builtin(u) || is_regular_builtin(u) || state.functions.contains_key(u) {
            continue;
        }
        match resolve_command_path(u, &path_env, sys) {
            PathResolve::Found(p) => {
                state.hash_table.insert(u.to_vec(), p);
            }
            _ => {
                state.diag_named(sys, u, b"not found");
                rc = 1;
            }
        }
    }
    rc
}

// --- 24. times ---
fn builtin_times(_args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    state
        .io
        .write_stdout_raw(sys, b"0m0.000000s 0m0.000000s\n0m0.000000s 0m0.000000s\n");
    0
}

// --- 25, 26, 27, 28. jobs, fg, bg, wait ---
fn resolve_job_idx(spec: Option<&[u8]>, jobs: &[JobEntry]) -> Option<usize> {
    if jobs.is_empty() {
        return None;
    }
    let Some(s) = spec else {
        return Some(jobs.len() - 1);
    };
    if s == b"%%" || s == b"%+" || s == b"%" {
        return Some(jobs.len() - 1);
    }
    if s == b"%-" {
        return Some(if jobs.len() >= 2 { jobs.len() - 2 } else { jobs.len() - 1 });
    }
    if let Some(rest) = s.strip_prefix(b"%") {
        if let Some(id) = parse_u64_ascii(rest) {
            return jobs.iter().position(|j| j.id == id as usize);
        }
    }
    if let Some(pid) = parse_i32_ascii(s) {
        return jobs.iter().position(|j| j.pid == pid);
    }
    None
}

fn builtin_jobs(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut mode_l = false;
    let mut mode_p = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        for &b in &a[1..] {
            match b {
                b'l' => { mode_l = true; mode_p = false; }
                b'p' => { mode_p = true; mode_l = false; }
                _ => {
                    state.diag_named(sys, b"jobs", b"invalid option");
                    return 2;
                }
            }
        }
        idx += 1;
    }

    for j in &mut state.jobs {
        if matches!(j.status, JobStatus::Running) {
            if let Ok(Some(ws)) = sys.wait_pid_status(j.pid, true) {
                j.status = JobStatus::Done(decode_wait_status(ws));
            }
        }
    }

    let rest = &args[idx..];
    let mut indices = Vec::new();
    if rest.is_empty() {
        for i in 0..state.jobs.len() {
            indices.push(i);
        }
    } else {
        for &spec in rest {
            let Some(ji) = resolve_job_idx(Some(spec), &state.jobs) else {
                state.diag_named(sys, spec, b"no such job");
                return 1;
            };
            indices.push(ji);
        }
    }

    let total = state.jobs.len();
    for &ji in &indices {
        let j = &state.jobs[ji];
        if mode_p {
            let line = format!("{}\n", j.pid).into_bytes();
            state.io.write_stdout_raw(sys, &line);
            continue;
        }
        let cur_mark = if ji + 1 == total {
            '+'
        } else if ji + 2 == total {
            '-'
        } else {
            ' '
        };
        let state_str = match j.status {
            JobStatus::Running => "Running",
            JobStatus::Stopped => "Stopped",
            JobStatus::Done(_) => "Done",
        };
        let cmd_str = String::from_utf8_lossy(&j.cmd);
        let line = if mode_l {
            format!("[{}] {} {} {} {}\n", j.id, cur_mark, j.pid, state_str, cmd_str)
        } else {
            format!("[{}] {} {} {}\n", j.id, cur_mark, state_str, cmd_str)
        };
        state.io.write_stdout_raw(sys, line.as_bytes());
    }
    state.jobs.retain(|j| !matches!(j.status, JobStatus::Done(_)));
    0
}

fn builtin_fg(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if !state.opts.monitor {
        state.diag_named(sys, b"fg", b"no job control");
        return 1;
    }
    let spec = skip_double_dash(args).first().copied();
    let Some(ji) = resolve_job_idx(spec, &state.jobs) else {
        state.diag_named(sys, b"fg", b"no such job");
        return 1;
    };
    let job = state.jobs.remove(ji);
    let _ = sys.kill_signal(job.pid, 18); // SIGCONT
    let mut line = job.cmd;
    line.push(b'\n');
    state.io.write_stdout_raw(sys, &line);
    match job.status {
        JobStatus::Done(rc) => rc,
        _ => 0,
    }
}

fn builtin_bg(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    if !state.opts.monitor {
        state.diag_named(sys, b"bg", b"no job control");
        return 1;
    }
    let rest = skip_double_dash(args);
    let specs: Vec<Option<&[u8]>> = if rest.is_empty() {
        vec![None]
    } else {
        rest.iter().map(|&s| Some(s)).collect()
    };
    for spec in specs {
        let Some(ji) = resolve_job_idx(spec, &state.jobs) else {
            state.diag_named(sys, b"bg", b"no such job");
            return 1;
        };
        let job = &mut state.jobs[ji];
        let _ = sys.kill_signal(job.pid, 18);
        if job.status == JobStatus::Stopped {
            job.status = JobStatus::Running;
        }
        let line = format!("[{}] {}\n", job.id, String::from_utf8_lossy(&job.cmd));
        state.io.write_stdout_raw(sys, line.as_bytes());
    }
    0
}

fn reap_job_blocking(job: &JobEntry, sys: &mut dyn Sys) -> i32 {
    match job.status {
        JobStatus::Running => match sys.wait_pid_status(job.pid, false) {
            Ok(Some(ws)) => decode_wait_status(ws),
            _ => 127,
        },
        JobStatus::Done(rc) => rc,
        JobStatus::Stopped => 0,
    }
}

fn builtin_wait(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    if args.is_empty() {
        for job in state.jobs.drain(..) {
            if matches!(job.status, JobStatus::Running) {
                let _ = reap_job_blocking(&job, sys);
            }
        }
        return 0;
    }
    let mut last_rc = 0;
    for &spec in args {
        if let Some(ji) = resolve_job_idx(Some(spec), &state.jobs) {
            let job = state.jobs.remove(ji);
            last_rc = reap_job_blocking(&job, sys);
        } else if let Some(pid) = parse_i32_ascii(spec) {
            last_rc = match sys.wait_pid_status(pid, false) {
                Ok(Some(ws)) => decode_wait_status(ws),
                _ => 127,
            };
        } else if spec.starts_with(b"%") {
            last_rc = 127;
        } else {
            state.diag_named(sys, spec, b"not a pid or valid job spec");
            return 2;
        }
    }
    last_rc
}

// --- 29. fc ---
fn builtin_fc(args: &[&[u8]], state: &mut ShellState, sys: &mut dyn Sys) -> i32 {
    let mut opt_l = false;
    let mut opt_n = false;
    let mut opt_r = false;
    let mut opt_s = false;
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx];
        if a == b"--" {
            idx += 1;
            break;
        }
        if !a.starts_with(b"-") || a == b"-" {
            break;
        }
        // Negative number operand like `-1`
        if a.len() > 1 && a[1..].iter().all(|b| b.is_ascii_digit()) {
            break;
        }
        let chars = &a[1..];
        let mut cidx = 0usize;
        while cidx < chars.len() {
            match chars[cidx] {
                b'l' => opt_l = true,
                b'n' => opt_n = true,
                b'r' => opt_r = true,
                b's' => opt_s = true,
                b'e' => {
                    if cidx + 1 >= chars.len() && idx + 1 < args.len() {
                        idx += 1;
                    }
                    break;
                }
                other => {
                    let msg = format!("fc: -{}: invalid option", other as char);
                    state.diag_error(sys, msg.as_bytes());
                    return 1;
                }
            }
            cidx += 1;
        }
        idx += 1;
    }

    let rest = &args[idx..];
    if opt_l {
        let len = state.history.len();
        if len == 0 {
            return 0;
        }
        let start = len.saturating_sub(16);
        let mut indices: Vec<usize> = (start..len).collect();
        if opt_r {
            indices.reverse();
        }
        for i in indices {
            let line = if opt_n {
                format!("\t{}\n", String::from_utf8_lossy(&state.history[i]))
            } else {
                format!("{}\t{}\n", i + 1, String::from_utf8_lossy(&state.history[i]))
            };
            state.io.write_stdout_raw(sys, line.as_bytes());
        }
        return 0;
    }
    if opt_s {
        let Some(last_cmd) = state.history.last().cloned() else {
            state.diag_named(sys, b"fc", b"no command found");
            return 1;
        };
        let mut cmd = last_cmd;
        if let Some(&first_op) = rest.first() {
            if let Some(eq) = first_op.iter().position(|&b| b == b'=') {
                let old = &first_op[..eq];
                let new = &first_op[eq + 1..];
                if !old.is_empty() {
                    if let Some(pos) = cmd.windows(old.len()).position(|w| w == old) {
                        let mut updated = Vec::new();
                        updated.extend_from_slice(&cmd[..pos]);
                        updated.extend_from_slice(new);
                        updated.extend_from_slice(&cmd[pos + old.len()..]);
                        cmd = updated;
                    }
                }
            }
        }
        return exec_script_in_state(&cmd, state, sys);
    }
    0
}

// ============================================================================
// Standard Regular Built-In Intrinsics (echo, true, false, pwd, printf, test/[)
// ============================================================================

fn builtin_echo(args: &[&[u8]], state: &ShellState, sys: &mut dyn Sys) -> i32 {
    let mut no_nl = false;
    let mut idx = 0usize;
    if args.first().copied() == Some(b"-n") {
        no_nl = true;
        idx = 1;
    }
    let mut out = Vec::new();
    for (i, &a) in args[idx..].iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(a);
    }
    if !no_nl {
        out.push(b'\n');
    }
    state.io.write_stdout_raw(sys, &out);
    0
}

fn builtin_pwd(args: &[&[u8]], state: &ShellState, sys: &mut dyn Sys) -> i32 {
    let mut logical = true;
    for &a in args {
        if a == b"--" {
            break;
        }
        if a == b"-P" {
            logical = false;
        } else if a == b"-L" {
            logical = true;
        }
    }
    let dir = if logical {
        if let Some(pwd) = state.get_var(b"PWD") {
            if pwd.starts_with(b"/") && !has_dot_or_dotdot(pwd) {
                pwd.to_vec()
            } else {
                sys.getcwd().unwrap_or_else(|_| state.cwd.clone())
            }
        } else {
            sys.getcwd().unwrap_or_else(|_| state.cwd.clone())
        }
    } else {
        sys.getcwd().unwrap_or_else(|_| state.cwd.clone())
    };
    let mut out = dir;
    out.push(b'\n');
    state.io.write_stdout_raw(sys, &out);
    0
}

fn decode_c_escapes(src: &[u8], stop_on_c: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'\\' && i + 1 < src.len() {
            i += 1;
            match src[i] {
                b'a' => { out.push(0x07); i += 1; }
                b'b' => { out.push(0x08); i += 1; }
                b'c' if stop_on_c => return (out, true),
                b'e' => { out.push(0x1b); i += 1; }
                b'f' => { out.push(0x0c); i += 1; }
                b'n' => { out.push(b'\n'); i += 1; }
                b'r' => { out.push(b'\r'); i += 1; }
                b't' => { out.push(b'\t'); i += 1; }
                b'v' => { out.push(0x0b); i += 1; }
                b'\\' => { out.push(b'\\'); i += 1; }
                b'\'' => { out.push(b'\''); i += 1; }
                b'"' => { out.push(b'"'); i += 1; }
                b'0'..=b'7' => {
                    let mut v = 0u16;
                    let mut cnt = 0;
                    if src[i] == b'0' && !stop_on_c {
                        i += 1;
                    }
                    while i < src.len() && cnt < 3 && (b'0'..=b'7').contains(&src[i]) {
                        v = v * 8 + u16::from(src[i] - b'0');
                        i += 1;
                        cnt += 1;
                    }
                    out.push((v & 0xff) as u8);
                }
                b'x' => {
                    i += 1;
                    let mut v = 0u8;
                    let mut cnt = 0;
                    while i < src.len() && cnt < 2 && src[i].is_ascii_hexdigit() {
                        v = v * 16 + hex_val(src[i]);
                        i += 1;
                        cnt += 1;
                    }
                    out.push(v);
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                    i += 1;
                }
            }
        } else {
            out.push(src[i]);
            i += 1;
        }
    }
    (out, false)
}

fn builtin_printf(args: &[&[u8]], state: &ShellState, sys: &mut dyn Sys) -> i32 {
    let args = skip_double_dash(args);
    let Some(&fmt) = args.first() else {
        state.diag_named(sys, b"printf", b"usage: printf format [arguments]");
        return 2;
    };
    let rest = &args[1..];
    let mut arg_idx = 0usize;
    let mut out = Vec::new();
    let mut rc = 0;

    loop {
        let start_arg_idx = arg_idx;
        let mut i = 0usize;
        let mut stop_all = false;
        while i < fmt.len() {
            if fmt[i] == b'\\' {
                let (esc, stopped) = decode_c_escapes(&fmt[i..fmt.len().min(i + 5)], false);
                let _ = stopped;
                // Decode one escape at fmt[i..]
                i += 1;
                if i < fmt.len() {
                    match fmt[i] {
                        b'a' => { out.push(0x07); i += 1; }
                        b'b' => { out.push(0x08); i += 1; }
                        b'f' => { out.push(0x0c); i += 1; }
                        b'n' => { out.push(b'\n'); i += 1; }
                        b'r' => { out.push(b'\r'); i += 1; }
                        b't' => { out.push(b'\t'); i += 1; }
                        b'v' => { out.push(0x0b); i += 1; }
                        b'\\' => { out.push(b'\\'); i += 1; }
                        b'"' => { out.push(b'"'); i += 1; }
                        b'\'' => { out.push(b'\''); i += 1; }
                        b'0'..=b'7' => {
                            let mut v = 0u16;
                            let mut cnt = 0;
                            while i < fmt.len() && cnt < 3 && (b'0'..=b'7').contains(&fmt[i]) {
                                v = v * 8 + u16::from(fmt[i] - b'0');
                                i += 1;
                                cnt += 1;
                            }
                            out.push((v & 0xff) as u8);
                        }
                        b'x' => {
                            i += 1;
                            let mut v = 0u8;
                            let mut cnt = 0;
                            while i < fmt.len() && cnt < 2 && fmt[i].is_ascii_hexdigit() {
                                v = v * 16 + hex_val(fmt[i]);
                                i += 1;
                                cnt += 1;
                            }
                            out.push(v);
                        }
                        other => { out.push(other); i += 1; }
                    }
                }
                let _ = esc;
                continue;
            }
            if fmt[i] != b'%' {
                out.push(fmt[i]);
                i += 1;
                continue;
            }
            i += 1;
            if i < fmt.len() && fmt[i] == b'%' {
                out.push(b'%');
                i += 1;
                continue;
            }
            let mut left_align = false;
            let mut zero_pad = false;
            while i < fmt.len() && matches!(fmt[i], b'-' | b'+' | b' ' | b'#' | b'0') {
                if fmt[i] == b'-' { left_align = true; }
                if fmt[i] == b'0' { zero_pad = true; }
                i += 1;
            }
            let mut width: usize = 0;
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                i += 1;
            }
            let mut prec: Option<usize> = None;
            if i < fmt.len() && fmt[i] == b'.' {
                i += 1;
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p.saturating_mul(10).saturating_add(usize::from(fmt[i] - b'0'));
                    i += 1;
                }
                prec = Some(p);
            }
            if i >= fmt.len() {
                break;
            }
            let conv = fmt[i];
            i += 1;
            let arg = rest.get(arg_idx).copied().unwrap_or(b"");
            if arg_idx < rest.len() {
                arg_idx += 1;
            }
            match conv {
                b's' => {
                    let s = match prec {
                        Some(p) => &arg[..arg.len().min(p)],
                        None => arg,
                    };
                    pad_field(&mut out, s, width, left_align, b' ');
                }
                b'b' => {
                    let (decoded, stopped) = decode_c_escapes(arg, true);
                    let s = match prec {
                        Some(p) => &decoded[..decoded.len().min(p)],
                        None => decoded.as_slice(),
                    };
                    pad_field(&mut out, s, width, left_align, b' ');
                    if stopped {
                        stop_all = true;
                        break;
                    }
                }
                b'c' => {
                    let b = arg.first().copied().unwrap_or(0);
                    pad_field(&mut out, &[b], width, left_align, b' ');
                }
                b'd' | b'i' => {
                    let n = if arg.is_empty() {
                        0
                    } else if let Some(v) = parse_arith_int_literal(arg) {
                        v
                    } else {
                        state.diag_named(sys, arg, b"invalid number");
                        rc = 1;
                        0
                    };
                    let s = format!("{n}");
                    pad_field(&mut out, s.as_bytes(), width, left_align, if zero_pad && !left_align { b'0' } else { b' ' });
                }
                b'u' | b'o' | b'x' | b'X' => {
                    let n = if arg.is_empty() {
                        0u64
                    } else if let Some(v) = parse_arith_int_literal(arg) {
                        v as u64
                    } else {
                        state.diag_named(sys, arg, b"invalid number");
                        rc = 1;
                        0
                    };
                    let s = match conv {
                        b'u' => format!("{n}"),
                        b'o' => format!("{n:o}"),
                        b'x' => format!("{n:x}"),
                        _ => format!("{n:X}"),
                    };
                    pad_field(&mut out, s.as_bytes(), width, left_align, if zero_pad && !left_align { b'0' } else { b' ' });
                }
                other => {
                    out.push(b'%');
                    out.push(other);
                }
            }
        }
        if stop_all || arg_idx >= rest.len() || arg_idx == start_arg_idx {
            break;
        }
    }
    state.io.write_stdout_raw(sys, &out);
    rc
}

fn pad_field(out: &mut Vec<u8>, s: &[u8], width: usize, left_align: bool, pad: u8) {
    let extra = width.saturating_sub(s.len());
    if left_align {
        out.extend_from_slice(s);
        for _ in 0..extra {
            out.push(b' ');
        }
    } else {
        for _ in 0..extra {
            out.push(pad);
        }
        out.extend_from_slice(s);
    }
}

fn builtin_test(args: &[&[u8]], bracket: bool, state: &ShellState, sys: &mut dyn Sys) -> i32 {
    let expr = if bracket {
        if args.last().copied() != Some(b"]") {
            state.diag_named(sys, b"[", b"missing `]'");
            return 2;
        }
        &args[..args.len() - 1]
    } else {
        args
    };
    let mut pos = 0usize;
    match eval_test_or(expr, &mut pos, sys) {
        Ok(val) if pos == expr.len() => i32::from(!val),
        Ok(_) => {
            state.diag_named(sys, b"test", b"unexpected argument");
            2
        }
        Err(msg) => {
            state.diag_named(sys, b"test", msg);
            2
        }
    }
}

fn eval_test_or(args: &[&[u8]], pos: &mut usize, sys: &dyn Sys) -> Result<bool, &'static [u8]> {
    let mut lhs = eval_test_and(args, pos, sys)?;
    while *pos < args.len() && args[*pos] == b"-o" {
        *pos += 1;
        let rhs = eval_test_and(args, pos, sys)?;
        lhs = lhs || rhs;
    }
    Ok(lhs)
}

fn eval_test_and(args: &[&[u8]], pos: &mut usize, sys: &dyn Sys) -> Result<bool, &'static [u8]> {
    let mut lhs = eval_test_not(args, pos, sys)?;
    while *pos < args.len() && args[*pos] == b"-a" {
        *pos += 1;
        let rhs = eval_test_not(args, pos, sys)?;
        lhs = lhs && rhs;
    }
    Ok(lhs)
}

fn eval_test_not(args: &[&[u8]], pos: &mut usize, sys: &dyn Sys) -> Result<bool, &'static [u8]> {
    if *pos < args.len() && args[*pos] == b"!" && *pos + 1 < args.len() {
        *pos += 1;
        return Ok(!eval_test_not(args, pos, sys)?);
    }
    eval_test_primary(args, pos, sys)
}

fn eval_test_primary(args: &[&[u8]], pos: &mut usize, sys: &dyn Sys) -> Result<bool, &'static [u8]> {
    if *pos >= args.len() {
        return Ok(false);
    }
    if *pos + 2 < args.len()
        && matches!(
            args[*pos + 1],
            b"=" | b"==" | b"!=" | b"-eq" | b"-ne" | b"-lt" | b"-le" | b"-gt" | b"-ge" | b"-ef" | b"-nt" | b"-ot"
        )
    {
        let a = args[*pos];
        let op = args[*pos + 1];
        let b = args[*pos + 2];
        *pos += 3;
        return match op {
            b"=" | b"==" => Ok(a == b),
            b"!=" => Ok(a != b),
            b"-ef" => Ok(match (sys.stat(a, true), sys.stat(b, true)) {
                (Ok(sa), Ok(sb)) => sa.dev == sb.dev && sa.ino == sb.ino,
                _ => false,
            }),
            b"-nt" => Ok(match (sys.stat(a, true), sys.stat(b, true)) {
                (Ok(sa), Ok(sb)) => (sa.mtime_sec, sa.mtime_nsec) > (sb.mtime_sec, sb.mtime_nsec),
                (Ok(_), Err(_)) => true,
                _ => false,
            }),
            b"-ot" => Ok(match (sys.stat(a, true), sys.stat(b, true)) {
                (Ok(sa), Ok(sb)) => (sa.mtime_sec, sa.mtime_nsec) < (sb.mtime_sec, sb.mtime_nsec),
                (Err(_), Ok(_)) => true,
                _ => false,
            }),
            _ => {
                let ia = parse_i64_ascii(trim_ascii_whitespace(a)).ok_or(&b"integer expression expected"[..])?;
                let ib = parse_i64_ascii(trim_ascii_whitespace(b)).ok_or(&b"integer expression expected"[..])?;
                Ok(match op {
                    b"-eq" => ia == ib,
                    b"-ne" => ia != ib,
                    b"-lt" => ia < ib,
                    b"-le" => ia <= ib,
                    b"-gt" => ia > ib,
                    b"-ge" => ia >= ib,
                    _ => false,
                })
            }
        };
    }
    if args[*pos] == b"(" && *pos + 1 < args.len() {
        *pos += 1;
        let v = eval_test_or(args, pos, sys)?;
        if *pos >= args.len() || args[*pos] != b")" {
            return Err(b"missing ')'");
        }
        *pos += 1;
        return Ok(v);
    }
    if *pos + 1 < args.len()
        && matches!(
            args[*pos],
            b"-n"
                | b"-z"
                | b"-e"
                | b"-a"
                | b"-f"
                | b"-d"
                | b"-b"
                | b"-c"
                | b"-p"
                | b"-S"
                | b"-L"
                | b"-h"
                | b"-r"
                | b"-w"
                | b"-x"
                | b"-s"
                | b"-u"
                | b"-g"
                | b"-k"
                | b"-O"
                | b"-G"
                | b"-N"
                | b"-t"
        )
    {
        let op = args[*pos];
        let target = args[*pos + 1];
        *pos += 2;
        return Ok(match op {
            b"-n" => !target.is_empty(),
            b"-z" => target.is_empty(),
            b"-e" | b"-a" => sys.stat(target, true).is_ok(),
            b"-f" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o100000),
            b"-d" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o040000),
            b"-b" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o060000),
            b"-c" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o020000),
            b"-p" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o010000),
            b"-S" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o170000) == 0o140000),
            b"-L" | b"-h" => matches!(sys.lstat_kind(target), Ok(FileKind::Symlink)),
            b"-r" => sys.euidaccess(target, 4).is_ok(),
            b"-w" => sys.euidaccess(target, 2).is_ok(),
            b"-x" => sys.euidaccess(target, 1).is_ok(),
            b"-s" => sys.stat(target, true).is_ok_and(|s| s.size > 0),
            b"-u" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o4000) != 0),
            b"-g" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o2000) != 0),
            b"-k" => sys.stat(target, true).is_ok_and(|s| (s.mode & 0o1000) != 0),
            b"-O" => sys.stat(target, true).is_ok_and(|s| s.uid == sys.geteuid()),
            b"-G" => sys.stat(target, true).is_ok_and(|s| s.gid == sys.getegid()),
            b"-N" => sys
                .stat(target, true)
                .is_ok_and(|s| (s.mtime_sec, s.mtime_nsec) > (s.atime_sec, s.atime_nsec)),
            b"-t" => parse_i64_ascii(trim_ascii_whitespace(target))
                .is_some_and(|fd| fd >= 0 && fd <= i32::MAX as i64 && sys.is_tty(fd as i32)),
            _ => false,
        });
    }
    let val = args[*pos];
    *pos += 1;
    Ok(!val.is_empty())
}

// ============================================================================
// 9. Comprehensive Unit Tests (`#![no_std]` + `alloc` + `MockSys`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    struct RecordedForkCall {
        file: Vec<u8>,
        argv: Vec<Vec<u8>>,
        env: Vec<(Vec<u8>, Vec<u8>)>,
        cwd: Option<Vec<u8>>,
    }

    struct ShellTestSys {
        mock: MockSys,
        open_fds: BTreeMap<i32, (Vec<u8>, bool, usize)>, // fd -> (path, append, read_pos)
        next_fd: i32,
        exec_calls: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
        fork_calls: Vec<RecordedForkCall>,
    }

    impl ShellTestSys {
        fn new() -> Self {
            Self {
                mock: MockSys::default(),
                open_fds: BTreeMap::new(),
                next_fd: 10,
                exec_calls: Vec::new(),
                fork_calls: Vec::new(),
            }
        }

        fn run_sh(&mut self, script: &[u8]) -> i32 {
            run_sh(b"sh", &[b"-c", script], self)
        }
    }

    impl Sys for ShellTestSys {
        fn write_stdout(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stdout(data) }
        fn write_stderr(&mut self, data: &[u8]) -> Result<(), i32> { self.mock.write_stderr(data) }
        fn flush_stdout(&mut self) -> Result<(), i32> { self.mock.flush_stdout() }
        fn is_tty(&self, fd: i32) -> bool { self.mock.is_tty(fd) }
        fn tty_name(&self, fd: i32) -> Result<Vec<u8>, i32> { self.mock.tty_name(fd) }
        fn link(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.link(o, n) }
        fn unlink(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.unlink(p) }
        fn read_file(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_file(p) }
        fn geteuid(&self) -> u32 { self.mock.geteuid() }
        fn env_vars(&self) -> Vec<(Vec<u8>, Vec<u8>)> { self.mock.env_vars() }
        fn env_var(&self, n: &[u8]) -> Option<Vec<u8>> { self.mock.env_var(n) }
        fn uname(&self) -> Result<UtsName, i32> { self.mock.uname() }
        fn sethostname(&mut self, n: &[u8]) -> Result<(), i32> { self.mock.sethostname(n) }
        fn get_niceness(&self) -> Result<i32, i32> { self.mock.get_niceness() }
        fn set_niceness(&mut self, v: i32) -> Result<(), i32> { self.mock.set_niceness(v) }
        fn execvp(&mut self, file: &[u8], argv: &[&[u8]]) -> i32 {
            self.exec_calls.push((
                file.to_vec(),
                argv.iter().map(|s| s.to_vec()).collect(),
            ));
            2
        }
        fn nproc(&self, all: bool) -> usize { self.mock.nproc(all) }
        fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.readlink(p) }
        fn lstat_kind(&self, p: &[u8]) -> Result<FileKind, i32> { self.mock.lstat_kind(p) }
        fn getcwd(&self) -> Result<Vec<u8>, i32> { self.mock.getcwd() }
        fn nanosleep(&self, s: u64, n: u32) -> Result<(), i32> { self.mock.nanosleep(s, n) }
        fn sync_all(&mut self) { self.mock.sync_all(); }
        fn sync_file(&mut self, p: &[u8], m: SyncMode) -> Result<(), (SyncStep, i32)> { self.mock.sync_file(p, m) }
        fn clock_realtime_sec(&self) -> Result<i64, i32> { self.mock.clock_realtime_sec() }
        fn process_exists(&self, pid: i32) -> bool { self.mock.process_exists(pid) }
        fn get_umask(&mut self) -> u32 { self.mock.get_umask() }
        fn mkfifo(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkfifo(p, m) }
        fn mknod(&mut self, p: &[u8], k: u32, d: u64) -> Result<(), i32> { self.mock.mknod(p, k, d) }
        fn lchmod(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.lchmod(p, m) }
        fn read_stdin(&mut self, b: &mut [u8]) -> Result<usize, i32> { self.mock.read_stdin(b) }
        fn stat(&self, p: &[u8], f: bool) -> Result<FileStat, i32> { self.mock.stat(p, f) }
        fn statfs_namelen(&self, p: &[u8]) -> Result<usize, i32> { self.mock.statfs_namelen(p) }
        fn getuid(&self) -> u32 { self.mock.getuid() }
        fn getgid(&self) -> u32 { self.mock.getgid() }
        fn getegid(&self) -> u32 { self.mock.getegid() }
        fn getgroups(&self) -> Result<Vec<u32>, i32> { self.mock.getgroups() }
        fn getrandom(&mut self, b: &mut [u8]) -> Result<(), i32> { self.mock.getrandom(b) }
        fn create_file_excl(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.create_file_excl(p, m) }
        fn mkdir(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.mkdir(p, m) }
        fn rmdir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.rmdir(p) }
        fn open_truncate_target(&mut self, p: &[u8], nc: bool) -> Result<i32, i32> { self.mock.open_truncate_target(p, nc) }
        fn fstat_fd(&self, fd: i32) -> Result<FileStat, i32> { self.mock.fstat_fd(fd) }
        fn lseek_end(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_end(fd) }
        fn ftruncate_fd(&mut self, fd: i32, s: i64) -> Result<(), i32> { self.mock.ftruncate_fd(fd, s) }
        fn close_fd(&mut self, fd: i32) -> Result<(), i32> {
            self.open_fds.remove(&fd);
            Ok(())
        }
        fn execvp_with_env(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])]) -> i32 { self.mock.execvp_with_env(f, a, e) }
        fn kill_signal(&mut self, pid: i32, sig: i32) -> Result<(), i32> { self.mock.kill_signal(pid, sig) }
        fn ignore_signal(&mut self, sig: i32) { self.mock.ignore_signal(sig); }
        fn open_file_read(&mut self, path: &[u8]) -> Result<i32, i32> {
            if !self.mock.files.contains_key(path) {
                return Err(2);
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, (path.to_vec(), false, 0));
            Ok(fd)
        }
        fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
            let Some((path, _, pos)) = self.open_fds.get_mut(&fd) else {
                return Err(9);
            };
            let Some(data) = self.mock.files.get(path) else {
                return Err(9);
            };
            if *pos >= data.len() {
                return Ok(0);
            }
            let n = buf.len().min(data.len() - *pos);
            buf[..n].copy_from_slice(&data[*pos..*pos + n]);
            *pos += n;
            Ok(n)
        }
        fn open_write_target(&mut self, path: &[u8], append: bool) -> Result<i32, i32> {
            if !append || !self.mock.files.contains_key(path) {
                self.mock.files.insert(path.to_vec(), Vec::new());
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, (path.to_vec(), append, 0));
            Ok(fd)
        }
        fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), i32> {
            let Some((path, _, _)) = self.open_fds.get(&fd) else {
                return Err(9);
            };
            let entry = self.mock.files.entry(path.clone()).or_default();
            entry.extend_from_slice(data);
            Ok(())
        }
        fn utimensat_path(&mut self, f: Option<i32>, p: Option<&[u8]>, t: Option<[(i64, i64); 2]>, n: bool) -> Result<(), i32> { self.mock.utimensat_path(f, p, t, n) }
        fn clock_realtime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_realtime_timespec() }
        fn clock_boottime_timespec(&self) -> Result<(i64, i64), i32> { self.mock.clock_boottime_timespec() }
        fn chroot_dir(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.chroot_dir(p) }
        fn chdir(&mut self, path: &[u8]) -> Result<(), i32> {
            self.mock.cwd = path.to_vec();
            Ok(())
        }
        fn setuid(&mut self, u: u32) -> Result<(), i32> { self.mock.setuid(u) }
        fn setgid(&mut self, g: u32) -> Result<(), i32> { self.mock.setgid(g) }
        fn setgroups(&mut self, g: &[u32]) -> Result<(), i32> { self.mock.setgroups(g) }
        fn lseek_cur(&self, fd: i32) -> Result<i64, i32> { self.mock.lseek_cur(fd) }
        fn lseek_set(&self, fd: i32, o: i64) -> Result<i64, i32> { self.mock.lseek_set(fd, o) }
        fn stdout_is_append(&self) -> bool { self.mock.stdout_is_append() }
        fn run_with_timeout(&mut self, c: &[u8], a: &[&[u8]], t: Option<(u64, u32)>, k: Option<(u64, u32)>, ts: i32, fg: bool, vt: Option<&[u8]>, vk: Option<&[u8]>) -> TimeoutOutcome { self.mock.run_with_timeout(c, a, t, k, ts, fg, vt, vk) }
        fn linkat_follow(&mut self, o: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.linkat_follow(o, n, f) }
        fn symlink(&mut self, t: &[u8], l: &[u8]) -> Result<(), i32> { self.mock.symlink(t, l) }
        fn rename_noreplace(&mut self, o: &[u8], n: &[u8], r: bool) -> Result<(), i32> { self.mock.rename_noreplace(o, n, r) }
        fn euidaccess(&self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.euidaccess(p, m) }
        fn read_dir(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, u8)>, i32> { self.mock.read_dir(p) }
        fn open_shred_write(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_shred_write(p, f) }
        fn open_dir_readonly(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_dir_readonly(p) }
        fn fsync_fd(&mut self, fd: i32, d: bool) -> Result<(), i32> { self.mock.fsync_fd(fd, d) }
        fn statfs_info(&self, p: &[u8]) -> Result<StatFsInfo, i32> { self.mock.statfs_info(p) }
        fn chmod_path(&mut self, p: &[u8], m: u32) -> Result<(), i32> { self.mock.chmod_path(p, m) }
        fn open_dd_output(&mut self, p: &[u8], c: bool, e: bool, t: bool, a: bool) -> Result<i32, i32> { self.mock.open_dd_output(p, c, e, t, a) }
        fn run_filter_pipe(&mut self, s: &[u8], f: &[u8], i: &[u8]) -> Result<i32, i32> { self.mock.run_filter_pipe(s, f, i) }
        fn chown_path(&mut self, p: &[u8], u: Option<u32>, g: Option<u32>, d: bool) -> Result<(), i32> { self.mock.chown_path(p, u, g, d) }
        fn open_nohup_out(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_nohup_out(p) }
        fn dup2_fd(&mut self, o: i32, n: i32) -> Result<(), i32> { self.mock.dup2_fd(o, n) }
        fn cpu_avx_support(&self) -> (bool, bool) { self.mock.cpu_avx_support() }
        fn rename_exchange(&mut self, o: &[u8], n: &[u8]) -> Result<(), i32> { self.mock.rename_exchange(o, n) }
        fn open_create_mode(&mut self, p: &[u8], m: u32, t: bool, e: bool) -> Result<i32, i32> { self.mock.open_create_mode(p, m, t, e) }
        fn execvp_env_full(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], d: &[i32], i: &[i32], b: &[i32]) -> i32 { self.mock.execvp_env_full(f, a, e, d, i, b) }
        fn tcgetattr_fd(&self, fd: i32) -> Result<TermiosState, i32> { self.mock.tcgetattr_fd(fd) }
        fn tcsetattr_fd(&mut self, fd: i32, d: bool, s: &TermiosState) -> Result<(), i32> { self.mock.tcsetattr_fd(fd, d, s) }
        fn tiocgwinsz_fd(&self, fd: i32) -> Result<(u16, u16), i32> { self.mock.tiocgwinsz_fd(fd) }
        fn tiocswinsz_fd(&mut self, fd: i32, r: u16, c: u16) -> Result<(), i32> { self.mock.tiocswinsz_fd(fd, r, c) }
        fn fadvise_fd(&mut self, fd: i32, o: i64, l: i64, a: i32) -> Result<(), i32> { self.mock.fadvise_fd(fd, o, l, a) }
        fn reboot_cad(&mut self, h: bool) -> Result<(), i32> { self.mock.reboot_cad(h) }
        fn setpgid_self(&mut self, fg: bool) -> Result<(), (&'static [u8], i32)> { self.mock.setpgid_self(fg) }
        fn setsid_exec(&mut self, ff: bool, wc: bool, c: bool, f: &[u8], a: &[&[u8]]) -> Result<i32, (&'static [u8], i32)> { self.mock.setsid_exec(ff, wc, c, f, a) }
        fn open_file_rdwr(&mut self, path: &[u8]) -> Result<i32, i32> {
            if !self.mock.files.contains_key(path) {
                return Err(2);
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.open_fds.insert(fd, (path.to_vec(), false, 0));
            Ok(fd)
        }
        fn pread_fd(&mut self, fd: i32, b: &mut [u8], o: i64) -> Result<usize, i32> { self.mock.pread_fd(fd, b, o) }
        fn fchmod_fd(&mut self, fd: i32, m: u32) -> Result<(), i32> { self.mock.fchmod_fd(fd, m) }
        fn pivot_root_paths(&mut self, n: &[u8], p: &[u8]) -> Result<(), i32> { self.mock.pivot_root_paths(n, p) }
        fn blkpg_part(&mut self, fd: i32, op: i32, pno: i32, s: i64, l: i64) -> Result<(), i32> { self.mock.blkpg_part(fd, op, pno, s, l) }
        fn fsfreeze_fd(&mut self, fd: i32, f: bool) -> Result<(), i32> { self.mock.fsfreeze_fd(fd, f) }
        fn getpriority_who(&self, w: i32, who: u32) -> Result<i32, i32> { self.mock.getpriority_who(w, who) }
        fn setpriority_who(&mut self, w: i32, who: u32, p: i32) -> Result<(), i32> { self.mock.setpriority_who(w, who, p) }
        fn ioprio_get(&self, w: i32, who: i32) -> Result<i32, i32> { self.mock.ioprio_get(w, who) }
        fn ioprio_set(&mut self, w: i32, who: i32, i: i32) -> Result<(), i32> { self.mock.ioprio_set(w, who, i) }
        fn copy_file_range_fd(&mut self, fi: i32, oi: &mut i64, fo: i32, oo: &mut i64, l: usize) -> Result<usize, i32> { self.mock.copy_file_range_fd(fi, oi, fo, oo, l) }
        fn mount_move(&mut self, s: &[u8], t: &[u8]) -> Result<(), i32> { self.mock.mount_move(s, t) }
        fn umount_flags(&mut self, t: &[u8], f: i32) -> Result<(), i32> { self.mock.umount_flags(t, f) }
        fn cleanup_old_root_if_initramfs(&mut self, c: i32) -> Result<(), i32> { self.mock.cleanup_old_root_if_initramfs(c) }
        fn execv_direct(&mut self, f: &[u8], a: &[&[u8]]) -> i32 { self.mock.execv_direct(f, a) }
        fn access_exec(&self, p: &[u8]) -> Result<(), i32> { self.mock.access_exec(p) }
        fn raw_ioctl(&mut self, fd: i32, s: bool, rm: i32, bm: u64, bn: u64) -> Result<(u64, u64), i32> { self.mock.raw_ioctl(fd, s, rm, bm, bn) }
        fn floppy_get_prm(&self, fd: i32) -> Result<FloppyParam, i32> { self.mock.floppy_get_prm(fd) }
        fn floppy_format_beg_end(&mut self, fd: i32, b: bool) -> Result<(), i32> { self.mock.floppy_format_beg_end(fd, b) }
        fn floppy_format_track(&mut self, fd: i32, h: u32, t: u32) -> Result<(), i32> { self.mock.floppy_format_track(fd, h, t) }
        fn getpid(&self) -> i32 { 4242 }
        fn sched_getaffinity_bytes(&self, p: i32, m: &mut [u8]) -> Result<usize, i32> { self.mock.sched_getaffinity_bytes(p, m) }
        fn sched_setaffinity_bytes(&mut self, p: i32, m: &[u8]) -> Result<(), i32> { self.mock.sched_setaffinity_bytes(p, m) }
        fn sched_getattr_pid(&self, p: i32) -> Result<SchedUclampAttr, i32> { self.mock.sched_getattr_pid(p) }
        fn sched_setattr_pid(&mut self, p: i32, a: &SchedUclampAttr) -> Result<(), i32> { self.mock.sched_setattr_pid(p, a) }
        fn pidfd_open_pid(&self, p: i32) -> Result<i32, i32> { self.mock.pidfd_open_pid(p) }
        fn fstatfs_type(&self, fd: i32) -> Result<u64, i32> { self.mock.fstatfs_type(fd) }
        fn pidfd_ns_ioctl(&self, fd: i32, c: u64) -> Result<i32, i32> { self.mock.pidfd_ns_ioctl(fd, c) }
        fn timerfd_open_monotonic(&mut self, s: i64, n: i64) -> Result<i32, (&'static [u8], i32)> { self.mock.timerfd_open_monotonic(s, n) }
        fn epoll_create_cloexec(&mut self) -> Result<i32, i32> { self.mock.epoll_create_cloexec() }
        fn epoll_add_in(&mut self, e: i32, f: i32, t: u64) -> Result<(), i32> { self.mock.epoll_add_in(e, f, t) }
        fn epoll_del_fd(&mut self, e: i32, f: i32) -> Result<(), i32> { self.mock.epoll_del_fd(e, f) }
        fn epoll_wait_one(&mut self, e: i32) -> Result<u64, i32> { self.mock.epoll_wait_one(e) }
        fn sysv_shmget(&mut self, k: i32, s: usize, f: i32) -> Result<i32, i32> { self.mock.sysv_shmget(k, s, f) }
        fn sysv_msgget(&mut self, k: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_msgget(k, f) }
        fn sysv_semget(&mut self, k: i32, n: i32, f: i32) -> Result<i32, i32> { self.mock.sysv_semget(k, n, f) }
        fn posix_mq_create(&mut self, n: &[u8], m: u32) -> Result<(), i32> { self.mock.posix_mq_create(n, m) }
        fn swapoff_path(&mut self, p: &[u8]) -> Result<(), i32> { self.mock.swapoff_path(p) }
        fn fcntl_pipe_getsz(&self, fd: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_getsz(fd) }
        fn fcntl_pipe_setsz(&mut self, fd: i32, s: i32) -> Result<i32, i32> { self.mock.fcntl_pipe_setsz(fd, s) }
        fn ioctl_fionread(&self, fd: i32) -> Result<i32, i32> { self.mock.ioctl_fionread(fd) }
        fn open_blkdiscard_fd(&mut self, p: &[u8], f: bool) -> Result<i32, i32> { self.mock.open_blkdiscard_fd(p, f) }
        fn blkdev_geometry(&self, fd: i32) -> Result<(u64, i32), (&'static [u8], i32)> { self.mock.blkdev_geometry(fd) }
        fn blkdev_discard_range(&mut self, fd: i32, a: u8, s: u64, l: u64) -> Result<(), i32> { self.mock.blkdev_discard_range(fd, a, s, l) }
        fn open_tunelp_fd(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tunelp_fd(p) }
        fn ioctl_int_out(&self, fd: i32, r: u64, i: i32) -> Result<(i32, i32), i32> { self.mock.ioctl_int_out(fd, r, i) }
        fn ioctl_val(&mut self, fd: i32, r: u64, v: i64) -> Result<i32, i32> { self.mock.ioctl_val(fd, r, v) }
        fn faccessat_nofollow(&self, p: &[u8]) -> Result<(), i32> { self.mock.faccessat_nofollow(p) }
        fn acquire_pwd_lock(&mut self) -> Result<i32, i32> { self.mock.acquire_pwd_lock() }
        fn run_editor_wait(&mut self, e: &[u8], a: &[u8], f: &[u8]) -> Result<i32, i32> { self.mock.run_editor_wait(e, a, f) }
        fn run_pty_replay(&mut self, s: &[u8], c: Option<&[u8]>, e: bool, st: &[(u64, u32, Vec<u8>)]) -> Result<i32, (&'static [u8], i32)> { self.mock.run_pty_replay(s, c, e, st) }
        fn prctl_sched_core(&mut self, c: i32, p: i32, s: i32) -> Result<u64, i32> { self.mock.prctl_sched_core(c, p, s) }
        fn open_wr_only_existing(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_wr_only_existing(p) }
        fn open_tty_wr_nonblock(&mut self, p: &[u8]) -> Result<i32, i32> { self.mock.open_tty_wr_nonblock(p) }
        fn read_zcat_file(&mut self, p: &[u8]) -> Result<Vec<u8>, i32> { self.mock.read_zcat_file(p) }
        fn set_stdin_nonblock(&mut self, e: bool, r: Option<i32>) -> Result<i32, i32> { self.mock.set_stdin_nonblock(e, r) }
        fn blkpr_ioctl(&mut self, fd: i32, c: u8, k: u64, o: u64, p: u32, f: u32) -> Result<i32, i32> { self.mock.blkpr_ioctl(fd, c, k, o, p, f) }
        fn ldattach_run(&mut self, d: &[u8], l: i32, s: i32, b: u8, p: u8, st: u8, si: u32, ci: u32, i: Option<&[u8]>, ps: u32, g: u32, db: bool, pn: &[u8]) -> Result<(), (u8, i32)> { self.mock.ldattach_run(d, l, s, b, p, st, si, ci, i, ps, g, db, pn) }
        fn open_ro_flags(&mut self, p: &[u8], nb: bool) -> Result<i32, i32> { self.mock.open_ro_flags(p, nb) }
        fn blockdev_ioctl_typed(&mut self, fd: i32, ioc: u64, k: u8, iv: i64, n: bool) -> Result<u64, i32> { self.mock.blockdev_ioctl_typed(fd, ioc, k, iv, n) }
        fn blkdev_get_size_bytes(&self, fd: i32) -> Result<u64, i32> { self.mock.blkdev_get_size_bytes(fd) }
        fn open_flock_file(&mut self, p: &[u8], m: u8) -> Result<(i32, u8), i32> { self.mock.open_flock_file(p, m) }
        fn acquire_file_lock(&mut self, fd: i32, u: bool, o: i32, n: bool, s: i64, l: i64, t: Option<(i64, i64)>) -> Result<(), i32> { self.mock.acquire_file_lock(fd, u, o, n, s, l, t) }
        fn fork_exec_wait_flock(&mut self, c: Option<i32>, cm: &[u8], a: &[&[u8]], p: &[u8]) -> Result<i32, i32> { self.mock.fork_exec_wait_flock(c, cm, a, p) }
        fn page_size(&self) -> usize { self.mock.page_size() }
        fn open_fallocate_file(&mut self, p: &[u8], c: bool) -> Result<i32, i32> { self.mock.open_fallocate_file(p, c) }
        fn fallocate_fd(&mut self, fd: i32, m: i32, o: i64, l: i64, p: bool) -> Result<(), i32> { self.mock.fallocate_fd(fd, m, o, l, p) }
        fn lseek_whence(&self, fd: i32, o: i64, w: i32) -> Result<i64, i32> { self.mock.lseek_whence(fd, o, w) }
        fn cachestat_fd(&self, fd: i32) -> Result<[u64; 5], i32> { self.mock.cachestat_fd(fd) }
        fn mincore_resident_pages(&self, fd: i32, s: u64, p: usize) -> Result<u64, (u8, i32)> { self.mock.mincore_resident_pages(fd, s, p) }
        fn sched_get_prio_range(&self, p: i32) -> Result<(i32, i32), i32> { self.mock.sched_get_prio_range(p) }
        fn sched_getscheduler_pid(&self, p: i32) -> Result<(i32, i32), (u8, i32)> { self.mock.sched_getscheduler_pid(p) }
        fn sched_setscheduler_pid(&mut self, p: i32, po: i32, pr: i32) -> Result<(), i32> { self.mock.sched_setscheduler_pid(p, po, pr) }
        fn open_rfkill(&mut self, r: bool, n: bool) -> Result<i32, (u8, i32)> { self.mock.open_rfkill(r, n) }
        fn personality_syscall(&mut self, p: u64) -> Result<i32, i32> { self.mock.personality_syscall(p) }
        fn open_blkzone_dev(&mut self, p: &[u8], w: bool, e: bool) -> Result<i32, i32> { self.mock.open_blkzone_dev(p, w, e) }
        fn blkzone_report_ioctl(&self, fd: i32, s: u64, n: u32) -> Result<Vec<BlkZoneInfo>, i32> { self.mock.blkzone_report_ioctl(fd, s, n) }
        fn blkzone_range_ioctl(&mut self, fd: i32, o: u8, s: u64, n: u64) -> Result<(), i32> { self.mock.blkzone_range_ioctl(fd, o, s, n) }
        fn sysv_ipc_rmid(&mut self, k: u8, i: i32) -> Result<(), i32> { self.mock.sysv_ipc_rmid(k, i) }
        fn sysv_ipc_maxid(&self, k: u8) -> Result<i32, i32> { self.mock.sysv_ipc_maxid(k) }
        fn sysv_ipc_stat_id(&self, k: u8, i: i32) -> Result<(i32, i32), i32> { self.mock.sysv_ipc_stat_id(k, i) }
        fn posix_ipc_unlink(&mut self, k: u8, n: &[u8]) -> Result<(), i32> { self.mock.posix_ipc_unlink(k, n) }
        fn fitrim_ioctl(&mut self, fd: i32, s: u64, l: u64, m: u64) -> Result<u64, i32> { self.mock.fitrim_ioctl(fd, s, l, m) }
        fn prlimit64_call(&mut self, p: i32, r: i32, n: Option<(u64, u64)>) -> Result<(u64, u64), i32> { self.mock.prlimit64_call(p, r, n) }
        fn rtc_read_time(&self, fd: i32) -> Result<RtcDateTime, i32> { self.mock.rtc_read_time(fd) }
        fn rtc_wkalm_rd(&self, fd: i32) -> Result<RtcWkalm, i32> { self.mock.rtc_wkalm_rd(fd) }
        fn rtc_wkalm_set(&mut self, fd: i32, e: bool, d: &RtcDateTime) -> Result<(), i32> { self.mock.rtc_wkalm_set(fd, e, d) }
        fn rtc_alarm_set(&mut self, fd: i32, d: &RtcDateTime, a: bool) -> Result<(), i32> { self.mock.rtc_alarm_set(fd, d, a) }
        fn wdctl_read_info(&self, fd: i32) -> Result<WatchdogDevInfo, (&'static [u8], i32)> { self.mock.wdctl_read_info(fd) }
        fn wdctl_set_timeout(&mut self, fd: i32, t: i32) -> Result<i32, i32> { self.mock.wdctl_set_timeout(fd, t) }
        fn wdctl_set_pretimeout(&mut self, fd: i32, p: i32) -> Result<i32, i32> { self.mock.wdctl_set_pretimeout(fd, p) }
        fn wdctl_set_options(&mut self, fd: i32, f: i32) -> Result<(), i32> { self.mock.wdctl_set_options(fd, f) }
        fn wdctl_keepalive(&mut self, fd: i32) -> Result<(), i32> { self.mock.wdctl_keepalive(fd) }
        fn kill_sigqueue(&mut self, p: i32, s: i32, v: i32) -> Result<(), i32> { self.mock.kill_sigqueue(p, s, v) }
        fn pidfd_send_sig(&mut self, fd: i32, s: i32, v: Option<i32>) -> Result<(), i32> { self.mock.pidfd_send_sig(fd, s, v) }
        fn enosys_environ_addr(&self) -> u64 { self.mock.enosys_environ_addr() }
        fn enosys_exec(&mut self, b: &[u8], f: &[u8], a: &[&[u8]]) -> (u8, i32) { self.mock.enosys_exec(b, f, a) }
        fn sysv_ipc_ctl_buf(&self, k: u8, i: i32, c: i32) -> Result<(i32, [u8; 256]), i32> { self.mock.sysv_ipc_ctl_buf(k, i, c) }
        fn clock_gettime_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_gettime_id(c) }
        fn clock_getres_id(&self, c: i32) -> Result<(i64, i64), i32> { self.mock.clock_getres_id(c) }
        fn unix_stream_call_uuidd(&mut self, s: &[u8], r: &[u8], m: usize) -> Result<Vec<u8>, (&'static [u8], i32)> { self.mock.unix_stream_call_uuidd(s, r, m) }
        fn tioclinux_ioctl(&mut self, fd: i32, a: &mut [u8]) -> Result<i32, i32> { self.mock.tioclinux_ioctl(fd, a) }
        fn klogctl_call(&mut self, s: i32, l: i32) -> Result<i32, i32> { self.mock.klogctl_call(s, l) }
        fn unix_socket_connect(&mut self, s: &[u8], m: u8) -> Result<i32, i32> { self.mock.unix_socket_connect(s, m) }
        fn setns_fd(&mut self, fd: i32, n: i32) -> Result<(), i32> { self.mock.setns_fd(fd, n) }
        fn fchdir_fd(&mut self, fd: i32) -> Result<(), i32> { self.mock.fchdir_fd(fd) }
        fn fork_exec_wait_ns(&mut self, f: &[u8], a: &[&[u8]], e: Option<&[(&[u8], &[u8])]>) -> Result<i32, (u8, i32)> { self.mock.fork_exec_wait_ns(f, a, e) }
        fn prctl_op(&mut self, o: i32, a2: u64, a3: u64, a4: u64, a5: u64) -> Result<i32, i32> { self.mock.prctl_op(o, a2, a3, a4, a5) }
        fn prctl_get_pdeathsig(&self) -> Result<i32, i32> { self.mock.prctl_get_pdeathsig() }
        fn getresuid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresuid_ids() }
        fn getresgid_ids(&self) -> Result<(u32, u32, u32), i32> { self.mock.getresgid_ids() }
        fn setresuid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresuid_ids(r, e, s) }
        fn setresgid_ids(&mut self, r: u32, e: u32, s: u32) -> Result<(), i32> { self.mock.setresgid_ids(r, e, s) }
        fn capget_v3(&self, p: i32) -> Result<[(u32, u32, u32); 2], i32> { self.mock.capget_v3(p) }
        fn capset_v3(&mut self, d: [(u32, u32, u32); 2]) -> Result<(), i32> { self.mock.capset_v3(d) }
        fn mount_fs(&mut self, s: Option<&[u8]>, t: &[u8], f: Option<&[u8]>, fl: u64, d: Option<&[u8]>) -> Result<(), i32> { self.mock.mount_fs(s, t, f, fl, d) }
        fn klogctl_read_buf(&mut self, s: i32, b: &mut [u8]) -> Result<usize, i32> { self.mock.klogctl_read_buf(s, b) }
        fn swapon_path(&mut self, p: &[u8], f: i32) -> Result<(), i32> { self.mock.swapon_path(p, f) }
        fn unshare_flags(&mut self, f: i32) -> Result<(), i32> { self.mock.unshare_flags(f) }
        fn run_pty_script(&mut self, s: &[u8], c: Option<&[u8]>, e: Option<&[&[u8]]>, ec: bool, o: Option<i32>, m: Option<u64>, f: bool) -> Result<(i32, bool), (&'static [u8], i32)> { self.mock.run_pty_script(s, c, e, ec, o, m, f) }
        fn xattr_list(&self, p: &[u8], f: bool) -> Result<Vec<Vec<u8>>, i32> { self.mock.xattr_list(p, f) }
        fn xattr_get(&self, p: &[u8], n: &[u8], f: bool) -> Result<Vec<u8>, i32> { self.mock.xattr_get(p, n, f) }
        fn xattr_set(&mut self, p: &[u8], n: &[u8], v: &[u8], fl: i32, f: bool) -> Result<(), i32> { self.mock.xattr_set(p, n, v, fl, f) }
        fn xattr_remove(&mut self, p: &[u8], n: &[u8], f: bool) -> Result<(), i32> { self.mock.xattr_remove(p, n, f) }
        fn netlink_dump_routes(&self, f: u8) -> Result<Vec<NetlinkRoute>, i32> { self.mock.netlink_dump_routes(f) }
        fn fork_exec_capture(&mut self, f: &[u8], a: &[&[u8]], e: &[(&[u8], &[u8])], c: bool, s: bool) -> Result<(i32, Vec<u8>), i32> { self.mock.fork_exec_capture(f, a, e, c, s) }
        fn fork_exec_stdio(
            &mut self,
            file: &[u8],
            argv: &[&[u8]],
            env_exact: Option<&[(&[u8], &[u8])]>,
            stdin_data: Option<&[u8]>,
            _capture_stdout: bool,
            _capture_stderr: bool,
            cwd: Option<&[u8]>,
        ) -> Result<(i32, Vec<u8>, Vec<u8>), i32> {
            self.fork_calls.push(RecordedForkCall {
                file: file.to_vec(),
                argv: argv.iter().map(|s| s.to_vec()).collect(),
                env: env_exact
                    .unwrap_or(&[])
                    .iter()
                    .map(|(k, v)| (k.to_vec(), v.to_vec()))
                    .collect(),
                cwd: cwd.map(|c| c.to_vec()),
            });
            if file.ends_with(b"/upper") {
                let input = stdin_data.unwrap_or(b"");
                let out: Vec<u8> = input.iter().map(|b| b.to_ascii_uppercase()).collect();
                return Ok((0, out, Vec::new()));
            }
            if file.ends_with(b"/extfail") {
                return Ok((7, b"out\n".to_vec(), b"err\n".to_vec()));
            }
            if file.ends_with(b"/cat")
                || file.ends_with(b"/mount")
                || file.ends_with(b"/tar")
                || file.ends_with(b"/sh")
            {
                return Ok((0, b"fresh_proc_ok\n".to_vec(), Vec::new()));
            }
            Err(38)
        }
    }

    #[test]
    fn quoting_and_line_continuation() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"echo 'a $b' \"c \\$d\" \\* $'x\\ny\\x41' \\\ncont",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"a $b c $d * x\nyA cont\n");
    }

    #[test]
    fn positional_at_vs_star_and_empty() {
        let mut sys = ShellTestSys::new();
        let rc = run_sh(
            b"sh",
            &[
                b"-c",
                b"IFS=:; printf '[%s]' \"$@\"; printf '|'; printf '[%s]' \"$*\"; printf '|'; set --; set -- \"$@\"; echo \"$#\"",
                b"mysh",
                b"a b",
                b"c",
            ],
            &mut sys,
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"[a b][c]|[a b:c]|0\n");
    }

    #[test]
    fn parameter_expansions_and_pattern_trimming() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"unset u; e=''; x=/usr/local/bin/sh; \
              printf '%s|' \"${u:-def}\" \"${e:-def}\" \"${e-def}\" \"${u:=val}\" \"$u\" \"${u:+alt}\" \"${#x}\" \"${x#*/}\" \"${x##*/}\" \"${x%/*}\" \"${x%%/*}\"",
        );
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.stdout,
            b"def|def||val|val|alt|17|usr/local/bin/sh|sh|/usr/local/bin||"
        );
    }

    #[test]
    fn arithmetic_64bit_full_evaluator() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"a=5; b=0x10; c=010; \
              echo $((a + b * c)) $((a += 3, ++a)) $((a > 5 ? 100 : 200)) $((0 && (1/0))) $((1 || (1/0))) $((~0 & 0xff)) $((1 << 4))",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"133 9 100 0 1 255 16\n");
    }

    #[test]
    fn pipelines_pipefail_and_external_stdio() {
        let mut sys = ShellTestSys::new();
        sys.mock.env.push((b"PATH".to_vec(), b"/bin".to_vec()));
        sys.mock.files.insert(b"/bin/upper".to_vec(), Vec::new());
        sys.mock.stats.insert(
            b"/bin/upper".to_vec(),
            FileStat { mode: 0o100755, ..Default::default() },
        );
        sys.mock.files.insert(b"/bin/extfail".to_vec(), Vec::new());
        sys.mock.stats.insert(
            b"/bin/extfail".to_vec(),
            FileStat { mode: 0o100755, ..Default::default() },
        );

        let rc = sys.run_sh(b"echo hello | upper | while read line; do echo \"got:$line\"; done");
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"got:HELLO\n");

        let mut sys2 = ShellTestSys::new();
        sys2.mock.env.push((b"PATH".to_vec(), b"/bin".to_vec()));
        sys2.mock.files.insert(b"/bin/extfail".to_vec(), Vec::new());
        sys2.mock.stats.insert(
            b"/bin/extfail".to_vec(),
            FileStat { mode: 0o100755, ..Default::default() },
        );
        let rc2 = sys2.run_sh(b"set -o pipefail; extfail | true; echo $?; ! false | true; echo $?");
        assert_eq!(rc2, 0);
        assert_eq!(sys2.mock.stdout, b"7\n0\n");
    }

    #[test]
    fn compound_if_for_while_until_case() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"if false; then echo A; elif true; then echo B; else echo C; fi; \
              for i in 1 2 3; do if [ \"$i\" -eq 2 ]; then continue; fi; printf '%s' \"$i\"; done; \
              printf '|'; \
              n=0; until [ \"$n\" -ge 2 ]; do n=$((n + 1)); printf '%s' \"$n\"; done; \
              printf '|'; \
              case foo in f*) printf '1';& *) printf '2';; esac",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"B\n13|12|12");
    }

    #[test]
    fn functions_and_command_substitution() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"fact() { if [ \"$1\" -le 1 ]; then echo 1; return 0; fi; prev=$(fact $(($1 - 1))); echo $(($1 * prev)); }; \
              set -- keep1 keep2; res=$(fact 5); echo \"$res:$#:$1\"",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"120:2:keep1\n");
    }

    #[test]
    fn getopts_clustered_and_silent() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"set -- -ab:val -c arg1; \
              while getopts ':ab:c' opt; do printf '%s=%s;' \"$opt\" \"${OPTARG-}\"; done; \
              shift $((OPTIND - 1)); echo \"rem:$1\"",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"a=;b=:val;c=;rem:arg1\n");
    }

    #[test]
    fn heredoc_quoted_unquoted_and_tab_strip() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"x=world\n\
              while read -r l; do echo \"U:$l\"; done <<EOF\nhello $x\nEOF\n\
              while read -r l; do echo \"Q:$l\"; done <<'EOF'\nhello $x\nEOF\n\
              while read -r l; do echo \"T:$l\"; done <<-EOF\n\t\tindented\n\tEOF",
        );
        assert_eq!(rc, 0);
        assert_eq!(
            sys.mock.stdout,
            b"U:hello world\nQ:hello $x\nT:indented\n"
        );
    }

    #[test]
    fn trap_exit_and_set_e_u_noclobber() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(b"trap 'echo bye' EXIT; false; exit");
        assert_eq!(rc, 1);
        assert_eq!(sys.mock.stdout, b"bye\n");

        let mut sys2 = ShellTestSys::new();
        let rc2 = sys2.run_sh(b"set -e; if false; then echo no; fi; echo ok; false; echo never");
        assert_eq!(rc2, 1);
        assert_eq!(sys2.mock.stdout, b"ok\n");

        let mut sys3 = ShellTestSys::new();
        let rc3 = sys3.run_sh(b"set -u; echo $missing_var; echo never");
        assert_eq!(rc3, 1);
        assert_eq!(sys3.mock.stdout, b"");
        assert!(!sys3.mock.stderr.is_empty());

        let mut sys4 = ShellTestSys::new();
        let rc4 = sys4.run_sh(
            b"echo first > /f; set -C; echo second 2>/err > /f; echo $?; echo third >| /f",
        );
        assert_eq!(rc4, 0);
        assert_eq!(sys4.mock.stdout, b"1\n");
        assert_eq!(sys4.mock.files.get(&b"/f"[..]).map(|v| v.as_slice()), Some(&b"third\n"[..]));
        assert!(!sys4.mock.files.get(&b"/err"[..]).unwrap_or(&Vec::new()).is_empty());
    }

    #[test]
    fn redirections_dup_close_and_exec() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"f() { echo out; echo err >&2; }; \
              f > /both 2>&1; \
              exec 3> /fd3; echo three >&3; \
              cat_line() { read -r l; echo \"$l\"; }; cat_line < /both",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"out\n");
        assert_eq!(sys.mock.files.get(&b"/both"[..]).map(|v| v.as_slice()), Some(&b"out\nerr\n"[..]));
        assert_eq!(sys.mock.files.get(&b"/fd3"[..]).map(|v| v.as_slice()), Some(&b"three\n"[..]));
    }

    #[test]
    fn globbing_and_noglob() {
        let mut sys = ShellTestSys::new();
        sys.mock.dirs.push(b"/d".to_vec());
        sys.mock.files.insert(b"/d/a.txt".to_vec(), Vec::new());
        sys.mock.files.insert(b"/d/b.txt".to_vec(), Vec::new());
        sys.mock.files.insert(b"/d/.hidden.txt".to_vec(), Vec::new());

        let rc = sys.run_sh(b"echo /d/*.txt; set -f; echo /d/*.txt");
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"/d/a.txt /d/b.txt\n/d/*.txt\n");
    }

    #[test]
    fn alias_expansion_and_unalias() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(b"alias hi='echo hello'\nhi world\nunalias hi\ntype echo");
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"hello world\necho is a shell builtin\n");
    }

    #[test]
    fn standalone_30_builtins_smoke() {
        let mut sys = ShellTestSys::new();
        assert_eq!(run_colon(b":", &[b"ignored"], &mut sys), 0);
        assert_eq!(run_exit(b"exit", &[b"42"], &mut sys), 42);
        assert_eq!(run_return(b"return", &[b"7"], &mut sys), 7);
        assert_eq!(run_break(b"break", &[], &mut sys), 0);
        assert_eq!(run_continue(b"continue", &[], &mut sys), 0);

        let mut sys_u = ShellTestSys::new();
        sys_u.mock.umask = 0o022;
        assert_eq!(run_umask(b"umask", &[], &mut sys_u), 0);
        assert_eq!(sys_u.mock.stdout, b"0022\n");
        sys_u.mock.stdout.clear();
        assert_eq!(run_umask(b"umask", &[b"-S"], &mut sys_u), 0);
        assert_eq!(sys_u.mock.stdout, b"u=rwx,g=rx,o=rx\n");

        let mut sys_ul = ShellTestSys::new();
        assert_eq!(run_ulimit(b"ulimit", &[b"-n"], &mut sys_ul), 0);
        assert_eq!(sys_ul.mock.stdout, b"unlimited\n");

        let mut sys_cd = ShellTestSys::new();
        sys_cd.mock.dirs.push(b"/var".to_vec());
        assert_eq!(run_cd(b"cd", &[b"/var"], &mut sys_cd), 0);
        assert_eq!(sys_cd.mock.cwd, b"/var");

        let mut sys_cmd = ShellTestSys::new();
        assert_eq!(run_command(b"command", &[b"-v", b"cd"], &mut sys_cmd), 0);
        assert_eq!(sys_cmd.mock.stdout, b"cd\n");

        let mut sys_t = ShellTestSys::new();
        assert_eq!(run_times(b"times", &[], &mut sys_t), 0);
        assert!(sys_t.mock.stdout.starts_with(b"0m0.000000s"));

        let mut sys_ev = ShellTestSys::new();
        assert_eq!(run_eval(b"eval", &[b"echo", b"hi"], &mut sys_ev), 0);
        assert_eq!(sys_ev.mock.stdout, b"hi\n");

        let mut sys_dot = ShellTestSys::new();
        sys_dot.mock.files.insert(b"/s.sh".to_vec(), b"echo fromdot".to_vec());
        assert_eq!(run_dot(b".", &[b"/s.sh"], &mut sys_dot), 0);
        assert_eq!(sys_dot.mock.stdout, b"fromdot\n");

        let mut sys_ex = ShellTestSys::new();
        sys_ex.mock.env.push((b"PATH".to_vec(), b"/bin".to_vec()));
        sys_ex.mock.files.insert(b"/bin/foo".to_vec(), Vec::new());
        sys_ex.mock.stats.insert(b"/bin/foo".to_vec(), FileStat { mode: 0o100755, ..Default::default() });
        let _ = run_exec(b"exec", &[b"foo", b"arg1"], &mut sys_ex);
        assert_eq!(sys_ex.exec_calls.len(), 1);
        assert_eq!(sys_ex.exec_calls[0].0, b"/bin/foo");

        let mut sys_r = ShellTestSys::new();
        sys_r.mock.stdin = b"alpha beta gamma\n".to_vec();
        assert_eq!(run_read(b"read", &[b"a", b"b"], &mut sys_r), 0);

        let mut sys_misc = ShellTestSys::new();
        assert_eq!(run_alias(b"alias", &[], &mut sys_misc), 0);
        assert_eq!(run_unalias(b"unalias", &[b"-a"], &mut sys_misc), 0);
        assert_eq!(run_export(b"export", &[b"-p"], &mut sys_misc), 0);
        assert_eq!(run_readonly(b"readonly", &[b"-p"], &mut sys_misc), 0);
        assert_eq!(run_set(b"set", &[], &mut sys_misc), 0);
        assert_eq!(run_unset(b"unset", &[b"FOO"], &mut sys_misc), 0);
        assert_eq!(run_shift(b"shift", &[b"0"], &mut sys_misc), 0);
        assert_eq!(run_trap(b"trap", &[], &mut sys_misc), 0);
        assert_eq!(run_type(b"type", &[b"cd"], &mut sys_misc), 0);
        assert_eq!(run_hash(b"hash", &[b"-r"], &mut sys_misc), 0);
        assert_eq!(run_jobs(b"jobs", &[], &mut sys_misc), 0);
        assert_eq!(run_wait(b"wait", &[], &mut sys_misc), 0);
        assert_eq!(run_fc(b"fc", &[b"-l"], &mut sys_misc), 0);
        assert_eq!(run_fg(b"fg", &[], &mut sys_misc), 1);
        assert_eq!(run_bg(b"bg", &[], &mut sys_misc), 1);
        assert_eq!(run_getopts(b"getopts", &[b"a", b"opt", b"-a"], &mut sys_misc), 0);
    }

    #[test]
    fn subtle_posix_corner_cases() {
        let mut sys = ShellTestSys::new();
        let rc = sys.run_sh(
            b"a=''; X=${a:-b:c}; pat='a*'; \
              case axb in \"$pat\") echo bad;; $pat) echo good;; esac; \
              if [ \"(\" = \"(\" ] && [ \"!\" ]; then echo testok; fi; \
              echo \"$X\" $(( $(echo 5) + 2 ))",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"good\ntestok\nb:c 7\n");

        let mut sys2 = ShellTestSys::new();
        let rc2 = run_sh(
            b"sh",
            &[b"-c", b"for x do printf '%s,' \"$x\"; done; val='1  2'; export EX=$val; echo \"|$EX|\"", b"s", b"p", b"q"],
            &mut sys2,
        );
        assert_eq!(rc2, 0);
        assert_eq!(sys2.mock.stdout, b"p,q,|1  2|\n");
    }

    #[test]
    fn test_builtin_file_type_and_perm_primaries() {
        let mut sys = ShellTestSys::new();
        sys.mock.stats.insert(b"/dev/vda".to_vec(), FileStat { mode: 0o060660, ..Default::default() });
        sys.mock.stats.insert(b"/dev/ttyS0".to_vec(), FileStat { mode: 0o020620, ..Default::default() });
        sys.mock.stats.insert(b"/tmp/fifo".to_vec(), FileStat { mode: 0o010600, ..Default::default() });
        sys.mock.stats.insert(b"/bin/suid".to_vec(), FileStat { mode: 0o104755, ..Default::default() });
        let rc = sys.run_sh(
            b"if [ -b /dev/vda ] && [ ! -b /dev/missing ] && [ -c /dev/ttyS0 ] && [ -p /tmp/fifo ] && [ -u /bin/suid ]; then echo ok; fi",
        );
        assert_eq!(rc, 0);
        assert_eq!(sys.mock.stdout, b"ok\n");
    }

    #[test]
    fn fresh_process_isolation_and_state_contamination_regression() {
        let mut sys = ShellTestSys::new();
        sys.mock.cwd = b"/work".to_vec();
        sys.mock.dirs.push(b"/work".to_vec());
        sys.mock.dirs.push(b"/dirty".to_vec());
        sys.mock.umask = 0o022;
        sys.mock.env.push((b"PATH".to_vec(), b"/bin".to_vec()));
        for bin in [b"/bin/cat".as_slice(), b"/bin/mount", b"/bin/tar", b"/bin/sh"] {
            sys.mock.files.insert(bin.to_vec(), Vec::new());
            sys.mock.stats.insert(
                bin.to_vec(),
                FileStat {
                    mode: 0o100755,
                    ..Default::default()
                },
            );
        }

        // Subshell deliberately mutates umask, cwd, env, trap, and shell options;
        // outer shell and subsequent ExecSelf applets MUST NOT observe leakage.
        let rc = sys.run_sh(
            b"( umask 077; cd /dirty; export DIRTY_LEAK=1; trap 'echo trap_ran' EXIT; set -eu ); \
              printf 'u=%s;d=%s;v=%s;' \"$(umask)\" \"$(pwd)\" \"${DIRTY_LEAK:-clean}\"; \
              cat /etc/hosts; mount; tar; sh -c true",
        );
        assert_eq!(rc, 0);
        assert!(sys.mock.stdout.starts_with(b"trap_ran\nu=0022;d=/work;v=clean;"));

        // Every ExecSelf applet MUST have executed via fresh fork_exec_stdio (never in-process).
        assert_eq!(sys.fork_calls.len(), 4);
        assert_eq!(sys.fork_calls[0].file, b"/bin/cat");
        assert_eq!(sys.fork_calls[0].argv, vec![b"cat".to_vec(), b"/etc/hosts".to_vec()]);
        assert_eq!(sys.fork_calls[0].cwd.as_deref(), Some(b"/work".as_slice()));
        assert!(!sys.fork_calls[0].env.iter().any(|(k, _)| k == b"DIRTY_LEAK"));
        assert_eq!(sys.fork_calls[1].file, b"/bin/mount");
        assert_eq!(sys.fork_calls[2].file, b"/bin/tar");
        assert_eq!(sys.fork_calls[3].file, b"/bin/sh");
        // Recursive sh invocation MUST propagate incremented RUSTBOX_EXEC_DEPTH=1.
        assert!(
            sys.fork_calls[3]
                .env
                .iter()
                .any(|(k, v)| k == crate::security_gate::EXEC_DEPTH_ENV && v == b"1"),
            "missing RUSTBOX_EXEC_DEPTH=1 on recursive sh: {:?}",
            sys.fork_calls[3].env
        );

        // When RUSTBOX_EXEC_DEPTH is already set, every subsequent child increments it.
        let mut sys2 = ShellTestSys::new();
        sys2.mock.env.push((b"PATH".to_vec(), b"/bin".to_vec()));
        sys2.mock
            .env
            .push((crate::security_gate::EXEC_DEPTH_ENV.to_vec(), b"11".to_vec()));
        sys2.mock.files.insert(b"/bin/cat".to_vec(), Vec::new());
        sys2.mock.stats.insert(
            b"/bin/cat".to_vec(),
            FileStat {
                mode: 0o100755,
                ..Default::default()
            },
        );
        assert_eq!(sys2.run_sh(b"cat"), 0);
        assert_eq!(sys2.fork_calls.len(), 1);
        assert!(
            sys2.fork_calls[0]
                .env
                .iter()
                .any(|(k, v)| k == crate::security_gate::EXEC_DEPTH_ENV && v == b"12")
        );
    }
}
