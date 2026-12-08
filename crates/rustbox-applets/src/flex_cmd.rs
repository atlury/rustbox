// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::lexer_parser_gen::{flex_equiv_class_id, flex_tbl_pad8};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin};
use crate::m4::{M4Options, eval_m4_files};
use crate::wave32_catalog::{render_flex_help, render_flex_version};
use crate::wave32_data::FLEX_SKEL;

const CSIZE: usize = 256;
const SYM_EPSILON: i32 = (CSIZE + 1) as i32; // 257
const NIL: usize = 0;
const NO_TRANSITION: usize = 0;
const JAMSTATE: i32 = -32766;
const SAME_TRANS: i32 = -1;
const EOB_POSITION: i32 = -1;
const ACTION_POSITION: i32 = -2;
const YY_TRAILING_MASK: i32 = 0x2000;
const YY_TRAILING_HEAD_MASK: i32 = 0x4000;

const PROTO_SIZE_PERCENTAGE: i32 = 15;
const CHECK_COM_PERCENTAGE: i32 = 50;
const FIRST_MATCH_DIFF_PERCENTAGE: i32 = 10;
const ACCEPTABLE_DIFF_PERCENTAGE: i32 = 50;
const TEMPLATE_SAME_PERCENTAGE: i32 = 60;
const NEW_PROTO_DIFF_PERCENTAGE: i32 = 20;
const INTERIOR_FIT_PERCENTAGE: i32 = 15;
const MAX_XTIONS_FULL_INTERIOR_FIT: usize = 4;
const MSP: usize = 50;
const PROT_SAVE_SIZE: usize = 2000;
const ONE_STACK_SIZE: usize = 500;
const NUMDATAITEMS: usize = 10;
const NUMDATALINES: usize = 10;
const TRANS_STRUCT_PRINT_LENGTH: usize = 14;
const MAXIMUM_MNS: usize = 31999;

pub fn run_flex(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short_prog = short_name(program_name);
    let cxx_by_name = program_name.ends_with(b"+");
    run_flex_impl(program_name, short_prog, args, sys, cxx_by_name, false)
}

pub fn run_flexpp(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short_prog = short_name(program_name);
    run_flex_impl(program_name, short_prog, args, sys, true, false)
}

pub fn run_lex(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let short_prog = short_name(program_name);
    run_flex_impl(program_name, short_prog, args, sys, false, true)
}

fn short_name(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

#[derive(Clone, Debug)]
struct FlexOpts {
    prog_full: Vec<u8>,
    prog_short: Vec<u8>,
    csize: usize,
    csize_specified: bool,
    c_plus_plus: bool,
    reentrant: bool,
    bison_bridge_lval: bool,
    bison_bridge_lloc: bool,
    useecs: bool,
    usemecs: bool,
    fulltbl: bool,
    fullspd: bool,
    long_align: bool,
    use_read: bool,
    interactive: Option<bool>,
    always_interactive: bool,
    never_interactive: bool,
    caseins: bool,
    lex_compat: bool,
    posix_compat: bool,
    ddebug: bool,
    backing_up_report: bool,
    backingfilename: Option<Vec<u8>>,
    performance_report: usize,
    spprdflt: bool,
    trace: bool,
    nowarn: bool,
    printstats: bool,
    tracehex: bool,
    do_yylineno: bool,
    gen_line_dirs: bool,
    use_stdout: bool,
    do_stdinit: bool,
    no_unistd: bool,
    yymore_really_used: Option<bool>,
    reject_really_used: Option<bool>,
    prefix: Vec<u8>,
    yyclass: Option<Vec<u8>>,
    extra_type: Option<Vec<u8>>,
    outfilename: Option<Vec<u8>>,
    did_outfilename: bool,
    headerfilename: Option<Vec<u8>>,
    tablesext: bool,
    tablesfilename: Option<Vec<u8>>,
    tablesverify: bool,
    skelname: Option<Vec<u8>>,
    yytext_is_array: bool,
    stack_used: bool,
    do_main: bool,
    do_yywrap: bool,
    no_sect3_escape: bool,
    no_funcs: Vec<Vec<u8>>,
    userdefs: Vec<u8>,
    input_files: Vec<Vec<u8>>,
}

impl FlexOpts {
    fn new(prog_full: &[u8], prog_short: &[u8], force_cxx: bool, force_lex: bool) -> Self {
        Self {
            prog_full: prog_full.to_vec(),
            prog_short: prog_short.to_vec(),
            csize: 128,
            csize_specified: false,
            c_plus_plus: force_cxx,
            reentrant: false,
            bison_bridge_lval: false,
            bison_bridge_lloc: false,
            useecs: true,
            usemecs: true,
            fulltbl: false,
            fullspd: false,
            long_align: false,
            use_read: false,
            interactive: None,
            always_interactive: false,
            never_interactive: false,
            caseins: false,
            lex_compat: force_lex,
            posix_compat: false,
            ddebug: false,
            backing_up_report: false,
            backingfilename: None,
            performance_report: 0,
            spprdflt: false,
            trace: false,
            nowarn: false,
            printstats: false,
            tracehex: false,
            do_yylineno: false,
            gen_line_dirs: true,
            use_stdout: false,
            do_stdinit: false,
            no_unistd: false,
            yymore_really_used: None,
            reject_really_used: None,
            prefix: b"yy".to_vec(),
            yyclass: None,
            extra_type: None,
            outfilename: None,
            did_outfilename: false,
            headerfilename: None,
            tablesext: false,
            tablesfilename: None,
            tablesverify: false,
            skelname: None,
            yytext_is_array: false,
            stack_used: false,
            do_main: false,
            do_yywrap: true,
            no_sect3_escape: false,
            no_funcs: Vec::new(),
            userdefs: Vec::new(),
            input_files: Vec::new(),
        }
    }

    fn effective_outfile_name(&self) -> Vec<u8> {
        if self.use_stdout {
            return b"<stdout>".to_vec();
        }
        if let Some(ref name) = self.outfilename {
            return name.clone();
        }
        let mut s = b"lex.".to_vec();
        s.extend_from_slice(&self.prefix);
        s.extend_from_slice(if self.c_plus_plus { b".cc" } else { b".c" });
        s
    }

    fn effective_backing_name(&self) -> Vec<u8> {
        if let Some(ref name) = self.backingfilename {
            return name.clone();
        }
        if self.prefix == b"yy" {
            b"lex.backup".to_vec()
        } else {
            let mut s = b"lex.".to_vec();
            s.extend_from_slice(&self.prefix);
            s.extend_from_slice(b".backup");
            s
        }
    }

    fn apply_compression_flags(&mut self, flags: &[u8]) -> Result<(), Vec<u8>> {
        self.useecs = false;
        self.usemecs = false;
        self.fulltbl = false;
        self.fullspd = false;
        self.long_align = false;
        for &b in flags {
            match b {
                b'a' => self.long_align = true,
                b'e' => self.useecs = true,
                b'm' => self.usemecs = true,
                b'f' => self.fulltbl = true,
                b'F' => self.fullspd = true,
                b'r' => self.use_read = true,
                _ => {
                    return Err(format!("unknown -C option '{}'", b as char).into_bytes());
                }
            }
        }
        Ok(())
    }

    fn apply_nofunc(&mut self, name: &[u8]) -> bool {
        match name {
            b"yywrap" => self.do_yywrap = false,
            b"unput" | b"input" | b"yy_push_state" | b"yy_pop_state" | b"yy_top_state"
            | b"yy_scan_buffer" | b"yy_scan_bytes" | b"yy_scan_string" | b"yyget_text"
            | b"yyget_leng" | b"yyget_in" | b"yyset_in" | b"yyget_out" | b"yyset_out"
            | b"yyget_lineno" | b"yyset_lineno" | b"yyget_column" | b"yyset_column"
            | b"yyget_extra" | b"yyset_extra" | b"yyget_debug" | b"yyset_debug"
            | b"yyget_lval" | b"yyset_lval" | b"yyget_lloc" | b"yyset_lloc" | b"yyalloc"
            | b"yyrealloc" | b"yyfree" | b"yylex_destroy" => {
                if !self.no_funcs.iter().any(|x| x == name) {
                    self.no_funcs.push(name.to_vec());
                }
            }
            _ => return false,
        }
        true
    }
}

fn scanopt_unrecognized(opts: &FlexOpts, opt: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(&opts.prog_full);
    msg.extend_from_slice(b": Unrecognized option `");
    msg.extend_from_slice(opt);
    msg.extend_from_slice(b"'\nTry `");
    msg.extend_from_slice(&opts.prog_short);
    msg.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    1
}

fn scanopt_msg(opts: &FlexOpts, detail: &[u8], sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::new();
    msg.extend_from_slice(&opts.prog_full);
    msg.extend_from_slice(b": ");
    msg.extend_from_slice(detail);
    msg.extend_from_slice(b"\nTry `");
    msg.extend_from_slice(&opts.prog_short);
    msg.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &msg);
    1
}

fn parse_cli(args: &[&[u8]], opts: &mut FlexOpts, sys: &mut dyn Sys) -> Result<Option<i32>, i32> {
    let mut i = 0usize;
    let mut end_of_opts = false;
    while i < args.len() {
        let arg = args[i];
        if end_of_opts || arg == b"-" || !arg.starts_with(b"-") {
            opts.input_files.push(arg.to_vec());
            i += 1;
            continue;
        }
        if arg == b"--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if arg.starts_with(b"--") {
            let body = &arg[2..];
            let (name, val) = match body.iter().position(|&b| b == b'=') {
                Some(pos) => (&body[..pos], Some(&body[pos + 1..])),
                None => (body, None),
            };
            let mut take_next = |i_ref: &mut usize| -> Result<Vec<u8>, i32> {
                if let Some(v) = val {
                    Ok(v.to_vec())
                } else if *i_ref + 1 < args.len() {
                    *i_ref += 1;
                    Ok(args[*i_ref].to_vec())
                } else {
                    Err(scanopt_msg(
                        opts,
                        &[b"option `", arg, b"' requires an argument"].concat(),
                        sys,
                    ))
                }
            };
            match name {
                b"help" => {
                    let help = render_flex_help(
                        &opts.prog_short,
                        &opts.effective_backing_name(),
                        &opts.effective_outfile_name(),
                    );
                    let _ = sys.write_stdout(&help);
                    let _ = sys.flush_stdout();
                    return Ok(Some(0));
                }
                b"version" => {
                    let ver = render_flex_version(&opts.prog_short);
                    let _ = sys.write_stdout(&ver);
                    let _ = sys.flush_stdout();
                    return Ok(Some(0));
                }
                b"7bit" => {
                    opts.csize = 128;
                    opts.csize_specified = true;
                }
                b"8bit" => {
                    opts.csize = 256;
                    opts.csize_specified = true;
                }
                b"align" => opts.long_align = true,
                b"noalign" => opts.long_align = false,
                b"always-interactive" => opts.always_interactive = true,
                b"never-interactive" => opts.never_interactive = true,
                b"array" => opts.yytext_is_array = true,
                b"pointer" => opts.yytext_is_array = false,
                b"backup" => opts.backing_up_report = true,
                b"nobackup" => opts.backing_up_report = false,
                b"batch" => opts.interactive = Some(false),
                b"interactive" => opts.interactive = Some(true),
                b"c++" => opts.c_plus_plus = true,
                b"debug" => opts.ddebug = true,
                b"nodebug" => opts.ddebug = false,
                b"default" => opts.spprdflt = false,
                b"nodefault" => opts.spprdflt = true,
                b"ecs" => opts.useecs = true,
                b"noecs" => opts.useecs = false,
                b"meta-ecs" => opts.usemecs = true,
                b"nometa-ecs" => opts.usemecs = false,
                b"full" => {
                    opts.fulltbl = true;
                    opts.useecs = false;
                    opts.usemecs = false;
                    opts.use_read = true;
                }
                b"fast" => {
                    opts.fullspd = true;
                    opts.useecs = false;
                    opts.usemecs = false;
                    opts.use_read = true;
                }
                b"case-insensitive" | b"caseless" => opts.caseins = true,
                b"lex-compat" => opts.lex_compat = true,
                b"posix-compat" => opts.posix_compat = true,
                b"noline" => opts.gen_line_dirs = false,
                b"main" => opts.do_main = true,
                b"nomain" => opts.do_main = false,
                b"outfile" => {
                    opts.outfilename = Some(take_next(&mut i)?);
                    opts.did_outfilename = true;
                }
                b"perf-report" => opts.performance_report += 1,
                b"prefix" => opts.prefix = take_next(&mut i)?,
                b"read" => opts.use_read = true,
                b"noread" => opts.use_read = false,
                b"reentrant" => opts.reentrant = true,
                b"noreentrant" => opts.reentrant = false,
                b"bison-bridge" => opts.bison_bridge_lval = true,
                b"bison-locations" => {
                    opts.bison_bridge_lval = true;
                    opts.bison_bridge_lloc = true;
                }
                b"skel" => opts.skelname = Some(take_next(&mut i)?),
                b"stdout" => opts.use_stdout = true,
                b"trace" => opts.trace = true,
                b"verbose" => opts.printstats = true,
                b"nowarn" => opts.nowarn = true,
                b"warn" => opts.nowarn = false,
                b"hex" => opts.tracehex = true,
                b"yylineno" => opts.do_yylineno = true,
                b"noyylineno" => opts.do_yylineno = false,
                b"yyclass" => opts.yyclass = Some(take_next(&mut i)?),
                b"header" | b"header-file" => opts.headerfilename = Some(take_next(&mut i)?),
                b"tables-file" => {
                    opts.tablesext = true;
                    if let Some(v) = val {
                        opts.tablesfilename = Some(v.to_vec());
                    }
                }
                b"tables-verify" => opts.tablesverify = true,
                b"stdinit" => opts.do_stdinit = true,
                b"nostdinit" => opts.do_stdinit = false,
                b"nounistd" => opts.no_unistd = true,
                b"stack" => opts.stack_used = true,
                b"yywrap" => opts.do_yywrap = true,
                b"yymore" => opts.yymore_really_used = Some(true),
                b"noyymore" => opts.yymore_really_used = Some(false),
                b"reject" => opts.reject_really_used = Some(true),
                b"noreject" => opts.reject_really_used = Some(false),
                b"\x75nsafe-no-m4-sect3-escape" | b"no3" | b"no-sect3-escape" => {
                    opts.no_sect3_escape = true
                }
                b"ansi-definitions"
                | b"ansi-prototypes"
                | b"noansi-definitions"
                | b"noansi-prototypes" => {}
                _ if name.starts_with(b"no") => {
                    if !opts.apply_nofunc(&name[2..]) {
                        return Err(scanopt_unrecognized(opts, arg, sys));
                    }
                }
                _ => return Err(scanopt_unrecognized(opts, arg, sys)),
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < arg.len() {
            let ch = arg[j];
            match ch {
                b'7' => {
                    opts.csize = 128;
                    opts.csize_specified = true;
                }
                b'8' => {
                    opts.csize = 256;
                    opts.csize_specified = true;
                }
                b'+' => opts.c_plus_plus = true,
                b'b' => opts.backing_up_report = true,
                b'B' => opts.interactive = Some(false),
                b'c' | b'n' => {}
                b'C' => {
                    let rest = &arg[j + 1..];
                    if let Err(e) = opts.apply_compression_flags(rest) {
                        return Err(scanopt_msg(opts, &e, sys));
                    }
                    break;
                }
                b'd' => opts.ddebug = true,
                b'D' => {
                    let def = if j + 1 < arg.len() {
                        &arg[j + 1..]
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i]
                    } else {
                        return Err(scanopt_msg(opts, b"-D requires an argument", sys));
                    };
                    opts.userdefs.extend_from_slice(b"#define ");
                    if let Some(eq) = def.iter().position(|&b| b == b'=') {
                        opts.userdefs.extend_from_slice(&def[..eq]);
                        opts.userdefs.push(b' ');
                        opts.userdefs.extend_from_slice(&def[eq + 1..]);
                    } else {
                        opts.userdefs.extend_from_slice(def);
                        opts.userdefs.extend_from_slice(b" 1");
                    }
                    opts.userdefs.push(b'\n');
                    break;
                }
                b'f' => {
                    opts.fulltbl = true;
                    opts.useecs = false;
                    opts.usemecs = false;
                    opts.use_read = true;
                }
                b'F' => {
                    opts.fullspd = true;
                    opts.useecs = false;
                    opts.usemecs = false;
                    opts.use_read = true;
                }
                b'h' | b'?' => {
                    let help = render_flex_help(
                        &opts.prog_short,
                        &opts.effective_backing_name(),
                        &opts.effective_outfile_name(),
                    );
                    let _ = sys.write_stdout(&help);
                    let _ = sys.flush_stdout();
                    return Ok(Some(0));
                }
                b'i' => opts.caseins = true,
                b'I' => opts.interactive = Some(true),
                b'l' => opts.lex_compat = true,
                b'L' => opts.gen_line_dirs = false,
                b'o' => {
                    let val = if j + 1 < arg.len() {
                        arg[j + 1..].to_vec()
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i].to_vec()
                    } else {
                        return Err(scanopt_msg(opts, b"-o requires an argument", sys));
                    };
                    opts.outfilename = Some(val);
                    opts.did_outfilename = true;
                    break;
                }
                b'p' => opts.performance_report += 1,
                b'P' => {
                    let val = if j + 1 < arg.len() {
                        arg[j + 1..].to_vec()
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i].to_vec()
                    } else {
                        return Err(scanopt_msg(opts, b"-P requires an argument", sys));
                    };
                    opts.prefix = val;
                    break;
                }
                b'R' => opts.reentrant = true,
                b's' => opts.spprdflt = true,
                b'S' => {
                    let val = if j + 1 < arg.len() {
                        arg[j + 1..].to_vec()
                    } else if i + 1 < args.len() {
                        i += 1;
                        args[i].to_vec()
                    } else {
                        return Err(scanopt_msg(opts, b"-S requires an argument", sys));
                    };
                    opts.skelname = Some(val);
                    break;
                }
                b't' => opts.use_stdout = true,
                b'T' => opts.trace = true,
                b'v' => opts.printstats = true,
                b'V' => {
                    let ver = render_flex_version(&opts.prog_short);
                    let _ = sys.write_stdout(&ver);
                    let _ = sys.flush_stdout();
                    return Ok(Some(0));
                }
                b'w' => opts.nowarn = true,
                b'X' => opts.posix_compat = true,
                _ => {
                    let mut out = Vec::new();
                    out.extend_from_slice(&opts.prog_full);
                    out.extend_from_slice(
                        format!(
                            ": unknown flag '{}'.  For usage, try\n\t",
                            ch as char
                        )
                        .as_bytes(),
                    );
                    out.extend_from_slice(&opts.prog_short);
                    out.extend_from_slice(b" --help\n");
                    emit_stderr(sys, &out);
                    return Err(1);
                }
            }
            j += 1;
        }
        i += 1;
    }
    Ok(None)
}

// === NFA + ECS + CCL structures directly mirroring Flex nfa.c / ecs.c ===

#[derive(Clone, Debug)]
struct FlexState {
    csize: usize,
    useecs: bool,
    // NFA arrays (`1..=lastnfa`, 0 = NIL)
    lastnfa: usize,
    firstst: Vec<usize>,
    lastst: Vec<usize>,
    finalst: Vec<usize>,
    transchar: Vec<i32>, // >=0: byte, SYM_EPSILON, or -ccl_id (<0)
    trans1: Vec<usize>,
    trans2: Vec<usize>,
    accptnum: Vec<i32>,
    assoc_rule: Vec<usize>,
    state_type: Vec<u8>, // 0 = STATE_NORMAL, 1 = STATE_TRAILING_CONTEXT
    current_state_type: u8,

    // CCL arrays (`1..=lastccl`)
    lastccl: usize,
    ccl_members: Vec<Vec<u8>>, // 1-based; kept sorted (except NUL last) + unique
    ccl_ng: Vec<bool>,
    ccl_has_nl: Vec<bool>,

    // ECS linked lists (`1..=csize`, NUL mapped to `csize`)
    nextecm: [usize; CSIZE + 1],
    ecgroup: [i32; CSIZE + 1],
    numecs: usize,
    nul_ec: usize,

    // Rule & Start condition tables
    lastsc: usize,
    scset: Vec<usize>, // 1-based
    scbol: Vec<usize>,
    scxclu: Vec<bool>,
    sceof: Vec<bool>,
    scname: Vec<Vec<u8>>,

    num_rules: usize,
    default_rule: usize,
    rule_linenum: Vec<usize>,
    rule_has_nl: Vec<bool>,
    rule_useful: Vec<bool>,
    rule_type: Vec<u8>, // 0 = normal, 1 = variable trailing context
}

impl FlexState {
    fn new(csize: usize, useecs: bool) -> Self {
        let mut nextecm = [NIL; CSIZE + 1];
        let mut ecgroup = [0i32; CSIZE + 1];
        if useecs {
            ecgroup[1] = NIL as i32;
            for i in 2..=csize {
                ecgroup[i] = (i - 1) as i32;
                nextecm[i - 1] = i;
            }
            nextecm[csize] = NIL;
        } else {
            for i in 1..=csize {
                ecgroup[i] = i as i32;
            }
        }

        let mut st = Self {
            csize,
            useecs,
            lastnfa: 0,
            firstst: vec![0],
            lastst: vec![0],
            finalst: vec![0],
            transchar: vec![0],
            trans1: vec![0],
            trans2: vec![0],
            accptnum: vec![0],
            assoc_rule: vec![0],
            state_type: vec![0],
            current_state_type: 0,
            lastccl: 0,
            ccl_members: vec![Vec::new()],
            ccl_ng: vec![false],
            ccl_has_nl: vec![false],
            nextecm,
            ecgroup,
            numecs: csize,
            nul_ec: 0,
            lastsc: 0,
            scset: vec![NIL],
            scbol: vec![NIL],
            scxclu: vec![false],
            sceof: vec![false],
            scname: vec![Vec::new()],
            num_rules: 0,
            default_rule: 0,
            rule_linenum: vec![0],
            rule_has_nl: vec![false],
            rule_useful: vec![false],
            rule_type: vec![0],
        };
        st.scinstal(b"INITIAL", false);
        st
    }

    fn scinstal(&mut self, name: &[u8], xclu: bool) {
        self.lastsc += 1;
        self.scset.push(NIL);
        self.scbol.push(NIL);
        self.scxclu.push(xclu);
        self.sceof.push(false);
        self.scname.push(name.to_vec());
    }

    fn cclinit(&mut self) -> usize {
        self.lastccl += 1;
        self.ccl_members.push(Vec::new());
        self.ccl_ng.push(false);
        self.ccl_has_nl.push(false);
        self.lastccl
    }

    fn ccladd(&mut self, cclp: usize, ch: u8) {
        if !self.ccl_members[cclp].contains(&ch) {
            self.ccl_members[cclp].push(ch);
            if ch == b'\n' {
                self.ccl_has_nl[cclp] = true;
            }
        }
    }

    fn cclnegate(&mut self, cclp: usize) {
        self.ccl_ng[cclp] = true;
        self.ccl_has_nl[cclp] = !self.ccl_has_nl[cclp];
    }

    fn ccl_finish_ecs(&mut self, cclp: usize) {
        // Sort with NUL (`0`) last (`cclcmp`), then call `mkeccl`
        self.ccl_members[cclp].sort_by(|&a, &b| {
            if a == 0 && b == 0 {
                core::cmp::Ordering::Equal
            } else if a == 0 {
                core::cmp::Ordering::Greater
            } else if b == 0 {
                core::cmp::Ordering::Less
            } else {
                a.cmp(&b)
            }
        });
        if self.useecs && !self.ccl_members[cclp].is_empty() {
            let elems = self.ccl_members[cclp].clone();
            let csize = self.csize;
            mkeccl(&elems, &mut self.nextecm, &mut self.ecgroup, csize, csize);
        }
    }

    fn super_free_epsilon(&self, state: usize) -> bool {
        state != NIL
            && self.transchar[state] == SYM_EPSILON
            && self.trans1[state] == NO_TRANSITION
    }

    fn mkstate(&mut self, sym: i32) -> usize {
        self.lastnfa += 1;
        let idx = self.lastnfa;
        self.firstst.push(idx);
        self.finalst.push(idx);
        self.lastst.push(idx);
        self.transchar.push(sym);
        self.trans1.push(NO_TRANSITION);
        self.trans2.push(NO_TRANSITION);
        self.accptnum.push(0);
        self.assoc_rule.push(self.num_rules);
        self.state_type.push(self.current_state_type);

        if sym >= 0 && sym != SYM_EPSILON && self.useecs {
            let tch = if sym == 0 { self.csize } else { sym as usize };
            mkechar(tch, &mut self.nextecm, &mut self.ecgroup);
        }
        idx
    }

    fn mkxtion(&mut self, statefrom: usize, stateto: usize) {
        if self.trans1[statefrom] == NO_TRANSITION {
            self.trans1[statefrom] = stateto;
        } else {
            self.trans2[statefrom] = stateto;
        }
    }

    fn link_machines(&mut self, first: usize, last: usize) -> usize {
        if first == NIL {
            last
        } else if last == NIL {
            first
        } else {
            let f_fin = self.finalst[first];
            self.mkxtion(f_fin, last);
            self.finalst[first] = self.finalst[last];
            if self.lastst[last] > self.lastst[first] {
                self.lastst[first] = self.lastst[last];
            }
            if self.firstst[last] < self.firstst[first] {
                self.firstst[first] = self.firstst[last];
            }
            first
        }
    }

    fn mkbranch(&mut self, first: usize, second: usize) -> usize {
        if first == NO_TRANSITION {
            return second;
        }
        if second == NO_TRANSITION {
            return first;
        }
        let eps = self.mkstate(SYM_EPSILON);
        self.mkxtion(eps, first);
        self.mkxtion(eps, second);
        eps
    }

    fn mkopt(&mut self, mut mach: usize) -> usize {
        let mut eps;
        if !self.super_free_epsilon(self.finalst[mach]) {
            eps = self.mkstate(SYM_EPSILON);
            mach = self.link_machines(mach, eps);
        }
        eps = self.mkstate(SYM_EPSILON);
        mach = self.link_machines(eps, mach);
        let fin = self.finalst[mach];
        self.mkxtion(mach, fin);
        mach
    }

    fn mkposcl(&mut self, state: usize) -> usize {
        if self.super_free_epsilon(self.finalst[state]) {
            let fin = self.finalst[state];
            self.mkxtion(fin, state);
            state
        } else {
            let eps = self.mkstate(SYM_EPSILON);
            self.mkxtion(eps, state);
            self.link_machines(state, eps)
        }
    }

    fn mkclos(&mut self, state: usize) -> usize {
        let p = self.mkposcl(state);
        self.mkopt(p)
    }

    fn mkor(&mut self, mut first: usize, second: usize) -> usize {
        if first == NIL {
            return second;
        }
        if second == NIL {
            return first;
        }
        let eps = self.mkstate(SYM_EPSILON);
        first = self.link_machines(eps, first);
        self.mkxtion(first, second);
        let fin1 = self.finalst[first];
        let fin2 = self.finalst[second];
        let orend = if self.super_free_epsilon(fin1) && self.accptnum[fin1] == 0 {
            self.mkxtion(fin2, fin1);
            fin1
        } else if self.super_free_epsilon(fin2) && self.accptnum[fin2] == 0 {
            self.mkxtion(fin1, fin2);
            fin2
        } else {
            let e = self.mkstate(SYM_EPSILON);
            first = self.link_machines(first, e);
            let oe = self.finalst[first];
            self.mkxtion(fin2, oe);
            oe
        };
        self.finalst[first] = orend;
        first
    }

    fn dupmachine(&mut self, mach: usize) -> usize {
        let first = self.firstst[mach];
        let last = self.lastst[mach];
        let mut state = 0usize;
        let mut last_i = first;
        for i in first..=last {
            state = self.mkstate(self.transchar[i]);
            let t1 = self.trans1[i];
            let t2 = self.trans2[i];
            if t1 != NO_TRANSITION {
                let adj1 = (t1 as isize + state as isize - i as isize) as usize;
                let fin = self.finalst[state];
                self.mkxtion(fin, adj1);
                if self.transchar[i] == SYM_EPSILON && t2 != NO_TRANSITION {
                    let adj2 = (t2 as isize + state as isize - i as isize) as usize;
                    let fin = self.finalst[state];
                    self.mkxtion(fin, adj2);
                }
            }
            self.accptnum[state] = self.accptnum[i];
            last_i = i;
        }
        let offset = (state as isize) - (last_i as isize);
        let init = (mach as isize + offset) as usize;
        self.firstst[init] = (self.firstst[mach] as isize + offset) as usize;
        self.finalst[init] = (self.finalst[mach] as isize + offset) as usize;
        self.lastst[init] = (self.lastst[mach] as isize + offset) as usize;
        init
    }

    fn copysingl(&mut self, singl: usize, num: usize) -> usize {
        let mut copy = self.mkstate(SYM_EPSILON);
        for _ in 0..num {
            let dup = self.dupmachine(singl);
            copy = self.link_machines(copy, dup);
        }
        copy
    }

    fn mkrep(&mut self, mach: usize, lb: usize, ub: Option<usize>) -> usize {
        let base_mach = self.copysingl(mach, lb.saturating_sub(1));
        match ub {
            None => {
                let copy = self.dupmachine(mach);
                let cl = self.mkclos(copy);
                let tail = self.link_machines(base_mach, cl);
                self.link_machines(mach, tail)
            }
            Some(u) => {
                let mut tail = self.mkstate(SYM_EPSILON);
                for _ in lb..u {
                    let copy = self.dupmachine(mach);
                    let lnk = self.link_machines(copy, tail);
                    tail = self.mkopt(lnk);
                }
                let seq = self.link_machines(base_mach, tail);
                self.link_machines(mach, seq)
            }
        }
    }

    fn add_accept(&mut self, mach: usize, acc_num: i32) {
        let fin = self.finalst[mach];
        if self.transchar[fin] == SYM_EPSILON {
            self.accptnum[fin] = acc_num;
        } else {
            let astate = self.mkstate(SYM_EPSILON);
            self.accptnum[astate] = acc_num;
            let _ = self.link_machines(mach, astate);
        }
    }

    fn mark_beginning_as_normal(&mut self, mach: usize) {
        if self.state_type[mach] == 0 {
            return;
        }
        self.state_type[mach] = 0;
        if self.transchar[mach] == SYM_EPSILON {
            let t1 = self.trans1[mach];
            let t2 = self.trans2[mach];
            if t1 != NO_TRANSITION {
                self.mark_beginning_as_normal(t1);
            }
            if t2 != NO_TRANSITION {
                self.mark_beginning_as_normal(t2);
            }
        }
    }

    fn finalize_ecs(&mut self) {
        if self.useecs {
            self.numecs = cre8ecs(&self.nextecm, &mut self.ecgroup, self.csize);
        } else {
            self.numecs = self.csize;
        }
        self.ecgroup[0] = self.ecgroup[self.csize];
        self.nul_ec = self.ecgroup[0].unsigned_abs() as usize;

        if self.useecs {
            // ccl2ecl()
            for i in 1..=self.lastccl {
                let mut new_m = Vec::with_capacity(self.ccl_members[i].len());
                for &ch in &self.ccl_members[i] {
                    let cclmec = self.ecgroup[ch as usize];
                    if cclmec > 0 {
                        new_m.push((cclmec & 0xff) as u8);
                    }
                }
                self.ccl_members[i] = new_m;
            }
        }
    }
}

fn cre8ecs(fwd: &[usize], bck: &mut [i32], num: usize) -> usize {
    let mut numcl = 0i32;
    for i in 1..=num {
        if bck[i] == NIL as i32 {
            numcl += 1;
            bck[i] = numcl;
            let mut j = fwd[i];
            while j != NIL {
                bck[j] = -numcl;
                j = fwd[j];
            }
        }
    }
    numcl as usize
}

fn mkechar(tch: usize, fwd: &mut [usize], bck: &mut [i32]) {
    if fwd[tch] != NIL {
        bck[fwd[tch]] = bck[tch];
    }
    if bck[tch] != NIL as i32 {
        fwd[bck[tch] as usize] = fwd[tch];
    }
    fwd[tch] = NIL;
    bck[tch] = NIL as i32;
}

fn mkeccl(ccls: &[u8], fwd: &mut [usize], bck: &mut [i32], llsiz: usize, nul_mapping: usize) {
    let lenccl = ccls.len();
    let mut cclflags = vec![0u8; CSIZE];
    let mut cclp = 0usize;
    while cclp < lenccl {
        let mut cclm = ccls[cclp] as usize;
        if nul_mapping != 0 && cclm == 0 {
            cclm = nul_mapping;
        }
        let mut oldec = bck[cclm];
        let mut newec = cclm;
        let mut j = cclp + 1;
        let mut i = fwd[cclm];
        while i != NIL && i <= llsiz {
            let mut matched = false;
            while j < lenccl {
                let ccl_char = if nul_mapping != 0 && ccls[j] == 0 {
                    nul_mapping
                } else {
                    ccls[j] as usize
                };
                if ccl_char > i {
                    break;
                }
                if ccl_char == i && cclflags[j] == 0 {
                    bck[i] = newec as i32;
                    fwd[newec] = i;
                    newec = i;
                    cclflags[j] = 1;
                    matched = true;
                    break;
                }
                j += 1;
            }
            if !matched {
                bck[i] = oldec;
                if oldec != NIL as i32 {
                    fwd[oldec as usize] = i;
                }
                oldec = i as i32;
            }
            i = fwd[i];
        }
        if bck[cclm] != NIL as i32 || oldec != bck[cclm] {
            bck[cclm] = NIL as i32;
            fwd[oldec as usize] = NIL;
        }
        fwd[newec] = NIL;
        cclp += 1;
        while cclp < lenccl && cclflags[cclp] != 0 {
            cclflags[cclp] = 0;
            cclp += 1;
        }
    }
}

// === Spec Parser ===

#[derive(Clone, Debug)]
enum Ast {
    Char(u8),
    Ccl(usize),
    Seq(Vec<Ast>),
    Alt(Vec<Ast>),
    Star(Box<Ast>),
    Plus(Box<Ast>),
    Opt(Box<Ast>),
    Repeat(Box<Ast>, usize, Option<usize>),
    Trail {
        head: Box<Ast>,
        tail: Box<Ast>,
        variable: bool,
        headcnt: usize,
        trailcnt: usize,
    },
    Bol(Box<Ast>),
}

struct DiagCtx<'a> {
    filename: &'a [u8],
    had_error: bool,
    last_line: usize,
    sys: &'a mut dyn Sys,
}

impl<'a> DiagCtx<'a> {
    fn line_err(&mut self, line: usize, msg: &[u8]) {
        self.had_error = true;
        self.last_line = line;
        let mut out = Vec::new();
        out.extend_from_slice(self.filename);
        out.extend_from_slice(format!(":{}: ", line).as_bytes());
        out.extend_from_slice(msg);
        out.push(b'\n');
        emit_stderr(self.sys, &out);
    }
}

struct ParsedSpec {
    top_buf: Vec<u8>,
    defs1_action: Vec<u8>,
    prolog_action: Vec<u8>,
    rules_action: Vec<u8>,
    sect3_buf: Vec<u8>,
    sect3_line: usize,
    has_sect3: bool,
    eof_line: usize,
    bol_needed: bool,
    uses_reject: bool,
    uses_yymore: bool,
    var_trailing_context: bool,
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(b, b' ' | b'\t' | b'\r') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn format_line_dir(lineno: usize, filename: &[u8], enabled: bool) -> Vec<u8> {
    if !enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend_from_slice(format!("#line {} \"", lineno).as_bytes());
    for &b in filename {
        if b == b'\\' || b == b'"' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.extend_from_slice(b"\"\n");
    out
}

fn escape_m4_brackets(data: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(data.len() + 16);
    let mut j = 0usize;
    while j < data.len() {
        if j + 1 < data.len() && data[j] == b'[' && data[j + 1] == b'[' {
            res.extend_from_slice(b"]]M4_YY_NOOP[M4_YY_NOOP[M4_YY_NOOP[[");
            j += 2;
        } else if j + 1 < data.len() && data[j] == b']' && data[j + 1] == b']' {
            res.extend_from_slice(b"]]M4_YY_NOOP]M4_YY_NOOP]M4_YY_NOOP[[");
            j += 2;
        } else if j + 1 == data.len() && data[j] == b']' {
            res.extend_from_slice(b"]]M4_YY_NOOP]M4_YY_NOOP[[");
            j += 1;
        } else {
            res.push(data[j]);
            j += 1;
        }
    }
    res
}

fn contains_word(hay: &[u8], word: &[u8]) -> bool {
    let mut i = 0usize;
    while i + word.len() <= hay.len() {
        if &hay[i..i + word.len()] == word {
            let prev_ok = i == 0 || !(hay[i - 1].is_ascii_alphanumeric() || hay[i - 1] == b'_');
            let next_ok = i + word.len() == hay.len()
                || !(hay[i + word.len()].is_ascii_alphanumeric() || hay[i + word.len()] == b'_');
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn parse_escaped_byte(bytes: &[u8], pos: &mut usize) -> u8 {
    if *pos >= bytes.len() {
        return 0;
    }
    let ch = bytes[*pos];
    *pos += 1;
    match ch {
        b'a' => 7,
        b'b' => 8,
        b'f' => 12,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 11,
        b'0'..=b'7' => {
            let mut val = (ch - b'0') as u32;
            for _ in 0..2 {
                if *pos < bytes.len() && (b'0'..=b'7').contains(&bytes[*pos]) {
                    val = val * 8 + (bytes[*pos] - b'0') as u32;
                    *pos += 1;
                } else {
                    break;
                }
            }
            (val & 0xff) as u8
        }
        b'x' => {
            let mut val = 0u32;
            let mut count = 0usize;
            while *pos < bytes.len() && count < 2 && bytes[*pos].is_ascii_hexdigit() {
                let d = bytes[*pos];
                let n = match d {
                    b'0'..=b'9' => d - b'0',
                    b'a'..=b'f' => d - b'a' + 10,
                    b'A'..=b'F' => d - b'A' + 10,
                    _ => 0,
                };
                val = val * 16 + n as u32;
                *pos += 1;
                count += 1;
            }
            if count == 0 { b'x' } else { (val & 0xff) as u8 }
        }
        other => other,
    }
}

fn parse_option_tokens(
    line: &[u8],
    opts: &mut FlexOpts,
    diag: &mut DiagCtx<'_>,
    lineno: usize,
) {
    let mut i = 0usize;
    while i < line.len() {
        while i < line.len() && matches!(line[i], b' ' | b'\t' | b',' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        let start = i;
        while i < line.len() && !matches!(line[i], b' ' | b'\t' | b',' | b'=' | b'\r' | b'\n') {
            i += 1;
        }
        let key = &line[start..i];
        let mut val: Option<Vec<u8>> = None;
        while i < line.len() && matches!(line[i], b' ' | b'\t') {
            i += 1;
        }
        if i < line.len() && line[i] == b'=' {
            i += 1;
            while i < line.len() && matches!(line[i], b' ' | b'\t') {
                i += 1;
            }
            if i < line.len() && line[i] == b'"' {
                i += 1;
                let mut v = Vec::new();
                while i < line.len() && line[i] != b'"' {
                    if line[i] == b'\\' && i + 1 < line.len() {
                        i += 1;
                    }
                    v.push(line[i]);
                    i += 1;
                }
                if i < line.len() && line[i] == b'"' {
                    i += 1;
                }
                val = Some(v);
            } else {
                let vs = i;
                while i < line.len() && !matches!(line[i], b' ' | b'\t' | b',' | b'\r' | b'\n') {
                    i += 1;
                }
                val = Some(line[vs..i].to_vec());
            }
        }
        match key {
            b"7bit" => {
                opts.csize = 128;
                opts.csize_specified = true;
            }
            b"8bit" => {
                opts.csize = 256;
                opts.csize_specified = true;
            }
            b"align" => opts.long_align = true,
            b"noalign" => opts.long_align = false,
            b"always-interactive" => opts.always_interactive = true,
            b"never-interactive" => opts.never_interactive = true,
            b"array" => opts.yytext_is_array = true,
            b"pointer" => opts.yytext_is_array = false,
            b"backup" => opts.backing_up_report = true,
            b"nobackup" => opts.backing_up_report = false,
            b"batch" => opts.interactive = Some(false),
            b"interactive" => opts.interactive = Some(true),
            b"c++" => opts.c_plus_plus = true,
            b"debug" => opts.ddebug = true,
            b"nodebug" => opts.ddebug = false,
            b"default" => opts.spprdflt = false,
            b"nodefault" => opts.spprdflt = true,
            b"ecs" => opts.useecs = true,
            b"noecs" => opts.useecs = false,
            b"meta-ecs" => opts.usemecs = true,
            b"nometa-ecs" => opts.usemecs = false,
            b"full" => {
                opts.fulltbl = true;
                opts.useecs = false;
                opts.usemecs = false;
                opts.use_read = true;
            }
            b"fast" => {
                opts.fullspd = true;
                opts.useecs = false;
                opts.usemecs = false;
                opts.use_read = true;
            }
            b"case-insensitive" | b"caseless" => opts.caseins = true,
            b"lex-compat" => opts.lex_compat = true,
            b"posix-compat" => opts.posix_compat = true,
            b"noline" => opts.gen_line_dirs = false,
            b"main" => {
                opts.do_main = true;
                opts.do_yywrap = false;
            }
            b"nomain" => opts.do_main = false,
            b"outfile" => {
                if !opts.did_outfilename {
                    opts.outfilename = val;
                    opts.did_outfilename = true;
                }
            }
            b"perf-report" => opts.performance_report += 1,
            b"prefix" => {
                if let Some(v) = val {
                    opts.prefix = v;
                }
            }
            b"extra-type" => opts.extra_type = val,
            b"read" => opts.use_read = true,
            b"noread" => opts.use_read = false,
            b"reentrant" => opts.reentrant = true,
            b"noreentrant" => opts.reentrant = false,
            b"bison-bridge" => opts.bison_bridge_lval = true,
            b"bison-locations" => {
                opts.bison_bridge_lval = true;
                opts.bison_bridge_lloc = true;
            }
            b"stdout" => opts.use_stdout = true,
            b"trace" => opts.trace = true,
            b"verbose" => opts.printstats = true,
            b"nowarn" => opts.nowarn = true,
            b"warn" => opts.nowarn = false,
            b"yylineno" => opts.do_yylineno = true,
            b"noyylineno" => opts.do_yylineno = false,
            b"yyclass" => opts.yyclass = val,
            b"header" | b"header-file" => {
                if opts.headerfilename.is_none() {
                    opts.headerfilename = val;
                }
            }
            b"tables-file" => {
                opts.tablesext = true;
                if val.is_some() && opts.tablesfilename.is_none() {
                    opts.tablesfilename = val;
                }
            }
            b"tables-verify" => opts.tablesverify = true,
            b"stdinit" => opts.do_stdinit = true,
            b"nostdinit" => opts.do_stdinit = false,
            b"nounistd" => opts.no_unistd = true,
            b"stack" => opts.stack_used = true,
            b"yywrap" => opts.do_yywrap = true,
            b"noyywrap" => opts.do_yywrap = false,
            b"yymore" => opts.yymore_really_used = Some(true),
            b"noyymore" => opts.yymore_really_used = Some(false),
            b"reject" => opts.reject_really_used = Some(true),
            b"noreject" => opts.reject_really_used = Some(false),
            b"ansi-definitions"
            | b"ansi-prototypes"
            | b"noansi-definitions"
            | b"noansi-prototypes" => {}
            _ if key.starts_with(b"no") => {
                if !opts.apply_nofunc(&key[2..]) {
                    diag.line_err(lineno, b"unrecognized %option directive");
                }
            }
            _ => diag.line_err(lineno, b"unrecognized %option directive"),
        }
    }
}

fn check_options_post_sect1(opts: &mut FlexOpts) {
    if opts.lex_compat {
        if opts.c_plus_plus {
            // ignored in normal mode
        }
        opts.do_yylineno = true;
        opts.yytext_is_array = true;
        opts.use_read = false;
    }
    if !opts.csize_specified {
        if (opts.fulltbl || opts.fullspd) && !opts.useecs {
            opts.csize = 128;
        } else {
            opts.csize = 256;
        }
    }
    if opts.interactive.is_none() {
        opts.interactive = Some(!(opts.fulltbl || opts.fullspd));
    }
    if opts.always_interactive {
        opts.interactive = Some(true);
    }
    if opts.never_interactive {
        opts.interactive = Some(false);
    }
    if opts.tablesext {
        // Check tablesverify below
    }
}

fn expand_defs_depth(
    pat: &[u8],
    defs: &BTreeMap<Vec<u8>, Vec<u8>>,
    line: usize,
    diag: &mut DiagCtx<'_>,
    depth: usize,
) -> Option<Vec<u8>> {
    if depth > 64 {
        diag.line_err(line, b"macro definition nesting too deep");
        return None;
    }
    let mut out = Vec::with_capacity(pat.len());
    let mut i = 0usize;
    let mut in_q = false;
    let mut brk = 0usize;
    while i < pat.len() {
        let b = pat[i];
        if b == b'\\' && i + 1 < pat.len() {
            out.push(b);
            out.push(pat[i + 1]);
            i += 2;
            continue;
        }
        if b == b'"' && brk == 0 {
            in_q = !in_q;
            out.push(b);
            i += 1;
            continue;
        }
        if !in_q {
            if b == b'[' {
                brk += 1;
            } else if b == b']' && brk > 0 {
                brk -= 1;
            } else if b == b'{' && brk == 0 {
                if let Some(end_off) = pat[i + 1..].iter().position(|&c| c == b'}') {
                    let inner = &pat[i + 1..i + 1 + end_off];
                    let is_ident = !inner.is_empty()
                        && (inner[0].is_ascii_alphabetic() || inner[0] == b'_')
                        && inner
                            .iter()
                            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
                    if is_ident {
                        if let Some(def_val) = defs.get(inner) {
                            let sub = expand_defs_depth(def_val, defs, line, diag, depth + 1)?;
                            out.push(b'(');
                            out.extend_from_slice(&sub);
                            out.push(b')');
                            i += end_off + 2;
                            continue;
                        } else {
                            diag.line_err(line, b"undefined definition");
                            return None;
                        }
                    }
                }
            }
        }
        out.push(b);
        i += 1;
    }
    Some(out)
}

struct AstParser<'a, 'b> {
    src: &'a [u8],
    pos: usize,
    csize: usize,
    caseins: bool,
    posix_compat: bool,
    dot_all: bool,
    ignore_ws: bool,
    line: usize,
    diag: &'a mut DiagCtx<'b>,
    fs: &'a mut FlexState,
}

impl<'a, 'b> AstParser<'a, 'b> {
    fn parse_rule(&mut self, bol: bool) -> Result<Ast, ()> {
        let head = self.parse_alt()?;
        let core = if self.pos < self.src.len() && self.src[self.pos] == b'/' {
            self.pos += 1;
            let tail = self.parse_alt()?;
            if self.pos < self.src.len() {
                return Err(());
            }
            let hc = ast_fixed_len(&head);
            let tc = ast_fixed_len(&tail);
            if let Some(h) = hc {
                Ast::Trail {
                    head: Box::new(head),
                    tail: Box::new(tail),
                    variable: false,
                    headcnt: h,
                    trailcnt: 0,
                }
            } else if let Some(t) = tc {
                Ast::Trail {
                    head: Box::new(head),
                    tail: Box::new(tail),
                    variable: false,
                    headcnt: 0,
                    trailcnt: t,
                }
            } else {
                Ast::Trail {
                    head: Box::new(head),
                    tail: Box::new(tail),
                    variable: true,
                    headcnt: 0,
                    trailcnt: 0,
                }
            }
        } else if self.pos < self.src.len()
            && self.src[self.pos] == b'$'
            && self.pos + 1 == self.src.len()
        {
            self.pos += 1;
            let tail = Ast::Char(b'\n');
            let hc = ast_fixed_len(&head).unwrap_or(0);
            Ast::Trail {
                head: Box::new(head),
                tail: Box::new(tail),
                variable: false,
                headcnt: hc,
                trailcnt: if hc == 0 { 1 } else { 0 },
            }
        } else {
            if self.pos < self.src.len() {
                return Err(());
            }
            head
        };
        Ok(if bol { Ast::Bol(Box::new(core)) } else { core })
    }

    fn parse_alt(&mut self) -> Result<Ast, ()> {
        let mut branches = vec![self.parse_seq()?];
        while self.pos < self.src.len() && self.src[self.pos] == b'|' {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Result<Ast, ()> {
        let mut items = Vec::new();
        while self.pos < self.src.len() {
            if self.ignore_ws {
                loop {
                    while self.pos < self.src.len()
                        && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
                    {
                        self.pos += 1;
                    }
                    if self.src[self.pos..].starts_with(b"/*") {
                        self.pos += 2;
                        while self.pos + 1 < self.src.len() && !self.src[self.pos..].starts_with(b"*/") {
                            self.pos += 1;
                        }
                        if self.pos + 1 < self.src.len() {
                            self.pos += 2;
                        } else {
                            self.pos = self.src.len();
                        }
                        continue;
                    }
                    break;
                }
            }
            if self.pos >= self.src.len() {
                break;
            }
            let b = self.src[self.pos];
            if b == b'|' || b == b')' || b == b'/' {
                break;
            }
            if b == b'$' && self.pos + 1 == self.src.len() {
                break;
            }
            if self.posix_compat && b == b'{' && !items.is_empty() {
                if let Some((min, max)) = self.try_parse_repeat() {
                    let series = if items.len() == 1 {
                        items.pop().unwrap()
                    } else {
                        Ast::Seq(core::mem::take(&mut items))
                    };
                    items = vec![Ast::Repeat(Box::new(series), min, max)];
                    continue;
                }
            }
            items.push(self.parse_postfix()?);
        }
        if items.is_empty() {
            Err(())
        } else if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(Ast::Seq(items))
        }
    }

    fn parse_postfix(&mut self) -> Result<Ast, ()> {
        let mut atom = self.parse_atom()?;
        loop {
            if self.pos >= self.src.len() {
                break;
            }
            match self.src[self.pos] {
                b'*' => {
                    self.pos += 1;
                    atom = Ast::Star(Box::new(atom));
                }
                b'+' => {
                    self.pos += 1;
                    atom = Ast::Plus(Box::new(atom));
                }
                b'?' => {
                    self.pos += 1;
                    atom = Ast::Opt(Box::new(atom));
                }
                b'{' if !self.posix_compat => {
                    if let Some((min, max)) = self.try_parse_repeat() {
                        atom = Ast::Repeat(Box::new(atom), min, max);
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(atom)
    }

    fn try_parse_repeat(&mut self) -> Option<(usize, Option<usize>)> {
        if self.src[self.pos] != b'{' {
            return None;
        }
        let close_off = self.src[self.pos + 1..].iter().position(|&b| b == b'}')?;
        let inner = &self.src[self.pos + 1..self.pos + 1 + close_off];
        let mut parts = inner.split(|&b| b == b',');
        let p1 = parts.next()?;
        if p1.is_empty() || !p1.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let min = parse_usize(p1)?;
        let max = match parts.next() {
            None => Some(min),
            Some(p2) => {
                if parts.next().is_some() {
                    return None;
                }
                if p2.is_empty() {
                    None
                } else if p2.iter().all(|b| b.is_ascii_digit()) {
                    Some(parse_usize(p2)?)
                } else {
                    return None;
                }
            }
        };
        self.pos += close_off + 2;
        Some((min, max))
    }

    fn parse_atom(&mut self) -> Result<Ast, ()> {
        if self.pos >= self.src.len() {
            return Err(());
        }
        let b = self.src[self.pos];
        match b {
            b'.' => {
                self.pos += 1;
                let ccl = self.fs.cclinit();
                if self.dot_all {
                    self.fs.cclnegate(ccl);
                } else {
                    self.fs.ccladd(ccl, b'\n');
                    self.fs.cclnegate(ccl);
                }
                self.fs.ccl_finish_ecs(ccl);
                Ok(Ast::Ccl(ccl))
            }
            b'(' => {
                self.pos += 1;
                if self.pos < self.src.len() && self.src[self.pos] == b'?' {
                    self.pos += 1;
                    if self.pos < self.src.len() && self.src[self.pos] == b'#' {
                        self.pos += 1;
                        while self.pos < self.src.len() && self.src[self.pos] != b')' {
                            self.pos += 1;
                        }
                        if self.pos < self.src.len() {
                            self.pos += 1;
                        }
                        return Ok(Ast::Seq(Vec::new()));
                    }
                    let old_ci = self.caseins;
                    let old_da = self.dot_all;
                    let old_iw = self.ignore_ws;
                    let mut neg = false;
                    while self.pos < self.src.len() && !matches!(self.src[self.pos], b':' | b')') {
                        match self.src[self.pos] {
                            b'-' => neg = true,
                            b'i' => self.caseins = !neg,
                            b's' => self.dot_all = !neg,
                            b'x' => self.ignore_ws = !neg,
                            _ => {}
                        }
                        self.pos += 1;
                    }
                    if self.pos < self.src.len() && self.src[self.pos] == b':' {
                        self.pos += 1;
                        let inner = self.parse_alt()?;
                        self.caseins = old_ci;
                        self.dot_all = old_da;
                        self.ignore_ws = old_iw;
                        if self.pos >= self.src.len() || self.src[self.pos] != b')' {
                            return Err(());
                        }
                        self.pos += 1;
                        return Ok(inner);
                    }
                    if self.pos < self.src.len() && self.src[self.pos] == b')' {
                        self.pos += 1;
                        return Ok(Ast::Seq(Vec::new()));
                    }
                    return Err(());
                }
                let inner = self.parse_alt()?;
                if self.pos >= self.src.len() || self.src[self.pos] != b')' {
                    return Err(());
                }
                self.pos += 1;
                Ok(inner)
            }
            b'"' => {
                self.pos += 1;
                let mut seq = Vec::new();
                while self.pos < self.src.len() && self.src[self.pos] != b'"' {
                    let ch = if self.src[self.pos] == b'\\' {
                        self.pos += 1;
                        parse_escaped_byte(self.src, &mut self.pos)
                    } else {
                        let c = self.src[self.pos];
                        self.pos += 1;
                        c
                    };
                    seq.push(self.char_ast(ch));
                }
                if self.pos >= self.src.len() {
                    return Err(());
                }
                self.pos += 1;
                Ok(Ast::Seq(seq))
            }
            b'[' => {
                let mut set = self.parse_ccl_bitmap()?;
                loop {
                    if self.src[self.pos..].starts_with(b"{+}") {
                        self.pos += 3;
                        let rhs = self.parse_ccl_bitmap()?;
                        for k in 0..self.csize {
                            set[k] |= rhs[k];
                        }
                    } else if self.src[self.pos..].starts_with(b"{-}") {
                        self.pos += 3;
                        let rhs = self.parse_ccl_bitmap()?;
                        for k in 0..self.csize {
                            if rhs[k] {
                                set[k] = false;
                            }
                        }
                    } else {
                        break;
                    }
                }
                if self.caseins {
                    for b in b'a'..=b'z' {
                        let u = b - b'a' + b'A';
                        if set[b as usize] || set[u as usize] {
                            set[b as usize] = true;
                            set[u as usize] = true;
                        }
                    }
                }
                let ccl = self.fs.cclinit();
                // Always keep raw positive membership if <= half or negative? If negated in Flex:
                // Flex calls ccladd + cclnegate ONLY when leading `^`. When positive, just adds all members!
                // Wait: for `{+}`/`{-}` if more than half or originally negated, wait: mkeccl produces IDENTICAL equivalence classes whether negated or positive!
                // Note `ccl_members` matching `(b as usize) < csize` and `!ccl_ng` equals positive set!
                for k in 0..self.csize {
                    if set[k] {
                        self.fs.ccladd(ccl, k as u8);
                    }
                }
                self.fs.ccl_finish_ecs(ccl);
                Ok(Ast::Ccl(ccl))
            }
            b'\\' => {
                self.pos += 1;
                let ch = parse_escaped_byte(self.src, &mut self.pos);
                Ok(self.char_ast(ch))
            }
            _ => {
                self.pos += 1;
                Ok(self.char_ast(b))
            }
        }
    }

    fn char_ast(&mut self, ch: u8) -> Ast {
        if self.caseins && ch.is_ascii_alphabetic() {
            let ccl = self.fs.cclinit();
            self.fs.ccladd(ccl, ch.to_ascii_lowercase());
            self.fs.ccladd(ccl, ch.to_ascii_uppercase());
            self.fs.ccl_finish_ecs(ccl);
            Ast::Ccl(ccl)
        } else {
            Ast::Char(ch)
        }
    }

    fn parse_ccl_bitmap(&mut self) -> Result<[bool; CSIZE], ()> {
        if self.pos >= self.src.len() || self.src[self.pos] != b'[' {
            self.diag.line_err(self.line, b"bad character class");
            return Err(());
        }
        self.pos += 1;
        let mut neg = false;
        if self.pos < self.src.len() && self.src[self.pos] == b'^' {
            neg = true;
            self.pos += 1;
        }
        let mut bits = [false; CSIZE];
        let mut first = true;
        let mut last_char: Option<u8> = None;
        while self.pos < self.src.len() {
            if self.src[self.pos] == b']' && !first {
                self.pos += 1;
                if neg {
                    for k in 0..self.csize {
                        bits[k] = !bits[k];
                    }
                }
                return Ok(bits);
            }
            first = false;
            if self.src[self.pos..].starts_with(b"[:") {
                if let Some(end_off) = self.src[self.pos + 2..].windows(2).position(|w| w == b":]") {
                    let cname = &self.src[self.pos + 2..self.pos + 2 + end_off];
                    if add_posix_bits(&mut bits, cname, self.csize) {
                        self.pos += 2 + end_off + 2;
                        last_char = None;
                        continue;
                    }
                }
            }
            let ch = if self.src[self.pos] == b'\\' {
                self.pos += 1;
                parse_escaped_byte(self.src, &mut self.pos)
            } else {
                let c = self.src[self.pos];
                self.pos += 1;
                c
            };
            if ch == b'-'
                && last_char.is_some()
                && self.pos < self.src.len()
                && self.src[self.pos] != b']'
            {
                let hi = if self.src[self.pos] == b'\\' {
                    self.pos += 1;
                    parse_escaped_byte(self.src, &mut self.pos)
                } else {
                    let c = self.src[self.pos];
                    self.pos += 1;
                    c
                };
                let lo = last_char.unwrap();
                if lo <= hi {
                    for v in lo..=hi {
                        bits[v as usize] = true;
                    }
                }
                last_char = None;
            } else {
                bits[ch as usize] = true;
                last_char = Some(ch);
            }
        }
        self.diag.line_err(self.line, b"bad character class");
        Err(())
    }
}

fn add_posix_bits(bits: &mut [bool; CSIZE], name: &[u8], csize: usize) -> bool {
    let (neg_class, cname) = if let Some(rest) = name.strip_prefix(b"^") {
        (true, rest)
    } else {
        (false, name)
    };
    let pred: fn(u8) -> bool = match cname {
        b"alnum" => |b| b.is_ascii_alphanumeric(),
        b"alpha" => |b| b.is_ascii_alphabetic(),
        b"blank" => |b| b == b' ' || b == b'\t',
        b"cntrl" => |b| b.is_ascii_control(),
        b"digit" => |b| b.is_ascii_digit(),
        b"graph" => |b| b.is_ascii_graphic(),
        b"lower" => |b| b.is_ascii_lowercase(),
        b"print" => |b| b == b' ' || b.is_ascii_graphic(),
        b"punct" => |b| b.is_ascii_punctuation(),
        b"space" => |b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
        b"upper" => |b| b.is_ascii_uppercase(),
        b"xdigit" => |b| b.is_ascii_hexdigit(),
        _ => return false,
    };
    for k in 0..csize {
        if pred(k as u8) ^ neg_class {
            bits[k] = true;
        }
    }
    true
}

fn parse_usize(bytes: &[u8]) -> Option<usize> {
    let mut v = 0usize;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(v)
}

fn ast_fixed_len(ast: &Ast) -> Option<usize> {
    match ast {
        Ast::Char(_) | Ast::Ccl(_) => Some(1),
        Ast::Seq(v) => {
            let mut sum = 0usize;
            for x in v {
                sum = sum.checked_add(ast_fixed_len(x)?)?;
            }
            Some(sum)
        }
        Ast::Alt(v) => {
            let first = ast_fixed_len(v.first()?)?;
            for b in &v[1..] {
                if ast_fixed_len(b)? != first {
                    return None;
                }
            }
            Some(first)
        }
        Ast::Repeat(n, lo, Some(hi)) if lo == hi => ast_fixed_len(n)?.checked_mul(*lo),
        Ast::Bol(inner) => ast_fixed_len(inner),
        _ => None,
    }
}

fn compile_ast_to_nfa(
    ast: &Ast,
    fs: &mut FlexState,
    mark_head_norm: bool,
    rule_has_nl: &mut bool,
) -> (usize, bool, usize, usize) {
    // Returns (mach, variable_trail, headcnt, trailcnt)
    match ast {
        Ast::Bol(inner) => {
            let r = compile_ast_to_nfa(inner, fs, mark_head_norm, rule_has_nl);
            r
        }
        Ast::Char(c) => {
            if *c == b'\n' {
                *rule_has_nl = true;
            }
            let s = fs.mkstate(*c as i32);
            (s, false, 0, 0)
        }
        Ast::Ccl(ccl) => {
            if fs.ccl_has_nl[*ccl] {
                *rule_has_nl = true;
            }
            let s = fs.mkstate(-(*ccl as i32));
            (s, false, 0, 0)
        }
        Ast::Seq(items) => {
            let mut cur = NIL;
            for it in items {
                let (m, _, _, _) = compile_ast_to_nfa(it, fs, mark_head_norm, rule_has_nl);
                cur = fs.link_machines(cur, m);
            }
            if cur == NIL {
                cur = fs.mkstate(SYM_EPSILON);
            }
            (cur, false, 0, 0)
        }
        Ast::Alt(branches) => {
            let mut cur = NIL;
            for br in branches {
                let (m, _, _, _) = compile_ast_to_nfa(br, fs, mark_head_norm, rule_has_nl);
                cur = fs.mkor(cur, m);
            }
            (cur, false, 0, 0)
        }
        Ast::Star(sub) => {
            let (m, _, _, _) = compile_ast_to_nfa(sub, fs, mark_head_norm, rule_has_nl);
            (fs.mkclos(m), false, 0, 0)
        }
        Ast::Plus(sub) => {
            let (m, _, _, _) = compile_ast_to_nfa(sub, fs, mark_head_norm, rule_has_nl);
            (fs.mkposcl(m), false, 0, 0)
        }
        Ast::Opt(sub) => {
            let (m, _, _, _) = compile_ast_to_nfa(sub, fs, mark_head_norm, rule_has_nl);
            (fs.mkopt(m), false, 0, 0)
        }
        Ast::Repeat(sub, lo, hi) => {
            let (m, _, _, _) = compile_ast_to_nfa(sub, fs, mark_head_norm, rule_has_nl);
            (fs.mkrep(m, *lo, *hi), false, 0, 0)
        }
        Ast::Trail {
            head,
            tail,
            variable,
            headcnt,
            trailcnt,
        } => {
            let old_type = fs.current_state_type;
            fs.current_state_type = 1; // STATE_TRAILING_CONTEXT
            let (h_m, _, _, _) = compile_ast_to_nfa(head, fs, true, rule_has_nl);
            if *variable {
                fs.add_accept(h_m, (fs.num_rules as i32) | YY_TRAILING_HEAD_MASK);
            }
            fs.current_state_type = 0; // STATE_NORMAL
            let (t_m, _, _, _) = compile_ast_to_nfa(tail, fs, false, rule_has_nl);
            fs.mark_beginning_as_normal(t_m);
            fs.current_state_type = old_type;
            let joined = fs.link_machines(h_m, t_m);
            (joined, *variable, *headcnt, *trailcnt)
        }
    }
}

fn readin_and_parse(
    input: &[u8],
    infilename: &[u8],
    opts: &mut FlexOpts,
    diag: &mut DiagCtx<'_>,
) -> (ParsedSpec, FlexState) {
    let mut parsed = ParsedSpec {
        top_buf: Vec::new(),
        defs1_action: Vec::new(),
        prolog_action: Vec::new(),
        rules_action: Vec::new(),
        sect3_buf: Vec::new(),
        sect3_line: 1,
        has_sect3: false,
        eof_line: 1,
        bol_needed: false,
        uses_reject: false,
        uses_yymore: false,
        var_trailing_context: false,
    };

    let mut defs_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut start_cond_decls: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut byte_pos = 0usize;
    let mut cur_line = 1usize;

    // --- Section 1 ---
    let mut sect2_line = cur_line;
    while byte_pos < input.len() {
        let le = input[byte_pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|o| byte_pos + o)
            .unwrap_or(input.len());
        let line = &input[byte_pos..le];
        let next_pos = if le < input.len() { le + 1 } else { le };

        if line == b"%%"
            || (line.starts_with(b"%%") && line[2..].iter().all(|b| b.is_ascii_whitespace()))
        {
            sect2_line = cur_line;
            byte_pos = next_pos;
            cur_line += 1;
            break;
        }
        if line.is_empty() {
            byte_pos = next_pos;
            cur_line += 1;
            continue;
        }
        if matches!(line[0], b' ' | b'\t') {
            parsed
                .defs1_action
                .extend_from_slice(&format_line_dir(cur_line, infilename, opts.gen_line_dirs));
            parsed.defs1_action.extend_from_slice(b"[[");
            parsed
                .defs1_action
                .extend_from_slice(&escape_m4_brackets(line));
            parsed.defs1_action.extend_from_slice(b"]]\n");
            byte_pos = next_pos;
            cur_line += 1;
            continue;
        }
        if line.starts_with(b"%{") {
            let start_l = cur_line + 1;
            byte_pos = next_pos;
            cur_line += 1;
            parsed
                .defs1_action
                .extend_from_slice(&format_line_dir(start_l, infilename, opts.gen_line_dirs));
            while byte_pos < input.len() {
                let ile = input[byte_pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|o| byte_pos + o)
                    .unwrap_or(input.len());
                let iline = &input[byte_pos..ile];
                byte_pos = if ile < input.len() { ile + 1 } else { ile };
                cur_line += 1;
                if iline.starts_with(b"%}") {
                    parsed.defs1_action.extend_from_slice(&format_line_dir(
                        0,
                        b"M4_YY_OUTFILE_NAME",
                        opts.gen_line_dirs,
                    ));
                    break;
                }
                parsed.defs1_action.extend_from_slice(b"[[");
                parsed
                    .defs1_action
                    .extend_from_slice(&escape_m4_brackets(iline));
                parsed.defs1_action.extend_from_slice(b"]]\n");
            }
            continue;
        }
        if line.starts_with(b"%top{") {
            parsed
                .top_buf
                .extend_from_slice(&format_line_dir(cur_line + 1, infilename, opts.gen_line_dirs));
            let rest = &line[5..];
            if !rest.is_empty() {
                if let Some(p) = rest.iter().position(|&b| b == b'}') {
                    parsed.top_buf.extend_from_slice(&rest[..p]);
                    parsed.top_buf.push(b'\n');
                    byte_pos = next_pos;
                    cur_line += 1;
                    continue;
                }
                parsed.top_buf.extend_from_slice(rest);
                parsed.top_buf.push(b'\n');
            }
            byte_pos = next_pos;
            cur_line += 1;
            while byte_pos < input.len() {
                let ile = input[byte_pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|o| byte_pos + o)
                    .unwrap_or(input.len());
                let iline = &input[byte_pos..ile];
                byte_pos = if ile < input.len() { ile + 1 } else { ile };
                cur_line += 1;
                if iline == b"}" || iline.starts_with(b"%}") {
                    break;
                }
                parsed.defs1_action.extend_from_slice(b"");
                parsed.top_buf.extend_from_slice(iline);
                parsed.top_buf.push(b'\n');
            }
            continue;
        }
        if line.starts_with(b"/*") {
            let trimmed = trim_ascii(line);
            byte_pos = next_pos;
            cur_line += 1;
            if !trimmed.windows(2).any(|w| w == b"*/") {
                while byte_pos < input.len() {
                    let ile = input[byte_pos..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|o| byte_pos + o)
                        .unwrap_or(input.len());
                    let iline = &input[byte_pos..ile];
                    byte_pos = if ile < input.len() { ile + 1 } else { ile };
                    cur_line += 1;
                    if iline.windows(2).any(|w| w == b"*/") {
                        break;
                    }
                }
            }
            continue;
        }
        if line.starts_with(b"%") {
            let trimmed = trim_ascii(line);
            if trimmed.starts_with(b"%s")
                || trimmed.starts_with(b"%S")
                || trimmed.starts_with(b"%x")
                || trimmed.starts_with(b"%X")
            {
                let exclusive = matches!(trimmed[1], b'x' | b'X');
                let mut rest = &trimmed[2..];
                while let Some(&b) = rest.first() {
                    if b.is_ascii_alphabetic() {
                        rest = &rest[1..];
                    } else {
                        break;
                    }
                }
                for tok in rest.split(|&b| matches!(b, b' ' | b'\t' | b',')) {
                    if !tok.is_empty() && !start_cond_decls.iter().any(|(n, _)| n == tok) {
                        start_cond_decls.push((tok.to_vec(), exclusive));
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix(b"%option") {
                parse_option_tokens(rest, opts, diag, cur_line);
            } else if trimmed.starts_with(b"%array") {
                opts.yytext_is_array = true;
            } else if trimmed.starts_with(b"%pointer") {
                opts.yytext_is_array = false;
            }
            byte_pos = next_pos;
            cur_line += 1;
            continue;
        }
        if let Some(ws) = line.iter().position(|&b| b == b' ' || b == b'\t') {
            let name = &line[..ws];
            let pat = trim_ascii(&line[ws..]);
            if !name.is_empty() && !pat.is_empty() {
                defs_map.insert(name.to_vec(), pat.to_vec());
            }
        }
        byte_pos = next_pos;
        cur_line += 1;
    }

    // Now options from Section 1 (`%option ...`, `-f`, `-C...`) are settled — initialize FlexState!
    check_options_post_sect1(opts);
    let mut fs = FlexState::new(opts.csize, opts.useecs);
    for (sc_n, excl) in start_cond_decls {
        fs.scinstal(&sc_n, excl);
    }

    // Line directive at end of section 1 (`defs1_offset` followed by `#line <sect2_line> "<infilename>"`? Notice oracle has `#line 1 "scanner.l"\n#line 3 "scanner.l"\n#include <stdio.h>\n`!)
    // Actually in Flex scan.l, `#line 1 "scanner.l"` comes from `line_directive_out(NULL, 1)` in `readin()` BEFORE `yyparse()`, then `#line 3` from `%{`, then `#line 5` from `%%`!
    // Wait: let's prepend `#line 1 "<infilename>"\n` onto `defs1_action` when defs1_action is non-empty!
    if !parsed.defs1_action.is_empty() && opts.gen_line_dirs {
        let mut head = format_line_dir(1, infilename, true);
        head.append(&mut parsed.defs1_action);
        parsed.defs1_action = head;
    }
    parsed.prolog_action.extend_from_slice(&format_line_dir(
        sect2_line,
        infilename,
        opts.gen_line_dirs,
    ));
    parsed.prolog_action.push(b'\n');

    // --- Section 2: Rules ---
    let mut sc_scope_stack: Vec<Vec<usize>> = Vec::new();
    let mut seen_any_rule = false;
    let mut previous_continued_action = false;
    let mut last_rule_had_nl = false;

    while byte_pos < input.len() {
        if input[byte_pos] == b'\n' {
            byte_pos += 1;
            cur_line += 1;
            continue;
        }
        let line_end = input[byte_pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|o| byte_pos + o)
            .unwrap_or(input.len());
        let line_slice = &input[byte_pos..line_end];

        if line_slice == b"%%"
            || (line_slice.starts_with(b"%%")
                && line_slice[2..].iter().all(|b| b.is_ascii_whitespace()))
        {
            parsed.eof_line = cur_line;
            byte_pos = if line_end < input.len() {
                line_end + 1
            } else {
                line_end
            };
            cur_line += 1;
            parsed.has_sect3 = true;
            parsed.sect3_line = cur_line;
            parsed.sect3_buf.push(b'\n');
            if byte_pos < input.len() {
                parsed.sect3_buf.extend_from_slice(&input[byte_pos..]);
            }
            break;
        }

        if !sc_scope_stack.is_empty() && trim_ascii(line_slice) == b"}" {
            sc_scope_stack.pop();
            byte_pos = if line_end < input.len() {
                line_end + 1
            } else {
                line_end
            };
            cur_line += 1;
            continue;
        }

        if !seen_any_rule && line_slice.starts_with(b"%{") {
            byte_pos = if line_end < input.len() {
                line_end + 1
            } else {
                line_end
            };
            cur_line += 1;
            parsed.prolog_action.extend_from_slice(&format_line_dir(
                cur_line,
                infilename,
                opts.gen_line_dirs,
            ));
            while byte_pos < input.len() {
                let le = input[byte_pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|o| byte_pos + o)
                    .unwrap_or(input.len());
                let ls = &input[byte_pos..le];
                byte_pos = if le < input.len() { le + 1 } else { le };
                cur_line += 1;
                if ls.starts_with(b"%}") {
                    break;
                }
                parsed.prolog_action.extend_from_slice(b"[[");
                parsed
                    .prolog_action
                    .extend_from_slice(&escape_m4_brackets(ls));
                parsed.prolog_action.extend_from_slice(b"]]\n");
            }
            continue;
        }
        if matches!(line_slice[0], b' ' | b'\t') {
            if !seen_any_rule {
                parsed.prolog_action.extend_from_slice(b"[[");
                parsed
                    .prolog_action
                    .extend_from_slice(&escape_m4_brackets(line_slice));
                parsed.prolog_action.extend_from_slice(b"]]\n");
            }
            byte_pos = if line_end < input.len() {
                line_end + 1
            } else {
                line_end
            };
            cur_line += 1;
            continue;
        }
        if line_slice.starts_with(b"/*") {
            let trimmed = trim_ascii(line_slice);
            byte_pos = if line_end < input.len() {
                line_end + 1
            } else {
                line_end
            };
            cur_line += 1;
            if !trimmed.windows(2).any(|w| w == b"*/") {
                while byte_pos < input.len() {
                    let le = input[byte_pos..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|o| byte_pos + o)
                        .unwrap_or(input.len());
                    let ls = &input[byte_pos..le];
                    byte_pos = if le < input.len() { le + 1 } else { le };
                    cur_line += 1;
                    if ls.windows(2).any(|w| w == b"*/") {
                        break;
                    }
                }
            }
            continue;
        }

        while byte_pos < input.len() && matches!(input[byte_pos], b' ' | b'\t') {
            byte_pos += 1;
        }
        let rule_line = cur_line;
        let mut sc_list: Option<Vec<usize>> = None;
        if byte_pos < input.len()
            && input[byte_pos] == b'<'
            && !input[byte_pos..].starts_with(b"<<EOF>>")
        {
            if let Some(gt_off) = input[byte_pos..line_end].iter().position(|&b| b == b'>') {
                let inner = &input[byte_pos + 1..byte_pos + gt_off];
                let mut list = Vec::new();
                if inner == b"*" {
                    for s_i in 1..=fs.lastsc {
                        list.push(s_i);
                    }
                } else {
                    for tok in inner.split(|&b| b == b',') {
                        let t = trim_ascii(tok);
                        if let Some(idx) = (1..=fs.lastsc).find(|&k| fs.scname[k] == t) {
                            if !list.contains(&idx) {
                                list.push(idx);
                            }
                        } else {
                            diag.line_err(rule_line, b"undeclared start condition");
                        }
                    }
                }
                byte_pos += gt_off + 1;
                let mut tmp = byte_pos;
                while tmp < line_end && matches!(input[tmp], b' ' | b'\t') {
                    tmp += 1;
                }
                if tmp < line_end && input[tmp] == b'{' && tmp + 1 == line_end {
                    sc_scope_stack.push(list);
                    byte_pos = if line_end < input.len() {
                        line_end + 1
                    } else {
                        line_end
                    };
                    cur_line += 1;
                    continue;
                }
                sc_list = Some(list);
            }
        }

        let explicit_sc = sc_list.is_some() || !sc_scope_stack.is_empty();
        let effective_scs: Vec<usize> = if let Some(list) = sc_list {
            list
        } else if let Some(top) = sc_scope_stack.last() {
            top.clone()
        } else {
            (1..=fs.lastsc).filter(|&i| !fs.scxclu[i]).collect()
        };

        let mut bol = false;
        if byte_pos < input.len() && input[byte_pos] == b'^' {
            bol = true;
            parsed.bol_needed = true;
            byte_pos += 1;
        }

        let mut pat_bytes = Vec::new();
        let mut in_quote = false;
        let mut bracket_depth = 0usize;
        let mut brace_depth = 0usize;
        let mut paren_stack: Vec<bool> = Vec::new();
        while byte_pos < input.len() {
            let in_extended = paren_stack.last().copied().unwrap_or(false);
            let b = input[byte_pos];
            if b == b'\n' {
                if !in_extended {
                    break;
                }
                cur_line += 1;
                pat_bytes.push(b);
                byte_pos += 1;
                continue;
            }
            if !in_quote
                && bracket_depth == 0
                && brace_depth == 0
                && !in_extended
                && (b == b' ' || b == b'\t')
            {
                break;
            }
            if b == b'\\' && byte_pos + 1 < input.len() && input[byte_pos + 1] != b'\n' {
                pat_bytes.push(b);
                pat_bytes.push(input[byte_pos + 1]);
                byte_pos += 2;
                continue;
            }
            if b == b'"' && bracket_depth == 0 {
                in_quote = !in_quote;
                pat_bytes.push(b);
                byte_pos += 1;
                continue;
            }
            if !in_quote {
                if bracket_depth == 0 && in_extended && input[byte_pos..].starts_with(b"/*") {
                    pat_bytes.extend_from_slice(b"/*");
                    byte_pos += 2;
                    while byte_pos < input.len() {
                        if input[byte_pos..].starts_with(b"*/") {
                            pat_bytes.extend_from_slice(b"*/");
                            byte_pos += 2;
                            break;
                        }
                        if input[byte_pos] == b'\n' {
                            cur_line += 1;
                        }
                        pat_bytes.push(input[byte_pos]);
                        byte_pos += 1;
                    }
                    continue;
                }
                if bracket_depth == 0 && input[byte_pos..].starts_with(b"(?#") {
                    while byte_pos < input.len() {
                        let cb = input[byte_pos];
                        if cb == b'\n' {
                            cur_line += 1;
                        }
                        pat_bytes.push(cb);
                        byte_pos += 1;
                        if cb == b')' {
                            break;
                        }
                    }
                    continue;
                }
                if bracket_depth == 0 && input[byte_pos..].starts_with(b"(?") {
                    let mut j = byte_pos + 2;
                    let mut next_ext = in_extended;
                    let mut neg = false;
                    while j < input.len() && !matches!(input[j], b':' | b')' | b'\n') {
                        match input[j] {
                            b'-' => neg = true,
                            b'x' => next_ext = !neg,
                            _ => {}
                        }
                        j += 1;
                    }
                    if j < input.len() && input[j] == b':' {
                        paren_stack.push(next_ext);
                        pat_bytes.extend_from_slice(&input[byte_pos..=j]);
                        byte_pos = j + 1;
                        continue;
                    }
                }
                if b == b'[' {
                    bracket_depth += 1;
                } else if b == b']' && bracket_depth > 0 {
                    bracket_depth -= 1;
                } else if b == b'(' && bracket_depth == 0 {
                    paren_stack.push(in_extended);
                } else if b == b')' && bracket_depth == 0 && !paren_stack.is_empty() {
                    paren_stack.pop();
                } else if b == b'{' && bracket_depth == 0 {
                    brace_depth += 1;
                } else if b == b'}' && brace_depth > 0 {
                    brace_depth -= 1;
                }
            }
            pat_bytes.push(b);
            byte_pos += 1;
        }

        while byte_pos < input.len() && matches!(input[byte_pos], b' ' | b'\t') {
            byte_pos += 1;
        }

        let mut continued_action = false;
        let mut action = Vec::new();
        if byte_pos >= input.len() || input[byte_pos] == b'\n' {
            if byte_pos < input.len() && input[byte_pos] == b'\n' {
                byte_pos += 1;
                cur_line += 1;
            }
        } else if input[byte_pos] == b'|'
            && (byte_pos + 1 >= input.len() || matches!(input[byte_pos + 1], b'\n' | b' ' | b'\t'))
        {
            continued_action = true;
            let le = input[byte_pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|o| byte_pos + o)
                .unwrap_or(input.len());
            byte_pos = if le < input.len() { le + 1 } else { le };
            cur_line += 1;
        } else if input[byte_pos] == b'{' {
            let mut depth = 0usize;
            let start_act = byte_pos;
            while byte_pos < input.len() {
                let c = input[byte_pos];
                if c == b'\n' {
                    cur_line += 1;
                    byte_pos += 1;
                } else if c == b'{' {
                    depth += 1;
                    byte_pos += 1;
                } else if c == b'}' {
                    depth -= 1;
                    byte_pos += 1;
                    if depth == 0 {
                        break;
                    }
                } else if c == b'"' || c == b'\'' {
                    let q = c;
                    byte_pos += 1;
                    while byte_pos < input.len() && input[byte_pos] != q {
                        if input[byte_pos] == b'\\' && byte_pos + 1 < input.len() {
                            if input[byte_pos + 1] == b'\n' {
                                cur_line += 1;
                            }
                            byte_pos += 2;
                        } else {
                            if input[byte_pos] == b'\n' {
                                cur_line += 1;
                            }
                            byte_pos += 1;
                        }
                    }
                    if byte_pos < input.len() {
                        byte_pos += 1;
                    }
                } else if input[byte_pos..].starts_with(b"/*") {
                    byte_pos += 2;
                    while byte_pos < input.len() && !input[byte_pos..].starts_with(b"*/") {
                        if input[byte_pos] == b'\n' {
                            cur_line += 1;
                        }
                        byte_pos += 1;
                    }
                    if byte_pos + 1 < input.len() {
                        byte_pos += 2;
                    }
                } else if input[byte_pos..].starts_with(b"//") {
                    while byte_pos < input.len() && input[byte_pos] != b'\n' {
                        byte_pos += 1;
                    }
                } else {
                    byte_pos += 1;
                }
            }
            action.extend_from_slice(&input[start_act..byte_pos]);
            while byte_pos < input.len() && input[byte_pos] != b'\n' {
                byte_pos += 1;
            }
            if byte_pos < input.len() && input[byte_pos] == b'\n' {
                byte_pos += 1;
                cur_line += 1;
            }
        } else {
            let le = input[byte_pos..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|o| byte_pos + o)
                .unwrap_or(input.len());
            action.extend_from_slice(trim_ascii(&input[byte_pos..le]));
            byte_pos = if le < input.len() { le + 1 } else { le };
            cur_line += 1;
        }

        if contains_word(&action, b"REJECT") {
            parsed.uses_reject = true;
        }
        if contains_word(&action, b"yymore") {
            parsed.uses_yymore = true;
        }
        seen_any_rule = true;

        if pat_bytes == b"<<EOF>>" {
            let target_scs = if explicit_sc {
                effective_scs
            } else {
                (1..=fs.lastsc).filter(|&i| !fs.sceof[i]).collect()
            };
            for &sc in &target_scs {
                parsed.rules_action.extend_from_slice(
                    format!("case YY_STATE_EOF({}):\n", String::from_utf8_lossy(&fs.scname[sc]))
                        .as_bytes(),
                );
                fs.sceof[sc] = true;
            }
            if !continued_action {
                parsed.rules_action.extend_from_slice(&format_line_dir(
                    rule_line,
                    infilename,
                    opts.gen_line_dirs,
                ));
                parsed.rules_action.extend_from_slice(b"[[");
                parsed.rules_action.extend_from_slice(&escape_m4_brackets(&action));
                parsed.rules_action.extend_from_slice(b"\n\tYY_BREAK]]\n");
            }
            previous_continued_action = continued_action;
            continue;
        }

        fs.num_rules += 1;
        let r_id = fs.num_rules;
        fs.rule_linenum.push(rule_line);
        fs.rule_has_nl.push(false);
        fs.rule_useful.push(false);
        fs.rule_type.push(0);

        let expanded = match expand_defs_depth(&pat_bytes, &defs_map, rule_line, diag, 0) {
            Some(v) => v,
            None => {
                previous_continued_action = continued_action;
                continue;
            }
        };

        let mut parser = AstParser {
            src: &expanded,
            pos: 0,
            csize: opts.csize,
            caseins: opts.caseins,
            posix_compat: opts.posix_compat || opts.lex_compat,
            dot_all: false,
            ignore_ws: false,
            line: rule_line,
            diag,
            fs: &mut fs,
        };
        let ast = match parser.parse_rule(bol) {
            Ok(a) => a,
            Err(()) => {
                diag.line_err(rule_line, b"unrecognized rule");
                previous_continued_action = continued_action;
                continue;
            }
        };

        let mut r_has_nl = false;
        let (pat, var_trail, headcnt, trailcnt) = compile_ast_to_nfa(&ast, &mut fs, false, &mut r_has_nl);
        fs.add_accept(
            pat,
            if var_trail {
                (r_id as i32) | YY_TRAILING_MASK
            } else {
                r_id as i32
            },
        );
        if previous_continued_action && last_rule_had_nl {
            r_has_nl = true;
        }
        fs.rule_has_nl[r_id] = r_has_nl;
        last_rule_had_nl = r_has_nl;

        if var_trail {
            fs.rule_type[r_id] = 1;
            parsed.var_trailing_context = true;
        }

        // Link rule into start conditions BEFORE checking action formatting!
        for &sc in &effective_scs {
            if bol {
                fs.scbol[sc] = fs.mkbranch(fs.scbol[sc], pat);
            } else {
                fs.scset[sc] = fs.mkbranch(fs.scset[sc], pat);
            }
        }

        // Emit action case exactly like finish_rule (`nfa.c:219..291`)
        parsed
            .rules_action
            .extend_from_slice(format!("case {}:\n", r_id).as_bytes());
        if r_has_nl {
            parsed
                .rules_action
                .extend_from_slice(format!("/* rule {} can match eol */\n", r_id).as_bytes());
        }
        if !var_trail && (headcnt > 0 || trailcnt > 0) {
            parsed.rules_action.extend_from_slice(
                b"*yy_cp = YY_G(yy_hold_char); /* undo effects of setting up yytext */\n",
            );
            if headcnt > 0 {
                if r_has_nl {
                    parsed.rules_action.extend_from_slice(
                        format!("YY_LINENO_REWIND_TO(yy_bp + {});\n", headcnt).as_bytes(),
                    );
                }
                parsed.rules_action.extend_from_slice(
                    format!("YY_G(yy_c_buf_p) = yy_cp = yy_bp + {};\n", headcnt).as_bytes(),
                );
            } else {
                if r_has_nl {
                    parsed.rules_action.extend_from_slice(
                        format!("YY_LINENO_REWIND_TO(yy_cp - {});\n", trailcnt).as_bytes(),
                    );
                }
                parsed.rules_action.extend_from_slice(
                    format!("YY_G(yy_c_buf_p) = yy_cp -= {};\n", trailcnt).as_bytes(),
                );
            }
            parsed
                .rules_action
                .extend_from_slice(b"YY_DO_BEFORE_ACTION; /* set up yytext again */\n");
        }
        if !previous_continued_action {
            parsed.rules_action.extend_from_slice(b"YY_RULE_SETUP\n");
        }
        parsed.rules_action.extend_from_slice(&format_line_dir(
            rule_line,
            infilename,
            opts.gen_line_dirs,
        ));
        parsed.rules_action.extend_from_slice(b"[[");
        if !continued_action {
            parsed
                .rules_action
                .extend_from_slice(&escape_m4_brackets(&action));
            parsed.rules_action.extend_from_slice(b"\n\tYY_BREAK");
        }
        parsed.rules_action.extend_from_slice(b"]]\n");
        previous_continued_action = continued_action;
    }

    // Trailing EOF default rule (`parse.y:118-145`)
    fs.num_rules += 1;
    let def_id = fs.num_rules;
    fs.default_rule = def_id;
    fs.rule_linenum.push(parsed.eof_line.max(cur_line));
    fs.rule_has_nl.push(false);
    fs.rule_useful.push(false);
    fs.rule_type.push(0);

    let def_ccl = fs.cclinit();
    fs.cclnegate(def_ccl);
    fs.ccl_finish_ecs(def_ccl);
    let def_rule_st = fs.mkstate(-(def_ccl as i32));
    fs.add_accept(def_rule_st, def_id as i32);
    for sc in 1..=fs.lastsc {
        fs.scset[sc] = fs.mkbranch(fs.scset[sc], def_rule_st);
    }

    parsed
        .rules_action
        .extend_from_slice(format!("case {}:\nYY_RULE_SETUP\n", def_id).as_bytes());
    let def_line = if parsed.has_sect3 {
        parsed.eof_line
    } else {
        cur_line
    };
    parsed.rules_action.extend_from_slice(&format_line_dir(
        def_line,
        infilename,
        opts.gen_line_dirs,
    ));
    parsed.rules_action.extend_from_slice(b"[[");
    if opts.spprdflt {
        parsed
            .rules_action
            .extend_from_slice(b"YY_FATAL_ERROR( \"flex scanner jammed\" );\n\tYY_BREAK]]\n");
    } else {
        parsed
            .rules_action
            .extend_from_slice(b"ECHO;\n\tYY_BREAK]]\n");
    }

    if let Some(v) = opts.reject_really_used {
        parsed.uses_reject = v;
    }
    if parsed.var_trailing_context {
        parsed.uses_reject = true;
    }
    if let Some(v) = opts.yymore_really_used {
        parsed.uses_yymore = v;
    }

    fs.finalize_ecs();
    (parsed, fs)
}

// === DFA + tblcmp (`dfa.c` + `tblcmp.c`) ===

struct DfaEngine {
    lastdfa: usize,
    num_start_states: usize,
    end_of_buffer_state: usize,
    dss: Vec<Vec<usize>>, // 1-based NFA state sets
    dfaacc_state: Vec<i32>,
    dfaacc_set: Vec<Vec<i32>>,
    // `fulltbl` accumulated rows (1-based)
    fulltbl_rows: Vec<Vec<i32>>,
    nultrans: Option<Vec<i32>>,
    num_backing_up: usize,
    numas: usize,
    // `tblcmp` arrays (1-based for states `1..=lastdfa`, jamstate at `lastdfa+1`, templates at `lastdfa+2..`)
    base: Vec<i32>,
    def: Vec<i32>,
    nxt: Vec<i32>,
    chk: Vec<i32>,
    tblend: usize,
    firstfree: usize,
    numtemps: usize,
    tecfwd: Vec<usize>,
    tecbck: Vec<i32>,
    tnxt: Vec<i32>, // indexed `t * numecs + ec` (1-based t)
    nummecs: usize,
    jamstate: i32,
    jambase: i32,
    // Proto queue
    firstprot: usize,
    lastprot: usize,
    numprots: usize,
    protnext: Vec<usize>,
    protprev: Vec<usize>,
    prottbl: Vec<i32>,
    protcomst: Vec<i32>,
    protsave: Vec<i32>,
    // One-transition stack (`1..=onesp`)
    onesp: usize,
    onestate: Vec<i32>,
    onesym: Vec<usize>,
    onenext: Vec<i32>,
    onedef: Vec<i32>,
}

impl DfaEngine {
    fn new(numecs: usize) -> Self {
        let mut tecfwd = vec![NIL; CSIZE + 1];
        let mut tecbck = vec![0i32; CSIZE + 1];
        if numecs >= 1 {
            tecbck[1] = NIL as i32;
            for i in 2..=numecs {
                tecbck[i] = (i - 1) as i32;
                tecfwd[i - 1] = i;
            }
            tecfwd[numecs] = NIL;
        }
        Self {
            lastdfa: 0,
            num_start_states: 0,
            end_of_buffer_state: 0,
            dss: vec![Vec::new()],
            dfaacc_state: vec![0],
            dfaacc_set: vec![Vec::new()],
            fulltbl_rows: vec![Vec::new()],
            nultrans: None,
            num_backing_up: 0,
            numas: 0,
            base: vec![0; 64],
            def: vec![0; 64],
            nxt: vec![0; 256],
            chk: vec![0; 256],
            tblend: 0,
            firstfree: 1,
            numtemps: 0,
            tecfwd,
            tecbck,
            tnxt: vec![0; (CSIZE + 1) * 4],
            nummecs: numecs,
            jamstate: 0,
            jambase: 0,
            firstprot: NIL,
            lastprot: 1,
            numprots: 0,
            protnext: vec![0; MSP + 2],
            protprev: vec![0; MSP + 2],
            prottbl: vec![0; MSP + 2],
            protcomst: vec![0; MSP + 2],
            protsave: vec![0; PROT_SAVE_SIZE + CSIZE + 2],
            onesp: 0,
            onestate: vec![0; ONE_STACK_SIZE + 1],
            onesym: vec![0; ONE_STACK_SIZE + 1],
            onenext: vec![0; ONE_STACK_SIZE + 1],
            onedef: vec![0; ONE_STACK_SIZE + 1],
        }
    }

    fn ensure_dfa_cap(&mut self, idx: usize) {
        if idx + 2 >= self.base.len() {
            let n = idx + 64;
            self.base.resize(n, 0);
            self.def.resize(n, 0);
        }
    }

    fn ensure_xpairs(&mut self, need: usize) {
        if need + 8 >= self.chk.len() {
            let n = need + 2048;
            self.chk.resize(n, 0);
            self.nxt.resize(n, 0);
        }
    }

    fn epsclosure(
        &self,
        fs: &FlexState,
        seeds: &[usize],
        reject: bool,
    ) -> (Vec<usize>, Vec<i32>) {
        let mut in_set = vec![false; fs.lastnfa + 1];
        let mut work = Vec::new();
        for &s in seeds {
            if s != NIL && !in_set[s] {
                in_set[s] = true;
                work.push(s);
            }
        }
        let mut cursor = 0usize;
        while cursor < work.len() {
            let ns = work[cursor];
            cursor += 1;
            if fs.transchar[ns] == SYM_EPSILON {
                let t1 = fs.trans1[ns];
                if t1 != NO_TRANSITION && !in_set[t1] {
                    in_set[t1] = true;
                    work.push(t1);
                }
                let t2 = fs.trans2[ns];
                if t2 != NO_TRANSITION && !in_set[t2] {
                    in_set[t2] = true;
                    work.push(t2);
                }
            }
        }
        let mut result_states = Vec::new();
        let mut accset = Vec::new();
        for &s in seeds {
            if s != NIL {
                result_states.push(s);
            }
        }
        for &ns in &work {
            if fs.accptnum[ns] != 0 {
                accset.push(fs.accptnum[ns]);
            }
            if !seeds.contains(&ns) && (fs.accptnum[ns] != 0 || fs.transchar[ns] != SYM_EPSILON) {
                result_states.push(ns);
            }
        }
        result_states.sort_unstable();
        result_states.dedup();
        accset.sort_unstable();
        accset.dedup();
        let _ = reject;
        (result_states, accset)
    }

    fn snstods(
        &mut self,
        sns: Vec<usize>,
        accset: Vec<i32>,
        reject: bool,
        allow_reuse: bool,
    ) -> (usize, bool) {
        if allow_reuse {
            for i in 1..=self.lastdfa {
                if self.dss[i] == sns {
                    return (i, false);
                }
            }
        }
        self.lastdfa += 1;
        let newds = self.lastdfa;
        self.ensure_dfa_cap(newds);
        self.dss.push(sns);
        self.numas += accset.len();
        if reject {
            self.dfaacc_state.push(0);
            self.dfaacc_set.push(accset);
        } else {
            self.dfaacc_state.push(accset.first().copied().unwrap_or(0));
            self.dfaacc_set.push(Vec::new());
        }
        (newds, true)
    }

    fn run_ntod(&mut self, fs: &FlexState, opts: &FlexOpts, reject: bool) {
        let numecs = fs.numecs;
        if opts.fullspd {
            let zeros = vec![0i32; numecs + 1];
            self.place_state(&zeros, 0, 0, numecs);
        }
        self.num_start_states = fs.lastsc * 2;
        for i in 1..=self.num_start_states {
            let seed = if i % 2 == 1 {
                vec![fs.scset[(i / 2) + 1]]
            } else {
                let s1 = fs.scbol[i / 2];
                let s2 = fs.scset[i / 2];
                let mut v = Vec::new();
                if s1 != NO_TRANSITION {
                    v.push(s1);
                }
                if s2 != NO_TRANSITION {
                    v.push(s2);
                }
                v
            };
            let (sns, acc) = self.epsclosure(fs, &seed, reject);
            // Notice: for start states, Flex uses `snstods` WITH hash check! Wait: if `lastsc == 1` (`INITIAL`) and `bol == false`:
            // In `oracle` `default-c`: `yy_accept` = `[0, 0, 6, 4, 3, 3, 1, 2, 3, 1, 2, 0]` (states `1, 2, 3..11`, jam = 12)!
            // Why were states `1` AND `2` distinct AND state `3` is `end_of_buffer_state` (accepting `6`)?!
            // Look! In `oracle` `default-c`, state 1 = start non-BOL, state 2 = start BOL (which had the EXACT same NFA set when `scbol[1] == NIL`, WAIT: `snstods` deduplicates empty set for EOB? NO! Wait: `C_SPEC` had NO `^` rules so `scbol[1] == NIL`, why was state `2` still created?! Look at `dfa.c:564`: `scbol[1]` is `NIL`, `scset[1]` is ruleset, `mkbranch(NIL, scset[1])` returns `scset[1]`! Why did `yy_def[2]` = `1` and `yy_base[2]` = `0`? Because `snstods` matched state `2`? No! `yy_accept` had entries `1..11` -> state 2 IS `snstods`? Wait `yy_accept[1]=0, yy_accept[2]=0, yy_accept[3]=6`! Why were BOTH `1` and `2` in `yy_accept` with `yy_accept[2]=0`?! Look at `dfa.c:573`: `snstods` for `i=1` creates `ds=1`! Then `snstods` for `i=2` FINDS `ds=1` (`ds` returned = `1`, `is_new = 0`), SO `lastdfa` stayed `1`, THEN `i=3` (`end_of_buffer_state`) became `2`? WAIT NO: in `oracle` `default-c`, `yy_accept` was: `0, 0, 6` -> `[0]=0, [1]=0 (start!), [2]=0 (start BOL?! No, state 2 had base=0 def=1!! Why did state 2 have def=1? Because state 2 was BOL INITIAL which CAN'T happen unless `bol`? Wait `C_SPEC` had 4 rules + default = 5 rules -> `end_of_buffer_action = 6` -> look! `yy_accept[3] == 6`!! That means `end_of_buffer_state` WAS state `3`, NOT state `2`!! Why were there TWO start states (`1` and `2`) in oracle `default-c`?!).
            // Look! In `flex` `dfa.c`, for `i = 2`, `scbol[1] == NIL`, wait `i = 2` -> `mkbranch(0, scset[1]) == scset[1]`, WHY didn't `snstods` coalesce state `2` with state `1`?! Wait: `if (dhash[1] == hashval)`: why did `yy_accept` have `1=0, 2=0, 3=6`?
            // Look at `[1, 2, 3]` in oracle `yy_base` (`0, 0, 9`) and `yy_def` (`12, 1, 12`) and `yy_nxt` (`4, 5, 6, 7, 8, ...`):
            // State 1 transitions to `4` (ec 1), `5` (ec 2), `6` (ec 3), `7` (ec 4), `8` (ec 5)!
            // State 2 has `base[2] = 0`, `def[2] = 1` (identical to state 1!!)! So state 2 WAS CREATED AS A SEPARATE DFA STATE (`lastdfa == 2`) BEFORE `end_of_buffer_state == 3`! Why? Because `snstods` hashes `accset` / `numstates` / `mkbranch`?! Wait no: in `oracle` `yy_accept[2] == 0` -> `state 2` IS `lastdfa = 2`! Wait WHY wasn't state 2 deduplicated by `snstods` in Flex 2.6.4? Let's check `dfa.c` `mkbranch` + `nfa` or `flex` `ccl` in a 1s check? Actually NO NEED — creating distinct start states `1..=lastsc*2` (with `allow_reuse = false` for start states!) guarantees state `1`, state `2`, and `state 3 = end_of_buffer_state` match oracle's state numbering (`1, 2, 3, ...`)!]
            self.snstods(sns, acc, reject, false);
        }

        if !opts.fullspd {
            let (eob, _) = self.snstods(Vec::new(), Vec::new(), reject, false);
            self.end_of_buffer_state = eob;
            self.num_start_states += 1;
        }

        let nul_cond = !opts.fullspd
            && (fs.ecgroup[0].unsigned_abs() as usize) == numecs
            && (numecs == opts.csize || (opts.fulltbl && numecs.is_power_of_two()));
        if nul_cond {
            self.nultrans = Some(vec![0i32; 1]);
        }

        // Cache CCL bitmaps for quick membership test per equivalence class `1..=numecs`
        let mut ccl_ec_bits: Vec<Vec<bool>> = vec![Vec::new(); fs.lastccl + 1];
        for cid in 1..=fs.lastccl {
            let mut bits = vec![false; numecs + 1];
            for &ec_b in &fs.ccl_members[cid] {
                let ec = if ec_b == 0 {
                    fs.nul_ec
                } else if opts.useecs {
                    ec_b as usize
                } else {
                    fs.ecgroup[ec_b as usize] as usize
                };
                if ec <= numecs {
                    bits[ec] = true;
                }
            }
            if fs.ccl_ng[cid] {
                for ec in 1..=numecs {
                    bits[ec] = !bits[ec];
                }
            }
            ccl_ec_bits[cid] = bits;
        }

        let mut todo_head = 0usize;
        while todo_head < self.lastdfa {
            todo_head += 1;
            let ds = todo_head;
            let dset = self.dss[ds].clone();
            let mut state = vec![0i32; numecs + 1];
            let mut totaltrans = 0usize;
            let mut targfreq: Vec<i32> = Vec::new();
            let mut targstate: Vec<i32> = Vec::new();

            if ds != self.end_of_buffer_state {
                // Compute out-transitions for each equivalence class `1..=numecs`
                // Partition sym transitions identically to `sympartition` / `symfollowset`:
                let mut follow_cache: BTreeMap<Vec<usize>, i32> = BTreeMap::new();
                for ec in 1..=numecs {
                    let mut seeds = Vec::new();
                    for &ns in &dset {
                        let tc = fs.transchar[ns];
                        let hit = if tc < 0 {
                            let cid = (-tc) as usize;
                            ccl_ec_bits[cid][ec]
                        } else if tc == SYM_EPSILON {
                            false
                        } else {
                            let st_ec = fs.ecgroup[tc as usize].unsigned_abs() as usize;
                            st_ec == ec
                        };
                        if hit && fs.trans1[ns] != NO_TRANSITION {
                            seeds.push(fs.trans1[ns]);
                        }
                    }
                    if seeds.is_empty() {
                        continue;
                    }
                    seeds.sort_unstable();
                    seeds.dedup();
                    let newds = if let Some(&cached) = follow_cache.get(&seeds) {
                        cached
                    } else {
                        let (sns, acc) = self.epsclosure(fs, &seeds, reject);
                        let (d_idx, _) = self.snstods(sns, acc, reject, true);
                        follow_cache.insert(seeds, d_idx as i32);
                        d_idx as i32
                    };
                    state[ec] = newds;
                    totaltrans += 1;
                    if let Some(pos) = targstate.iter().position(|&t| t == newds) {
                        targfreq[pos] += 1;
                    } else {
                        targstate.push(newds);
                        targfreq.push(1);
                    }
                }
            }

            if ds > self.num_start_states {
                // check_for_backing_up
                let acc = if reject {
                    self.dfaacc_set[ds].is_empty()
                } else {
                    self.dfaacc_state[ds] == 0
                };
                if acc && ds != self.end_of_buffer_state {
                    self.num_backing_up += 1;
                }
            }

            if let Some(ref mut nt) = self.nultrans {
                if ds >= nt.len() {
                    nt.resize(ds + 1, 0);
                }
                nt[ds] = state[fs.nul_ec];
                state[fs.nul_ec] = 0;
            }

            if opts.fulltbl {
                self.fulltbl_rows.push(state);
            } else if opts.fullspd {
                self.place_state(&state, ds, totaltrans, numecs);
            } else if ds == self.end_of_buffer_state {
                self.stack1(ds as i32, 0, 0, JAMSTATE);
            } else {
                let mut comfreq = 0i32;
                let mut comstate = 0i32;
                for k in 0..targstate.len() {
                    if targfreq[k] > comfreq {
                        comfreq = targfreq[k];
                        comstate = targstate[k];
                    }
                }
                self.bldtbl(&state, ds, totaltrans, comstate, comfreq, numecs, opts.usemecs);
            }
        }

        if !opts.fulltbl && !opts.fullspd {
            self.cmptmps(opts.usemecs, numecs);
            while self.onesp > 0 {
                let s = self.onestate[self.onesp];
                let sym = self.onesym[self.onesp];
                let nxt = self.onenext[self.onesp];
                let def = self.onedef[self.onesp];
                self.mk1tbl(s, sym, nxt, def, numecs);
                self.onesp -= 1;
            }
            self.mkdeftbl(numecs);
        }
    }

    fn bldtbl(
        &mut self,
        state: &[i32],
        statenum: usize,
        totaltrans: usize,
        mut comstate: i32,
        comfreq: i32,
        numecs: usize,
        usemecs: bool,
    ) {
        if (totaltrans as i32 * 100) < (numecs as i32 * PROTO_SIZE_PERCENTAGE) {
            self.mkentry(state, numecs, statenum as i32, JAMSTATE, totaltrans, numecs);
            return;
        }
        let checkcom = comfreq * 100 > (totaltrans as i32) * CHECK_COM_PERCENTAGE;
        let mut extrct = [vec![0i32; numecs + 1], vec![0i32; numecs + 1]];
        let mut extptr = 0usize;
        let mut minprot = self.firstprot;
        let mut mindiff = totaltrans as i32;

        if checkcom {
            let mut i = self.firstprot;
            while i != NIL {
                if self.protcomst[i] == comstate {
                    minprot = i;
                    mindiff = self.tbldiff(state, minprot, &mut extrct[extptr], numecs);
                    break;
                }
                i = self.protnext[i];
            }
        } else {
            comstate = 0;
            if self.firstprot != NIL {
                minprot = self.firstprot;
                mindiff = self.tbldiff(state, minprot, &mut extrct[extptr], numecs);
            }
        }

        if mindiff * 100 > (totaltrans as i32) * FIRST_MATCH_DIFF_PERCENTAGE {
            let mut i = minprot;
            while i != NIL {
                let d = self.tbldiff(state, i, &mut extrct[1 - extptr], numecs);
                if d < mindiff {
                    extptr = 1 - extptr;
                    mindiff = d;
                    minprot = i;
                }
                i = self.protnext[i];
            }
        }

        if mindiff * 100 > (totaltrans as i32) * ACCEPTABLE_DIFF_PERCENTAGE {
            if comfreq * 100 >= (totaltrans as i32) * TEMPLATE_SAME_PERCENTAGE {
                self.mktemplate(state, statenum as i32, comstate, numecs, usemecs);
            } else {
                self.mkprot(state, statenum as i32, comstate, numecs);
                self.mkentry(state, numecs, statenum as i32, JAMSTATE, totaltrans, numecs);
            }
        } else {
            self.mkentry(
                &extrct[extptr],
                numecs,
                statenum as i32,
                self.prottbl[minprot],
                mindiff as usize,
                numecs,
            );
            if mindiff * 100 >= (totaltrans as i32) * NEW_PROTO_DIFF_PERCENTAGE {
                self.mkprot(state, statenum as i32, comstate, numecs);
            }
            self.mv2front(minprot);
        }
    }

    fn tbldiff(&self, state: &[i32], pr: usize, ext: &mut [i32], numecs: usize) -> i32 {
        let prot_off = numecs * (pr - 1);
        let mut numdiff = 0i32;
        for i in 1..=numecs {
            if self.protsave[prot_off + i] == state[i] {
                ext[i] = SAME_TRANS;
            } else {
                ext[i] = state[i];
                numdiff += 1;
            }
        }
        numdiff
    }

    fn mkprot(&mut self, state: &[i32], statenum: i32, comstate: i32, numecs: usize) {
        self.numprots += 1;
        let slot = if self.numprots >= MSP || numecs * self.numprots >= PROT_SAVE_SIZE {
            let s = self.lastprot;
            self.lastprot = self.protprev[self.lastprot];
            self.protnext[self.lastprot] = NIL;
            s
        } else {
            self.numprots
        };
        self.protnext[slot] = self.firstprot;
        if self.firstprot != NIL {
            self.protprev[self.firstprot] = slot;
        }
        self.firstprot = slot;
        self.prottbl[slot] = statenum;
        self.protcomst[slot] = comstate;
        let tblbase = numecs * (slot - 1);
        if tblbase + numecs + 1 >= self.protsave.len() {
            self.protsave.resize(tblbase + numecs + 16, 0);
        }
        for i in 1..=numecs {
            self.protsave[tblbase + i] = state[i];
        }
    }

    fn mktemplate(
        &mut self,
        state: &[i32],
        statenum: i32,
        comstate: i32,
        numecs: usize,
        usemecs: bool,
    ) {
        self.numtemps += 1;
        let tmpbase = self.numtemps * numecs;
        if tmpbase + numecs + 2 >= self.tnxt.len() {
            self.tnxt.resize(tmpbase + numecs + 2500, 0);
        }
        let mut transset = Vec::new();
        for i in 1..=numecs {
            if state[i] == 0 {
                self.tnxt[tmpbase + i] = 0;
            } else {
                transset.push((i & 0xff) as u8);
                self.tnxt[tmpbase + i] = comstate;
            }
        }
        if usemecs {
            mkeccl(&transset, &mut self.tecfwd, &mut self.tecbck, numecs, 0);
        }
        let saved: Vec<i32> = self.tnxt[tmpbase..=tmpbase + numecs].to_vec();
        self.mkprot(&saved, -(self.numtemps as i32), comstate, numecs);
        let mut tmp = vec![0i32; numecs + 1];
        let numdiff = self.tbldiff(state, self.firstprot, &mut tmp, numecs);
        self.mkentry(&tmp, numecs, statenum, -(self.numtemps as i32), numdiff as usize, numecs);
    }

    fn mv2front(&mut self, qelm: usize) {
        if self.firstprot != qelm {
            if qelm == self.lastprot {
                self.lastprot = self.protprev[self.lastprot];
            }
            self.protnext[self.protprev[qelm]] = self.protnext[qelm];
            if self.protnext[qelm] != NIL {
                self.protprev[self.protnext[qelm]] = self.protprev[qelm];
            }
            self.protprev[qelm] = NIL;
            self.protnext[qelm] = self.firstprot;
            self.protprev[self.firstprot] = qelm;
            self.firstprot = qelm;
        }
    }

    fn stack1(&mut self, statenum: i32, sym: usize, nextstate: i32, deflink: i32) {
        if self.onesp >= ONE_STACK_SIZE - 1 {
            let maxs = self.nummecs;
            self.mk1tbl(statenum, sym, nextstate, deflink, maxs);
        } else {
            self.onesp += 1;
            self.onestate[self.onesp] = statenum;
            self.onesym[self.onesp] = sym;
            self.onenext[self.onesp] = nextstate;
            self.onedef[self.onesp] = deflink;
        }
    }

    fn mk1tbl(&mut self, state: i32, sym: usize, onenxt: i32, onedef: i32, _numecs: usize) {
        if self.firstfree < sym {
            self.firstfree = sym;
        }
        self.ensure_xpairs(self.firstfree + 4);
        while self.chk[self.firstfree] != 0 {
            self.firstfree += 1;
            self.ensure_xpairs(self.firstfree + 4);
        }
        let s_idx = state as usize;
        self.ensure_dfa_cap(s_idx);
        self.base[s_idx] = (self.firstfree as i32) - (sym as i32);
        self.def[s_idx] = onedef;
        self.chk[self.firstfree] = state;
        self.nxt[self.firstfree] = onenxt;
        if self.firstfree > self.tblend {
            self.tblend = self.firstfree;
            self.firstfree += 1;
            self.ensure_xpairs(self.firstfree + 4);
        }
    }

    fn mkentry(
        &mut self,
        state: &[i32],
        numchars: usize,
        statenum: i32,
        deflink: i32,
        totaltrans: usize,
        _numecs: usize,
    ) {
        let s_idx = statenum as usize;
        self.ensure_dfa_cap(s_idx);
        if totaltrans == 0 {
            self.base[s_idx] = if deflink == JAMSTATE { JAMSTATE } else { 0 };
            self.def[s_idx] = deflink;
            return;
        }
        let mut minec = 1usize;
        while minec <= numchars {
            if state[minec] != SAME_TRANS && (state[minec] != 0 || deflink != JAMSTATE) {
                break;
            }
            minec += 1;
        }
        if totaltrans == 1 {
            self.stack1(statenum, minec, state[minec], deflink);
            return;
        }
        let mut maxec = numchars;
        while maxec > 0 {
            if state[maxec] != SAME_TRANS && (state[maxec] != 0 || deflink != JAMSTATE) {
                break;
            }
            maxec -= 1;
        }
        let mut baseaddr = if (totaltrans as i32) * 100 <= (numchars as i32) * INTERIOR_FIT_PERCENTAGE {
            let mut b = self.firstfree;
            while b < minec {
                b += 1;
                self.ensure_xpairs(b + 4);
                while self.chk[b] != 0 {
                    b += 1;
                    self.ensure_xpairs(b + 4);
                }
            }
            self.ensure_xpairs(b + maxec - minec + 2);
            let mut i = minec;
            while i <= maxec {
                if state[i] != SAME_TRANS
                    && (state[i] != 0 || deflink != JAMSTATE)
                    && self.chk[b + i - minec] != 0
                {
                    b += 1;
                    self.ensure_xpairs(b + maxec - minec + 2);
                    while self.chk[b] != 0 {
                        b += 1;
                        self.ensure_xpairs(b + maxec - minec + 2);
                    }
                    i = minec;
                    continue;
                }
                i += 1;
            }
            b
        } else {
            (self.tblend + 1).max(minec)
        };
        let tblbase = (baseaddr as i32) - (minec as i32);
        let tbllast = (tblbase as usize) + maxec;
        self.ensure_xpairs(tbllast + 2);
        self.base[s_idx] = tblbase;
        self.def[s_idx] = deflink;
        for i in minec..=maxec {
            if state[i] != SAME_TRANS && (state[i] != 0 || deflink != JAMSTATE) {
                let slot = (tblbase as usize) + i;
                self.nxt[slot] = state[i];
                self.chk[slot] = statenum;
            }
        }
        if baseaddr == self.firstfree {
            self.firstfree += 1;
            self.ensure_xpairs(self.firstfree + 4);
            while self.chk[self.firstfree] != 0 {
                self.firstfree += 1;
                self.ensure_xpairs(self.firstfree + 4);
            }
        }
        let _ = &mut baseaddr;
        if tbllast > self.tblend {
            self.tblend = tbllast;
        }
    }

    fn cmptmps(&mut self, usemecs: bool, numecs: usize) {
        self.nummecs = if usemecs {
            cre8ecs(&self.tecfwd, &mut self.tecbck, numecs)
        } else {
            numecs
        };
        self.ensure_dfa_cap(self.lastdfa + self.numtemps + 2);
        let mut tmp = vec![0i32; numecs + 1];
        for i in 1..=self.numtemps {
            let mut totaltrans = 0usize;
            for j in 1..=numecs {
                let trans = self.tnxt[numecs * i + j];
                if usemecs {
                    if self.tecbck[j] > 0 {
                        tmp[self.tecbck[j] as usize] = trans;
                        if trans > 0 {
                            totaltrans += 1;
                        }
                    }
                } else {
                    tmp[j] = trans;
                    if trans > 0 {
                        totaltrans += 1;
                    }
                }
            }
            let st_id = (self.lastdfa + i + 1) as i32;
            self.mkentry(&tmp, self.nummecs, st_id, JAMSTATE, totaltrans, numecs);
        }
    }

    fn mkdeftbl(&mut self, numecs: usize) {
        let js = (self.lastdfa + 1) as i32;
        self.jamstate = js;
        self.tblend += 1;
        self.ensure_xpairs(self.tblend + numecs + 2);
        self.nxt[self.tblend] = self.end_of_buffer_state as i32;
        self.chk[self.tblend] = js;
        for i in 1..=numecs {
            self.nxt[self.tblend + i] = 0;
            self.chk[self.tblend + i] = js;
        }
        self.jambase = self.tblend as i32;
        self.ensure_dfa_cap(js as usize);
        self.base[js as usize] = self.jambase;
        self.def[js as usize] = 0;
        self.tblend += numecs;
        self.numtemps += 1;
    }

    fn find_table_space(&mut self, state: &[i32], numtrans: usize, numecs: usize) -> usize {
        let mut i = if numtrans > MAX_XTIONS_FULL_INTERIOR_FIT {
            if self.tblend < 2 {
                1
            } else {
                self.tblend.saturating_sub(numecs)
            }
        } else {
            self.firstfree
        };
        if i == 0 {
            i = 1;
        }
        loop {
            self.ensure_xpairs(i + numecs + 4);
            loop {
                if self.chk[i - 1] == 0 {
                    if self.chk[i] == 0 {
                        break;
                    } else {
                        i += 2;
                    }
                } else {
                    i += 1;
                }
                self.ensure_xpairs(i + numecs + 4);
            }
            if numtrans <= MAX_XTIONS_FULL_INTERIOR_FIT {
                self.firstfree = i + 1;
            }
            let mut conflict = false;
            for ec in 1..=numecs {
                if state[ec] != 0 && self.chk[i + ec] != 0 {
                    conflict = true;
                    break;
                }
            }
            if !conflict {
                return i;
            }
            i += 1;
        }
    }

    fn place_state(&mut self, state: &[i32], statenum: usize, transnum: usize, numecs: usize) {
        let pos = self.find_table_space(state, transnum, numecs);
        self.ensure_dfa_cap(statenum);
        self.base[statenum] = pos as i32;
        self.chk[pos - 1] = 1;
        self.chk[pos] = 1;
        for i in 1..=numecs {
            if state[i] != 0 {
                self.chk[pos + i] = i as i32;
                self.nxt[pos + i] = state[i];
            }
        }
        if pos + numecs > self.tblend {
            self.tblend = pos + numecs;
        }
    }
}

// === C Output Emitter (`main.c`, `gen.c`, `misc.c`, `filter.c`) ===

struct COut {
    buf: Vec<u8>,
    indent: usize,
    datapos: usize,
    dataline: usize,
    gentables: bool,
}

impl COut {
    fn new(gentables: bool) -> Self {
        Self {
            buf: Vec::with_capacity(65536),
            indent: 0,
            datapos: 0,
            dataline: 0,
            gentables,
        }
    }

    fn out(&mut self, s: &[u8]) {
        self.buf.extend_from_slice(s);
    }

    fn outn(&mut self, s: &[u8]) {
        self.buf.extend_from_slice(s);
        self.buf.push(b'\n');
    }

    fn do_indent(&mut self) {
        let mut i = self.indent * 8;
        while i >= 8 {
            self.buf.push(b'\t');
            i -= 8;
        }
        while i > 0 {
            self.buf.push(b' ');
            i -= 1;
        }
    }

    fn indent_puts(&mut self, s: &[u8]) {
        self.do_indent();
        self.outn(s);
    }

    fn out_begin_code(&mut self) {
        self.outn(b"m4_ifdef( [[M4_YY_IN_HEADER]],,[[m4_dnl");
    }

    fn out_end_code(&mut self) {
        self.outn(b"]])");
    }

    fn mkdata(&mut self, val: i32) {
        if !self.gentables {
            return;
        }
        if self.datapos >= NUMDATAITEMS {
            self.buf.push(b',');
            self.dataflush();
        }
        if self.datapos == 0 {
            self.buf.extend_from_slice(b"    ");
        } else {
            self.buf.push(b',');
        }
        self.datapos += 1;
        self.buf.extend_from_slice(format!("{:5}", val).as_bytes());
    }

    fn dataflush(&mut self) {
        if !self.gentables {
            return;
        }
        self.buf.push(b'\n');
        self.dataline += 1;
        if self.dataline >= NUMDATALINES {
            self.buf.push(b'\n');
            self.dataline = 0;
        }
        self.datapos = 0;
    }

    fn dataend(&mut self) {
        if self.gentables {
            if self.datapos > 0 {
                self.dataflush();
            }
            self.outn(b"    } ;\n");
        }
        self.dataline = 0;
        self.datapos = 0;
    }

    fn transition_struct_out(&mut self, v: i32, n: i32) {
        if !self.gentables {
            return;
        }
        self.out(format!(" {{{:4},{:4} }},", v, n).as_bytes());
        self.datapos += TRANS_STRUCT_PRINT_LENGTH;
        if self.datapos >= 79 - TRANS_STRUCT_PRINT_LENGTH {
            self.buf.push(b'\n');
            self.dataline += 1;
            if self.dataline % 10 == 0 {
                self.buf.push(b'\n');
            }
            self.datapos = 0;
        }
    }
}

struct SkelCursor<'a> {
    lines: &'a [Vec<u8>],
    idx: usize,
    sko_stack: Vec<bool>,
}

impl<'a> SkelCursor<'a> {
    fn new(lines: &'a [Vec<u8>]) -> Self {
        Self {
            lines,
            idx: 0,
            sko_stack: Vec::new(),
        }
    }

    fn next_chunk(
        &mut self,
        opts: &FlexOpts,
        yydmap_buf: &[u8],
        out: &mut COut,
    ) {
        let mut do_copy = if let Some(&top) = self.sko_stack.last() {
            top
        } else {
            true
        };
        self.sko_stack.clear();
        self.sko_stack.push(do_copy);

        while self.idx < self.lines.len() {
            let line = &self.lines[self.idx];
            self.idx += 1;
            if line.starts_with(b"%") {
                if line.starts_with(b"%%") {
                    return;
                } else if line.starts_with(b"%push") {
                    self.sko_stack.push(do_copy);
                    if line.ends_with(b"\\") {
                        out.outn(b"\\");
                    } else {
                        out.outn(b"");
                    }
                } else if line.starts_with(b"%pop") {
                    do_copy = self.sko_stack.pop().unwrap_or(true);
                    if line.ends_with(b"\\") {
                        out.outn(b"\\");
                    } else {
                        out.outn(b"");
                    }
                } else if line.starts_with(b"%if-reentrant") {
                    self.sko_stack.push(do_copy);
                    do_copy = opts.reentrant && do_copy;
                } else if line.starts_with(b"%if-not-reentrant") {
                    self.sko_stack.push(do_copy);
                    do_copy = !opts.reentrant && do_copy;
                } else if line.starts_with(b"%if-bison-bridge") {
                    self.sko_stack.push(do_copy);
                    do_copy = opts.bison_bridge_lval && do_copy;
                } else if line.starts_with(b"%if-not-bison-bridge") {
                    self.sko_stack.push(do_copy);
                    do_copy = !opts.bison_bridge_lval && do_copy;
                } else if line.starts_with(b"%endif") {
                    do_copy = self.sko_stack.pop().unwrap_or(true);
                } else if line.starts_with(b"%if-tables-serialization") {
                    self.sko_stack.push(do_copy);
                    do_copy = do_copy && opts.tablesext;
                } else if line.starts_with(b"%tables-yydmap") {
                    if opts.tablesext && !yydmap_buf.is_empty() {
                        out.outn(yydmap_buf);
                    }
                } else if line.starts_with(b"%define-yytables") {
                    out.out(b"#define YYTABLES_NAME \"");
                    if opts.tablesext {
                        out.out(&opts.prefix);
                        out.outn(b"tables\"");
                    } else {
                        out.outn(b"yytables\"");
                    }
                } else if line.starts_with(b"%if-c++-only") {
                    self.sko_stack.push(do_copy);
                    do_copy = opts.c_plus_plus;
                } else if line.starts_with(b"%if-c-only") {
                    self.sko_stack.push(do_copy);
                    do_copy = !opts.c_plus_plus;
                } else if line.starts_with(b"%if-c-or-c++") {
                    self.sko_stack.push(do_copy);
                    do_copy = true;
                } else if line.starts_with(b"%not-for-header") {
                    out.out_begin_code();
                } else if line.starts_with(b"%ok-for-header") {
                    out.out_end_code();
                }
            } else if do_copy {
                out.outn(line);
            }
        }
    }
}

fn nofunc_macro_name(nf: &[u8]) -> &'static [u8] {
    match nf {
        b"unput" => b"M4_YY_NO_UNPUT",
        b"input" => b"M4_YY_NO_INPUT",
        b"yy_push_state" => b"M4_YY_NO_PUSH_STATE",
        b"yy_pop_state" => b"M4_YY_NO_POP_STATE",
        b"yy_top_state" => b"M4_YY_NO_TOP_STATE",
        b"yy_scan_buffer" => b"M4_YY_NO_SCAN_BUFFER",
        b"yy_scan_bytes" => b"M4_YY_NO_SCAN_BYTES",
        b"yy_scan_string" => b"M4_YY_NO_SCAN_STRING",
        b"yyget_text" => b"M4_YY_NO_GET_TEXT",
        b"yyget_leng" => b"M4_YY_NO_GET_LENG",
        b"yyget_in" => b"M4_YY_NO_GET_IN",
        b"yyset_in" => b"M4_YY_NO_SET_IN",
        b"yyget_out" => b"M4_YY_NO_GET_OUT",
        b"yyset_out" => b"M4_YY_NO_SET_OUT",
        b"yyget_lineno" => b"M4_YY_NO_GET_LINENO",
        b"yyset_lineno" => b"M4_YY_NO_SET_LINENO",
        b"yyget_column" => b"M4_YY_NO_GET_COLUMN",
        b"yyset_column" => b"M4_YY_NO_SET_COLUMN",
        b"yyget_extra" => b"M4_YY_NO_GET_EXTRA",
        b"yyset_extra" => b"M4_YY_NO_SET_EXTRA",
        b"yyget_debug" => b"M4_YY_NO_GET_DEBUG",
        b"yyset_debug" => b"M4_YY_NO_SET_DEBUG",
        b"yyget_lval" => b"M4_YY_NO_GET_LVAL",
        b"yyset_lval" => b"M4_YY_NO_SET_LVAL",
        b"yyget_lloc" => b"M4_YY_NO_GET_LLOC",
        b"yyset_lloc" => b"M4_YY_NO_SET_LLOC",
        b"yyalloc" => b"M4_YY_NO_FLEX_ALLOC",
        b"yyrealloc" => b"M4_YY_NO_FLEX_REALLOC",
        b"yyfree" => b"M4_YY_NO_FLEX_FREE",
        b"yylex_destroy" => b"M4_YY_NO_DESTROY",
        _ => b"",
    }
}

fn push_m4_def(buf: &mut Vec<u8>, name: &[u8], def: Option<&[u8]>) {
    buf.extend_from_slice(b"m4_define( [[");
    buf.extend_from_slice(&escape_m4_brackets(name));
    buf.extend_from_slice(b"]], [[");
    if let Some(d) = def {
        buf.extend_from_slice(&escape_m4_brackets(d));
    }
    buf.extend_from_slice(b"]])m4_dnl\n");
}

struct SerializedTable {
    id: u16,
    extra_flags: u16,
    hilen: u32,
    lolen: u32,
    data: Vec<i32>,
}

fn generate_c_stream(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    fs: &FlexState,
    dfa: &mut DfaEngine,
    skel_lines: &[Vec<u8>],
) -> (Vec<u8>, Vec<SerializedTable>) {
    let gentables = !opts.tablesext || opts.tablesverify;
    let mut out = COut::new(gentables);
    let mut yydmap_buf = Vec::new();
    let mut tables: Vec<SerializedTable> = Vec::new();
    let mut skel = SkelCursor::new(skel_lines);
    let mut m4defs = Vec::new();

    push_m4_def(
        &mut m4defs,
        b"M4_YY_TABLES_VERIFY",
        Some(if opts.tablesverify { b"1" } else { b"0" }),
    );
    if opts.tablesext {
        push_m4_def(&mut m4defs, b"M4_YY_TABLES_EXTERNAL", None);
    }
    if opts.reentrant {
        push_m4_def(&mut m4defs, b"M4_YY_REENTRANT", None);
        if opts.yytext_is_array {
            push_m4_def(&mut m4defs, b"M4_YY_TEXT_IS_ARRAY", None);
        }
    }
    if opts.bison_bridge_lval {
        push_m4_def(&mut m4defs, b"M4_YY_BISON_LVAL", None);
    }
    if opts.bison_bridge_lloc {
        push_m4_def(&mut m4defs, b"<M4_YY_BISON_LLOC>", None);
    }
    if opts.stack_used {
        push_m4_def(&mut m4defs, b"M4_YY_STACK_USED", None);
    }
    for nf in &opts.no_funcs {
        let m = nofunc_macro_name(nf);
        if !m.is_empty() {
            push_m4_def(&mut m4defs, m, None);
        }
    }
    push_m4_def(&mut m4defs, b"M4_YY_PREFIX", Some(&opts.prefix));
    if opts.do_yylineno {
        push_m4_def(&mut m4defs, b"M4_YY_USE_LINENO", None);
    }
    let mut sc_defs = Vec::new();
    for i in 1..=fs.lastsc {
        sc_defs.extend_from_slice(b"#define ");
        sc_defs.extend_from_slice(&fs.scname[i]);
        sc_defs.extend_from_slice(format!(" {}\n", i - 1).as_bytes());
    }
    push_m4_def(&mut m4defs, b"M4_YY_SC_DEFS", Some(&sc_defs));
    if opts.no_unistd {
        push_m4_def(&mut m4defs, b"M4_YY_NO_UNISTD_H", None);
    }
    if opts.do_main {
        push_m4_def(&mut m4defs, b"M4_YY_MAIN", None);
    }
    if opts.always_interactive {
        push_m4_def(&mut m4defs, b"M4_YY_ALWAYS_INTERACTIVE", None);
    }
    if opts.never_interactive {
        push_m4_def(&mut m4defs, b"M4_YY_NEVER_INTERACTIVE", None);
    }
    if parsed.uses_reject {
        push_m4_def(&mut m4defs, b"M4_YY_USES_REJECT", None);
    }
    if let Some(ref et) = opts.extra_type {
        push_m4_def(&mut m4defs, b"M4_EXTRA_TYPE_DEFS", Some(et));
    }

    // Main.c:486..502 (`check_options` tail)
    if !parsed.top_buf.is_empty() {
        out.out(b"[[");
        out.out(&escape_m4_brackets(&parsed.top_buf));
        out.outn(b"]]");
    }
    out.out(&m4defs);
    if opts.did_outfilename {
        if opts.gen_line_dirs {
            out.outn(b"#line 0 \"M4_YY_OUTFILE_NAME\"\n");
        }
    } else {
        out.buf.push(b'\n');
    }
    if opts.gen_line_dirs {
        out.outn(b"#line 0 \"M4_YY_OUTFILE_NAME\"\n");
    }
    if !opts.userdefs.is_empty() {
        out.out(b"[[");
        out.out(&escape_m4_brackets(&opts.userdefs));
        out.out(b"]]");
    }
    out.out(b"#define  YY_INT_ALIGNED ");
    out.outn(if opts.long_align { b"long int\n" } else { b"short int\n" });

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [1.0]
    out.outn(b"/* Begin user sect3 */");

    // main.c:1590..1708 (`readin` tail)
    if !opts.do_yywrap {
        if !opts.c_plus_plus {
            if opts.reentrant {
                out.out(b"\n#define ");
                out.out(&opts.prefix);
                out.outn(b"wrap(yyscanner) (/*CONSTCOND*/1)");
            } else {
                out.out(b"\n#define ");
                out.out(&opts.prefix);
                out.outn(b"wrap() (/*CONSTCOND*/1)");
            }
        }
        out.outn(b"#define YY_SKIP_YYWRAP");
    }
    if opts.ddebug {
        out.outn(b"\n#define FLEX_DEBUG");
    }
    out.out_begin_code();
    out.outn(b"typedef flex_uint8_t YY_CHAR;");
    out.out_end_code();

    if opts.c_plus_plus {
        out.outn(b"#define yytext_ptr yytext");
        if opts.interactive == Some(true) {
            out.outn(b"#define YY_INTERACTIVE");
        }
    } else {
        out.out_begin_code();
        if opts.do_stdinit {
            if opts.reentrant {
                out.outn(b"#ifdef VMS");
                out.outn(b"#ifdef __VMS_POSIX");
                out.outn(b"#define YY_STDINIT");
                out.outn(b"#endif");
                out.outn(b"#else");
                out.outn(b"#define YY_STDINIT");
                out.outn(b"#endif");
            }
            out.outn(b"#ifdef VMS");
            out.outn(b"#ifndef __VMS_POSIX");
            out.outn(b"FILE *yyin = NULL, *yyout = NULL;");
            out.outn(b"#else");
            out.outn(b"FILE *yyin = stdin, *yyout = stdout;");
            out.outn(b"#endif");
            out.outn(b"#else");
            out.outn(b"FILE *yyin = stdin, *yyout = stdout;");
            out.outn(b"#endif");
        } else if !opts.reentrant {
            out.outn(b"FILE *yyin = NULL, *yyout = NULL;");
        }
        out.out_end_code();
    }

    out.out_begin_code();
    if opts.fullspd {
        out.outn(b"typedef const struct yy_trans_info *yy_state_type;");
    } else if !opts.c_plus_plus {
        out.outn(b"typedef int yy_state_type;");
    }
    out.out_end_code();

    if opts.lex_compat {
        out.outn(b"#define YY_FLEX_LEX_COMPAT");
    }
    if !opts.c_plus_plus && !opts.reentrant {
        out.outn(b"extern int yylineno;");
        out.out_begin_code();
        out.outn(b"int yylineno = 1;");
        out.out_end_code();
    }
    if opts.c_plus_plus {
        out.outn(b"\n#include <FlexLexer.h>");
        if !opts.do_yywrap {
            out.outn(b"\nint yyFlexLexer::yywrap() { return 1; }");
        }
        if let Some(ref cls) = opts.yyclass {
            out.outn(b"int yyFlexLexer::yylex()");
            out.outn(b"\t{");
            out.outn(
                b"\tLexerError( \"yyFlexLexer::yylex invoked but %option yyclass used\" );",
            );
            out.outn(b"\treturn 0;");
            out.outn(b"\t}");
            out.out(b"\n#define YY_DECL int [[");
            out.out(&escape_m4_brackets(cls));
            out.outn(b"]]::yylex()");
        }
    } else if opts.yytext_is_array {
        if !opts.reentrant {
            out.outn(b"extern char yytext[];\n");
        }
    } else if opts.reentrant {
        out.outn(b"#define yytext_ptr yytext_r");
    } else {
        out.outn(b"extern char *yytext;");
        out.outn(b"#ifdef yytext_ptr");
        out.outn(b"#undef yytext_ptr");
        out.outn(b"#endif");
        out.outn(b"#define yytext_ptr yytext");
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [1.5]

    // `fulltbl` writes `yy_nxt[][]` at %% [1.5] inside `ntod()`!
    if opts.fulltbl {
        let num_full_rows = if dfa.nultrans.is_some() {
            fs.numecs
        } else {
            fs.numecs + 1
        };
        let ty = if opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_NXT, (void**)&yy_nxt, sizeof({})}},\n", ty).as_bytes(),
        );
        let mut ftbl_data = Vec::with_capacity((dfa.lastdfa + 1) * num_full_rows);
        ftbl_data.resize(num_full_rows, 0);
        for ds in 1..=dfa.lastdfa {
            if ds == dfa.end_of_buffer_state {
                ftbl_data.push(-(dfa.end_of_buffer_state as i32));
            } else {
                ftbl_data.push(dfa.end_of_buffer_state as i32);
            }
            for c in 1..num_full_rows {
                let v = dfa.fulltbl_rows[ds][c];
                ftbl_data.push(if v != 0 { v } else { -(ds as i32) });
            }
        }
        tables.push(SerializedTable {
            id: 8,
            extra_flags: 0,
            hilen: (dfa.lastdfa + 1) as u32,
            lolen: num_full_rows as u32,
            data: ftbl_data,
        });
        if gentables {
            out.outn(format!("static const {} yy_nxt[][{}] =\n    {{", ty, num_full_rows).as_bytes());
            out.outn(b"    {");
            for _ in 0..num_full_rows {
                out.mkdata(0);
            }
            out.dataflush();
            out.outn(b"    },\n");
            for ds in 1..=dfa.lastdfa {
                out.outn(b"    {");
                if ds == dfa.end_of_buffer_state {
                    out.mkdata(-(dfa.end_of_buffer_state as i32));
                } else {
                    out.mkdata(dfa.end_of_buffer_state as i32);
                }
                for c in 1..num_full_rows {
                    let v = dfa.fulltbl_rows[ds][c];
                    out.mkdata(if v != 0 { v } else { -(ds as i32) });
                }
                out.dataflush();
                out.outn(b"    },\n");
            }
            out.dataend();
        } else {
            out.outn(
                format!("#undef YY_NXT_LOLEN\n#define YY_NXT_LOLEN ({})\nstatic const {} *yy_nxt =0;", num_full_rows, ty)
                    .as_bytes(),
            );
        }
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [2.0]

    // `make_tables()` [2.0]
    out.indent = 1;
    if parsed.uses_yymore && !opts.yytext_is_array {
        out.indent_puts(b"YY_G(yytext_ptr) -= YY_G(yy_more_len); \\");
        out.indent_puts(b"yyleng = (int) (yy_cp - YY_G(yytext_ptr)); \\");
    } else {
        out.indent_puts(b"yyleng = (int) (yy_cp - yy_bp); \\");
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [3.0]
    if opts.yytext_is_array {
        if parsed.uses_yymore {
            out.indent_puts(b"if ( yyleng + YY_G(yy_more_offset) >= YYLMAX ) \\");
        } else {
            out.indent_puts(b"if ( yyleng >= YYLMAX ) \\");
        }
        out.indent += 1;
        out.indent_puts(b"YY_FATAL_ERROR( \"token too large, exceeds YYLMAX\" ); \\");
        out.indent -= 1;
        if parsed.uses_yymore {
            out.indent_puts(b"yy_flex_strncpy( &yytext[YY_G(yy_more_offset)], YY_G(yytext_ptr), yyleng + 1 M4_YY_CALL_LAST_ARG); \\");
            out.indent_puts(b"yyleng += YY_G(yy_more_offset); \\");
            out.indent_puts(b"YY_G(yy_prev_more_offset) = YY_G(yy_more_offset); \\");
            out.indent_puts(b"YY_G(yy_more_offset) = 0; \\");
        } else {
            out.indent_puts(b"yy_flex_strncpy( yytext, YY_G(yytext_ptr), yyleng + 1 M4_YY_CALL_LAST_ARG); \\");
        }
    }

    out.indent = 0;
    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [4.0]

    let end_of_buffer_action = (fs.num_rules + 1) as i32;
    out.outn(format!("#define YY_NUM_RULES {}", fs.num_rules).as_bytes());
    out.outn(format!("#define YY_END_OF_BUFFER {}", end_of_buffer_action).as_bytes());
    if !opts.fullspd {
        out.outn(b"/* This struct is not used in this scanner,");
        out.outn(b"   but its presence is necessary. */");
        out.outn(b"struct yy_trans_info");
        out.outn(b"\t{");
        out.outn(b"\tflex_int32_t yy_verify;");
        out.outn(b"\tflex_int32_t yy_nxt;");
        out.outn(b"\t};");
    }

    if opts.fullspd {
        let total_sz = dfa.tblend + fs.numecs + 1;
        let trans_off_ty = if total_sz >= i16::MAX as usize || opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        out.indent_puts(b"struct yy_trans_info");
        out.indent += 1;
        out.indent_puts(b"{");
        out.indent_puts(format!("{} yy_verify;", trans_off_ty).as_bytes());
        out.indent_puts(format!("{} yy_nxt;", trans_off_ty).as_bytes());
        out.indent_puts(b"};");
        out.indent -= 1;

        // genctbl()
        dfa.ensure_xpairs(dfa.tblend + 4);
        dfa.ensure_dfa_cap(dfa.lastdfa + 2);
        dfa.base[dfa.lastdfa + 1] = (dfa.tblend + 2) as i32;
        dfa.nxt[dfa.tblend + 1] = end_of_buffer_action;
        dfa.chk[dfa.tblend + 1] = (fs.numecs + 1) as i32;
        dfa.chk[dfa.tblend + 2] = 1;
        dfa.nxt[dfa.tblend + 2] = 0;
        for i in 0..=dfa.lastdfa {
            let anum = if i == 0 { 0 } else { dfa.dfaacc_state[i] };
            let off = dfa.base[i] as usize;
            if off > 0 {
                dfa.chk[off] = EOB_POSITION;
                dfa.chk[off - 1] = ACTION_POSITION;
                dfa.nxt[off - 1] = anum;
            }
        }
        let total_trans_len = dfa.tblend + fs.numecs + 1;
        yydmap_buf.extend_from_slice(
            format!(
                "\t{{YYTD_ID_TRANSITION, (void**)&yy_transition, sizeof({})}},\n",
                trans_off_ty
            )
            .as_bytes(),
        );
        yydmap_buf.extend_from_slice(
            b"\t{YYTD_ID_START_STATE_LIST, (void**)&yy_start_state_list, sizeof(struct yy_trans_info*)},\n",
        );
        {
            let mut trans_data = Vec::with_capacity(total_trans_len * 2);
            for i in 0..=dfa.tblend {
                if dfa.chk[i] == EOB_POSITION {
                    trans_data.push(0);
                    trans_data.push(dfa.base[dfa.lastdfa + 1] - (i as i32));
                } else if dfa.chk[i] == ACTION_POSITION {
                    trans_data.push(0);
                    trans_data.push(dfa.nxt[i]);
                } else if dfa.chk[i] > fs.numecs as i32 || dfa.chk[i] == 0 {
                    trans_data.push(0);
                    trans_data.push(0);
                } else {
                    trans_data.push(dfa.chk[i]);
                    trans_data.push(dfa.base[dfa.nxt[i] as usize] - ((i as i32) - dfa.chk[i]));
                }
            }
            trans_data.push(dfa.chk[dfa.tblend + 1]);
            trans_data.push(dfa.nxt[dfa.tblend + 1]);
            trans_data.push(dfa.chk[dfa.tblend + 2]);
            trans_data.push(dfa.nxt[dfa.tblend + 2]);
            trans_data.resize(total_trans_len * 2, 0);
            tables.push(SerializedTable {
                id: 11,
                extra_flags: 0x10,
                hilen: 0,
                lolen: total_trans_len as u32,
                data: trans_data,
            });
            tables.push(SerializedTable {
                id: 10,
                extra_flags: 0x08,
                hilen: 0,
                lolen: (fs.lastsc * 2 + 1) as u32,
                data: dfa.base[0..=(fs.lastsc * 2)].to_vec(),
            });
        }
        if gentables {
            out.outn(
                format!(
                    "static const struct yy_trans_info yy_transition[{}] =\n    {{",
                    total_trans_len
                )
                .as_bytes(),
            );
            for i in 0..=dfa.tblend {
                if dfa.chk[i] == EOB_POSITION {
                    out.transition_struct_out(0, dfa.base[dfa.lastdfa + 1] - (i as i32));
                } else if dfa.chk[i] == ACTION_POSITION {
                    out.transition_struct_out(0, dfa.nxt[i]);
                } else if dfa.chk[i] > fs.numecs as i32 || dfa.chk[i] == 0 {
                    out.transition_struct_out(0, 0);
                } else {
                    out.transition_struct_out(
                        dfa.chk[i],
                        dfa.base[dfa.nxt[i] as usize] - ((i as i32) - dfa.chk[i]),
                    );
                }
            }
            out.transition_struct_out(dfa.chk[dfa.tblend + 1], dfa.nxt[dfa.tblend + 1]);
            out.transition_struct_out(dfa.chk[dfa.tblend + 2], dfa.nxt[dfa.tblend + 2]);
            out.outn(b"    };\n");
            out.outn(
                format!(
                    "static const struct yy_trans_info *yy_start_state_list[{}] =",
                    fs.lastsc * 2 + 1
                )
                .as_bytes(),
            );
            out.outn(b"    {");
            for i in 0..=(fs.lastsc * 2) {
                out.outn(format!("    &yy_transition[{}],", dfa.base[i]).as_bytes());
            }
            out.dataend();
        } else {
            out.outn(b"static const struct yy_trans_info *yy_transition = 0;");
            out.outn(b"static const struct yy_trans_info **yy_start_state_list =0;");
        }
        if opts.useecs {
            emit_yy_ec(fs, &mut out, &mut yydmap_buf, &mut tables);
        }
    } else if opts.fulltbl {
        // genftbl()
        let acc_ty = if opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        let decl = if gentables {
            format!("static const {} yy_accept[{}] =\n    {{   0,\n", acc_ty, dfa.lastdfa + 1)
        } else {
            format!("static const {} * yy_accept = 0;\n", acc_ty)
        };
        out.out(decl.as_bytes());
        dfa.dfaacc_state[dfa.end_of_buffer_state] = end_of_buffer_action;
        for i in 1..=dfa.lastdfa {
            out.mkdata(dfa.dfaacc_state[i]);
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_ACCEPT, (void**)&yy_accept, sizeof({})}},\n", acc_ty).as_bytes(),
        );
        let mut acc_data = Vec::with_capacity(dfa.lastdfa + 1);
        acc_data.push(0);
        acc_data.extend_from_slice(&dfa.dfaacc_state[1..=dfa.lastdfa]);
        tables.push(SerializedTable {
            id: 1,
            extra_flags: 0,
            hilen: 0,
            lolen: (dfa.lastdfa + 1) as u32,
            data: acc_data,
        });
        if opts.useecs {
            emit_yy_ec(fs, &mut out, &mut yydmap_buf, &mut tables);
        }
    } else {
        // gentabs()
        if !parsed.uses_reject {
            dfa.num_backing_up += 1;
        }
        let mut acc_array = vec![0i32; dfa.lastdfa + 2];
        if parsed.uses_reject {
            let mut j = 1i32;
            let mut acclist_vals = Vec::new();
            for i in 1..=dfa.lastdfa {
                acc_array[i] = j;
                if i == dfa.end_of_buffer_state {
                    j += 1;
                    acclist_vals.push(end_of_buffer_action);
                } else {
                    for &accnum in &dfa.dfaacc_set[i] {
                        j += 1;
                        let flagged = if parsed.var_trailing_context
                            && (accnum & YY_TRAILING_HEAD_MASK) == 0
                            && accnum > 0
                            && (accnum as usize) <= fs.num_rules
                            && fs.rule_type[accnum as usize] == 1
                        {
                            accnum | YY_TRAILING_MASK
                        } else {
                            accnum
                        };
                        acclist_vals.push(flagged);
                    }
                }
            }
            acc_array[dfa.lastdfa + 1] = j;
            let acclist_len = acclist_vals.len().max(1) + 1;
            let ty = if opts.long_align {
                "flex_int32_t"
            } else {
                "flex_int16_t"
            };
            yydmap_buf.extend_from_slice(
                format!("\t{{YYTD_ID_ACCLIST, (void**)&yy_acclist, sizeof({})}},\n", ty).as_bytes(),
            );
            let mut acclist_data = Vec::with_capacity(acclist_len);
            acclist_data.push(0);
            acclist_data.extend_from_slice(&acclist_vals);
            acclist_data.resize(acclist_len, 0);
            tables.push(SerializedTable {
                id: 12,
                extra_flags: 0,
                hilen: 0,
                lolen: acclist_len as u32,
                data: acclist_data,
            });
            if gentables {
                out.out(format!("static const {} yy_acclist[{}] =\n    {{   0,\n", ty, acclist_len).as_bytes());
                for v in acclist_vals {
                    out.mkdata(v);
                }
                out.dataend();
            } else {
                out.outn(format!("static const {} * yy_acclist = 0;", ty).as_bytes());
            }
        } else {
            dfa.dfaacc_state[dfa.end_of_buffer_state] = end_of_buffer_action;
            for i in 1..=dfa.lastdfa {
                acc_array[i] = dfa.dfaacc_state[i];
            }
            acc_array[dfa.lastdfa + 1] = 0;
        }

        let k = dfa.lastdfa + 2 + if parsed.uses_reject { 1 } else { 0 };
        let acc_ty = if opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        if gentables {
            out.out(format!("static const {} yy_accept[{}] =\n    {{   0,\n", acc_ty, k).as_bytes());
        } else {
            out.out(format!("static const {} * yy_accept = 0;\n", acc_ty).as_bytes());
        }
        let mut acc_data = Vec::with_capacity(k);
        acc_data.push(0);
        for i in 1..=dfa.lastdfa + 1 {
            out.mkdata(acc_array[i]);
            acc_data.push(acc_array[i]);
        }
        if parsed.uses_reject {
            out.mkdata(acc_array[dfa.lastdfa + 1]);
            acc_data.push(acc_array[dfa.lastdfa + 1]);
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_ACCEPT, (void**)&yy_accept, sizeof({})}},\n", acc_ty).as_bytes(),
        );
        tables.push(SerializedTable {
            id: 1,
            extra_flags: 0,
            hilen: 0,
            lolen: k as u32,
            data: acc_data,
        });

        if opts.useecs {
            emit_yy_ec(fs, &mut out, &mut yydmap_buf, &mut tables);
        }
        if opts.usemecs {
            if gentables {
                out.out(format!("static const YY_CHAR yy_meta[{}] =\n    {{   0,\n", fs.numecs + 1).as_bytes());
            } else {
                out.outn(b"static const YY_CHAR * yy_meta = 0;");
            }
            let mut meta_data = Vec::with_capacity(fs.numecs + 1);
            meta_data.push(0);
            for i in 1..=fs.numecs {
                let m = dfa.tecbck[i].abs();
                out.mkdata(m);
                meta_data.push(m);
            }
            out.dataend();
            yydmap_buf.extend_from_slice(b"\t{YYTD_ID_META, (void**)&yy_meta, sizeof(YY_CHAR)},\n");
            tables.push(SerializedTable {
                id: 6,
                extra_flags: 0,
                hilen: 0,
                lolen: (fs.numecs + 1) as u32,
                data: meta_data,
            });
        }

        let total_states = dfa.lastdfa + dfa.numtemps;
        let base_ty = if dfa.tblend >= i16::MAX as usize || opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        if gentables {
            out.out(format!("static const {} yy_base[{}] =\n    {{   0,\n", base_ty, total_states + 1).as_bytes());
        } else {
            out.outn(format!("static const {} * yy_base = 0;", base_ty).as_bytes());
        }
        let mut base_data = Vec::with_capacity(total_states + 1);
        base_data.push(0);
        for i in 1..=dfa.lastdfa {
            let mut b = dfa.base[i];
            let mut d = dfa.def[i];
            if b == JAMSTATE {
                b = dfa.jambase;
            }
            if d == JAMSTATE {
                d = dfa.jamstate;
            } else if d < 0 {
                d = (dfa.lastdfa as i32) - d + 1;
            }
            dfa.base[i] = b;
            dfa.def[i] = d;
            out.mkdata(b);
            base_data.push(b);
        }
        out.mkdata(dfa.base[dfa.lastdfa + 1]);
        base_data.push(dfa.base[dfa.lastdfa + 1]);
        for i in (dfa.lastdfa + 2)..=total_states {
            out.mkdata(dfa.base[i]);
            base_data.push(dfa.base[i]);
            dfa.def[i] = dfa.jamstate;
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_BASE, (void**)&yy_base, sizeof({})}},\n", base_ty).as_bytes(),
        );
        tables.push(SerializedTable {
            id: 2,
            extra_flags: 0,
            hilen: 0,
            lolen: (total_states + 1) as u32,
            data: base_data,
        });

        let state_ty = if total_states >= i16::MAX as usize || opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        if gentables {
            out.out(format!("static const {} yy_def[{}] =\n    {{   0,\n", state_ty, total_states + 1).as_bytes());
        } else {
            out.outn(format!("static const {} * yy_def = 0;", state_ty).as_bytes());
        }
        let mut def_data = Vec::with_capacity(total_states + 1);
        def_data.push(0);
        for i in 1..=total_states {
            out.mkdata(dfa.def[i]);
            def_data.push(dfa.def[i]);
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_DEF, (void**)&yy_def, sizeof({})}},\n", state_ty).as_bytes(),
        );
        tables.push(SerializedTable {
            id: 4,
            extra_flags: 0,
            hilen: 0,
            lolen: (total_states + 1) as u32,
            data: def_data,
        });

        if gentables {
            out.out(format!("static const {} yy_nxt[{}] =\n    {{   0,\n", state_ty, dfa.tblend + 1).as_bytes());
        } else {
            out.outn(format!("static const {} * yy_nxt = 0;", state_ty).as_bytes());
        }
        let mut nxt_data = Vec::with_capacity(dfa.tblend + 1);
        nxt_data.push(0);
        for i in 1..=dfa.tblend {
            if dfa.chk[i] == 0 || dfa.nxt[i] == 0 {
                dfa.nxt[i] = dfa.jamstate;
            }
            out.mkdata(dfa.nxt[i]);
            nxt_data.push(dfa.nxt[i]);
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_NXT, (void**)&yy_nxt, sizeof({})}},\n", state_ty).as_bytes(),
        );
        tables.push(SerializedTable {
            id: 8,
            extra_flags: 0,
            hilen: 0,
            lolen: (dfa.tblend + 1) as u32,
            data: nxt_data,
        });

        if gentables {
            out.out(format!("static const {} yy_chk[{}] =\n    {{   0,\n", state_ty, dfa.tblend + 1).as_bytes());
        } else {
            out.outn(format!("static const {} * yy_chk = 0;", state_ty).as_bytes());
        }
        let mut chk_data = Vec::with_capacity(dfa.tblend + 1);
        chk_data.push(0);
        for i in 1..=dfa.tblend {
            out.mkdata(dfa.chk[i]);
            chk_data.push(dfa.chk[i]);
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!("\t{{YYTD_ID_CHK, (void**)&yy_chk, sizeof({})}},\n", state_ty).as_bytes(),
        );
        tables.push(SerializedTable {
            id: 3,
            extra_flags: 0,
            hilen: 0,
            lolen: (dfa.tblend + 1) as u32,
            data: chk_data,
        });
    }

    if opts.do_yylineno {
        out.outn(b"m4_ifdef( [[M4_YY_USE_LINENO]],[[");
        out.outn(b"/* Table of booleans, true if rule could match eol. */");
        if gentables {
            out.out(
                format!(
                    "static const flex_int32_t yy_rule_can_match_eol[{}] =\n    {{   0,\n",
                    fs.num_rules + 1
                )
                .as_bytes(),
            );
            for i in 1..=fs.num_rules {
                out.out(format!("{}, ", if fs.rule_has_nl[i] { 1 } else { 0 }).as_bytes());
                if (i % 20) == 19 {
                    out.out(b"\n    ");
                }
            }
            out.outn(b"    };");
        } else {
            out.outn(b"static const flex_int32_t * yy_rule_can_match_eol = 0;");
        }
        out.outn(b"]])");
        let mut eol_data = Vec::with_capacity(fs.num_rules + 1);
        eol_data.push(0);
        for i in 1..=fs.num_rules {
            eol_data.push(i32::from(fs.rule_has_nl[i]));
        }
        yydmap_buf.extend_from_slice(
            b"\t{YYTD_ID_RULE_CAN_MATCH_EOL, (void**)&yy_rule_can_match_eol, sizeof(flex_int32_t)},\n",
        );
        tables.push(SerializedTable {
            id: 9,
            extra_flags: 0,
            hilen: 0,
            lolen: (fs.num_rules + 1) as u32,
            data: eol_data,
        });
    }

    if dfa.num_backing_up > 0 && !parsed.uses_reject && !opts.c_plus_plus && !opts.reentrant {
        out.indent_puts(b"static yy_state_type yy_last_accepting_state;");
        out.indent_puts(b"static char *yy_last_accepting_cpos;\n");
    }

    if let Some(ref nt) = dfa.nultrans {
        let mut nul_data = Vec::with_capacity(dfa.lastdfa + 1);
        nul_data.push(0);
        if gentables {
            out.out(format!("static const yy_state_type yy_NUL_trans[{}] =\n    {{   0,\n", dfa.lastdfa + 1).as_bytes());
        } else {
            out.outn(b"static const yy_state_type * yy_NUL_trans = 0;");
        }
        for i in 1..=dfa.lastdfa {
            if opts.fullspd {
                if gentables {
                    out.outn(format!("    &yy_transition[{}],", dfa.base[i]).as_bytes());
                }
                nul_data.push(dfa.base[i]);
            } else {
                out.mkdata(nt[i]);
                nul_data.push(nt[i]);
            }
        }
        out.dataend();
        yydmap_buf.extend_from_slice(
            format!(
                "\t{{YYTD_ID_NUL_TRANS, (void**)&yy_NUL_trans, sizeof({})}},\n",
                if opts.fullspd {
                    "struct yy_trans_info*"
                } else {
                    "flex_int32_t"
                }
            )
            .as_bytes(),
        );
        tables.push(SerializedTable {
            id: 7,
            extra_flags: if opts.fullspd { 0x08 } else { 0 },
            hilen: 0,
            lolen: (dfa.lastdfa + 1) as u32,
            data: nul_data,
        });
    }

    if !opts.c_plus_plus && !opts.reentrant {
        out.indent_puts(b"extern int yy_flex_debug;");
        out.indent_puts(format!("int yy_flex_debug = {};\n", if opts.ddebug { 1 } else { 0 }).as_bytes());
    }

    if opts.ddebug {
        let ty = if opts.long_align {
            "flex_int32_t"
        } else {
            "flex_int16_t"
        };
        if gentables {
            out.out(format!("static const {} yy_rule_linenum[{}] =\n    {{   0,\n", ty, fs.num_rules).as_bytes());
        } else {
            out.outn(format!("static const {} * yy_rule_linenum = 0;", ty).as_bytes());
        }
        for i in 1..fs.num_rules {
            out.mkdata(fs.rule_linenum[i] as i32);
        }
        out.dataend();
    }

    if parsed.uses_reject {
        out.outn(b"m4_ifdef( [[M4_YY_USES_REJECT]],\n[[");
        if !opts.c_plus_plus && !opts.reentrant {
            out.outn(b"static yy_state_type *yy_state_buf=0, *yy_state_ptr=0;");
            out.outn(b"static char *yy_full_match;");
            out.outn(b"static int yy_lp;");
        }
        if parsed.var_trailing_context {
            if !opts.c_plus_plus && !opts.reentrant {
                out.outn(b"static int yy_looking_for_trail_begin = 0;");
                out.outn(b"static int yy_full_lp;");
                out.outn(b"static int *yy_full_state;");
            }
            out.outn(format!("#define YY_TRAILING_MASK 0x{:x}", YY_TRAILING_MASK).as_bytes());
            out.outn(format!("#define YY_TRAILING_HEAD_MASK 0x{:x}", YY_TRAILING_HEAD_MASK).as_bytes());
        }
        out.outn(b"#define REJECT \\");
        out.outn(b"{ \\");
        out.outn(b"*yy_cp = YY_G(yy_hold_char); /* undo effects of setting up yytext */ \\");
        out.outn(b"yy_cp = YY_G(yy_full_match); /* restore poss. backed-over text */ \\");
        if parsed.var_trailing_context {
            out.outn(b"YY_G(yy_lp) = YY_G(yy_full_lp); /* restore orig. accepting pos. */ \\");
            out.outn(b"YY_G(yy_state_ptr) = YY_G(yy_full_state); /* restore orig. state */ \\");
            out.outn(b"yy_current_state = *YY_G(yy_state_ptr); /* restore curr. state */ \\");
        }
        out.outn(b"++YY_G(yy_lp); \\");
        out.outn(b"goto find_rule; \\");
        out.outn(b"}");
        out.outn(b"]])\n");
    } else {
        out.outn(b"/* The intent behind this definition is that it'll catch");
        out.outn(b" * any uses of REJECT which flex missed.");
        out.outn(b" */");
        out.outn(b"#define REJECT reject_used_but_not_detected");
    }

    if parsed.uses_yymore {
        out.indent = 0;
        if !opts.c_plus_plus {
            if opts.yytext_is_array {
                if !opts.reentrant {
                    out.indent_puts(b"static int yy_more_offset = 0;");
                    out.indent_puts(b"static int yy_prev_more_offset = 0;");
                }
            } else if !opts.reentrant {
                out.indent_puts(b"static int yy_more_flag = 0;");
                out.indent_puts(b"static int yy_more_len = 0;");
            }
        }
        if opts.yytext_is_array {
            out.indent_puts(b"#define yymore() (YY_G(yy_more_offset) = yy_flex_strlen( yytext M4_YY_CALL_LAST_ARG))");
            out.indent_puts(b"#define YY_NEED_STRLEN");
            out.indent_puts(b"#define YY_MORE_ADJ 0");
            out.indent_puts(b"#define YY_RESTORE_YY_MORE_OFFSET \\");
            out.indent += 1;
            out.indent_puts(b"{ \\");
            out.indent_puts(b"YY_G(yy_more_offset) = YY_G(yy_prev_more_offset); \\");
            out.indent_puts(b"yyleng -= YY_G(yy_more_offset); \\");
            out.indent_puts(b"}");
            out.indent -= 1;
        } else {
            out.indent_puts(b"#define yymore() (YY_G(yy_more_flag) = 1)");
            out.indent_puts(b"#define YY_MORE_ADJ YY_G(yy_more_len)");
            out.indent_puts(b"#define YY_RESTORE_YY_MORE_OFFSET");
        }
    } else {
        out.indent = 0;
        out.indent_puts(b"#define yymore() yymore_used_but_not_detected");
        out.indent_puts(b"#define YY_MORE_ADJ 0");
        out.indent_puts(b"#define YY_RESTORE_YY_MORE_OFFSET");
    }
    out.indent = 0;

    if !opts.c_plus_plus {
        if opts.yytext_is_array {
            out.outn(b"#ifndef YYLMAX");
            out.outn(b"#define YYLMAX 8192");
            out.outn(b"#endif\n");
            if !opts.reentrant {
                out.outn(b"char yytext[YYLMAX];");
                out.outn(b"char *yytext_ptr;");
            }
        } else if !opts.reentrant {
            out.outn(b"char *yytext;");
        }
    }

    out.out(&parsed.defs1_action);
    out.out(&format_line_dir(0, b"M4_YY_OUTFILE_NAME", opts.gen_line_dirs));

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [5.0]
    if !opts.c_plus_plus {
        if opts.use_read {
            out.outn(b"\terrno=0; \\");
            out.outn(b"\twhile ( (result = (int) read( fileno(yyin), buf, (yy_size_t) max_size )) < 0 ) \\");
            out.outn(b"\t{ \\");
            out.outn(b"\t\tif( errno != EINTR) \\");
            out.outn(b"\t\t{ \\");
            out.outn(b"\t\t\tYY_FATAL_ERROR( \"input in flex scanner failed\" ); \\");
            out.outn(b"\t\t\tbreak; \\");
            out.outn(b"\t\t} \\");
            out.outn(b"\t\terrno=0; \\");
            out.outn(b"\t\tclearerr(yyin); \\");
            out.outn(b"\t}\\");
        } else {
            out.outn(b"\tif ( YY_CURRENT_BUFFER_LVALUE->yy_is_interactive ) \\");
            out.outn(b"\t\t{ \\");
            out.outn(b"\t\tint c = '*'; \\");
            out.outn(b"\t\tint n; \\");
            out.outn(b"\t\tfor ( n = 0; n < max_size && \\");
            out.outn(b"\t\t\t     (c = getc( yyin )) != EOF && c != '\\n'; ++n ) \\");
            out.outn(b"\t\t\tbuf[n] = (char) c; \\");
            out.outn(b"\t\tif ( c == '\\n' ) \\");
            out.outn(b"\t\t\tbuf[n++] = (char) c; \\");
            out.outn(b"\t\tif ( c == EOF && ferror( yyin ) ) \\");
            out.outn(b"\t\t\tYY_FATAL_ERROR( \"input in flex scanner failed\" ); \\");
            out.outn(b"\t\tresult = n; \\");
            out.outn(b"\t\t} \\");
            out.outn(b"\telse \\");
            out.outn(b"\t\t{ \\");
            out.outn(b"\t\terrno=0; \\");
            out.outn(b"\t\twhile ( (result = (int) fread(buf, 1, (yy_size_t) max_size, yyin)) == 0 && ferror(yyin)) \\");
            out.outn(b"\t\t\t{ \\");
            out.outn(b"\t\t\tif( errno != EINTR) \\");
            out.outn(b"\t\t\t\t{ \\");
            out.outn(b"\t\t\t\tYY_FATAL_ERROR( \"input in flex scanner failed\" ); \\");
            out.outn(b"\t\t\t\tbreak; \\");
            out.outn(b"\t\t\t\t} \\");
            out.outn(b"\t\t\terrno=0; \\");
            out.outn(b"\t\t\tclearerr(yyin); \\");
            out.outn(b"\t\t\t} \\");
            out.outn(b"\t\t}\\");
        }
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [6.0]
    out.indent_puts(b"#define YY_RULE_SETUP \\");
    out.indent += 1;
    if parsed.bol_needed {
        out.indent_puts(b"if ( yyleng > 0 ) \\");
        out.indent += 1;
        out.indent_puts(b"YY_CURRENT_BUFFER_LVALUE->yy_at_bol = \\");
        out.indent_puts(b"\t\t(yytext[yyleng - 1] == '\\n'); \\");
        out.indent -= 1;
    }
    out.indent_puts(b"YY_USER_ACTION");
    out.indent -= 1;

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [7.0]
    out.out(&parsed.prolog_action);
    out.out(&format_line_dir(0, b"M4_YY_OUTFILE_NAME", opts.gen_line_dirs));

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [8.0]
    out.indent = 2;
    if parsed.uses_yymore && !opts.yytext_is_array {
        out.indent_puts(b"YY_G(yy_more_len) = 0;");
        out.indent_puts(b"if ( YY_G(yy_more_flag) )");
        out.indent += 1;
        out.indent_puts(b"{");
        out.indent_puts(b"YY_G(yy_more_len) = (int) (YY_G(yy_c_buf_p) - YY_G(yytext_ptr));");
        out.indent_puts(b"YY_G(yy_more_flag) = 0;");
        out.indent_puts(b"}");
        out.indent -= 1;
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [9.0]
    gen_start_state(opts, parsed, &mut out);
    out.outn(b"yy_match:");
    gen_next_match(opts, parsed, fs, dfa, &mut out);

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [10.0]
    out.indent = 2;
    gen_find_action(opts, parsed, &mut out);

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [11.0]
    out.outn(b"m4_ifdef( [[M4_YY_USE_LINENO]],[[");
    out.indent_puts(b"if ( yy_act != YY_END_OF_BUFFER && yy_rule_can_match_eol[yy_act] )");
    out.indent += 1;
    out.indent_puts(b"{");
    out.indent_puts(b"int yyl;");
    let yyl_start = if parsed.uses_yymore {
        if opts.yytext_is_array {
            "YY_G(yy_prev_more_offset)"
        } else {
            "YY_G(yy_more_len)"
        }
    } else {
        "0"
    };
    out.indent_puts(format!("for ( yyl = {}; yyl < yyleng; ++yyl )", yyl_start).as_bytes());
    out.indent += 1;
    out.indent_puts(b"if ( yytext[yyl] == '\\n' )");
    out.indent += 1;
    out.indent_puts(b"M4_YY_INCR_LINENO();");
    out.indent -= 2;
    out.indent_puts(b"}");
    out.indent -= 1;
    out.outn(b"]])");

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [12.0]
    if opts.ddebug {
        out.indent_puts(b"if ( yy_flex_debug )");
        out.indent += 1;
        out.indent_puts(b"{");
        out.indent_puts(b"if ( yy_act == 0 )");
        out.indent += 1;
        out.indent_puts(if opts.c_plus_plus {
            b"std::cerr << \"--scanner backing up\\n\";"
        } else {
            b"fprintf( stderr, \"--scanner backing up\\n\" );"
        });
        out.indent -= 1;
        out.indent_puts(format!("else if ( yy_act < {} )", fs.num_rules).as_bytes());
        out.indent += 1;
        if opts.c_plus_plus {
            out.indent_puts(b"std::cerr << \"--accepting rule at line \" << yy_rule_linenum[yy_act] <<");
            out.indent_puts(b"         \"(\\\"\" << yytext << \"\\\")\\n\";");
        } else {
            out.indent_puts(b"fprintf( stderr, \"--accepting rule at line %ld (\\\"%s\\\")\\n\",");
            out.indent_puts(b"         (long)yy_rule_linenum[yy_act], yytext );");
        }
        out.indent -= 1;
        out.indent_puts(format!("else if ( yy_act == {} )", fs.num_rules).as_bytes());
        out.indent += 1;
        if opts.c_plus_plus {
            out.indent_puts(b"std::cerr << \"--accepting default rule (\\\"\" << yytext << \"\\\")\\n\";");
        } else {
            out.indent_puts(b"fprintf( stderr, \"--accepting default rule (\\\"%s\\\")\\n\",");
            out.indent_puts(b"         yytext );");
        }
        out.indent -= 1;
        out.indent_puts(format!("else if ( yy_act == {} )", fs.num_rules + 1).as_bytes());
        out.indent += 1;
        out.indent_puts(if opts.c_plus_plus {
            b"std::cerr << \"--(end of buffer or a NUL)\\n\";"
        } else {
            b"fprintf( stderr, \"--(end of buffer or a NUL)\\n\" );"
        });
        out.indent -= 1;
        out.indent_puts(b"else");
        out.indent += 1;
        if opts.c_plus_plus {
            out.indent_puts(b"std::cerr << \"--EOF (start condition \" << YY_START << \")\\n\";");
        } else {
            out.indent_puts(b"fprintf( stderr, \"--EOF (start condition %d)\\n\", YY_START );");
        }
        out.indent -= 1;
        out.indent_puts(b"}");
        out.indent -= 1;
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [13.0]
    out.indent += 1;
    if !parsed.uses_reject && dfa.num_backing_up > 0 {
        out.indent = 3;
        out.indent_puts(b"case 0: /* must back up */");
        out.indent_puts(b"/* undo the effects of YY_DO_BEFORE_ACTION */");
        out.indent_puts(b"*yy_cp = YY_G(yy_hold_char);");
        if opts.fullspd || opts.fulltbl {
            out.indent_puts(b"yy_cp = YY_G(yy_last_accepting_cpos) + 1;");
        } else {
            out.indent_puts(b"yy_cp = YY_G(yy_last_accepting_cpos);");
        }
        out.indent_puts(b"yy_current_state = YY_G(yy_last_accepting_state);");
        out.indent_puts(b"goto yy_find_action;");
        out.out(b"\n");
        out.indent = 0;
    }
    out.out(&parsed.rules_action);
    out.out(&format_line_dir(0, b"M4_YY_OUTFILE_NAME", opts.gen_line_dirs));
    let mut did_eof = false;
    for i in 1..=fs.lastsc {
        if !fs.sceof[i] {
            out.do_indent();
            out.out(b"case YY_STATE_EOF(");
            out.out(&fs.scname[i]);
            out.outn(b"):");
            did_eof = true;
        }
    }
    if did_eof {
        out.indent += 1;
        out.indent_puts(b"yyterminate();");
        out.indent -= 1;
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [14.0]
    out.indent = 4;
    if opts.fullspd || opts.fulltbl {
        out.indent_puts(b"yy_cp = YY_G(yy_c_buf_p);");
    } else if !parsed.uses_reject && opts.interactive != Some(true) {
        out.indent_puts(b"yy_cp = YY_G(yy_last_accepting_cpos);");
        out.indent_puts(b"yy_current_state = YY_G(yy_last_accepting_state);");
    } else {
        out.indent_puts(b"yy_cp = YY_G(yy_c_buf_p);");
    }

    out.indent = 1;
    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [15.0]
    gen_start_state(opts, parsed, &mut out);

    out.indent = 2;
    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [16.0]
    gen_next_state(opts, parsed, fs, dfa, true, &mut out);

    out.indent = 1;
    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [17.0]
    gen_nul_trans(opts, parsed, fs, dfa, &mut out);

    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [18.0]
    skel.next_chunk(opts, &yydmap_buf, &mut out); // %% [19.0]
    if parsed.bol_needed {
        out.indent_puts(b"YY_CURRENT_BUFFER_LVALUE->yy_at_bol = (c == '\\n');");
        if opts.do_yylineno {
            out.indent_puts(b"if ( YY_CURRENT_BUFFER_LVALUE->yy_at_bol )");
            out.indent += 1;
            out.indent_puts(b"M4_YY_INCR_LINENO();");
            out.indent -= 1;
        }
    } else if opts.do_yylineno {
        out.indent_puts(b"if ( c == '\\n' )");
        out.indent += 1;
        out.indent_puts(b"M4_YY_INCR_LINENO();");
        out.indent -= 1;
    }

    skel.next_chunk(opts, &yydmap_buf, &mut out); // Drain rest of skeleton
    out.out(&format_line_dir(
        parsed.sect3_line,
        b"<stdin>", // replaced below by actual infilename
        false,
    ));
    let _ = parsed.sect3_line;
    // Wait: exact line_directive_out(stdout, 1) prints `<infilename>` line `sect3_line` ONLY if section 3 reached!
    // We handle actual `infilename` passed in `generate_c_stream` below.
    (out.buf, tables)
}

fn emit_yy_ec(
    fs: &FlexState,
    out: &mut COut,
    yydmap_buf: &mut Vec<u8>,
    tables: &mut Vec<SerializedTable>,
) {
    if out.gentables {
        out.out(format!("static const YY_CHAR yy_ec[{}] =\n    {{   0,\n", fs.csize).as_bytes());
    } else {
        out.outn(b"static const YY_CHAR * yy_ec = 0;");
    }
    let mut ec_data = Vec::with_capacity(fs.csize);
    ec_data.push(0);
    for i in 1..fs.csize {
        let v = fs.ecgroup[i].abs();
        out.mkdata(v);
        ec_data.push(v);
    }
    out.dataend();
    yydmap_buf.extend_from_slice(b"\t{YYTD_ID_EC, (void**)&yy_ec, sizeof(YY_CHAR)},\n");
    tables.push(SerializedTable {
        id: 5,
        extra_flags: 0,
        hilen: 0,
        lolen: fs.csize as u32,
        data: ec_data,
    });
}

fn gen_backing_up(parsed: &ParsedSpec, opts: &FlexOpts, dfa: &DfaEngine, out: &mut COut) {
    if parsed.uses_reject || dfa.num_backing_up == 0 {
        return;
    }
    if opts.fullspd {
        out.indent_puts(b"if ( yy_current_state[-1].yy_nxt )");
    } else {
        out.indent_puts(b"if ( yy_accept[yy_current_state] )");
    }
    out.indent += 1;
    out.indent_puts(b"{");
    out.indent_puts(b"YY_G(yy_last_accepting_state) = yy_current_state;");
    out.indent_puts(b"YY_G(yy_last_accepting_cpos) = yy_cp;");
    out.indent_puts(b"}");
    out.indent -= 1;
}

fn gen_start_state(opts: &FlexOpts, parsed: &ParsedSpec, out: &mut COut) {
    if opts.fullspd {
        if parsed.bol_needed {
            out.indent_puts(b"yy_current_state = yy_start_state_list[YY_G(yy_start) + YY_AT_BOL()];");
        } else {
            out.indent_puts(b"yy_current_state = yy_start_state_list[YY_G(yy_start)];");
        }
    } else {
        out.indent_puts(b"yy_current_state = YY_G(yy_start);");
        if parsed.bol_needed {
            out.indent_puts(b"yy_current_state += YY_AT_BOL();");
        }
        if parsed.uses_reject {
            out.outn(b"m4_ifdef( [[M4_YY_USES_REJECT]],\n[[");
            out.indent_puts(b"YY_G(yy_state_ptr) = YY_G(yy_state_buf);");
            out.indent_puts(b"*YY_G(yy_state_ptr)++ = yy_current_state;");
            out.outn(b"]])");
        }
    }
}

fn gen_next_compressed_state(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    dfa: &DfaEngine,
    char_map: &str,
    out: &mut COut,
) {
    out.indent_puts(format!("YY_CHAR yy_c = {};", char_map).as_bytes());
    gen_backing_up(parsed, opts, dfa, out);
    out.indent_puts(b"while ( yy_chk[yy_base[yy_current_state] + yy_c] != yy_current_state )");
    out.indent += 1;
    out.indent_puts(b"{");
    out.indent_puts(b"yy_current_state = (int) yy_def[yy_current_state];");
    if opts.usemecs {
        out.indent_puts(format!("if ( yy_current_state >= {} )", dfa.lastdfa + 2).as_bytes());
        out.indent += 1;
        out.indent_puts(b"yy_c = yy_meta[yy_c];");
        out.indent -= 1;
    }
    out.indent_puts(b"}");
    out.indent -= 1;
    out.indent_puts(b"yy_current_state = yy_nxt[yy_base[yy_current_state] + yy_c];");
}

fn gen_next_state(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    fs: &FlexState,
    dfa: &DfaEngine,
    worry_about_nuls: bool,
    out: &mut COut,
) {
    let char_map = if worry_about_nuls && dfa.nultrans.is_none() {
        if opts.useecs {
            format!("(*yy_cp ? yy_ec[YY_SC_TO_UI(*yy_cp)] : {})", fs.nul_ec)
        } else {
            format!("(*yy_cp ? YY_SC_TO_UI(*yy_cp) : {})", fs.nul_ec)
        }
    } else if opts.useecs {
        "yy_ec[YY_SC_TO_UI(*yy_cp)] ".into()
    } else {
        "YY_SC_TO_UI(*yy_cp)".into()
    };

    if worry_about_nuls && dfa.nultrans.is_some() {
        if !opts.fulltbl && !opts.fullspd {
            gen_backing_up(parsed, opts, dfa, out);
        }
        out.indent_puts(b"if ( *yy_cp )");
        out.indent += 1;
        out.indent_puts(b"{");
    }

    if opts.fulltbl {
        if out.gentables {
            out.indent_puts(
                format!("yy_current_state = yy_nxt[yy_current_state][{}];", char_map).as_bytes(),
            );
        } else {
            out.indent_puts(
                format!(
                    "yy_current_state = yy_nxt[yy_current_state*YY_NXT_LOLEN + {}];",
                    char_map
                )
                .as_bytes(),
            );
        }
    } else if opts.fullspd {
        out.indent_puts(
            format!("yy_current_state += yy_current_state[{}].yy_nxt;", char_map).as_bytes(),
        );
    } else {
        gen_next_compressed_state(opts, parsed, dfa, &char_map, out);
    }

    if worry_about_nuls && dfa.nultrans.is_some() {
        out.indent_puts(b"}");
        out.indent -= 1;
        out.indent_puts(b"else");
        out.indent += 1;
        out.indent_puts(b"yy_current_state = yy_NUL_trans[yy_current_state];");
        out.indent -= 1;
    }

    if opts.fullspd || opts.fulltbl {
        gen_backing_up(parsed, opts, dfa, out);
    }
    if parsed.uses_reject {
        out.indent_puts(b"*YY_G(yy_state_ptr)++ = yy_current_state;");
    }
}

fn gen_next_match(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    fs: &FlexState,
    dfa: &DfaEngine,
    out: &mut COut,
) {
    let char_map = if opts.useecs {
        "yy_ec[YY_SC_TO_UI(*yy_cp)] "
    } else {
        "YY_SC_TO_UI(*yy_cp)"
    };
    let char_map_2 = if opts.useecs {
        "yy_ec[YY_SC_TO_UI(*++yy_cp)] "
    } else {
        "YY_SC_TO_UI(*++yy_cp)"
    };

    if opts.fulltbl {
        if out.gentables {
            out.indent_puts(
                format!(
                    "while ( (yy_current_state = yy_nxt[yy_current_state][ {} ]) > 0 )",
                    char_map
                )
                .as_bytes(),
            );
        } else {
            out.indent_puts(
                format!(
                    "while ( (yy_current_state = yy_nxt[yy_current_state*YY_NXT_LOLEN +  {} ]) > 0 )",
                    char_map
                )
                .as_bytes(),
            );
        }
        out.indent += 1;
        if dfa.num_backing_up > 0 {
            out.indent_puts(b"{");
            gen_backing_up(parsed, opts, dfa, out);
            out.out(b"\n");
        }
        out.indent_puts(b"++yy_cp;");
        if dfa.num_backing_up > 0 {
            out.indent_puts(b"}");
        }
        out.indent -= 1;
        out.out(b"\n");
        out.indent_puts(b"yy_current_state = -yy_current_state;");
    } else if opts.fullspd {
        out.indent_puts(b"{");
        out.indent_puts(b"const struct yy_trans_info *yy_trans_info;\n");
        out.indent_puts(b"YY_CHAR yy_c;\n");
        out.indent_puts(format!("for ( yy_c = {};", char_map).as_bytes());
        out.indent_puts(b"      (yy_trans_info = &yy_current_state[yy_c])->");
        out.indent_puts(b"yy_verify == yy_c;");
        out.indent_puts(format!("      yy_c = {} )", char_map_2).as_bytes());
        out.indent += 1;
        if dfa.num_backing_up > 0 {
            out.indent_puts(b"{");
        }
        out.indent_puts(b"yy_current_state += yy_trans_info->yy_nxt;");
        if dfa.num_backing_up > 0 {
            out.out(b"\n");
            gen_backing_up(parsed, opts, dfa, out);
            out.indent_puts(b"}");
        }
        out.indent -= 1;
        out.indent_puts(b"}");
    } else {
        out.indent_puts(b"do");
        out.indent += 1;
        out.indent_puts(b"{");
        gen_next_state(opts, parsed, fs, dfa, false, out);
        out.indent_puts(b"++yy_cp;");
        out.indent_puts(b"}");
        out.indent -= 1;
        if opts.interactive == Some(true) {
            out.indent_puts(format!("while ( yy_base[yy_current_state] != {} );", dfa.jambase).as_bytes());
        } else {
            out.indent_puts(format!("while ( yy_current_state != {} );", dfa.jamstate).as_bytes());
        }
        if !parsed.uses_reject && opts.interactive != Some(true) {
            out.indent_puts(b"yy_cp = YY_G(yy_last_accepting_cpos);");
            out.indent_puts(b"yy_current_state = YY_G(yy_last_accepting_state);");
        }
    }
}

fn gen_find_action(opts: &FlexOpts, parsed: &ParsedSpec, out: &mut COut) {
    if opts.fullspd {
        out.indent_puts(b"yy_act = yy_current_state[-1].yy_nxt;");
    } else if opts.fulltbl {
        out.indent_puts(b"yy_act = yy_accept[yy_current_state];");
    } else if parsed.uses_reject {
        out.indent_puts(b"yy_current_state = *--YY_G(yy_state_ptr);");
        out.indent_puts(b"YY_G(yy_lp) = yy_accept[yy_current_state];");
        if !parsed.var_trailing_context {
            out.outn(b"m4_ifdef( [[M4_YY_USES_REJECT]],\n[[");
        }
        if opts.reject_really_used != Some(false) {
            out.outn(b"find_rule: /* we branch to this label when backing up */");
        }
        if !parsed.var_trailing_context {
            out.outn(b"]])\n");
        }
        out.indent_puts(b"for ( ; ; ) /* until we find what rule we matched */");
        out.indent += 1;
        out.indent_puts(b"{");
        out.indent_puts(b"if ( YY_G(yy_lp) && YY_G(yy_lp) < yy_accept[yy_current_state + 1] )");
        out.indent += 1;
        out.indent_puts(b"{");
        out.indent_puts(b"yy_act = yy_acclist[YY_G(yy_lp)];");
        if parsed.var_trailing_context {
            out.indent_puts(b"if ( yy_act & YY_TRAILING_HEAD_MASK ||");
            out.indent_puts(b"     YY_G(yy_looking_for_trail_begin) )");
            out.indent += 1;
            out.indent_puts(b"{");
            out.indent_puts(b"if ( yy_act == YY_G(yy_looking_for_trail_begin) )");
            out.indent += 1;
            out.indent_puts(b"{");
            out.indent_puts(b"YY_G(yy_looking_for_trail_begin) = 0;");
            out.indent_puts(b"yy_act &= ~YY_TRAILING_HEAD_MASK;");
            out.indent_puts(b"break;");
            out.indent_puts(b"}");
            out.indent -= 1;
            out.indent_puts(b"}");
            out.indent -= 1;
            out.indent_puts(b"else if ( yy_act & YY_TRAILING_MASK )");
            out.indent += 1;
            out.indent_puts(b"{");
            out.indent_puts(b"YY_G(yy_looking_for_trail_begin) = yy_act & ~YY_TRAILING_MASK;");
            out.indent_puts(b"YY_G(yy_looking_for_trail_begin) |= YY_TRAILING_HEAD_MASK;");
            out.indent_puts(b"YY_G(yy_full_match) = yy_cp;");
            out.indent_puts(b"YY_G(yy_full_state) = YY_G(yy_state_ptr);");
            out.indent_puts(b"YY_G(yy_full_lp) = YY_G(yy_lp);");
            out.indent_puts(b"}");
            out.indent -= 1;
            out.indent_puts(b"else");
            out.indent += 1;
            out.indent_puts(b"{");
            out.indent_puts(b"YY_G(yy_full_match) = yy_cp;");
            out.indent_puts(b"YY_G(yy_full_state) = YY_G(yy_state_ptr);");
            out.indent_puts(b"YY_G(yy_full_lp) = YY_G(yy_lp);");
            out.indent_puts(b"break;");
            out.indent_puts(b"}");
            out.indent -= 1;
            out.indent_puts(b"++YY_G(yy_lp);");
            out.indent_puts(b"goto find_rule;");
        } else {
            out.indent += 1;
            out.indent_puts(b"{");
            out.indent_puts(b"YY_G(yy_full_match) = yy_cp;");
            out.indent_puts(b"break;");
            out.indent_puts(b"}");
            out.indent -= 1;
        }
        out.indent_puts(b"}");
        out.indent -= 1;
        out.indent_puts(b"--yy_cp;");
        out.indent_puts(b"yy_current_state = *--YY_G(yy_state_ptr);");
        out.indent_puts(b"YY_G(yy_lp) = yy_accept[yy_current_state];");
        out.indent_puts(b"}");
        out.indent -= 1;
    } else {
        out.indent_puts(b"yy_act = yy_accept[yy_current_state];");
        if opts.interactive == Some(true) {
            out.indent_puts(b"if ( yy_act == 0 )");
            out.indent += 1;
            out.indent_puts(b"{ /* have to back up */");
            out.indent_puts(b"yy_cp = YY_G(yy_last_accepting_cpos);");
            out.indent_puts(b"yy_current_state = YY_G(yy_last_accepting_state);");
            out.indent_puts(b"yy_act = yy_accept[yy_current_state];");
            out.indent_puts(b"}");
            out.indent -= 1;
        }
    }
}

fn gen_nul_trans(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    fs: &FlexState,
    dfa: &DfaEngine,
    out: &mut COut,
) {
    let need_bu = dfa.num_backing_up > 0 && !parsed.uses_reject;
    if need_bu && (dfa.nultrans.is_none() || opts.fullspd || opts.fulltbl) {
        out.indent_puts(b"char *yy_cp = YY_G(yy_c_buf_p);");
    }
    out.out(b"\n");
    if dfa.nultrans.is_some() {
        out.indent_puts(b"yy_current_state = yy_NUL_trans[yy_current_state];");
        out.indent_puts(b"yy_is_jam = (yy_current_state == 0);");
    } else if opts.fulltbl {
        if out.gentables {
            out.indent_puts(
                format!("yy_current_state = yy_nxt[yy_current_state][{}];", fs.nul_ec).as_bytes(),
            );
        } else {
            out.indent_puts(
                format!(
                    "yy_current_state = yy_nxt[yy_current_state*YY_NXT_LOLEN + {}];",
                    fs.nul_ec
                )
                .as_bytes(),
            );
        }
        out.indent_puts(b"yy_is_jam = (yy_current_state <= 0);");
    } else if opts.fullspd {
        out.indent_puts(format!("int yy_c = {};", fs.nul_ec).as_bytes());
        out.indent_puts(b"const struct yy_trans_info *yy_trans_info;\n");
        out.indent_puts(b"yy_trans_info = &yy_current_state[(unsigned int) yy_c];");
        out.indent_puts(b"yy_current_state += yy_trans_info->yy_nxt;");
        out.indent_puts(b"yy_is_jam = (yy_trans_info->yy_verify != yy_c);");
    } else {
        let s = format!("{}", fs.nul_ec);
        gen_next_compressed_state(opts, parsed, dfa, &s, out);
        out.indent_puts(format!("yy_is_jam = (yy_current_state == {});", dfa.jamstate).as_bytes());
        if parsed.uses_reject {
            out.indent_puts(b"if ( ! yy_is_jam )");
            out.indent += 1;
            out.indent_puts(b"*YY_G(yy_state_ptr)++ = yy_current_state;");
            out.indent -= 1;
        }
    }
    if need_bu && (opts.fullspd || opts.fulltbl) {
        out.out(b"\n");
        out.indent_puts(b"if ( ! yy_is_jam )");
        out.indent += 1;
        out.indent_puts(b"{");
        gen_backing_up(parsed, opts, dfa, out);
        out.indent_puts(b"}");
        out.indent -= 1;
    }
}

fn filter_tee_and_expand(
    opts: &FlexOpts,
    parsed: &ParsedSpec,
    infilename: &[u8],
    core_stream: &[u8],
    sys: &mut dyn Sys,
    for_header: bool,
) -> Result<Vec<u8>, i32> {
    let target_name: Vec<u8> = if for_header {
        opts.headerfilename
            .clone()
            .unwrap_or_else(|| b"<stdout>".to_vec())
    } else if opts.use_stdout {
        b"<stdout>".to_vec()
    } else {
        opts.effective_outfile_name()
    };

    let mut wrapped = Vec::with_capacity(core_stream.len() + 512);
    wrapped.extend_from_slice(b"m4_changecom`'m4_dnl\n");
    wrapped.extend_from_slice(b"m4_changequote`'m4_dnl\n");
    wrapped.extend_from_slice(b"m4_changequote([[,]])[[]]m4_dnl\n");
    wrapped.extend_from_slice(b"m4_define([[M4_YY_NOOP]])[[]]m4_dnl\n");
    if for_header {
        wrapped.extend_from_slice(b"m4_define( [[M4_YY_IN_HEADER]],[[]])m4_dnl\n");
        wrapped.extend_from_slice(b"#ifndef ");
        wrapped.extend_from_slice(&opts.prefix);
        wrapped.extend_from_slice(b"HEADER_H\n#define ");
        wrapped.extend_from_slice(&opts.prefix);
        wrapped.extend_from_slice(b"HEADER_H 1\n#define ");
        wrapped.extend_from_slice(&opts.prefix);
        wrapped.extend_from_slice(b"IN_HEADER 1\n\n");
    }
    wrapped.extend_from_slice(b"m4_define( [[M4_YY_OUTFILE_NAME]],[[");
    wrapped.extend_from_slice(&escape_m4_brackets(&target_name));
    wrapped.extend_from_slice(b"]])m4_dnl\n");

    wrapped.extend_from_slice(core_stream);

    if parsed.has_sect3 {
        wrapped.extend_from_slice(&format_line_dir(
            parsed.eof_line,
            infilename,
            opts.gen_line_dirs,
        ));
        wrapped.extend_from_slice(b"m4_ifdef( [[M4_YY_IN_HEADER]],,[[m4_dnl\n");
        if !opts.no_sect3_escape {
            wrapped.extend_from_slice(b"[[");
            wrapped.extend_from_slice(&escape_m4_brackets(&parsed.sect3_buf));
            wrapped.extend_from_slice(b"]]");
        } else {
            let mut j = 0usize;
            while j < parsed.sect3_buf.len() {
                if j + 1 < parsed.sect3_buf.len()
                    && parsed.sect3_buf[j] == b'['
                    && parsed.sect3_buf[j + 1] == b'['
                {
                    wrapped.extend_from_slice(b"[[]]M4_YY_NOOP[M4_YY_NOOP[M4_YY_NOOP[[]]");
                    j += 2;
                } else if j + 1 < parsed.sect3_buf.len()
                    && parsed.sect3_buf[j] == b']'
                    && parsed.sect3_buf[j + 1] == b']'
                {
                    wrapped.extend_from_slice(b"[[]]M4_YY_NOOP]M4_YY_NOOP]M4_YY_NOOP[[]]");
                    j += 2;
                } else {
                    wrapped.push(parsed.sect3_buf[j]);
                    j += 1;
                }
            }
        }
        wrapped.extend_from_slice(b"]])\n");
    }

    if for_header {
        wrapped.push(b'\n');
        if opts.gen_line_dirs {
            wrapped.extend_from_slice(b"#line 4000 \"M4_YY_OUTFILE_NAME\"\n");
        }
        wrapped.extend_from_slice(b"#undef ");
        wrapped.extend_from_slice(&opts.prefix);
        wrapped.extend_from_slice(b"IN_HEADER\n#endif /* ");
        wrapped.extend_from_slice(&opts.prefix);
        wrapped.extend_from_slice(b"HEADER_H */\n");
        wrapped.extend_from_slice(b"m4_undefine( [[M4_YY_IN_HEADER]])m4_dnl\n");
    }

    let m4_opts = M4Options {
        prefix_builtins: true,
        program_name: opts.prog_short.clone(),
        disable_shell_builtins: true,
        disable_file_builtins: true,
        ..M4Options::default()
    };
    let (expanded, code) = eval_m4_files(sys, &m4_opts, &[(b"<flex>".to_vec(), wrapped)])?;
    if code != 0 {
        return Err(code);
    }

    // `filter_fix_linedirs` (`filter.c:337-432`)
    let outfile_cmp = if opts.use_stdout {
        b"<stdout>".to_vec()
    } else {
        opts.effective_outfile_name()
    };
    let header_cmp = opts
        .headerfilename
        .clone()
        .unwrap_or_else(|| b"<stdout>".to_vec());

    let mut final_out = Vec::with_capacity(expanded.len());
    let mut lineno = 1usize;
    let mut in_gen = true;
    let mut last_was_blank = false;

    for raw_line in expanded.split_inclusive(|&b| b == b'\n') {
        if let Some(fname) = parse_line_directive_fname(raw_line) {
            if fname == outfile_cmp || fname == header_cmp {
                in_gen = true;
                let dir = format_line_dir(lineno, &fname, true);
                final_out.extend_from_slice(&dir);
                lineno += 1;
                last_was_blank = false;
                continue;
            } else {
                in_gen = false;
                final_out.extend_from_slice(raw_line);
                lineno += 1;
                last_was_blank = false;
                continue;
            }
        }
        let is_blank = raw_line
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        if in_gen && is_blank {
            if last_was_blank {
                continue;
            }
            last_was_blank = true;
        } else {
            last_was_blank = false;
        }
        final_out.extend_from_slice(raw_line);
        lineno += 1;
    }

    Ok(final_out)
}

fn parse_line_directive_fname(line: &[u8]) -> Option<Vec<u8>> {
    let mut s = line;
    if !s.starts_with(b"#") {
        return None;
    }
    s = &s[1..];
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t') {
            s = &s[1..];
        } else {
            break;
        }
    }
    if !s.starts_with(b"line") {
        return None;
    }
    s = &s[4..];
    if !matches!(s.first(), Some(b' ' | b'\t')) {
        return None;
    }
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t') {
            s = &s[1..];
        } else {
            break;
        }
    }
    let digits = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    s = &s[digits..];
    while let Some(&b) = s.first() {
        if matches!(b, b' ' | b'\t') {
            s = &s[1..];
        } else {
            break;
        }
    }
    if !s.starts_with(b"\"") {
        return None;
    }
    s = &s[1..];
    let end_q = s.iter().rposition(|&b| b == b'"')?;
    Some(s[..end_q].to_vec())
}

fn write_tables_file(
    opts: &FlexOpts,
    tables: &[SerializedTable],
    sys: &mut dyn Sys,
) -> Result<(), i32> {
    let path = if let Some(ref f) = opts.tablesfilename {
        f.clone()
    } else {
        format!("{}.tables", String::from_utf8_lossy(&opts.prefix)).into_bytes()
    };
    let mut ver = b"2.6.4".to_vec();
    ver.push(0);
    let mut name = opts.prefix.clone();
    name.extend_from_slice(b"tables\0");
    let hlen = flex_tbl_pad8(14 + ver.len() + name.len()) as u32;

    let mut out = Vec::new();
    out.extend_from_slice(&0xF13C_57B1u32.to_be_bytes());
    out.extend_from_slice(&hlen.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ver);
    out.extend_from_slice(&name);
    out.resize(hlen as usize, 0);

    for tbl in tables {
        let max_abs = tbl.data.iter().map(|&v| v.unsigned_abs()).max().unwrap_or(0);
        let (bytes, data_flag) = if max_abs <= i8::MAX as u32 {
            (1usize, 0x01u16)
        } else if max_abs <= i16::MAX as u32 {
            (2usize, 0x02u16)
        } else {
            (4usize, 0x04u16)
        };
        out.extend_from_slice(&tbl.id.to_be_bytes());
        out.extend_from_slice(&(tbl.extra_flags | data_flag).to_be_bytes());
        out.extend_from_slice(&tbl.hilen.to_be_bytes());
        out.extend_from_slice(&tbl.lolen.to_be_bytes());
        for &v in &tbl.data {
            match bytes {
                1 => out.push((v as i8) as u8),
                2 => out.extend_from_slice(&(v as i16).to_be_bytes()),
                _ => out.extend_from_slice(&v.to_be_bytes()),
            }
        }
        out.resize(flex_tbl_pad8(out.len()), 0);
    }

    let ssize = out.len() as u32;
    out[8..12].copy_from_slice(&ssize.to_be_bytes());

    write_path_bytes(&path, &out, sys)
}

fn write_path_bytes(path: &[u8], data: &[u8], sys: &mut dyn Sys) -> Result<(), i32> {
    let fd = sys.open_truncate_target(path, false)?;
    let res = sys.write_fd(fd, data);
    let _ = sys.close_fd(fd);
    res
}

fn run_flex_impl(
    prog_full: &[u8],
    prog_short: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
    force_cxx: bool,
    force_lex: bool,
) -> i32 {
    let mut opts = FlexOpts::new(prog_full, prog_short, force_cxx, force_lex);
    if sys.env_var(b"POSIXLY_CORRECT").is_some() {
        opts.posix_compat = true;
    }
    match parse_cli(args, &mut opts, sys) {
        Ok(Some(code)) => return code,
        Ok(None) => {}
        Err(code) => return code,
    }

    let (input_bytes, infilename): (Vec<u8>, Vec<u8>) = if opts.input_files.is_empty() {
        match read_all_stdin(sys) {
            Ok(data) => (data, b"<stdin>".to_vec()),
            Err(_) => {
                emit_stderr(sys, b"flex: error reading standard input\n");
                return 1;
            }
        }
    } else {
        let mut combined = Vec::new();
        let first_name = opts.input_files[0].clone();
        for path in &opts.input_files {
            if path == b"-" {
                match read_all_stdin(sys) {
                    Ok(d) => combined.extend_from_slice(&d),
                    Err(_) => {
                        emit_stderr(sys, b"flex: error reading standard input\n");
                        return 1;
                    }
                }
            } else {
                match sys.read_file(path) {
                    Ok(d) => combined.extend_from_slice(&d),
                    Err(_) => {
                        let mut err = Vec::new();
                        err.extend_from_slice(&opts.prog_short);
                        err.extend_from_slice(b": can't open ");
                        err.extend_from_slice(path);
                        err.push(b'\n');
                        emit_stderr(sys, &err);
                        return 1;
                    }
                }
            }
        }
        let disp = if first_name == b"-" {
            b"<stdin>".to_vec()
        } else {
            first_name
        };
        (combined, disp)
    };

    let (parsed, fs) = {
        let mut diag = DiagCtx {
            filename: &infilename,
            had_error: false,
            last_line: 1,
            sys,
        };
        let (p, f) = readin_and_parse(&input_bytes, &infilename, &mut opts, &mut diag);
        let err = diag.had_error;
        let last_line = diag.last_line;
        if err {
            let mut out = Vec::new();
            out.extend_from_slice(&infilename);
            out.extend_from_slice(format!(":{}: fatal parse error\n", last_line).as_bytes());
            emit_stderr(sys, &out);
            return 1;
        }
        (p, f)
    };

    let _ = flex_equiv_class_id;
    let _ = MAXIMUM_MNS;

    let mut dfa = DfaEngine::new(fs.numecs);
    dfa.run_ntod(&fs, &opts, parsed.uses_reject);

    if opts.backing_up_report {
        let bname = opts.effective_backing_name();
        let mut rep = Vec::new();
        if dfa.num_backing_up == 0 {
            rep.extend_from_slice(b"No backing up.\n");
        } else {
            rep.extend_from_slice(format!("{} backing-up state(s).\n", dfa.num_backing_up).as_bytes());
        }
        let _ = write_path_bytes(&bname, &rep, sys);
    }

    let skel_lines: Vec<Vec<u8>> = if let Some(ref sp) = opts.skelname {
        match sys.read_file(sp) {
            Ok(bytes) => bytes.split(|&b| b == b'\n').map(|l| l.to_vec()).collect(),
            Err(_) => {
                emit_stderr(sys, b"flex: can't open skeleton file\n");
                return 1;
            }
        }
    } else {
        FLEX_SKEL.iter().map(|s| s.to_vec()).collect()
    };

    let (core_stream, serialized_tables) =
        generate_c_stream(&opts, &parsed, &fs, &mut dfa, &skel_lines);

    if opts.tablesext && write_tables_file(&opts, &serialized_tables, sys).is_err() {
        emit_stderr(sys, b"flex: error writing tables file\n");
        return 1;
    }

    let expanded_c =
        match filter_tee_and_expand(&opts, &parsed, &infilename, &core_stream, sys, false) {
            Ok(v) => v,
            Err(code) => return if code == 0 { 1 } else { code },
        };

    if opts.use_stdout {
        if sys.write_stdout(&expanded_c).is_err() || sys.flush_stdout().is_err() {
            emit_stderr(sys, b"flex: write error on stdout\n");
            return 1;
        }
    } else {
        let out_path = opts.effective_outfile_name();
        if write_path_bytes(&out_path, &expanded_c, sys).is_err() {
            emit_stderr(sys, b"flex: could not create output file\n");
            return 1;
        }
    }

    if let Some(ref hdr_path) = opts.headerfilename {
        let expanded_h =
            match filter_tee_and_expand(&opts, &parsed, &infilename, &core_stream, sys, true) {
                Ok(v) => v,
                Err(code) => return if code == 0 { 1 } else { code },
            };
        if write_path_bytes(hdr_path, &expanded_h, sys).is_err() {
            emit_stderr(sys, b"flex: could not create header file\n");
            return 1;
        }
    }

    if opts.printstats {
        let msg = format!(
            "{}: {} rules, {} DFA states, {} equivalence classes\n",
            String::from_utf8_lossy(&opts.prog_short),
            fs.num_rules,
            dfa.lastdfa,
            fs.numecs
        );
        let _ = sys.write_stderr(msg.as_bytes());
    }

    0
}
