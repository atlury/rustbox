// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::lexer_parser_gen::{bison_conflict_range, bison_pack_slot};
use rustbox_sys::Sys;

use crate::bison_diag::{
    ArgMatchErr, ArgMatchFail, Boundary, DiagKind, DiagState, Loc, OutputRegistry, WarnCat,
    argmatch_resolve, escape_quote_mem, format_invalid_arg_msg, next_glyph_width, parse_loc_strings,
};
use crate::common::{emit_stderr, read_all_stdin};
use crate::m4::{M4Options, eval_m4_files};
use crate::wave32_catalog::{BISON_VERSION, render_bison_help};
use crate::wave32_data::BISON_DATADIR_FILES;

const DEFAULT_DATADIR: &[u8] = b"/usr/share/bison";
const PRINT_DATADIR: &[u8] = b"/var/tmp/rustbox-bison-datadir-3.8.2";
const ACTION_NUMBER_MINIMUM: i32 = i32::MIN;
const BASE_MINIMUM: i32 = i32::MIN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Assoc {
    Undef,
    Right,
    Left,
    Non,
    Precedence,
}

impl Assoc {
    fn xml_name(self) -> &'static str {
        match self {
            Self::Right => "right",
            Self::Left => "left",
            Self::Non => "nonassoc",
            Self::Precedence => "precedence",
            Self::Undef => "undef",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SymClass {
    Unknown,
    PctType,
    Token,
    Nterm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodePropKind {
    Destructor = 0,
    Printer = 1,
}

#[derive(Clone, Debug)]
struct CodeProp {
    code: Option<Vec<u8>>,
    translated: Vec<u8>,
    loc: Loc,
}

impl Default for CodeProp {
    fn default() -> Self {
        Self {
            code: None,
            translated: Vec::new(),
            loc: Loc::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SymContent {
    symbol_idx: usize,
    class: SymClass,
    number: Option<usize>,
    code: Option<i32>,
    declared: bool,
    type_name: Option<Vec<u8>>,
    type_loc: Loc,
    pub prec: usize,
    pub assoc: Assoc,
    prec_loc: Loc,
    props: [CodeProp; 2],
}

#[derive(Clone, Debug)]
pub(crate) struct Symbol {
    pub tag: Vec<u8>,
    loc: Loc,
    first_seq: usize,
    is_alias: bool,
    alias: Option<usize>,
    translatable: bool,
    declared: bool,
    location_of_lhs: bool,
    used_in_rule: bool,
    pub content_id: usize,
}

#[derive(Clone, Debug)]
struct SemType {
    tag: Vec<u8>,
    loc: Loc,
    declared: bool,
    props: [CodeProp; 2],
    prop_used: [bool; 2],
}

#[derive(Clone, Debug)]
pub(crate) struct Rule {
    pub lhs: usize, // content_id (later remapped to packed symbol number)
    lhs_sym: usize,
    lhs_loc: Loc,
    rhs: Vec<usize>, // symbol indices while parsing, then packed symbol numbers
    rhs_locs: Vec<Loc>,
    rhs_named_refs: Vec<Option<Vec<u8>>>,
    rhs_named_ref_locs: Vec<Option<Loc>>,
    rhs_used: Vec<bool>,
    lhs_named_ref: Option<Vec<u8>>,
    lhs_named_ref_loc: Option<Loc>,
    rhs_loc: Loc,
    prec_sym: Option<usize>,
    dprec: i32,
    merger: i32,
    expected_sr: Option<usize>,
    expected_rr: Option<usize>,
    is_predicate: bool,
    action: Option<Vec<u8>>,
    action_loc: Loc,
    action_is_value_used: bool,
    number: usize,
}

#[derive(Clone, Debug)]
struct Merger {
    name: Vec<u8>,
    sym_idx: usize,
    loc: Loc,
}

#[derive(Clone, Debug)]
struct MuscleEntry {
    key: Vec<u8>,
    value: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DefineKind {
    Keyword,
    String,
    Code,
}

#[derive(Clone, Debug)]
struct Config {
    yacc_flag: bool,
    header_flag: bool,
    no_lines_flag: bool,
    token_table_flag: bool,
    no_parser_flag: bool,
    debug_flag: bool,
    locations_flag: bool,
    verbose_flag: bool,
    graph_flag: bool,
    xml_flag: bool,
    html_flag: bool,
    glr_parser: bool,
    nondeterministic_parser: bool,
    language: Vec<u8>,
    skeleton: Option<Vec<u8>>,
    skeleton_from_grammar: bool,
    spec_outfile: Option<Vec<u8>>,
    spec_header_file: Option<Vec<u8>>,
    spec_file_prefix: Option<Vec<u8>>,
    spec_name_prefix: Option<Vec<u8>>,
    spec_verbose_file: Option<Vec<u8>>,
    spec_graph_file: Option<Vec<u8>>,
    spec_xml_file: Option<Vec<u8>>,
    spec_html_file: Option<Vec<u8>>,
    report_states: bool,
    report_itemsets: bool,
    report_lookaheads: bool,
    report_solved: bool,
    report_cex: bool,
    warn_cex: bool,
    trace_muscles: bool,
    cli_defines: Vec<(Vec<u8>, DefineKind, Vec<u8>, bool, Loc)>, // (key, kind, val, force, loc)
    file_prefix_map: Vec<(Vec<u8>, Vec<u8>)>,
    expected_sr: Option<usize>,
    expected_rr: Option<usize>,
}

impl Config {
    fn new() -> Self {
        Self {
            yacc_flag: false,
            header_flag: false,
            no_lines_flag: false,
            token_table_flag: false,
            no_parser_flag: false,
            debug_flag: false,
            locations_flag: false,
            verbose_flag: false,
            graph_flag: false,
            xml_flag: false,
            html_flag: false,
            glr_parser: false,
            nondeterministic_parser: false,
            language: b"c".to_vec(),
            skeleton: None,
            skeleton_from_grammar: false,
            spec_outfile: None,
            spec_header_file: None,
            spec_file_prefix: None,
            spec_name_prefix: None,
            spec_verbose_file: None,
            spec_graph_file: None,
            spec_xml_file: None,
            spec_html_file: None,
            report_states: false,
            report_itemsets: false,
            report_lookaheads: false,
            report_solved: false,
            report_cex: false,
            warn_cex: false,
            trace_muscles: false,
            cli_defines: Vec::new(),
            file_prefix_map: Vec::new(),
            expected_sr: None,
            expected_rr: None,
        }
    }

    fn apply_report_list(&mut self, spec: &[u8]) -> Result<(), ArgMatchErr> {
        const TABLE: &[(&[u8], usize)] = &[
            (b"none", 0),
            (b"states", 1),
            (b"itemsets", 2),
            (b"lookaheads", 3),
            (b"solved", 4),
            (b"counterexamples", 5),
            (b"cex", 5),
            (b"all", 6),
        ];
        for part in spec.split(|&b| b == b',') {
            if part.is_empty() {
                continue;
            }
            let (mut neg, item) = if let Some(rest) = part.strip_prefix(b"no-") {
                (true, rest)
            } else {
                (false, part)
            };
            let idx = match argmatch_resolve(item, TABLE) {
                Ok(v) => v,
                Err(am) => {
                    return Err(ArgMatchErr {
                        arg: part.to_vec(),
                        ambiguous: am == ArgMatchFail::Ambiguous,
                    });
                }
            };
            let eff = if idx == 0 {
                neg = !neg;
                6
            } else {
                idx
            };
            let enable = !neg;
            match eff {
                1 => {
                    self.report_states = enable;
                    if !enable {
                        self.report_itemsets = false;
                        self.report_lookaheads = false;
                        self.report_solved = false;
                    }
                }
                2 => {
                    if enable {
                        self.report_states = true;
                    }
                    self.report_itemsets = enable;
                }
                3 => {
                    if enable {
                        self.report_states = true;
                    }
                    self.report_lookaheads = enable;
                }
                4 => {
                    if enable {
                        self.report_states = true;
                    }
                    self.report_solved = enable;
                }
                5 => {
                    self.report_cex = enable;
                }
                6 => {
                    self.report_states = enable;
                    self.report_itemsets = enable;
                    self.report_lookaheads = enable;
                    self.report_solved = enable;
                    self.report_cex = enable;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn has_report(&self) -> bool {
        self.report_states
            || self.report_itemsets
            || self.report_lookaheads
            || self.report_solved
            || self.report_cex
    }
}

fn c_escape_str(s: &[u8], split_trigraphs: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 4);
    out.push(b'"');
    let mut i = 0usize;
    while i < s.len() {
        if split_trigraphs && i + 2 < s.len() && s[i] == b'?' && s[i + 1] == b'?' {
            if matches!(
                s[i + 2],
                b'!' | b'\'' | b'(' | b')' | b'-' | b'/' | b'<' | b'=' | b'>'
            ) {
                out.extend_from_slice(b"?\"\"?");
                i += 2;
                continue;
            }
        }
        let b = s[i];
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\x07' => out.extend_from_slice(b"\\a"),
            b'\x08' => out.extend_from_slice(b"\\b"),
            b'\x0c' => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\x0b' => out.extend_from_slice(b"\\v"),
            0x20..=0x7e => out.push(b),
            _ => {
                out.push(b'\\');
                out.push(b'0' + ((b >> 6) & 7));
                out.push(b'0' + ((b >> 3) & 7));
                out.push(b'0' + (b & 7));
            }
        }
        i += 1;
    }
    out.push(b'"');
    out
}

fn m4_escape_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        match b {
            b'$' => out.extend_from_slice(b"$]["),
            b'@' => out.extend_from_slice(b"@@"),
            b'[' => out.extend_from_slice(b"@{"),
            b']' => out.extend_from_slice(b"@}"),
            _ => out.push(b),
        }
    }
    out
}

fn m4_quote_escaped(s: &[u8]) -> Vec<u8> {
    if s.is_empty() {
        b"[]".to_vec()
    } else {
        let mut out = Vec::with_capacity(s.len() + 4);
        out.extend_from_slice(b"[[");
        out.extend_from_slice(&m4_escape_bytes(s));
        out.extend_from_slice(b"]]");
        out
    }
}

fn unquote_c_literal(s: &[u8]) -> Vec<u8> {
    if s.len() < 2 {
        return s.to_vec();
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < inner.len() {
        if inner[i] != b'\\' {
            out.push(inner[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= inner.len() {
            break;
        }
        match inner[i] {
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'v' => out.push(0x0b),
            b'\\' => out.push(b'\\'),
            b'\'' => out.push(b'\''),
            b'"' => out.push(b'"'),
            b'?' => out.push(b'?'),
            b'x' => {
                i += 1;
                let mut v = 0u32;
                while i < inner.len() && inner[i].is_ascii_hexdigit() {
                    let d = match inner[i] {
                        b'0'..=b'9' => (inner[i] - b'0') as u32,
                        b'a'..=b'f' => (inner[i] - b'a' + 10) as u32,
                        _ => (inner[i] - b'A' + 10) as u32,
                    };
                    v = (v << 4) | d;
                    i += 1;
                }
                out.push(v as u8);
                continue;
            }
            c @ b'0'..=b'7' => {
                let mut v = (c - b'0') as u16;
                let mut cnt = 1;
                while i + 1 < inner.len() && cnt < 3 && matches!(inner[i + 1], b'0'..=b'7') {
                    i += 1;
                    v = v * 8 + (inner[i] - b'0') as u16;
                    cnt += 1;
                }
                out.push(v as u8);
            }
            other => out.push(other),
        }
        i += 1;
    }
    out
}

fn format_strversion_int(v: &[u8]) -> i32 {
    let parts: Vec<i32> = v
        .split(|&b| b == b'.')
        .map(|p| {
            let mut n = 0i32;
            for &b in p {
                if b.is_ascii_digit() {
                    n = n.saturating_mul(10).saturating_add((b - b'0') as i32);
                } else {
                    break;
                }
            }
            n
        })
        .collect();
    let major = parts.first().copied().unwrap_or(0);
    let minor = parts.get(1).copied().unwrap_or(0);
    let micro = parts.get(2).copied().unwrap_or(0);
    major * 10000 + minor * 100 + micro
}

fn compare_bison_version(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let parse_parts = |s: &[u8]| -> Vec<u64> {
        s.split(|&c| c == b'.' || c == b'-')
            .map(|p| {
                let mut n = 0u64;
                for &c in p {
                    if c.is_ascii_digit() {
                        n = n.saturating_mul(10).saturating_add((c - b'0') as u64);
                    } else {
                        break;
                    }
                }
                n
            })
            .collect()
    };
    let pa = parse_parts(a);
    let pb = parse_parts(b);
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            core::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    core::cmp::Ordering::Equal
}

#[derive(Clone, Debug)]
struct QueuedDiag {
    loc: Option<Loc>,
    kind: DiagKind,
    silent: bool,
    show_caret: bool,
    msg: Vec<u8>,
    suggest: Option<(Loc, Vec<u8>)>,
    fixit: Option<(Loc, Vec<u8>)>,
}

pub(crate) struct BisonState {
    cfg: Config,
    diag: DiagState,
    grammar_file: Vec<u8>,
    pub symbols: Vec<Symbol>,
    pub contents: Vec<SymContent>,
    sym_by_tag: BTreeMap<Vec<u8>, usize>,
    sem_types: Vec<SemType>,
    sem_type_by_tag: BTreeMap<Vec<u8>, usize>,
    pub rules: Vec<Rule>,
    mergers: Vec<Merger>,
    muscles: Vec<MuscleEntry>,
    muscle_map: BTreeMap<Vec<u8>, usize>,
    eoftoken_sym: Option<usize>,
    errtoken_sym: usize,
    undeftoken_sym: usize,
    accept_sym: usize,
    start_symbols: Vec<usize>, // symbol indices
    start_sw_pairs: Vec<(usize, usize)>, // (start_sym_idx, sw_tok_sym_idx) for multistart
    union_seen: bool,
    tag_seen: bool,
    untyped_var_seen: bool,
    default_prec: bool,
    current_prec: usize,
    required_version: i32,
    exit_mismatch: bool,
    seq_counter: usize,
    dummy_counter: usize,
    percent_code_quals: Vec<(Vec<u8>, Loc)>,
    percent_define_user_vars: Vec<(Vec<u8>, Loc)>,
    percent_define_raw_locs: BTreeMap<Vec<u8>, Loc>,
    start_locs: BTreeMap<usize, Loc>,
    char_lit_locs: Vec<Loc>,
    prec_uses: Vec<(usize, Loc)>,
    merge_checks: Vec<(i32, usize, Loc)>,
    spec_file_prefix_loc: Option<Loc>,
    spec_name_prefix_loc: Option<Loc>,
    prec_rel_used: Vec<bool>,
    assoc_used: Vec<bool>,
    parse_params: Vec<(Vec<u8>, Vec<u8>)>,
    lex_params: Vec<(Vec<u8>, Vec<u8>)>,
    initial_action: Option<(Vec<u8>, Loc)>,
    pre_prologue: Vec<(Vec<u8>, Loc)>,
    post_prologue: Vec<(Vec<u8>, Loc)>,
    union_members: Vec<(Vec<u8>, Loc)>,
    epilogue: Option<(Vec<u8>, Loc)>,
    max_left_semantic_context: usize,
    pub packed_syms: Vec<usize>, // ordered by packed symbol number -> sym_idx
    ntokens: usize,
    pub nnterms: usize,
    pub nsyms: usize,
    nuseless_nonterminals: usize,
    nuseless_productions: usize,
    nterm_map: Vec<usize>,
    max_code: i32,
    token_translations: Vec<usize>,
    diags: Vec<QueuedDiag>,
}

impl BisonState {
    fn new(cfg: Config, diag: DiagState, grammar_file: Vec<u8>) -> Self {
        let mut st = Self {
            cfg,
            diag,
            grammar_file,
            symbols: Vec::new(),
            contents: Vec::new(),
            sym_by_tag: BTreeMap::new(),
            sem_types: Vec::new(),
            sem_type_by_tag: BTreeMap::new(),
            rules: Vec::new(),
            mergers: Vec::new(),
            muscles: Vec::new(),
            muscle_map: BTreeMap::new(),
            eoftoken_sym: None,
            errtoken_sym: 0,
            undeftoken_sym: 0,
            accept_sym: 0,
            start_symbols: Vec::new(),
            start_sw_pairs: Vec::new(),
            union_seen: false,
            tag_seen: false,
            untyped_var_seen: false,
            default_prec: true,
            current_prec: 0,
            required_version: 0,
            exit_mismatch: false,
            seq_counter: 0,
            dummy_counter: 0,
            percent_code_quals: Vec::new(),
            percent_define_user_vars: Vec::new(),
            percent_define_raw_locs: BTreeMap::new(),
            start_locs: BTreeMap::new(),
            char_lit_locs: Vec::new(),
            prec_uses: Vec::new(),
            merge_checks: Vec::new(),
            spec_file_prefix_loc: None,
            spec_name_prefix_loc: None,
            prec_rel_used: Vec::new(),
            assoc_used: Vec::new(),
            parse_params: Vec::new(),
            lex_params: Vec::new(),
            initial_action: None,
            pre_prologue: Vec::new(),
            post_prologue: Vec::new(),
            union_members: Vec::new(),
            epilogue: None,
            max_left_semantic_context: 0,
            packed_syms: Vec::new(),
            ntokens: 0,
            nnterms: 0,
            nsyms: 0,
            nuseless_nonterminals: 0,
            nuseless_productions: 0,
            nterm_map: Vec::new(),
            max_code: 256,
            token_translations: Vec::new(),
            diags: Vec::new(),
        };

        // Builtin $accept (nterm #0), YYerror/"error" (token #1), YYUNDEF/"$undefined" (token #2)
        let acc = st.alloc_symbol(b"$accept", Loc::default(), true);
        let acc_c = st.symbols[acc].content_id;
        st.contents[acc_c].class = SymClass::Nterm;
        st.contents[acc_c].number = Some(0);
        st.nnterms = 1;
        st.accept_sym = acc;

        let err = st.alloc_symbol(b"YYerror", Loc::default(), true);
        let err_c = st.symbols[err].content_id;
        st.contents[err_c].class = SymClass::Token;
        st.contents[err_c].number = Some(1);
        let err_alias = st.alloc_symbol(b"error", Loc::default(), true);
        st.make_alias(err, err_alias);
        st.errtoken_sym = err;

        let undef = st.alloc_symbol(b"YYUNDEF", Loc::default(), true);
        let undef_c = st.symbols[undef].content_id;
        st.contents[undef_c].class = SymClass::Token;
        st.contents[undef_c].number = Some(2);
        let undef_alias = st.alloc_symbol(b"$undefined", Loc::default(), true);
        st.make_alias(undef, undef_alias);
        st.undeftoken_sym = undef;

        st.ntokens = 3;
        st
    }

    fn complain(&mut self, loc: &Loc, msg: &[u8]) {
        self.diags.push(QueuedDiag {
            loc: (!loc.is_empty()).then(|| loc.clone()),
            kind: DiagKind::Error,
            silent: false,
            show_caret: true,
            msg: msg.to_vec(),
            suggest: None,
            fixit: None,
        });
    }

    fn warn(&mut self, loc: &Loc, cat: WarnCat, msg: &[u8]) {
        self.diags.push(QueuedDiag {
            loc: (!loc.is_empty()).then(|| loc.clone()),
            kind: DiagKind::Warn(cat),
            silent: false,
            show_caret: true,
            msg: msg.to_vec(),
            suggest: None,
            fixit: None,
        });
    }

    fn warn_with_fixit(
        &mut self,
        loc: &Loc,
        cat: WarnCat,
        msg: &[u8],
        sugg: &[u8],
        fix_loc: &Loc,
        fix: &[u8],
    ) {
        self.diags.push(QueuedDiag {
            loc: (!loc.is_empty()).then(|| loc.clone()),
            kind: DiagKind::Warn(cat),
            silent: false,
            show_caret: true,
            msg: msg.to_vec(),
            suggest: Some((loc.clone(), sugg.to_vec())),
            fixit: Some((fix_loc.clone(), fix.to_vec())),
        });
    }

    fn note_at(&mut self, loc: &Loc, msg: &[u8]) {
        self.diags.push(QueuedDiag {
            loc: (!loc.is_empty()).then(|| loc.clone()),
            kind: DiagKind::Note,
            silent: false,
            show_caret: true,
            msg: msg.to_vec(),
            suggest: None,
            fixit: None,
        });
    }

    fn has_queued_error(&self) -> bool {
        self.diags
            .iter()
            .any(|d| matches!(d.kind, DiagKind::Error | DiagKind::Fatal))
    }

    fn flush_diags(&mut self, sys: &mut dyn Sys) {
        let items = core::mem::take(&mut self.diags);
        let mut pending_sugg: Option<(Loc, Vec<u8>)> = None;
        let mut pending_fix: Option<(Loc, Vec<u8>)> = None;
        for d in items {
            if !matches!(d.kind, DiagKind::Note) {
                if let Some((sloc, sugg)) = pending_sugg.take() {
                    self.diag.emit_fixit_suggestion(sys, &sloc, &sugg);
                }
                if let Some((floc, fix)) = pending_fix.take() {
                    self.diag.register_fixit(&floc, &fix, sys);
                }
            }
            let emit_fix = match d.kind {
                DiagKind::Warn(c) => self.diag.is_warn_enabled(c),
                _ => true,
            };
            self.diag
                .emit(sys, d.loc.as_ref(), d.kind, d.silent, d.show_caret, &d.msg);
            if emit_fix {
                if d.suggest.is_some() {
                    pending_sugg = d.suggest;
                }
                if d.fixit.is_some() {
                    pending_fix = d.fixit;
                }
            }
        }
        if let Some((sloc, sugg)) = pending_sugg {
            self.diag.emit_fixit_suggestion(sys, &sloc, &sugg);
        }
        if let Some((floc, fix)) = pending_fix {
            self.diag.register_fixit(&floc, &fix, sys);
        }
    }

    fn alloc_symbol(&mut self, tag: &[u8], loc: Loc, builtin: bool) -> usize {
        if let Some(&idx) = self.sym_by_tag.get(tag) {
            return idx;
        }
        let cid = self.contents.len();
        let sym_idx = self.symbols.len();
        if !builtin
            && !tag.starts_with(b"\"")
            && !tag.starts_with(b"'")
            && !tag.starts_with(b"$")
            && tag.contains(&b'-')
        {
            let msg = format!(
                "POSIX Yacc forbids dashes in symbol names: {}",
                String::from_utf8_lossy(tag)
            );
            self.warn(&loc, WarnCat::Yacc, msg.as_bytes());
        }
        self.contents.push(SymContent {
            symbol_idx: sym_idx,
            class: SymClass::Unknown,
            number: None,
            code: None,
            declared: false,
            type_name: None,
            type_loc: Loc::default(),
            prec: 0,
            assoc: Assoc::Undef,
            prec_loc: Loc::default(),
            props: Default::default(),
        });
        let seq = if builtin {
            0
        } else {
            self.seq_counter += 1;
            self.seq_counter
        };
        self.symbols.push(Symbol {
            tag: tag.to_vec(),
            loc,
            first_seq: seq,
            is_alias: false,
            alias: None,
            translatable: false,
            declared: false,
            location_of_lhs: false,
            used_in_rule: false,
            content_id: cid,
        });
        self.sym_by_tag.insert(tag.to_vec(), sym_idx);
        sym_idx
    }

    fn get_symbol(&mut self, tag: &[u8], loc: Loc) -> usize {
        self.alloc_symbol(tag, loc, false)
    }

    fn make_alias(&mut self, sym_idx: usize, str_idx: usize) {
        let loc = self.symbols[str_idx].loc.clone();
        self.make_alias_at(sym_idx, str_idx, &loc);
    }

    fn make_alias_at(&mut self, sym_idx: usize, str_idx: usize, loc: &Loc) {
        if self.contents[self.symbols[sym_idx].content_id].class != SymClass::Token {
            self.complain(loc, b"nonterminals cannot be given a string alias");
            return;
        }
        if self.symbols[str_idx].alias.is_some() {
            let msg = format!(
                "symbol {} used more than once as a literal string",
                String::from_utf8_lossy(&self.symbols[str_idx].tag)
            );
            self.warn(loc, WarnCat::Other, msg.as_bytes());
            return;
        }
        if self.symbols[sym_idx].alias.is_some() {
            let msg = format!(
                "symbol {} given more than one literal string",
                String::from_utf8_lossy(&self.symbols[sym_idx].tag)
            );
            self.warn(loc, WarnCat::Other, msg.as_bytes());
            return;
        }
        let cid = self.symbols[sym_idx].content_id;
        let str_cid = self.symbols[str_idx].content_id;
        if cid != str_cid {
            // Merge properties between str_cid and cid checking consistency
            if self.contents[str_cid].declared {
                self.contents[cid].declared = true;
            }
            if self.contents[str_cid].type_name != self.contents[cid].type_name {
                if let Some(sty) = self.contents[str_cid].type_name.clone() {
                    let sloc = self.contents[str_cid].type_loc.clone();
                    self.set_symbol_type(sym_idx, &sty, sloc);
                } else if let Some(cty) = self.contents[cid].type_name.clone() {
                    let cloc = self.contents[cid].type_loc.clone();
                    self.contents[str_cid].type_name = Some(cty);
                    self.contents[str_cid].type_loc = cloc;
                }
            }
            for k in 0..2 {
                if let Some(sprop) = self.contents[str_cid].props[k].code.clone() {
                    let prop = self.contents[str_cid].props[k].clone();
                    let _ = sprop;
                    self.set_symbol_code_prop(sym_idx, k, prop);
                }
            }
            if self.contents[str_cid].prec != 0 {
                let sp = self.contents[str_cid].prec;
                let sa = self.contents[str_cid].assoc;
                let sl = self.contents[str_cid].prec_loc.clone();
                self.set_symbol_prec(sym_idx, sp, sa, sl);
            }
            self.symbols[str_idx].content_id = cid;
        }
        if self.symbols[str_idx].translatable {
            self.symbols[sym_idx].translatable = true;
        }
        self.contents[cid].symbol_idx = str_idx;
        self.symbols[str_idx].is_alias = true;
        self.symbols[str_idx].alias = Some(sym_idx);
        self.symbols[sym_idx].alias = Some(str_idx);
    }

    fn set_symbol_code_prop(&mut self, sym_idx: usize, k: usize, prop: CodeProp) {
        let cid = self.symbols[sym_idx].content_id;
        if self.contents[cid].props[k].code.is_some() {
            let what = if k == 0 { "%destructor" } else { "%printer" };
            let msg = format!(
                "{what} redeclaration for {}",
                String::from_utf8_lossy(&self.symbols[sym_idx].tag)
            );
            let prev_loc = self.contents[cid].props[k].loc.clone();
            if loc_is_before(&prop.loc, &prev_loc) {
                self.complain(&prev_loc, msg.as_bytes());
                self.note_at(&prop.loc, b"previous declaration");
                self.contents[cid].props[k] = prop;
            } else {
                self.complain(&prop.loc, msg.as_bytes());
                if !prev_loc.is_empty() {
                    self.note_at(&prev_loc, b"previous declaration");
                }
            }
        } else {
            self.contents[cid].props[k] = prop;
        }
    }

    fn dummy_symbol_get(&mut self, loc: Loc) -> usize {
        self.dummy_counter += 1;
        let name = format!("$@{}", self.dummy_counter);
        let idx = self.alloc_symbol(name.as_bytes(), loc, false);
        let cid = self.symbols[idx].content_id;
        self.contents[cid].class = SymClass::Nterm;
        idx
    }

    fn get_sem_type(&mut self, tag: &[u8]) -> usize {
        if let Some(&idx) = self.sem_type_by_tag.get(tag) {
            return idx;
        }
        let idx = self.sem_types.len();
        self.sem_types.push(SemType {
            tag: tag.to_vec(),
            loc: Loc::default(),
            declared: false,
            props: Default::default(),
            prop_used: [false, false],
        });
        self.sem_type_by_tag.insert(tag.to_vec(), idx);
        idx
    }

    fn set_symbol_class(&mut self, sym_idx: usize, class: SymClass) {
        self.set_symbol_class_decl(sym_idx, class, None, false);
    }

    fn set_symbol_class_decl(
        &mut self,
        sym_idx: usize,
        class: SymClass,
        loc: Option<&Loc>,
        declaring: bool,
    ) {
        let cid = self.symbols[sym_idx].content_id;
        let cur = self.contents[cid].class;
        if declaring
            && cur != SymClass::Unknown
            && cur != SymClass::PctType
            && cur != class
        {
            if let Some(l) = loc {
                let msg = if class == SymClass::Token {
                    format!(
                        "symbol {} redeclared as a token",
                        String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                    )
                } else {
                    format!(
                        "symbol {} redeclared as a nonterminal",
                        String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                    )
                };
                self.complain(l, msg.as_bytes());
                let prev_loc = self.symbols[sym_idx].loc.clone();
                if !prev_loc.is_empty() {
                    self.note_at(&prev_loc, b"previous definition");
                }
            }
            return;
        }
        if declaring && self.contents[cid].declared && cur == class {
            if let Some(l) = loc {
                let msg = format!(
                    "symbol {} redeclared",
                    String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                );
                self.warn(l, WarnCat::Other, msg.as_bytes());
                let prev_loc = self.symbols[sym_idx].loc.clone();
                if !prev_loc.is_empty() {
                    self.note_at(&prev_loc, b"previous declaration");
                }
            }
            return;
        }
        if class == SymClass::PctType && cur == SymClass::Token {
            if let Some(l) = loc {
                self.warn(l, WarnCat::Yacc, b"POSIX yacc reserves %type to nonterminals");
            }
            return;
        }
        if class == SymClass::Token && cur == SymClass::PctType {
            let tloc = if !self.symbols[sym_idx].loc.is_empty() {
                self.symbols[sym_idx].loc.clone()
            } else {
                self.contents[cid].type_loc.clone()
            };
            if !tloc.is_empty() {
                self.warn(&tloc, WarnCat::Yacc, b"POSIX yacc reserves %type to nonterminals");
            }
        }
        if cur == SymClass::Unknown
            || (cur == SymClass::PctType && class != SymClass::Unknown)
            || class != SymClass::PctType
        {
            self.contents[cid].class = class;
            if self.symbols[sym_idx].loc.is_empty() {
                if let Some(l) = loc {
                    self.symbols[sym_idx].loc = l.clone();
                }
            }
            if declaring && !self.contents[cid].declared {
                if let Some(l) = loc {
                    self.symbols[sym_idx].loc = l.clone();
                }
                self.symbols[sym_idx].declared = true;
                self.contents[cid].declared = true;
            }
        }
    }

    fn set_symbol_location_as_lhs(&mut self, sym_idx: usize, loc: Loc) {
        if !self.symbols[sym_idx].location_of_lhs {
            self.symbols[sym_idx].loc = loc;
            self.symbols[sym_idx].location_of_lhs = true;
        }
    }

    fn set_symbol_code(&mut self, sym_idx: usize, code: i32, loc: Option<&Loc>) {
        let cid = self.symbols[sym_idx].content_id;
        if self.contents[cid].class != SymClass::Token {
            if let Some(l) = loc {
                self.complain(l, b"nonterminals cannot be given a token code");
            }
            return;
        }
        if let Some(prev) = self.contents[cid].code {
            if prev != code {
                if let Some(l) = loc {
                    let msg = format!(
                        "redefining code of token {}",
                        String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                    );
                    self.complain(l, msg.as_bytes());
                }
            }
            return;
        }
        if code == i32::MAX {
            if let Some(l) = loc {
                let msg = format!(
                    "code of token {} too large",
                    String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                );
                self.complain(l, msg.as_bytes());
            }
            return;
        }
        self.contents[cid].code = Some(code);
        if code == 0 && self.eoftoken_sym.is_none() {
            let primary = self.if_alias_primary(sym_idx);
            self.eoftoken_sym = Some(primary);
            self.contents[cid].number = Some(0);
        }
    }

    fn if_alias_primary(&self, sym_idx: usize) -> usize {
        if self.symbols[sym_idx].is_alias {
            self.symbols[sym_idx].alias.unwrap_or(sym_idx)
        } else {
            sym_idx
        }
    }

    fn set_symbol_type(&mut self, sym_idx: usize, ty: &[u8], loc: Loc) {
        let cid = self.symbols[sym_idx].content_id;
        if self.contents[cid].type_name.is_some() {
            let msg = format!(
                "%type redeclaration for {}",
                String::from_utf8_lossy(&self.symbols[sym_idx].tag)
            );
            let prev_loc = self.contents[cid].type_loc.clone();
            if loc_is_before(&loc, &prev_loc) {
                self.complain(&prev_loc, msg.as_bytes());
                self.note_at(&loc, b"previous declaration");
                self.contents[cid].type_name = Some(ty.to_vec());
                self.contents[cid].type_loc = loc;
            } else {
                self.complain(&loc, msg.as_bytes());
                if !prev_loc.is_empty() {
                    self.note_at(&prev_loc, b"previous declaration");
                }
            }
        } else {
            self.tag_seen = true;
            self.contents[cid].type_name = Some(ty.to_vec());
            self.contents[cid].type_loc = loc;
        }
    }

    fn set_symbol_prec(&mut self, sym_idx: usize, prec: usize, assoc: Assoc, loc: Loc) {
        let cid = self.symbols[sym_idx].content_id;
        if self.contents[cid].prec != 0 {
            if assoc != Assoc::Undef {
                let what = match assoc {
                    Assoc::Left => "%left",
                    Assoc::Right => "%right",
                    Assoc::Non => "%nonassoc",
                    Assoc::Precedence => "%precedence",
                    Assoc::Undef => "%precedence",
                };
                let msg = format!(
                    "{what} redeclaration for {}",
                    String::from_utf8_lossy(&self.symbols[sym_idx].tag)
                );
                let prev_loc = self.contents[cid].prec_loc.clone();
                if loc_is_before(&loc, &prev_loc) {
                    self.complain(&prev_loc, msg.as_bytes());
                    self.note_at(&loc, b"previous declaration");
                    self.contents[cid].prec = prec;
                    self.contents[cid].assoc = assoc;
                    self.contents[cid].prec_loc = loc;
                } else {
                    self.complain(&loc, msg.as_bytes());
                    if !prev_loc.is_empty() {
                        self.note_at(&prev_loc, b"previous declaration");
                    }
                }
            }
        } else {
            self.contents[cid].prec = prec;
            self.contents[cid].assoc = assoc;
            self.contents[cid].prec_loc = loc;
        }
    }

    fn symbol_id_get(&self, sym_idx: usize) -> Option<&[u8]> {
        let is_c_id = |tag: &[u8]| -> bool {
            !tag.is_empty()
                && (tag[0].is_ascii_alphabetic() || tag[0] == b'_')
                && tag[1..]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if let Some(a) = self.symbols[sym_idx].alias {
            let atag = &self.symbols[a].tag;
            if is_c_id(atag) {
                return Some(atag.as_slice());
            }
        }
        let tag = &self.symbols[sym_idx].tag;
        if is_c_id(tag) {
            Some(tag.as_slice())
        } else {
            None
        }
    }

    fn is_user_defined_sym(&self, sym_idx: usize) -> bool {
        if sym_idx == self.accept_sym {
            return false;
        }
        let cid = self.symbols[sym_idx].content_id;
        if cid == self.symbols[self.errtoken_sym].content_id
            || cid == self.symbols[self.undeftoken_sym].content_id
        {
            return false;
        }
        if let Some(eof) = self.eoftoken_sym {
            if cid == self.symbols[eof].content_id && self.symbols[eof].first_seq == 0 {
                return false;
            }
        }
        let tag = &self.symbols[sym_idx].tag;
        if tag.starts_with(b"$") {
            return false;
        }
        self.symbols[sym_idx].first_seq > 0
    }

    fn effective_code_prop(&self, sym_idx: usize, kind: CodePropKind) -> Option<&CodeProp> {
        let cid = self.symbols[sym_idx].content_id;
        let k = kind as usize;
        if self.contents[cid].props[k].code.is_some() {
            return Some(&self.contents[cid].props[k]);
        }
        if let Some(ref tn) = self.contents[cid].type_name {
            if let Some(&ti) = self.sem_type_by_tag.get(tn) {
                if self.sem_types[ti].props[k].code.is_some() {
                    return Some(&self.sem_types[ti].props[k]);
                }
            }
            if self.is_user_defined_sym(sym_idx) {
                if let Some(&ti) = self.sem_type_by_tag.get(b"*".as_slice()) {
                    if self.sem_types[ti].props[k].code.is_some() {
                        return Some(&self.sem_types[ti].props[k]);
                    }
                }
            }
        } else if self.is_user_defined_sym(sym_idx) {
            if let Some(&ti) = self.sem_type_by_tag.get(b"".as_slice()) {
                if self.sem_types[ti].props[k].code.is_some() {
                    return Some(&self.sem_types[ti].props[k]);
                }
            }
        }
        None
    }

    fn muscle_insert(&mut self, key: &[u8], val: &[u8]) {
        if let Some(&idx) = self.muscle_map.get(key) {
            self.muscles[idx].value = val.to_vec();
        } else {
            let idx = self.muscles.len();
            self.muscles.push(MuscleEntry {
                key: key.to_vec(),
                value: val.to_vec(),
            });
            self.muscle_map.insert(key.to_vec(), idx);
        }
    }

    fn muscle_find(&self, key: &[u8]) -> Option<&[u8]> {
        self.muscle_map
            .get(key)
            .map(|&i| self.muscles[i].value.as_slice())
    }

    fn muscle_grow(&mut self, key: &[u8], val: &[u8], sep: &[u8], term: &[u8]) {
        let mut new_val = if let Some(prev) = self.muscle_find(key) {
            let mut v = prev.to_vec();
            v.extend_from_slice(sep);
            v
        } else {
            Vec::new()
        };
        new_val.extend_from_slice(val);
        if !term.is_empty() && !val.ends_with(term) {
            new_val.extend_from_slice(term);
        }
        self.muscle_insert(key, &new_val);
    }

    fn muscle_percent_define_insert(
        &mut self,
        var: &[u8],
        loc: &Loc,
        kind: DefineKind,
        val: &[u8],
        is_cli: bool,
    ) {
        self.muscle_percent_define_insert_how(var, loc, kind, val, if is_cli { 0 } else { 2 });
    }

    fn muscle_percent_define_insert_how(
        &mut self,
        var: &[u8],
        loc: &Loc,
        kind: DefineKind,
        val: &[u8],
        how: u8,
    ) {
        let mut eff_var = var.to_vec();
        let mut eff_val = val.to_vec();
        let mut deprecated_pair: Option<(String, String)> = None;

        const CONVERSIONS: &[(&[u8], &[u8], Option<DefineKind>)] = &[
            (b"%error-verbose", b"parse.error=verbose", Some(DefineKind::Keyword)),
            (b"%error_verbose", b"parse.error=verbose", Some(DefineKind::Keyword)),
            (b"abstract", b"api.parser.abstract", Some(DefineKind::Keyword)),
            (b"annotations", b"api.parser.annotations", Some(DefineKind::Code)),
            (b"api.push_pull", b"api.push-pull", Some(DefineKind::Keyword)),
            (b"api.tokens.prefix", b"api.token.prefix", Some(DefineKind::Code)),
            (b"extends", b"api.parser.extends", Some(DefineKind::Keyword)),
            (b"filename_type", b"api.filename.type", Some(DefineKind::Code)),
            (b"final", b"api.parser.final", Some(DefineKind::Keyword)),
            (b"implements", b"api.parser.implements", Some(DefineKind::Keyword)),
            (b"lex_symbol", b"api.token.constructor", None),
            (b"location_type", b"api.location.type", Some(DefineKind::Code)),
            (b"lr.default-reductions", b"lr.default-reduction", Some(DefineKind::Keyword)),
            (b"lr.keep-unreachable-states", b"lr.keep-unreachable-state", Some(DefineKind::Keyword)),
            (b"lr.keep_unreachable_states", b"lr.keep-unreachable-state", Some(DefineKind::Keyword)),
            (b"namespace", b"api.namespace", Some(DefineKind::Code)),
            (b"package", b"api.package", Some(DefineKind::Code)),
            (b"parser_class_name", b"api.parser.class", Some(DefineKind::Code)),
            (b"public", b"api.parser.public", Some(DefineKind::Keyword)),
            (b"strictfp", b"api.parser.strictfp", Some(DefineKind::Keyword)),
            (b"stype", b"api.value.type", None),
            (b"variant=", b"api.value.type=variant", None),
            (b"variant=true", b"api.value.type=variant", None),
        ];

        let format_define_dir = |assign: &[u8], dk: DefineKind, v: &[u8]| -> String {
            let assign_s = String::from_utf8_lossy(assign);
            let v_s = String::from_utf8_lossy(v);
            if let Some(eq_p) = assign.iter().position(|&b| b == b'=') {
                let lhs = String::from_utf8_lossy(&assign[..eq_p]);
                let rhs = String::from_utf8_lossy(&assign[eq_p + 1..]);
                if rhs.is_empty() {
                    format!("%define {lhs}")
                } else {
                    format!("%define {lhs} {rhs}")
                }
            } else if v.is_empty() {
                format!("%define {assign_s}")
            } else {
                match dk {
                    DefineKind::Code => format!("%define {assign_s} {{{v_s}}}"),
                    DefineKind::String => format!("%define {assign_s} \"{v_s}\""),
                    DefineKind::Keyword => format!("%define {assign_s} {v_s}"),
                }
            }
        };

        for &(obs, upd, new_kind_opt) in CONVERSIONS {
            let matched = if let Some(eq_p) = obs.iter().position(|&b| b == b'=') {
                var == &obs[..eq_p] && val == &obs[eq_p + 1..]
            } else {
                var == obs
            };
            if matched {
                let old_s = if obs.starts_with(b"%") {
                    String::from_utf8_lossy(obs).into_owned()
                } else {
                    format_define_dir(obs, kind, val)
                };
                let upd_kind = new_kind_opt.unwrap_or(kind);
                let upd_s = format_define_dir(upd, upd_kind, val);
                deprecated_pair = Some((old_s, upd_s));
                if let Some(eq_p) = upd.iter().position(|&b| b == b'=') {
                    eff_var = upd[..eq_p].to_vec();
                    eff_val = upd[eq_p + 1..].to_vec();
                } else {
                    eff_var = upd.to_vec();
                }
                break;
            }
        }

        let eff_var_str = String::from_utf8_lossy(&eff_var);
        let name_k = format!("percent_define({eff_var_str})");
        let loc_k = format!("percent_define_loc({eff_var_str})");
        let syn_k = format!("percent_define_syncline({eff_var_str})");
        let how_k = format!("percent_define_how({eff_var_str})");
        let kind_k = format!("percent_define_kind({eff_var_str})");

        let mut warned = false;
        if how == 2 {
            if let Some(prev_val) = self.muscle_find(name_k.as_bytes()).map(|s| s.to_vec()) {
                let how_old = self.muscle_find(how_k.as_bytes()).unwrap_or(b"2");
                if how_old == b"1" {
                    return;
                }
                let eq = m4_escape_bytes(&eff_val) == prev_val;
                let msg = format!("%define variable '{eff_var_str}' redefined");
                let prev_loc = self
                    .percent_define_raw_locs
                    .get(&eff_var)
                    .cloned()
                    .unwrap_or_default();
                if eq {
                    self.diags.push(QueuedDiag {
                        loc: (!loc.is_empty()).then(|| loc.clone()),
                        kind: DiagKind::Warn(WarnCat::Other),
                        silent: false,
                        show_caret: true,
                        msg: msg.into_bytes(),
                        suggest: None,
                        fixit: (!loc.is_empty()).then(|| (loc.clone(), Vec::new())),
                    });
                } else {
                    self.diags.push(QueuedDiag {
                        loc: (!loc.is_empty()).then(|| loc.clone()),
                        kind: DiagKind::Error,
                        silent: false,
                        show_caret: true,
                        msg: msg.into_bytes(),
                        suggest: None,
                        fixit: (!loc.is_empty()).then(|| (loc.clone(), Vec::new())),
                    });
                }
                if !prev_loc.is_empty() {
                    self.note_at(&prev_loc, b"previous definition");
                }
                warned = true;
            }
        }

        if !warned {
            if let Some((old_s, upd_s)) = deprecated_pair {
                let msg = format!("deprecated directive: '{old_s}', use '{upd_s}'");
                self.warn_with_fixit(
                    loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    upd_s.as_bytes(),
                    loc,
                    upd_s.as_bytes(),
                );
            }
        }

        let how_num = match how {
            0 => b"0".as_slice(),
            1 => b"1".as_slice(),
            _ => b"2".as_slice(),
        };
        let kind_str = match kind {
            DefineKind::Keyword => b"keyword".as_slice(),
            DefineKind::String => b"string".as_slice(),
            DefineKind::Code => b"code".as_slice(),
        };

        self.muscle_insert(name_k.as_bytes(), &m4_escape_bytes(&eff_val));
        let stored_loc = if how != 2 && loc.start.file.is_empty() {
            Loc {
                start: Boundary {
                    file: b"<command line>".to_vec(),
                    line: 0,
                    column: 0,
                    byte: 0,
                },
                end: Boundary {
                    file: b"<command line>".to_vec(),
                    line: 0,
                    column: 0,
                    byte: 0,
                },
            }
        } else {
            loc.clone()
        };
        self.percent_define_raw_locs
            .insert(eff_var.clone(), stored_loc.clone());
        if how != 2 {
            self.muscle_insert(loc_k.as_bytes(), &encode_loc(&self.cfg.file_prefix_map, &stored_loc));
            self.muscle_insert(syn_k.as_bytes(), b"");
        } else if stored_loc.start.file.is_empty() {
            self.muscle_insert(loc_k.as_bytes(), b"");
            self.muscle_insert(syn_k.as_bytes(), b"");
        } else {
            self.muscle_insert(loc_k.as_bytes(), &encode_loc(&self.cfg.file_prefix_map, &stored_loc));
            self.muscle_insert(
                syn_k.as_bytes(),
                &format_syncline(
                    stored_loc.start.line,
                    &self.map_file_name(&stored_loc.start.file),
                ),
            );
        }
        self.muscle_insert(how_k.as_bytes(), how_num);
        self.muscle_insert(kind_k.as_bytes(), kind_str);
        if let Some(existing) = self
            .percent_define_user_vars
            .iter_mut()
            .find(|(v, _)| *v == eff_var)
        {
            if how != 2 {
                existing.1 = stored_loc;
            }
        } else {
            self.percent_define_user_vars.push((eff_var, stored_loc));
        }
    }

    fn muscle_percent_define_use(&mut self, var: &[u8]) {
        let k = format!("percent_define_bison_variables({})", String::from_utf8_lossy(var));
        self.muscle_insert(k.as_bytes(), b"");
    }

    fn muscle_percent_define_default(&mut self, var: &[u8], val: &[u8]) {
        let name_k = format!("percent_define({})", String::from_utf8_lossy(var));
        if self.muscle_find(name_k.as_bytes()).is_some() {
            return;
        }
        self.muscle_insert(name_k.as_bytes(), &m4_escape_bytes(val));
        let kind_k = format!("percent_define_kind({})", String::from_utf8_lossy(var));
        self.muscle_insert(kind_k.as_bytes(), b"keyword");
        let loc_k = format!("percent_define_loc({})", String::from_utf8_lossy(var));
        self.muscle_insert(
            loc_k.as_bytes(),
            b"[[<default value>:-1.-1@@-1]], [[<default value>:-1.-1@@-1]]",
        );
        let syn_k = format!("percent_define_syncline({})", String::from_utf8_lossy(var));
        self.muscle_insert(syn_k.as_bytes(), b"");
    }

    fn muscle_percent_define_ensure(&mut self, var: &[u8], loc: &Loc, is_cli: bool) {
        let name_k = format!("percent_define({})", String::from_utf8_lossy(var));
        if let Some(prev) = self.muscle_find(name_k.as_bytes()) {
            if prev.is_empty() || prev == b"true" {
                return;
            }
        }
        self.muscle_percent_define_insert(var, loc, DefineKind::Keyword, b"", is_cli);
    }

    fn muscle_percent_define_get(&mut self, var: &[u8]) -> Option<Vec<u8>> {
        self.muscle_percent_define_use(var);
        let name_k = format!("percent_define({})", String::from_utf8_lossy(var));
        self.muscle_find(name_k.as_bytes()).map(|v| decode_m4_escaped(v))
    }

    fn map_file_name(&self, name: &[u8]) -> Vec<u8> {
        for (old, new_p) in self.cfg.file_prefix_map.iter().rev() {
            if let Some(rest) = name.strip_prefix(old.as_slice()) {
                let mut out = new_p.clone();
                out.extend_from_slice(rest);
                return out;
            }
        }
        name.to_vec()
    }

    fn muscle_code_grow(&mut self, key: &[u8], translated: &[u8], loc: &Loc) {
        let mut piece = Vec::new();
        piece.extend_from_slice(b"]b4_syncline(");
        piece.extend_from_slice(format!("{}", loc.start.line).as_bytes());
        piece.extend_from_slice(b", ");
        let mapped = c_escape_str(&self.map_file_name(&loc.start.file), true);
        piece.extend_from_slice(&m4_quote_escaped(&mapped));
        piece.extend_from_slice(b")dnl\n[");
        piece.extend_from_slice(translated);
        self.muscle_grow(key, &piece, b"", b"\n");
    }

    fn register_merger(&mut self, name: &[u8], sym_idx: usize, loc: Loc) -> i32 {
        for (i, m) in self.mergers.iter().enumerate() {
            if m.name == name {
                return (i + 1) as i32;
            }
        }
        self.mergers.push(Merger {
            name: name.to_vec(),
            sym_idx,
            loc,
        });
        self.mergers.len() as i32
    }
}

fn format_syncline(line: usize, mapped_file: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"]b4_syncline(");
    out.extend_from_slice(format!("{line}").as_bytes());
    out.extend_from_slice(b", ");
    let c_q = c_escape_str(mapped_file, true);
    out.extend_from_slice(&m4_quote_escaped(&c_q));
    out.extend_from_slice(b")dnl\n[");
    out
}

fn map_path_slice(map: &[(Vec<u8>, Vec<u8>)], name: &[u8]) -> Vec<u8> {
    for (old, new_p) in map.iter().rev() {
        if let Some(rest) = name.strip_prefix(old.as_slice()) {
            let mut out = new_p.clone();
            out.extend_from_slice(rest);
            return out;
        }
    }
    name.to_vec()
}

fn encode_boundary_coords(b: &Boundary) -> String {
    if b.line == 0 {
        ":-1.-1@@-1".to_string()
    } else if b.column == 0 {
        format!(":{}.-1@@-1", b.line)
    } else {
        format!(":{}.{}@@{}", b.line, b.column, b.byte)
    }
}

fn encode_loc(map: &[(Vec<u8>, Vec<u8>)], loc: &Loc) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"[[");
    out.extend_from_slice(&m4_escape_bytes(&map_path_slice(map, &loc.start.file)));
    out.extend_from_slice(encode_boundary_coords(&loc.start).as_bytes());
    out.extend_from_slice(b"]], [[");
    out.extend_from_slice(&m4_escape_bytes(&map_path_slice(map, &loc.end.file)));
    out.extend_from_slice(encode_boundary_coords(&loc.end).as_bytes());
    out.extend_from_slice(b"]]");
    out
}

fn decode_m4_escaped(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i..].starts_with(b"$][") {
            out.push(b'$');
            i += 3;
        } else if v[i..].starts_with(b"@@") {
            out.push(b'@');
            i += 2;
        } else if v[i..].starts_with(b"@{") {
            out.push(b'[');
            i += 2;
        } else if v[i..].starts_with(b"@}") {
            out.push(b']');
            i += 2;
        } else {
            out.push(v[i]);
            i += 1;
        }
    }
    out
}

// ---------- Grammar Scanner & Parser ----------

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    CharLit,
    StringLit,
    TString,
    Tag,       // <foo>
    BracketId, // [foo]
    Braced,    // { ... }
    Predicate, // %?{ ... }
    Prologue,  // %{ ... %}
    IntLit,
    Colon,
    Semicolon,
    Pipe,
    Equal,
    PercentPercent,
    PercentToken,
    PercentNterm,
    PercentType,
    PercentLeft,
    PercentRight,
    PercentNonassoc,
    PercentPrecedence,
    PercentStart,
    PercentUnion,
    PercentCode,
    PercentDefine,
    PercentDestructor,
    PercentPrinter,
    PercentDefaultPrec,
    PercentNoDefaultPrec,
    PercentErrorVerbose,
    PercentExpect,
    PercentExpectRr,
    PercentFilePrefix,
    PercentGlrParser,
    PercentHeader,
    PercentInitialAction,
    PercentLanguage,
    PercentLexParam,
    PercentLocations,
    PercentNamePrefix,
    PercentNoLines,
    PercentNondetParser,
    PercentOutput,
    PercentParam,
    PercentParseParam,
    PercentPureParser,
    PercentRequire,
    PercentSkeleton,
    PercentTokenTable,
    PercentVerbose,
    PercentYacc,
    PercentEmpty,
    PercentPrec,
    PercentDprec,
    PercentMerge,
    PercentFlag(Vec<u8>),
    InvalidPct(Vec<u8>),
}

#[derive(Clone, Debug)]
struct GramTok {
    kind: TokKind,
    text: Vec<u8>,
    loc: Loc,
}

struct GramScanner<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
    line_byte: usize,
    file: Vec<u8>,
    saw_second_pct_pct: bool,
    eof_loc: Loc,
    diags: Vec<QueuedDiag>,
    tok_diags: VecDeque<(usize, QueuedDiag)>,
}

impl<'a> GramScanner<'a> {
    fn new(src: &'a [u8], file: &[u8]) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            col: 1,
            line_byte: 1,
            file: file.to_vec(),
            saw_second_pct_pct: false,
            eof_loc: Loc::default(),
            diags: Vec::new(),
            tok_diags: VecDeque::new(),
        }
    }

    fn bound(&self) -> Boundary {
        Boundary {
            file: self.file.clone(),
            line: self.line,
            column: self.col,
            byte: self.line_byte,
        }
    }

    fn peek_after_splices(&self, mut idx: usize) -> usize {
        while idx < self.src.len() && self.src[idx] == b'\\' {
            let mut k = idx + 1;
            while k < self.src.len() && matches!(self.src[k], b' ' | b'\x0c' | b'\t' | b'\x0b') {
                k += 1;
            }
            if k < self.src.len() && self.src[k] == b'\r' && self.src.get(k + 1) == Some(&b'\n') {
                idx = k + 2;
            } else if k < self.src.len() && self.src[k] == b'\n' {
                idx = k + 1;
            } else {
                break;
            }
        }
        idx
    }

    fn advance_splices(&mut self) -> bool {
        let target = self.peek_after_splices(self.pos);
        if target > self.pos {
            while self.pos < target {
                self.advance();
            }
            true
        } else {
            false
        }
    }

    fn err_at(&mut self, start: Boundary, end: Boundary, msg: Vec<u8>) {
        self.diags.push(QueuedDiag {
            loc: Some(Loc { start, end }),
            kind: DiagKind::Error,
            silent: false,
            show_caret: true,
            msg,
            suggest: None,
            fixit: None,
        });
    }

    fn advance(&mut self) -> Option<u8> {
        let &b = self.src.get(self.pos)?;
        if b == b'\n' {
            self.pos += 1;
            self.line += 1;
            self.col = 1;
            self.line_byte = 1;
        } else if b == b'\t' {
            self.pos += 1;
            self.col = ((self.col - 1) / 8 + 1) * 8 + 1;
            self.line_byte += 1;
        } else if b >= 0x80 {
            let (len, w) = next_glyph_width(self.src, self.pos, self.col);
            self.pos += len;
            self.col += w;
            self.line_byte += len;
        } else {
            self.pos += 1;
            let (_, w) = next_glyph_width(self.src, self.pos - 1, self.col);
            self.col += w;
            self.line_byte += 1;
        }
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(&b) = self.src.get(self.pos) {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x0b') {
                    self.advance();
                } else {
                    break;
                }
            }
            if self.line_byte == 1 && self.src[self.pos..].starts_with(b"#line") {
                let after = self.pos + 5;
                if matches!(self.src.get(after), Some(b' ' | b'\t')) {
                    let mut p = after;
                    while matches!(self.src.get(p), Some(b' ' | b'\t')) {
                        p += 1;
                    }
                    let dstart = p;
                    while self.src.get(p).is_some_and(|c| c.is_ascii_digit()) {
                        p += 1;
                    }
                    if p > dstart {
                        if let Ok(lineno) =
                            core::str::from_utf8(&self.src[dstart..p]).unwrap_or("").parse::<usize>()
                        {
                            self.line = lineno.saturating_sub(1);
                        }
                        while matches!(self.src.get(p), Some(b' ' | b'\t')) {
                            p += 1;
                        }
                        if self.src.get(p) == Some(&b'"') {
                            p += 1;
                            let fstart = p;
                            while p < self.src.len() && self.src[p] != b'"' && self.src[p] != b'\n' {
                                p += 1;
                            }
                            if self.src.get(p) == Some(&b'"') {
                                self.file = unquote_c_literal(&self.src[fstart - 1..p + 1]);
                            }
                        }
                    }
                    while let Some(b) = self.advance() {
                        if b == b'\n' {
                            break;
                        }
                    }
                    continue;
                }
            }
            if self.src[self.pos..].starts_with(b"//") {
                while let Some(b) = self.advance() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.src[self.pos..].starts_with(b"/*") {
                let cstart = self.bound();
                self.advance();
                self.advance();
                let mut closed = false;
                while self.pos < self.src.len() {
                    if self.src[self.pos..].starts_with(b"*/") {
                        self.advance();
                        self.advance();
                        closed = true;
                        break;
                    }
                    self.advance();
                }
                if !closed {
                    let eof_b = self.bound();
                    self.err_at(cstart, eof_b, b"missing '*/' at end of file".to_vec());
                }
                continue;
            }
            break;
        }
    }

    fn format_esc_bad_char(b: u8) -> Vec<u8> {
        match b {
            b' ' => b"' '".to_vec(),
            0x07 => b"\\a".to_vec(),
            0x08 => b"\\b".to_vec(),
            b'\t' => b"\\t".to_vec(),
            b'\n' => b"\\n".to_vec(),
            0x0b => b"\\v".to_vec(),
            0x0c => b"\\f".to_vec(),
            b'\r' => b"\\r".to_vec(),
            0 => b"\\0".to_vec(),
            0x21..=0x7e => vec![b],
            c => format!("\\{c:03o}").into_bytes(),
        }
    }

    fn scan_gram_escaped_literal(&mut self, delim: u8, start_b: &Boundary) -> (Vec<u8>, Vec<u8>, bool) {
        self.scan_gram_escaped_literal_inner(delim, false, start_b)
    }

    fn scan_gram_escaped_literal_inner(
        &mut self,
        delim: u8,
        tstring: bool,
        start_b: &Boundary,
    ) -> (Vec<u8>, Vec<u8>, bool) {
        let start = self.pos;
        self.advance(); // opening quote
        let mut decoded = Vec::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == 0 {
                let nb = self.bound();
                self.advance();
                let ne = self.bound();
                self.err_at(nb, ne, b"invalid null character".to_vec());
                continue;
            }
            if b == b'\n' {
                self.advance();
                return (self.src[start..self.pos].to_vec(), decoded, false);
            }
            if b == b'\r' && self.src.get(self.pos + 1) == Some(&b'\n') {
                self.advance();
                self.advance();
                return (self.src[start..self.pos].to_vec(), decoded, false);
            }
            if b == delim {
                if !tstring {
                    self.advance();
                    return (self.src[start..self.pos].to_vec(), decoded, true);
                } else if self.src.get(self.pos + 1) == Some(&b')') {
                    self.advance(); // '"'
                    let raw = self.src[start..self.pos].to_vec();
                    self.advance(); // ')'
                    return (raw, decoded, true);
                } else {
                    decoded.push(b);
                    self.advance();
                    continue;
                }
            }
            if b != b'\\' {
                decoded.push(b);
                self.advance();
                continue;
            }

            let esc_b = self.bound();
            self.advance(); // '\'
            if self.pos >= self.src.len() {
                let end_b = self.bound();
                let msg = if delim == b'\'' {
                    b"missing '?\\'' at end of file".as_slice()
                } else if !tstring {
                    b"missing '?\"' at end of file".as_slice()
                } else {
                    b"missing '?\")' at end of file".as_slice()
                };
                self.err_at(start_b.clone(), end_b, msg.to_vec());
                decoded.push(b'?');
                let mut syn_raw = self.src[start..self.pos - 1].to_vec();
                syn_raw.push(b'?');
                syn_raw.push(delim);
                return (syn_raw, decoded, true);
            }

            let nb = self.src[self.pos];
            let num_start = self.pos;
            if (b'0'..=b'7').contains(&nb) {
                let mut val = 0u32;
                let mut cnt = 0;
                while cnt < 3 && self.pos < self.src.len() && (b'0'..=b'7').contains(&self.src[self.pos]) {
                    val = val * 8 + (self.src[self.pos] - b'0') as u32;
                    self.advance();
                    cnt += 1;
                }
                if val == 0 || val > 0xff {
                    let mut msg = b"invalid number after \\-escape: ".to_vec();
                    msg.extend_from_slice(&self.src[num_start..self.pos]);
                    self.err_at(esc_b, self.bound(), msg);
                    decoded.push(b'?');
                } else {
                    decoded.push(val as u8);
                }
            } else if nb == b'x' && self.src.get(self.pos + 1).is_some_and(|c| c.is_ascii_hexdigit()) {
                self.advance(); // 'x'
                let mut val = 0u64;
                let mut overflow = false;
                while self.pos < self.src.len() && self.src[self.pos].is_ascii_hexdigit() {
                    let d = match self.src[self.pos] {
                        b'0'..=b'9' => (self.src[self.pos] - b'0') as u64,
                        b'a'..=b'f' => (self.src[self.pos] - b'a' + 10) as u64,
                        _ => (self.src[self.pos] - b'A' + 10) as u64,
                    };
                    val = val.saturating_mul(16).saturating_add(d);
                    if val > 0xff {
                        overflow = true;
                    }
                    self.advance();
                }
                if overflow || val == 0 {
                    let mut msg = b"invalid number after \\-escape: ".to_vec();
                    msg.extend_from_slice(&self.src[num_start..self.pos]);
                    self.err_at(esc_b, self.bound(), msg);
                    decoded.push(b'?');
                } else {
                    decoded.push(val as u8);
                }
            } else if (nb == b'u' && self.src.get(num_start + 1..num_start + 5).is_some_and(|s| s.len() == 4 && s.iter().all(|c| c.is_ascii_hexdigit())))
                || (nb == b'U' && self.src.get(num_start + 1..num_start + 9).is_some_and(|s| s.len() == 8 && s.iter().all(|c| c.is_ascii_hexdigit())))
            {
                let digits = if nb == b'u' { 4 } else { 8 };
                self.advance(); // u/U
                let mut val = 0u64;
                for _ in 0..digits {
                    let c = self.src[self.pos];
                    let d = match c {
                        b'0'..=b'9' => (c - b'0') as u64,
                        b'a'..=b'f' => (c - b'a' + 10) as u64,
                        _ => (c - b'A' + 10) as u64,
                    };
                    val = (val << 4) | d;
                    self.advance();
                }
                if val == 0 || val > 0xff {
                    let mut msg = b"invalid number after \\-escape: ".to_vec();
                    msg.extend_from_slice(&self.src[num_start..self.pos]);
                    self.err_at(esc_b, self.bound(), msg);
                    decoded.push(b'?');
                } else {
                    decoded.push(val as u8);
                }
            } else {
                self.advance();
                match nb {
                    b'a' => decoded.push(0x07),
                    b'b' => decoded.push(0x08),
                    b'f' => decoded.push(0x0c),
                    b'n' => decoded.push(b'\n'),
                    b'r' => decoded.push(b'\r'),
                    b't' => decoded.push(b'\t'),
                    b'v' => decoded.push(0x0b),
                    b'"' | b'\'' | b'?' | b'\\' => decoded.push(nb),
                    other => {
                        let mut msg = b"invalid character after \\-escape: ".to_vec();
                        msg.extend_from_slice(&Self::format_esc_bad_char(other));
                        self.err_at(esc_b, self.bound(), msg);
                        decoded.push(b'?');
                    }
                }
            }
        }
        (self.src[start..self.pos].to_vec(), decoded, false)
    }

    fn scan_c_string_or_char(&mut self, delim: u8) -> (Vec<u8>, bool) {
        let start = self.pos;
        self.advance(); // opening quote
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == 0 {
                let nb = self.bound();
                self.advance();
                let ne = self.bound();
                self.err_at(nb, ne, b"invalid null character".to_vec());
                continue;
            }
            if b == b'\n' {
                self.advance();
                return (self.src[start..self.pos].to_vec(), false);
            }
            if b == b'\r' && self.src.get(self.pos + 1) == Some(&b'\n') {
                self.advance();
                self.advance();
                return (self.src[start..self.pos].to_vec(), false);
            }
            if b == b'\\' {
                if self.advance_splices() {
                    continue;
                }
                self.advance(); // '\\'
                let _ = self.advance_splices();
                if self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.advance();
                }
            } else {
                self.advance();
                if b == delim {
                    return (self.src[start..self.pos].to_vec(), true);
                }
            }
        }
        (self.src[start..self.pos].to_vec(), false)
    }

    fn scan_c_line_comment(&mut self) {
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'\\' && self.advance_splices() {
                continue;
            }
            let Some(c) = self.advance() else {
                break;
            };
            if c == b'\n' {
                break;
            }
        }
    }

    fn scan_c_block_comment(&mut self, c_start: Boundary) {
        let mut c_closed = false;
        while self.pos < self.src.len() {
            if self.src[self.pos] == b'*' {
                let after = self.peek_after_splices(self.pos + 1);
                if self.src.get(after) == Some(&b'/') {
                    while self.pos <= after {
                        self.advance();
                    }
                    c_closed = true;
                    break;
                }
            }
            self.advance();
        }
        if !c_closed {
            let eof_b = self.bound();
            self.err_at(c_start, eof_b, b"missing '*/' at end of file".to_vec());
        }
    }

    fn scan_balanced_braces(&mut self) -> Vec<u8> {
        let start = self.pos;
        let open_b = self.bound();
        self.advance(); // '{'
        let mut depth = 1usize;
        while self.pos < self.src.len() && depth > 0 {
            let b = self.src[self.pos];
            match b {
                b'{' => {
                    depth += 1;
                    self.advance();
                }
                b'}' => {
                    depth -= 1;
                    self.advance();
                    if depth == 0 {
                        return self.src[start..self.pos].to_vec();
                    }
                }
                b'"' | b'\'' => {
                    let q_start = self.bound();
                    let (_, closed) = self.scan_c_string_or_char(b);
                    if !closed {
                        let q_end = self.bound();
                        let msg = if self.pos >= self.src.len() {
                            format!("missing '{}' at end of file", b as char)
                        } else {
                            format!("missing '{}' at end of line", b as char)
                        };
                        self.err_at(q_start, q_end, msg.into_bytes());
                    }
                }
                b'/' if {
                    let after = self.peek_after_splices(self.pos + 1);
                    matches!(self.src.get(after), Some(b'/' | b'*'))
                } => {
                    let c_start = self.bound();
                    self.advance(); // '/'
                    self.advance_splices();
                    let kind_b = self.advance();
                    if kind_b == Some(b'/') {
                        self.scan_c_line_comment();
                    } else {
                        self.scan_c_block_comment(c_start);
                    }
                }
                _ => {
                    self.advance();
                }
            }
        }
        let eof_b = self.bound();
        self.err_at(open_b, eof_b, b"missing '}' at end of file".to_vec());
        self.src[start..self.pos].to_vec()
    }

    fn scan_all(&mut self) -> (Vec<GramTok>, Option<(Vec<u8>, Loc)>) {
        let mut tokens = Vec::new();
        let mut pct_pct_count = 0usize;
        loop {
            self.skip_ws_and_comments();
            if self.pos >= self.src.len() {
                break;
            }
            let start_b = self.bound();
            let b = self.src[self.pos];
            match b {
                b':' => {
                    self.advance();
                    tokens.push(GramTok {
                        kind: TokKind::Colon,
                        text: b":".to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b';' => {
                    self.advance();
                    tokens.push(GramTok {
                        kind: TokKind::Semicolon,
                        text: b";".to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'|' => {
                    self.advance();
                    tokens.push(GramTok {
                        kind: TokKind::Pipe,
                        text: b"|".to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'=' => {
                    self.advance();
                    tokens.push(GramTok {
                        kind: TokKind::Equal,
                        text: b"=".to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'\'' => {
                    let (raw, decoded, closed) = self.scan_gram_escaped_literal(b'\'', &start_b);
                    let end_b = self.bound();
                    if !closed {
                        let msg = if self.pos >= self.src.len() {
                            b"missing \"'\" at end of file".as_slice()
                        } else {
                            b"missing \"'\" at end of line".as_slice()
                        };
                        self.err_at(start_b.clone(), end_b.clone(), msg.to_vec());
                    }
                    if decoded.is_empty() {
                        self.err_at(
                            start_b.clone(),
                            end_b.clone(),
                            b"empty character literal".to_vec(),
                        );
                    } else if decoded.len() > 1 {
                        self.err_at(
                            start_b.clone(),
                            end_b.clone(),
                            b"extra characters in character literal".to_vec(),
                        );
                    } else {
                        tokens.push(GramTok {
                            kind: TokKind::CharLit,
                            text: if closed { raw } else { format_char_tag(decoded[0]) },
                            loc: Loc {
                                start: start_b,
                                end: end_b,
                            },
                        });
                    }
                }
                b'"' => {
                    let (text, _decoded, closed) = self.scan_gram_escaped_literal(b'"', &start_b);
                    let end_b = self.bound();
                    if !closed {
                        let msg = if self.pos >= self.src.len() {
                            b"missing '\"' at end of file".as_slice()
                        } else {
                            b"missing '\"' at end of line".as_slice()
                        };
                        self.err_at(start_b.clone(), end_b.clone(), msg.to_vec());
                    } else {
                        self.tok_diags.push_back((
                            tokens.len(),
                            QueuedDiag {
                                loc: Some(Loc {
                                    start: start_b.clone(),
                                    end: end_b.clone(),
                                }),
                                kind: DiagKind::Warn(WarnCat::Yacc),
                                silent: false,
                                show_caret: true,
                                msg: b"POSIX Yacc does not support string literals".to_vec(),
                                suggest: None,
                                fixit: None,
                            },
                        ));
                    }
                    tokens.push(GramTok {
                        kind: TokKind::StringLit,
                        text,
                        loc: Loc {
                            start: start_b,
                            end: end_b,
                        },
                    });
                }
                b'{' => {
                    let text = self.scan_balanced_braces();
                    tokens.push(GramTok {
                        kind: TokKind::Braced,
                        text,
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'<' => {
                    self.advance();
                    let inner_start = self.pos;
                    let mut depth = 1usize;
                    let mut closed = false;
                    while self.pos < self.src.len() && depth > 0 {
                        if self.src[self.pos..].starts_with(b"->") {
                            self.advance();
                            self.advance();
                            continue;
                        }
                        match self.src[self.pos] {
                            0 => {
                                let nb = self.bound();
                                self.advance();
                                let ne = self.bound();
                                self.err_at(nb, ne, b"invalid null character".to_vec());
                                break;
                            }
                            b'<' => {
                                depth += 1;
                                self.advance();
                            }
                            b'>' => {
                                depth -= 1;
                                if depth == 0 {
                                    closed = true;
                                    break;
                                }
                                self.advance();
                            }
                            _ => {
                                self.advance();
                            }
                        }
                    }
                    let inner = self.src[inner_start..self.pos].to_vec();
                    if closed && self.pos < self.src.len() && self.src[self.pos] == b'>' {
                        self.advance();
                    } else if !closed && self.pos >= self.src.len() {
                        let eof_b = self.bound();
                        self.err_at(start_b.clone(), eof_b, b"missing '>' at end of file".to_vec());
                    }
                    tokens.push(GramTok {
                        kind: TokKind::Tag,
                        text: inner,
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'[' => {
                    self.advance(); // '['
                    let mut bracketed: Option<(Vec<u8>, Loc)> = None;
                    let mut closed = false;
                    let mut close_loc = Loc::default();
                    let mut had_err = false;
                    loop {
                        self.skip_ws_and_comments();
                        if self.pos >= self.src.len() {
                            break;
                        }
                        let ch = self.src[self.pos];
                        if ch == b']' {
                            let sb = self.bound();
                            self.advance();
                            close_loc = Loc {
                                start: sb,
                                end: self.bound(),
                            };
                            closed = true;
                            break;
                        }
                        if ch.is_ascii_alphabetic() || ch == b'_' || ch == b'.' {
                            let isb = self.bound();
                            let s = self.pos;
                            while self.pos < self.src.len() {
                                let c = self.src[self.pos];
                                if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                            let id = self.src[s..self.pos].to_vec();
                            let iloc = Loc {
                                start: isb,
                                end: self.bound(),
                            };
                            if bracketed.is_some() {
                                let msg = format!(
                                    "unexpected identifier in bracketed name: '{}'",
                                    String::from_utf8_lossy(&id)
                                );
                                self.err_at(iloc.start, iloc.end, msg.into_bytes());
                                had_err = true;
                            } else {
                                bracketed = Some((id, iloc));
                            }
                        } else {
                            let sb = self.bound();
                            let s = self.pos;
                            while self.pos < self.src.len() {
                                let c = self.src[self.pos];
                                if matches!(
                                    c,
                                    b']' | b'.' | b'/' | b'_' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'\x0b'
                                ) || c.is_ascii_alphanumeric()
                                {
                                    break;
                                }
                                self.advance();
                            }
                            if self.pos == s {
                                self.advance();
                            }
                            let bad = &self.src[s..self.pos];
                            let label = if bad.len() > 1 {
                                b"invalid characters in bracketed name: ".as_slice()
                            } else {
                                b"invalid character in bracketed name: ".as_slice()
                            };
                            let mut msg = label.to_vec();
                            msg.extend_from_slice(&escape_quote_mem(bad));
                            self.err_at(sb, self.bound(), msg);
                            had_err = true;
                        }
                    }
                    if !closed {
                        let eof_b = self.bound();
                        self.err_at(start_b, eof_b, b"missing ']' at end of file".to_vec());
                    } else if !had_err {
                        if let Some((id, iloc)) = bracketed {
                            tokens.push(GramTok {
                                kind: TokKind::BracketId,
                                text: id,
                                loc: iloc,
                            });
                        } else {
                            self.err_at(
                                close_loc.start,
                                close_loc.end,
                                b"an identifier expected".to_vec(),
                            );
                        }
                    }
                }
                b'%' => {
                    if self.src[self.pos..].starts_with(b"%%") {
                        self.advance();
                        self.advance();
                        pct_pct_count += 1;
                        tokens.push(GramTok {
                            kind: TokKind::PercentPercent,
                            text: b"%%".to_vec(),
                            loc: Loc {
                                start: start_b.clone(),
                                end: self.bound(),
                            },
                        });
                        if pct_pct_count == 2 {
                            self.saw_second_pct_pct = true;
                            let ep_start_b = self.bound();
                            let ep_bytes = self.src[self.pos..].to_vec();
                            while self.pos < self.src.len() {
                                self.advance();
                            }
                            let ep_loc = Loc {
                                start: ep_start_b,
                                end: self.bound(),
                            };
                            return (tokens, Some((ep_bytes, ep_loc)));
                        }
                    } else if self.src[self.pos..].starts_with(b"%{") {
                        self.advance();
                        self.advance();
                        let inner_start_b = self.bound();
                        let inner_start = self.pos;
                        let mut inner_end = self.pos;
                        let mut inner_end_b = self.bound();
                        let mut p_closed = false;
                        while self.pos < self.src.len() {
                            if self.src[self.pos..].starts_with(b"%}") {
                                inner_end = self.pos;
                                inner_end_b = self.bound();
                                self.advance();
                                self.advance();
                                p_closed = true;
                                break;
                            }
                            match self.src[self.pos] {
                                b'"' | b'\'' => {
                                    let q = self.src[self.pos];
                                    let qs = self.bound();
                                    let (_, qc) = self.scan_c_string_or_char(q);
                                    if !qc {
                                        let qe = self.bound();
                                        let m = if self.pos >= self.src.len() {
                                            format!("missing '{}' at end of file", q as char)
                                        } else {
                                            format!("missing '{}' at end of line", q as char)
                                        };
                                        self.err_at(qs, qe, m.into_bytes());
                                    }
                                }
                                b'/' if {
                                    let after = self.peek_after_splices(self.pos + 1);
                                    matches!(self.src.get(after), Some(b'/' | b'*'))
                                } => {
                                    let cs = self.bound();
                                    self.advance();
                                    self.advance_splices();
                                    let kind_b = self.advance();
                                    if kind_b == Some(b'/') {
                                        self.scan_c_line_comment();
                                    } else {
                                        self.scan_c_block_comment(cs);
                                    }
                                }
                                _ => {
                                    self.advance();
                                }
                            }
                        }
                        if !p_closed {
                            let eof_b = self.bound();
                            inner_end = self.pos;
                            inner_end_b = eof_b.clone();
                            self.err_at(start_b.clone(), eof_b, b"missing '%}' at end of file".to_vec());
                        }
                        tokens.push(GramTok {
                            kind: TokKind::Prologue,
                            text: self.src[inner_start..inner_end].to_vec(),
                            loc: Loc {
                                start: inner_start_b,
                                end: inner_end_b,
                            },
                        });
                    } else if self.src[self.pos..].starts_with(b"%?") {
                        self.advance(); // '%'
                        self.advance(); // '?'
                        let saved_pos = (self.pos, self.line, self.col, self.line_byte);
                        while self.pos < self.src.len()
                            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x0b')
                        {
                            self.advance();
                        }
                        if self.src.get(self.pos) == Some(&b'{') {
                            let braced = self.scan_balanced_braces();
                            tokens.push(GramTok {
                                kind: TokKind::Predicate,
                                text: braced,
                                loc: Loc {
                                    start: start_b,
                                    end: self.bound(),
                                },
                            });
                        } else {
                            self.pos = saved_pos.0;
                            self.line = saved_pos.1;
                            self.col = saved_pos.2;
                            self.line_byte = saved_pos.3;
                            let end_b = self.bound();
                            let mut msg = b"invalid character: ".to_vec();
                            msg.extend_from_slice(&escape_quote_mem(b"%?"));
                            self.err_at(start_b, end_b, msg);
                        }
                    } else if self
                        .src
                        .get(self.pos + 1)
                        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_' || c == b'.')
                    {
                        self.advance(); // '%'
                        let name_start = self.pos;
                        while self.pos < self.src.len() {
                            let c = self.src[self.pos];
                            if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                        let raw_ident = self.src[name_start..self.pos].to_vec();
                        let kind = classify_percent_directive(&raw_ident);
                        // For %file-prefix / %output / %name-prefix, consume optional {sp}= (and {sp} for %name-prefix) matching scan-gram.l
                        if matches!(
                            kind,
                            TokKind::PercentFilePrefix | TokKind::PercentOutput | TokKind::PercentNamePrefix
                        ) {
                            let save = (self.pos, self.line, self.col, self.line_byte);
                            self.skip_ws_and_comments();
                            if self.src.get(self.pos) == Some(&b'=') {
                                self.advance();
                            } else if !matches!(kind, TokKind::PercentNamePrefix) {
                                self.pos = save.0;
                                self.line = save.1;
                                self.col = save.2;
                                self.line_byte = save.3;
                            }
                            if matches!(kind, TokKind::PercentNamePrefix) {
                                self.skip_ws_and_comments();
                            }
                        }
                        let raw_name = &self.src[name_start..self.pos];
                        let end_b = self.bound();
                        let dloc = Loc {
                            start: start_b.clone(),
                            end: end_b.clone(),
                        };
                        if let TokKind::InvalidPct(ref dname) = kind {
                            let mut msg = b"invalid directive: '%".to_vec();
                            msg.extend_from_slice(dname);
                            msg.push(b'\'');
                            self.err_at(start_b.clone(), end_b.clone(), msg);
                        } else if let Some(yacc_msg) = match kind {
                            TokKind::PercentNterm => Some(b"POSIX Yacc does not support %nterm".as_slice()),
                            TokKind::PercentDestructor => Some(b"POSIX Yacc does not support %destructor".as_slice()),
                            TokKind::PercentPrinter => Some(b"POSIX Yacc does not support %printer".as_slice()),
                            TokKind::PercentEmpty => Some(b"POSIX Yacc does not support %empty".as_slice()),
                            TokKind::PercentCode => Some(b"POSIX Yacc does not support %code".as_slice()),
                            _ => None,
                        } {
                            self.tok_diags.push_back((
                                tokens.len(),
                                QueuedDiag {
                                    loc: Some(dloc.clone()),
                                    kind: DiagKind::Warn(WarnCat::Yacc),
                                    silent: false,
                                    show_caret: true,
                                    msg: yacc_msg.to_vec(),
                                    suggest: None,
                                    fixit: None,
                                },
                            ));
                        }
                        tokens.push(GramTok {
                            kind,
                            text: raw_name.to_vec(),
                            loc: dloc,
                        });
                    } else {
                        self.advance(); // invalid '%'
                        let end_b = self.bound();
                        let mut msg = b"invalid character: ".to_vec();
                        msg.extend_from_slice(&escape_quote_mem(b"%"));
                        self.err_at(start_b, end_b, msg);
                    }
                }
                b'0'..=b'9' => {
                    let s = self.pos;
                    if b == b'0' && matches!(self.src.get(self.pos + 1), Some(b'x' | b'X'))
                        && self.src.get(self.pos + 2).is_some_and(|c| c.is_ascii_hexdigit())
                    {
                        self.advance(); // 0
                        self.advance(); // x
                        while self.pos < self.src.len() && self.src[self.pos].is_ascii_hexdigit() {
                            self.advance();
                        }
                        let end_b = self.bound();
                        if self.pos < self.src.len()
                            && (self.src[self.pos].is_ascii_alphabetic()
                                || self.src[self.pos] == b'_'
                                || self.src[self.pos] == b'.')
                        {
                            while self.pos < self.src.len() {
                                let c = self.src[self.pos];
                                if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
                                    self.advance();
                                } else {
                                    break;
                                }
                            }
                            let eb = self.bound();
                            let mut msg = b"invalid identifier: '".to_vec();
                            msg.extend_from_slice(&self.src[s..self.pos]);
                            msg.push(b'\'');
                            self.err_at(start_b, eb, msg);
                        } else {
                            let loc = Loc {
                                start: start_b,
                                end: end_b,
                            };
                            self.tok_diags.push_back((
                                tokens.len(),
                                QueuedDiag {
                                    loc: Some(loc.clone()),
                                    kind: DiagKind::Warn(WarnCat::Yacc),
                                    silent: false,
                                    show_caret: true,
                                    msg: b"POSIX Yacc does not support hexadecimal literals".to_vec(),
                                    suggest: None,
                                    fixit: None,
                                },
                            ));
                            tokens.push(GramTok {
                                kind: TokKind::IntLit,
                                text: self.src[s..self.pos].to_vec(),
                                loc,
                            });
                        }
                        continue;
                    }
                    while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                        self.advance();
                    }
                    if self.pos < self.src.len()
                        && (self.src[self.pos].is_ascii_alphabetic()
                            || self.src[self.pos] == b'_'
                            || self.src[self.pos] == b'.')
                    {
                        while self.pos < self.src.len() {
                            let c = self.src[self.pos];
                            if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
                                self.advance();
                            } else {
                                break;
                            }
                        }
                        let end_b = self.bound();
                        let mut msg = b"invalid identifier: '".to_vec();
                        msg.extend_from_slice(&self.src[s..self.pos]);
                        msg.push(b'\'');
                        self.err_at(start_b, end_b, msg);
                    } else {
                        tokens.push(GramTok {
                            kind: TokKind::IntLit,
                            text: self.src[s..self.pos].to_vec(),
                            loc: Loc {
                                start: start_b,
                                end: self.bound(),
                            },
                        });
                    }
                }
                _ if b.is_ascii_alphabetic() || b == b'_' || b == b'.' => {
                    if b == b'_' && self.src[self.pos..].starts_with(b"_(\"") {
                        self.advance(); // '_'
                        self.advance(); // '('
                        let (text, _decoded, closed) =
                            self.scan_gram_escaped_literal_inner(b'"', true, &start_b);
                        let end_b = self.bound();
                        if !closed {
                            let msg = if self.pos >= self.src.len() {
                                b"missing '\")' at end of file".as_slice()
                            } else {
                                b"missing '\")' at end of line".as_slice()
                            };
                            self.err_at(start_b.clone(), end_b.clone(), msg.to_vec());
                        } else {
                            self.tok_diags.push_back((
                                tokens.len(),
                                QueuedDiag {
                                    loc: Some(Loc {
                                        start: start_b.clone(),
                                        end: end_b.clone(),
                                    }),
                                    kind: DiagKind::Warn(WarnCat::Yacc),
                                    silent: false,
                                    show_caret: true,
                                    msg: b"POSIX Yacc does not support string literals".to_vec(),
                                    suggest: None,
                                    fixit: None,
                                },
                            ));
                        }
                        tokens.push(GramTok {
                            kind: TokKind::TString,
                            text,
                            loc: Loc {
                                start: start_b,
                                end: end_b,
                            },
                        });
                        continue;
                    }
                    let s = self.pos;
                    while self.pos < self.src.len() {
                        let c = self.src[self.pos];
                        if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-' {
                            self.advance();
                        } else {
                            break;
                        }
                    }
                    tokens.push(GramTok {
                        kind: TokKind::Ident,
                        text: self.src[s..self.pos].to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                _other => {
                    let s = self.pos;
                    while self.pos < self.src.len() && is_invalid_scan_byte(self.src[self.pos]) {
                        self.advance();
                    }
                    if self.pos == s {
                        self.advance();
                    }
                    let bad = &self.src[s..self.pos];
                    let end_b = self.bound();
                    let label = if bad.len() > 1 {
                        b"invalid characters: ".as_slice()
                    } else {
                        b"invalid character: ".as_slice()
                    };
                    let mut msg = label.to_vec();
                    msg.extend_from_slice(&escape_quote_mem(bad));
                    self.err_at(start_b, end_b, msg);
                }
            }
        }
        let b = self.bound();
        self.eof_loc = Loc {
            start: b.clone(),
            end: b,
        };
        (tokens, None)
    }
}

fn is_invalid_scan_byte(b: u8) -> bool {
    !(matches!(
        b,
        b'[' | b'%' | b'_' | b'<' | b'>' | b'{' | b'}' | b'"' | b'\'' | b'*' | b';' | b'|' | b'='
            | b'/' | b',' | b' ' | b'\x0c' | b'\r' | b'\n' | b'\t' | b'\x0b'
    ) || b.is_ascii_alphanumeric())
}

fn classify_percent_directive(name: &[u8]) -> TokKind {
    match name {
        b"token" | b"term" => TokKind::PercentToken,
        b"nterm" => TokKind::PercentNterm,
        b"type" => TokKind::PercentType,
        b"left" => TokKind::PercentLeft,
        b"right" => TokKind::PercentRight,
        b"nonassoc" | b"binary" => TokKind::PercentNonassoc,
        b"precedence" => TokKind::PercentPrecedence,
        b"start" => TokKind::PercentStart,
        b"union" => TokKind::PercentUnion,
        b"code" => TokKind::PercentCode,
        b"define" => TokKind::PercentDefine,
        b"destructor" => TokKind::PercentDestructor,
        b"printer" => TokKind::PercentPrinter,
        b"default-prec" | b"default_prec" => TokKind::PercentDefaultPrec,
        b"no-default-prec" | b"no_default_prec" | b"no-default_prec" | b"no_default-prec" => {
            TokKind::PercentNoDefaultPrec
        }
        b"error-verbose" | b"error_verbose" => TokKind::PercentErrorVerbose,
        b"expect" => TokKind::PercentExpect,
        b"expect-rr" | b"expect_rr" => TokKind::PercentExpectRr,
        b"file-prefix" | b"file_prefix" => TokKind::PercentFilePrefix,
        b"glr-parser" => TokKind::PercentGlrParser,
        b"header" | b"defines" => TokKind::PercentHeader,
        b"initial-action" => TokKind::PercentInitialAction,
        b"language" => TokKind::PercentLanguage,
        b"lex-param" | b"lex_param" => TokKind::PercentLexParam,
        b"locations" => TokKind::PercentLocations,
        b"name-prefix" | b"name_prefix" => TokKind::PercentNamePrefix,
        b"no-lines" | b"no_lines" => TokKind::PercentNoLines,
        b"nondeterministic-parser" => TokKind::PercentNondetParser,
        b"output" => TokKind::PercentOutput,
        b"param" => TokKind::PercentParam,
        b"parse-param" | b"parse_param" => TokKind::PercentParseParam,
        b"pure-parser" | b"pure_parser" => TokKind::PercentPureParser,
        b"require" => TokKind::PercentRequire,
        b"skeleton" => TokKind::PercentSkeleton,
        b"token-table" | b"token_table" => TokKind::PercentTokenTable,
        b"verbose" => TokKind::PercentVerbose,
        b"yacc" | b"fixed-output-files" | b"fixed_output_files" | b"fixed-output_files"
        | b"fixed_output-files" => TokKind::PercentYacc,
        b"empty" => TokKind::PercentEmpty,
        b"prec" => TokKind::PercentPrec,
        b"dprec" => TokKind::PercentDprec,
        b"merge" => TokKind::PercentMerge,
        b"debug" => TokKind::PercentFlag(b"parse.trace".to_vec()),
        _ => TokKind::InvalidPct(name.to_vec()),
    }
}

fn translate_plain_code(code: &[u8]) -> Vec<u8> {
    m4_escape_bytes(code)
}

fn translate_braceless_code(text: &[u8], loc: &Loc) -> (Vec<u8>, Loc) {
    let inner = if text.len() >= 2 && text.starts_with(b"{") && text.ends_with(b"}") {
        &text[1..text.len() - 1]
    } else {
        text
    };
    let mut new_loc = loc.clone();
    if text.starts_with(b"{") {
        new_loc.start.column += 1;
        new_loc.start.byte += 1;
    }
    (translate_plain_code(inner), new_loc)
}

#[derive(Clone, Copy)]
struct ActionCursor {
    file_ptr_line: usize,
    col: usize,
    byte: usize,
}

impl ActionCursor {
    fn at_boundary(b: &Boundary) -> Self {
        Self {
            file_ptr_line: b.line,
            col: b.column,
            byte: b.byte,
        }
    }

    fn bound(&self, file: &[u8]) -> Boundary {
        Boundary {
            file: file.to_vec(),
            line: self.file_ptr_line,
            column: self.col,
            byte: self.byte,
        }
    }

    fn step_byte(&mut self, b: u8) {
        if b == b'\n' {
            self.file_ptr_line += 1;
            self.col = 1;
            self.byte = 1;
        } else if b == b'\t' {
            self.col = ((self.col - 1) / 8 + 1) * 8 + 1;
            self.byte += 1;
        } else {
            let (_, w) = next_glyph_width(&[b], 0, self.col);
            self.col += w;
            self.byte += 1;
        }
    }

    fn advance_slice(&mut self, src: &[u8], from: usize, to: usize) {
        let mut p = from;
        while p < to {
            let b = src[p];
            if b == b'\n' {
                self.file_ptr_line += 1;
                self.col = 1;
                self.byte = 1;
                p += 1;
            } else if b == b'\t' {
                self.col = ((self.col - 1) / 8 + 1) * 8 + 1;
                self.byte += 1;
                p += 1;
            } else if b >= 0x80 {
                let (len, w) = next_glyph_width(src, p, self.col);
                self.col += w;
                self.byte += len;
                p += len;
            } else {
                let (_, w) = next_glyph_width(src, p, self.col);
                self.col += w;
                self.byte += 1;
                p += 1;
            }
        }
    }
}

fn translate_symbol_action(st: &mut BisonState, code: &[u8], action_loc: &Loc) -> Vec<u8> {
    let mut out = Vec::with_capacity(code.len() + 16);
    let mut cur = ActionCursor::at_boundary(&action_loc.start);
    let file = action_loc.start.file.clone();
    let mut i = 0usize;
    while i < code.len() {
        let b = code[i];
        match b {
            b'"' | b'\'' => {
                let delim = b;
                out.push(delim);
                cur.step_byte(delim);
                i += 1;
                while i < code.len() {
                    let c = code[i];
                    if c == b'\\' && i + 1 < code.len() {
                        out.extend_from_slice(&m4_escape_bytes(&code[i..i + 2]));
                        cur.advance_slice(code, i, i + 2);
                        i += 2;
                    } else {
                        out.extend_from_slice(&m4_escape_bytes(&[c]));
                        cur.advance_slice(code, i, i + 1);
                        i += 1;
                        if c == delim {
                            break;
                        }
                    }
                }
            }
            b'/' if code[i..].starts_with(b"//") => {
                while i < code.len() && code[i] != b'\n' {
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
                    cur.advance_slice(code, i, i + 1);
                    i += 1;
                }
            }
            b'/' if code[i..].starts_with(b"/*") => {
                out.extend_from_slice(b"/*");
                cur.advance_slice(code, i, i + 2);
                i += 2;
                while i < code.len() {
                    if code[i..].starts_with(b"*/") {
                        out.extend_from_slice(b"*/");
                        cur.advance_slice(code, i, i + 2);
                        i += 2;
                        break;
                    }
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
                    cur.advance_slice(code, i, i + 1);
                    i += 1;
                }
            }
            b'$' => {
                let (ty, after_tag) = parse_optional_dollar_tag(code, i + 1);
                if code.get(after_tag) == Some(&b'$') {
                    out.extend_from_slice(b"]b4_dollar_dollar(");
                    if let Some(t) = ty {
                        out.extend_from_slice(&m4_quote_escaped(t));
                    } else {
                        out.extend_from_slice(b"[]");
                    }
                    out.extend_from_slice(b")[");
                    cur.advance_slice(code, i, after_tag + 1);
                    i = after_tag + 1;
                } else {
                    let sb = cur.bound(&file);
                    cur.step_byte(b'$');
                    let eb = cur.bound(&file);
                    if !file.is_empty() {
                        st.warn(&Loc { start: sb, end: eb }, WarnCat::Other, b"stray '$'");
                    }
                    out.extend_from_slice(b"$][");
                    i += 1;
                }
            }
            b'@' => {
                if code.get(i + 1) == Some(&b'$') {
                    let sb = cur.bound(&file);
                    cur.advance_slice(code, i, i + 2);
                    let eb = cur.bound(&file);
                    st.muscle_percent_define_ensure(
                        b"locations",
                        &Loc { start: sb, end: eb },
                        false,
                    );
                    out.extend_from_slice(b"]b4_at_dollar[");
                    i += 2;
                } else {
                    let sb = cur.bound(&file);
                    cur.step_byte(b'@');
                    let eb = cur.bound(&file);
                    if !file.is_empty() {
                        st.warn(&Loc { start: sb, end: eb }, WarnCat::Other, b"stray '@'");
                    }
                    out.extend_from_slice(b"@@");
                    i += 1;
                }
            }
            _ => {
                out.extend_from_slice(&m4_escape_bytes(&[b]));
                cur.advance_slice(code, i, i + 1);
                i += 1;
            }
        }
    }
    out
}

fn parse_optional_dollar_tag(code: &[u8], start: usize) -> (Option<&[u8]>, usize) {
    // Matches Bison scan-code.l `{tag}` = `([^\0\n>]|->)*[^-]` inside `<...>`
    if code.get(start) == Some(&b'<') {
        let mut j = start + 1;
        let mut last_was_dash_before_gt = false;
        while j < code.len() && code[j] != b'\n' && code[j] != 0 {
            if code[j..].starts_with(b"->") {
                last_was_dash_before_gt = true;
                j += 2;
            } else if code[j] == b'>' {
                if j == start + 1 || last_was_dash_before_gt || code[j - 1] == b'-' {
                    return (None, start);
                }
                return (Some(&code[start + 1..j]), j + 1);
            } else {
                last_was_dash_before_gt = false;
                j += 1;
            }
        }
    }
    (None, start)
}

#[inline]
fn is_scan_code_letter(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'.'
}

#[inline]
fn is_scan_code_id_cont(b: u8) -> bool {
    is_scan_code_letter(b) || b.is_ascii_digit() || b == b'-'
}

fn match_action_ref(code: &[u8], start: usize) -> Option<usize> {
    let b = *code.get(start)?;
    if b == b'$' {
        return Some(start + 1);
    }
    if b.is_ascii_digit() || (b == b'-' && code.get(start + 1).is_some_and(|c| c.is_ascii_digit())) {
        let mut j = if b == b'-' { start + 2 } else { start + 1 };
        while j < code.len() && code[j].is_ascii_digit() {
            j += 1;
        }
        return Some(j);
    }
    if b == b'[' {
        let first = *code.get(start + 1)?;
        if !is_scan_code_letter(first) {
            return None;
        }
        let mut j = start + 2;
        while j < code.len() && is_scan_code_id_cont(code[j]) {
            j += 1;
        }
        if code.get(j) == Some(&b']') {
            return Some(j + 1);
        }
        return None;
    }
    if is_scan_code_letter(b) {
        let mut j = start + 1;
        while j < code.len() && is_scan_code_id_cont(code[j]) {
            j += 1;
        }
        return Some(j);
    }
    None
}

enum RefResolution<'a> {
    Invalid,
    Lhs,
    Pos(i32, Option<&'a [u8]>),
}

struct RefVariant {
    symbol_index: usize,
    id: Vec<u8>,
    loc: Loc,
    hidden_by: Option<(Vec<u8>, Loc)>,
    err: u8,
}

const VAR_HIDDEN: u8 = 1 << 0;
const VAR_BAD_BRACKET: u8 = 1 << 1;
const VAR_NOT_VIS_MIDRULE: u8 = 1 << 2;

fn format_at_spec(idx: usize) -> String {
    if idx == 0 {
        "$$".to_string()
    } else {
        format!("${idx}")
    }
}

fn contains_dot_or_dash(s: &[u8]) -> bool {
    s.iter().any(|&b| b == b'.' || b == b'-')
}

fn find_prefix_end<'a>(id: &[u8], cp: &'a [u8]) -> Option<&'a [u8]> {
    cp.strip_prefix(id)
}

fn show_ref_sub_messages(
    st: &mut BisonState,
    kind: DiagKind,
    variants: &[RefVariant],
    cp: &[u8],
    explicit_bracketing: bool,
    midrule_rhs_index: usize,
    dollar_or_at: char,
) {
    for var in variants {
        let at_spec = format_at_spec(var.symbol_index);
        if var.err == 0 {
            let msg = format!(
                "refers to: {dollar_or_at}{} at {at_spec}",
                String::from_utf8_lossy(&var.id)
            );
            st.diags.push(QueuedDiag {
                loc: (!var.loc.is_empty()).then(|| var.loc.clone()),
                kind: DiagKind::Note,
                silent: true,
                show_caret: true,
                msg: msg.into_bytes(),
                suggest: None,
                fixit: None,
            });
            let _ = kind;
        } else {
            let (id, id_loc) = match &var.hidden_by {
                Some((hb_id, hb_loc)) => (hb_id.as_slice(), hb_loc.clone()),
                None => (var.id.as_slice(), var.loc.clone()),
            };
            let tail = if explicit_bracketing {
                b"".as_slice()
            } else {
                cp.get(var.id.len()..).unwrap_or(b"")
            };
            let mut m = format!("possibly meant: {dollar_or_at}");
            if contains_dot_or_dash(id) {
                m.push('[');
                m.push_str(&String::from_utf8_lossy(id));
                m.push(']');
            } else {
                m.push_str(&String::from_utf8_lossy(id));
            }
            m.push_str(&String::from_utf8_lossy(tail));
            if (var.err & VAR_HIDDEN) != 0 {
                m.push_str(&format!(", hiding {dollar_or_at}"));
                if contains_dot_or_dash(&var.id) {
                    m.push('[');
                    m.push_str(&String::from_utf8_lossy(&var.id));
                    m.push(']');
                } else {
                    m.push_str(&String::from_utf8_lossy(&var.id));
                }
                m.push_str(&String::from_utf8_lossy(tail));
            }
            m.push_str(&format!(" at {at_spec}"));
            if (var.err & VAR_NOT_VIS_MIDRULE) != 0 {
                m.push_str(&format!(
                    ", cannot be accessed from midrule action at ${midrule_rhs_index}"
                ));
            }
            st.diags.push(QueuedDiag {
                loc: (!id_loc.is_empty()).then_some(id_loc),
                kind: DiagKind::Note,
                silent: true,
                show_caret: true,
                msg: m.into_bytes(),
                suggest: None,
                fixit: None,
            });
        }
    }
}

fn resolve_action_ref<'a>(
    st: &mut BisonState,
    parent_rule_idx: usize,
    midrule_rhs_index: usize,
    eff_len: usize,
    cp_full: &'a [u8],
    full_text: &[u8],
    text_loc: &Loc,
    dollar_or_at: char,
) -> RefResolution<'a> {
    if cp_full == b"$" {
        return RefResolution::Lhs;
    }
    if cp_full[0].is_ascii_digit() || (cp_full[0] == b'-' && cp_full.get(1).is_some_and(|c| c.is_ascii_digit())) {
        let mut num_i64 = 0i64;
        let (neg, digits) = if let Some(rest) = cp_full.strip_prefix(b"-") {
            (true, rest)
        } else {
            (false, cp_full)
        };
        let mut overflow = false;
        for &c in digits {
            match num_i64
                .checked_mul(10)
                .and_then(|v| v.checked_add((c - b'0') as i64))
            {
                Some(v) => num_i64 = v,
                None => {
                    overflow = true;
                    break;
                }
            }
        }
        if neg {
            num_i64 = -num_i64;
        }
        let min_ok = 1i64 - (i32::MAX as i64) + (eff_len as i64);
        if !overflow && min_ok <= num_i64 && num_i64 <= eff_len as i64 {
            return RefResolution::Pos(num_i64 as i32, None);
        }
        let msg = format!(
            "integer out of range: '{}'",
            String::from_utf8_lossy(full_text)
        );
        st.complain(text_loc, msg.as_bytes());
        return RefResolution::Invalid;
    }

    let explicit_bracketing = cp_full.starts_with(b"[");
    let cp = if explicit_bracketing {
        &cp_full[1..cp_full.len() - 1]
    } else {
        cp_full
    };
    let ref_tail = if explicit_bracketing {
        None
    } else {
        cp.iter()
            .position(|&b| b == b'.' || b == b'-')
            .map(|p| &cp[p..])
    };

    let mut variants: Vec<RefVariant> = Vec::new();
    let mut try_add = |id: &[u8], id_loc: Loc, symbol_index: usize, hidden: Option<(Vec<u8>, Loc)>| {
        if let Some(rest) = find_prefix_end(id, cp) {
            if rest.is_empty() || (!explicit_bracketing && matches!(rest[0], b'.' | b'-')) {
                variants.push(RefVariant {
                    symbol_index,
                    id: id.to_vec(),
                    loc: id_loc,
                    hidden_by: hidden,
                    err: 0,
                });
            }
        }
    };

    let pr = &st.rules[parent_rule_idx];
    let lhs_tag = st.symbols[pr.lhs_sym].tag.clone();
    let lhs_loc = pr.lhs_loc.clone();
    let lhs_nr = pr.lhs_named_ref.clone();
    let lhs_nrl = pr.lhs_named_ref_loc.clone();
    try_add(
        &lhs_tag,
        lhs_loc,
        0,
        lhs_nr.as_ref().map(|nr| (nr.clone(), lhs_nrl.clone().unwrap_or_default())),
    );
    if let Some(nr) = lhs_nr {
        try_add(&nr, lhs_nrl.unwrap_or_default(), 0, None);
    }

    let rhs_len = pr.rhs.len();
    for idx in 0..rhs_len {
        let s = pr.rhs[idx];
        let stag = st.symbols[s].tag.clone();
        let sloc = pr.rhs_locs[idx].clone();
        let nr = pr.rhs_named_refs[idx].clone();
        let nrl = pr.rhs_named_ref_locs[idx].clone();
        try_add(
            &stag,
            sloc,
            idx + 1,
            nr.as_ref().map(|v| (v.clone(), nrl.clone().unwrap_or_default())),
        );
        if let Some(v) = nr {
            try_add(&v, nrl.unwrap_or_default(), idx + 1, None);
        }
    }

    let mut valid_count = 0usize;
    let mut valid_idx = 0usize;
    for (vi, var) in variants.iter_mut().enumerate() {
        if midrule_rhs_index != 0 && (var.symbol_index == 0 || midrule_rhs_index < var.symbol_index) {
            var.err |= VAR_NOT_VIS_MIDRULE;
        }
        if !explicit_bracketing && contains_dot_or_dash(&var.id) {
            var.err |= VAR_BAD_BRACKET;
        }
        if var.hidden_by.is_some() {
            var.err |= VAR_HIDDEN;
        }
        if var.err == 0 {
            valid_idx = vi;
            valid_count += 1;
        }
    }

    let pr_rhs_loc = pr.rhs_loc.clone();
    match valid_count {
        0 => {
            let msg = format!(
                "invalid reference: '{}'",
                String::from_utf8_lossy(full_text)
            );
            st.complain(text_loc, msg.as_bytes());
            let head_len = match ref_tail {
                Some(t) => cp.len() - t.len(),
                None => cp.len(),
            };
            if head_len == 0 {
                let mut sym_b = text_loc.start.clone();
                sym_b.column += 1;
                sym_b.byte += 1;
                let note_loc = Loc {
                    start: sym_b.clone(),
                    end: sym_b,
                };
                let nmsg = format!(
                    "syntax error after '{dollar_or_at}', expecting integer, letter, '_', '[', or '$'"
                );
                st.note_at(&note_loc, nmsg.as_bytes());
            } else if midrule_rhs_index != 0 {
                let nmsg = format!(
                    "symbol not found in production before ${midrule_rhs_index}: {}",
                    String::from_utf8_lossy(&cp[..head_len])
                );
                st.note_at(&pr_rhs_loc, nmsg.as_bytes());
            } else {
                let nmsg = format!(
                    "symbol not found in production: {}",
                    String::from_utf8_lossy(&cp[..head_len])
                );
                st.note_at(&pr_rhs_loc, nmsg.as_bytes());
            }
            if !variants.is_empty() {
                show_ref_sub_messages(
                    st,
                    DiagKind::Error,
                    &variants,
                    cp,
                    explicit_bracketing,
                    midrule_rhs_index,
                    dollar_or_at,
                );
            }
            RefResolution::Invalid
        }
        1 => {
            if variants.len() > 1 {
                let msg = format!(
                    "misleading reference: '{}'",
                    String::from_utf8_lossy(full_text)
                );
                st.warn(text_loc, WarnCat::Other, msg.as_bytes());
                show_ref_sub_messages(
                    st,
                    DiagKind::Warn(WarnCat::Other),
                    &variants,
                    cp,
                    explicit_bracketing,
                    midrule_rhs_index,
                    dollar_or_at,
                );
            }
            let matched = &variants[valid_idx];
            let tail_opt = if explicit_bracketing {
                None
            } else {
                let rem = cp.get(matched.id.len()..).unwrap_or(b"");
                if rem.is_empty() { None } else { Some(rem) }
            };
            if matched.symbol_index == midrule_rhs_index {
                RefResolution::Lhs
            } else {
                RefResolution::Pos(matched.symbol_index as i32, tail_opt)
            }
        }
        _ => {
            let msg = format!(
                "ambiguous reference: '{}'",
                String::from_utf8_lossy(full_text)
            );
            st.complain(text_loc, msg.as_bytes());
            show_ref_sub_messages(
                st,
                DiagKind::Error,
                &variants,
                cp,
                explicit_bracketing,
                midrule_rhs_index,
                dollar_or_at,
            );
            RefResolution::Invalid
        }
    }
}

fn translate_rule_action(
    st: &mut BisonState,
    parent_rule_idx: usize,
    midrule_rhs_index: usize,
    eff_len: usize,
    eff_rhs: &[usize],
    lhs_orig_num: usize,
    act_lhs_sym: usize,
    raw_code: &[u8],
    action_loc: &Loc,
    is_predicate: bool,
) -> (Vec<u8>, bool) {
    let code = if is_predicate && raw_code.len() >= 2 && raw_code.starts_with(b"{") && raw_code.ends_with(b"}") {
        &raw_code[1..raw_code.len() - 1]
    } else {
        raw_code
    };
    let mut cur = ActionCursor::at_boundary(&action_loc.start);
    if is_predicate && raw_code.starts_with(b"{") {
        cur.step_byte(b'{');
    }
    let file = action_loc.start.file.clone();
    let mut out = Vec::with_capacity(code.len() + 32);
    let mut lhs_used = false;
    let automove = st.muscle_find(b"percent_define(api.value.automove)").is_some();
    let mut i = 0usize;
    while i < code.len() {
        let b = code[i];
        match b {
            b'"' | b'\'' => {
                let delim = b;
                out.push(delim);
                cur.step_byte(delim);
                i += 1;
                while i < code.len() {
                    let c = code[i];
                    if c == b'\\' && i + 1 < code.len() {
                        out.extend_from_slice(&m4_escape_bytes(&code[i..i + 2]));
                        cur.advance_slice(code, i, i + 2);
                        i += 2;
                    } else {
                        out.extend_from_slice(&m4_escape_bytes(&[c]));
                        cur.advance_slice(code, i, i + 1);
                        i += 1;
                        if c == delim {
                            break;
                        }
                    }
                }
            }
            b'/' if code[i..].starts_with(b"//") => {
                while i < code.len() && code[i] != b'\n' {
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
                    cur.advance_slice(code, i, i + 1);
                    i += 1;
                }
            }
            b'/' if code[i..].starts_with(b"/*") => {
                out.extend_from_slice(b"/*");
                cur.advance_slice(code, i, i + 2);
                i += 2;
                while i < code.len() {
                    if code[i..].starts_with(b"*/") {
                        out.extend_from_slice(b"*/");
                        cur.advance_slice(code, i, i + 2);
                        i += 2;
                        break;
                    }
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
                    cur.advance_slice(code, i, i + 1);
                    i += 1;
                }
            }
            b'$' => {
                let (ty, after_tag) = parse_optional_dollar_tag(code, i + 1);
                if let Some(ref_end) = match_action_ref(code, after_tag) {
                    let sb = cur.bound(&file);
                    cur.advance_slice(code, i, ref_end);
                    let eb = cur.bound(&file);
                    let dloc = Loc { start: sb, end: eb };
                    if ty.is_some() {
                        if st.untyped_var_seen {
                            st.complain(&dloc, b"explicit type given in untyped grammar");
                        }
                        st.tag_seen = true;
                    }
                    let full_text = &code[i..ref_end];
                    let cp_full = &code[after_tag..ref_end];
                    match resolve_action_ref(
                        st,
                        parent_rule_idx,
                        midrule_rhs_index,
                        eff_len,
                        cp_full,
                        full_text,
                        &dloc,
                        '$',
                    ) {
                        RefResolution::Invalid => {}
                        RefResolution::Lhs => {
                            let lcid = st.symbols[act_lhs_sym].content_id;
                            if ty.is_none() && st.contents[lcid].type_name.is_none() {
                                if st.union_seen || st.tag_seen {
                                    let pr_lhs = st.rules[parent_rule_idx].lhs_sym;
                                    let msg = if midrule_rhs_index != 0 {
                                        format!(
                                            "$$ for the midrule at ${midrule_rhs_index} of '{}' has no declared type",
                                            String::from_utf8_lossy(&st.symbols[pr_lhs].tag)
                                        )
                                    } else {
                                        format!(
                                            "$$ of '{}' has no declared type",
                                            String::from_utf8_lossy(&st.symbols[act_lhs_sym].tag)
                                        )
                                    };
                                    st.complain(&dloc, msg.as_bytes());
                                } else {
                                    st.untyped_var_seen = true;
                                }
                            }
                            out.extend_from_slice(
                                format!("]b4_lhs_value(orig {lhs_orig_num}, ").as_bytes(),
                            );
                            if let Some(t) = ty {
                                out.extend_from_slice(&m4_quote_escaped(t));
                            } else {
                                out.extend_from_slice(b"[]");
                            }
                            out.extend_from_slice(b")[");
                            lhs_used = true;
                        }
                        RefResolution::Pos(n, tail) => {
                            if n <= 0 {
                                let depth = (1 - n) as usize;
                                if depth > st.max_left_semantic_context {
                                    st.max_left_semantic_context = depth;
                                }
                            }
                            let pos_sym = if n >= 1 && (n as usize) <= eff_len {
                                Some(eff_rhs[n as usize - 1])
                            } else {
                                None
                            };
                            let missing_ty = match pos_sym {
                                Some(ps) => st.contents[st.symbols[ps].content_id].type_name.is_none(),
                                None => true,
                            };
                            if ty.is_none() && missing_ty {
                                if st.union_seen || st.tag_seen {
                                    let pr_lhs = st.rules[parent_rule_idx].lhs_sym;
                                    let cp_disp = if let Some(t) = tail {
                                        &cp_full[..cp_full.len() - t.len()]
                                    } else {
                                        cp_full
                                    };
                                    let msg = format!(
                                        "${} of '{}' has no declared type",
                                        String::from_utf8_lossy(cp_disp),
                                        String::from_utf8_lossy(&st.symbols[pr_lhs].tag)
                                    );
                                    st.complain(&dloc, msg.as_bytes());
                                } else {
                                    st.untyped_var_seen = true;
                                }
                            }
                            out.extend_from_slice(
                                format!("]b4_rhs_value({eff_len}, {n}, ").as_bytes(),
                            );
                            if let Some(ps) = pos_sym {
                                let pcid = st.symbols[ps].content_id;
                                let pnum = st.contents[pcid].number.unwrap_or(0);
                                if st.contents[pcid].class == SymClass::Nterm {
                                    out.extend_from_slice(format!("orig {pnum}, ").as_bytes());
                                } else {
                                    out.extend_from_slice(format!("{pnum}, ").as_bytes());
                                }
                            } else {
                                out.extend_from_slice(b"[], ");
                            }
                            if let Some(t) = ty {
                                out.extend_from_slice(&m4_quote_escaped(t));
                            } else {
                                out.extend_from_slice(b"[]");
                            }
                            out.extend_from_slice(b")[");
                            if let Some(t) = tail {
                                out.extend_from_slice(&m4_escape_bytes(t));
                            }
                            if n >= 1 && (n as usize) <= st.rules[parent_rule_idx].rhs_used.len() {
                                let slot = (n as usize) - 1;
                                if automove && st.rules[parent_rule_idx].rhs_used[slot] {
                                    let msg = format!(
                                        "multiple occurrences of ${n} with api.value.automove"
                                    );
                                    st.warn(&dloc, WarnCat::Other, msg.as_bytes());
                                }
                                st.rules[parent_rule_idx].rhs_used[slot] = true;
                            }
                        }
                    }
                    i = ref_end;
                    continue;
                }
                let sb = cur.bound(&file);
                cur.step_byte(b'$');
                let eb = cur.bound(&file);
                if !file.is_empty() {
                    st.warn(&Loc { start: sb, end: eb }, WarnCat::Other, b"stray '$'");
                }
                out.extend_from_slice(b"$][");
                i += 1;
            }
            b'@' => {
                if let Some(ref_end) = match_action_ref(code, i + 1) {
                    let sb = cur.bound(&file);
                    cur.advance_slice(code, i, ref_end);
                    let eb = cur.bound(&file);
                    let aloc = Loc { start: sb, end: eb };
                    st.muscle_percent_define_ensure(b"locations", &aloc, false);
                    let full_text = &code[i..ref_end];
                    let cp_full = &code[i + 1..ref_end];
                    match resolve_action_ref(
                        st,
                        parent_rule_idx,
                        midrule_rhs_index,
                        eff_len,
                        cp_full,
                        full_text,
                        &aloc,
                        '@',
                    ) {
                        RefResolution::Invalid => {}
                        RefResolution::Lhs => {
                            out.extend_from_slice(b"]b4_lhs_location[");
                        }
                        RefResolution::Pos(n, tail) => {
                            out.extend_from_slice(
                                format!("]b4_rhs_location({eff_len}, {n})[").as_bytes(),
                            );
                            if let Some(t) = tail {
                                out.extend_from_slice(&m4_escape_bytes(t));
                            }
                        }
                    }
                    i = ref_end;
                    continue;
                }
                let sb = cur.bound(&file);
                cur.step_byte(b'@');
                let eb = cur.bound(&file);
                if !file.is_empty() {
                    st.warn(&Loc { start: sb, end: eb }, WarnCat::Other, b"stray '@'");
                }
                out.extend_from_slice(b"@@");
                i += 1;
            }
            _ => {
                out.extend_from_slice(&m4_escape_bytes(&[b]));
                cur.advance_slice(code, i, i + 1);
                i += 1;
            }
        }
    }
    (out, lhs_used)
}

fn parse_uint(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return None;
    }
    if let Some(hex) = b.strip_prefix(b"0x").or_else(|| b.strip_prefix(b"0X")) {
        if hex.is_empty() {
            return None;
        }
        let mut n = 0usize;
        for &c in hex {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            n = n.saturating_mul(16).saturating_add(d as usize);
        }
        return Some(n);
    }
    let mut n = 0usize;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.saturating_mul(10).saturating_add((c - b'0') as usize);
    }
    Some(n)
}

fn parse_token_int(st: &mut BisonState, b: &[u8], loc: &Loc) -> Option<i32> {
    if b.is_empty() {
        return None;
    }
    let val: Option<u128> = if let Some(hex) = b.strip_prefix(b"0x").or_else(|| b.strip_prefix(b"0X")) {
        if hex.is_empty() {
            None
        } else {
            let mut n = 0u128;
            for &c in hex {
                let d = match c {
                    b'0'..=b'9' => (c - b'0') as u128,
                    b'a'..=b'f' => (c - b'a' + 10) as u128,
                    b'A'..=b'F' => (c - b'A' + 10) as u128,
                    _ => return None,
                };
                n = n.saturating_mul(16).saturating_add(d);
            }
            Some(n)
        }
    } else {
        let mut n = 0u128;
        for &c in b {
            if !c.is_ascii_digit() {
                return None;
            }
            n = n.saturating_mul(10).saturating_add((c - b'0') as u128);
        }
        Some(n)
    };
    let v = val?;
    if v >= i32::MAX as u128 {
        let msg = format!(
            "integer out of range: '{}'",
            String::from_utf8_lossy(b)
        );
        st.complain(loc, msg.as_bytes());
        Some(i32::MAX)
    } else {
        Some(v as i32)
    }
}

fn loc_is_before(a: &Loc, b: &Loc) -> bool {
    !a.is_empty()
        && !b.is_empty()
        && (a.start.line, a.start.column, a.start.byte)
            < (b.start.line, b.start.column, b.start.byte)
}

fn flush_tok_diags_up_to(
    st: &mut BisonState,
    tok_diags: &mut VecDeque<(usize, QueuedDiag)>,
    max_idx: usize,
) {
    while tok_diags.front().is_some_and(|(idx, _)| *idx <= max_idx) {
        if let Some((_, d)) = tok_diags.pop_front() {
            st.diags.push(d);
        }
    }
}

fn parse_grammar_file(
    st: &mut BisonState,
    tokens: &[GramTok],
    tok_diags: &mut VecDeque<(usize, QueuedDiag)>,
    eof_loc: &Loc,
    epilogue: Option<(Vec<u8>, Loc)>,
) {
    init_cli_percent_defines(st);
    let mut pos = 0usize;

    // Section 1: Declarations until %%
    while pos < tokens.len() && tokens[pos].kind != TokKind::PercentPercent {
        pos = parse_declaration(st, tokens, tok_diags, pos, eof_loc);
    }
    flush_tok_diags_up_to(st, tok_diags, pos);
    if pos < tokens.len() && tokens[pos].kind == TokKind::PercentPercent {
        pos += 1;
    } else {
        let has_non_unclosed_error = st.diags.iter().any(|d| {
            matches!(d.kind, DiagKind::Error | DiagKind::Fatal)
                && !d.msg.starts_with(b"missing '")
                && !d.msg.starts_with(b"missing \"")
        });
        if !has_non_unclosed_error {
            st.complain(eof_loc, b"unexpected end of file");
        }
        return;
    }

    // Section 2: Rules & inline declarations until second %% or EOF
    let mut first_user_lhs: Option<usize> = None;
    let mut current_lhs: Option<(usize, Loc, Option<Vec<u8>>, Option<Loc>)> = None;
    let mut pending_midrules: Vec<(usize, usize, usize, Vec<u8>, Loc, Option<Vec<u8>>)> = Vec::new();
    while pos < tokens.len() && tokens[pos].kind != TokKind::PercentPercent {
        flush_tok_diags_up_to(st, tok_diags, pos);
        // Inline grammar declaration in rules section?
        if is_grammar_declaration_start(&tokens[pos].kind) {
            pos = parse_declaration(st, tokens, tok_diags, pos, eof_loc);
            continue;
        }
        if tokens[pos].kind == TokKind::Semicolon {
            pos += 1;
            continue;
        }
        if tokens[pos].kind == TokKind::Pipe {
            if let Some((lhs_s, ref lhs_l, ref lhs_nr, ref lhs_nr_loc)) = current_lhs {
                let lhs_s = lhs_s;
                let lhs_l = lhs_l.clone();
                let lhs_nr = lhs_nr.clone();
                let lhs_nr_loc = lhs_nr_loc.clone();
                let sep_end = tokens[pos].loc.end.clone();
                pos += 1;
                pos = parse_rhs(
                    st,
                    tokens,
                    tok_diags,
                    pos,
                    lhs_s,
                    lhs_l,
                    lhs_nr,
                    lhs_nr_loc,
                    sep_end,
                    &mut pending_midrules,
                );
                continue;
            }
        }
        // Expect `lhs [bracketed_id] :`
        if matches!(tokens[pos].kind, TokKind::Ident | TokKind::CharLit | TokKind::StringLit) {
            let lhs_tok = &tokens[pos];
            let lhs_s = sym_from_token(st, lhs_tok);
            let lhs_l = lhs_tok.loc.clone();
            pos += 1;
            let (lhs_nr, lhs_nr_loc) = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                let nr = tokens[pos].text.clone();
                let nrl = tokens[pos].loc.clone();
                pos += 1;
                (Some(nr), Some(nrl))
            } else {
                (None, None)
            };
            if pos < tokens.len() && tokens[pos].kind == TokKind::Colon {
                let sep_end = tokens[pos].loc.end.clone();
                pos += 1;
                if st.contents[st.symbols[lhs_s].content_id].class == SymClass::Token {
                    let msg = format!(
                        "rule given for {}, which is a token",
                        String::from_utf8_lossy(&st.symbols[lhs_s].tag)
                    );
                    st.complain(&lhs_l, msg.as_bytes());
                } else {
                    st.set_symbol_class(lhs_s, SymClass::Nterm);
                    st.set_symbol_location_as_lhs(lhs_s, lhs_l.clone());
                }
                if first_user_lhs.is_none() {
                    first_user_lhs = Some(lhs_s);
                }
                current_lhs = Some((lhs_s, lhs_l.clone(), lhs_nr.clone(), lhs_nr_loc.clone()));
                pos = parse_rhs(
                    st,
                    tokens,
                    tok_diags,
                    pos,
                    lhs_s,
                    lhs_l,
                    lhs_nr,
                    lhs_nr_loc,
                    sep_end,
                    &mut pending_midrules,
                );
                continue;
            } else {
                st.complain(&tokens.get(pos).map(|t| t.loc.clone()).unwrap_or(lhs_l), b"syntax error");
                return;
            }
        }
        st.complain(&tokens[pos].loc, b"syntax error");
        return;
    }
    st.diags.extend(tok_diags.drain(..).map(|(_, d)| d));

    if let Some((ep_bytes, ep_loc)) = epilogue {
        let translated = translate_plain_code(&ep_bytes);
        st.epilogue = Some((translated, ep_loc));
    }

    // Check api.token.raw vs character literals (`scan-gram.l` / `reader.c`)
    if let Some(raw_val) = st.muscle_find(b"percent_define(api.token.raw)").map(|s| s.to_vec()) {
        if raw_val.is_empty() || raw_val == b"true" {
            let def_loc = st
                .percent_define_raw_locs
                .get(b"api.token.raw".as_slice())
                .cloned()
                .unwrap_or_default();
            let clocs = core::mem::take(&mut st.char_lit_locs);
            for cl in clocs {
                st.complain(&cl, b"character literals cannot be used together with api.token.raw");
                if !def_loc.is_empty() {
                    st.note_at(&def_loc, b"definition of api.token.raw");
                }
            }
        }
    }

    // Prepare front-end %define defaults & check parse-time errors BEFORE check_and_convert_grammar (`reader.c:771`)
    prepare_percent_define_defaults(st);
    if st.has_queued_error() {
        return;
    }

    // Check %merge result type consistency AFTER all Section 1 & 2 %type declarations (`reader.c:677`)
    let merge_checks = core::mem::take(&mut st.merge_checks);
    for (m_id, cur_lhs_sym, cur_loc) in merge_checks {
        let m = &st.mergers[(m_id - 1) as usize];
        let first_lhs = m.sym_idx;
        let first_loc = m.loc.clone();
        let mname = m.name.clone();
        let first_ty = st.contents[st.symbols[first_lhs].content_id]
            .type_name
            .clone()
            .unwrap_or_default();
        let cur_ty = st.contents[st.symbols[cur_lhs_sym].content_id]
            .type_name
            .clone()
            .unwrap_or_default();
        if cur_ty != first_ty {
            let msg = format!(
                "result type clash on merge function '{}': <{}> != <{}>",
                String::from_utf8_lossy(&mname),
                String::from_utf8_lossy(&cur_ty),
                String::from_utf8_lossy(&first_ty),
            );
            st.complain(&cur_loc, msg.as_bytes());
            if !first_loc.is_empty() {
                st.note_at(&first_loc, b"previous declaration");
            }
        }
    }

    // Check undefined %prec tokens (`reader.c`)
    let prec_uses = core::mem::take(&mut st.prec_uses);
    for (ps, ploc) in prec_uses {
        let pcid = st.symbols[ps].content_id;
        if !st.contents[pcid].declared
            && st.contents[pcid].prec == 0
            && !st.symbols[ps].is_alias
            && !st.symbols[ps].tag.starts_with(b"'")
            && !st.symbols[ps].tag.starts_with(b"\"")
        {
            let msg = format!(
                "token for %prec is not defined: {}",
                String::from_utf8_lossy(&st.symbols[ps].tag)
            );
            st.warn(&ploc, WarnCat::Other, msg.as_bytes());
        }
    }

    if st.rules.is_empty() {
        st.complain(&Loc::default(), b"no rules in the input grammar");
        return;
    }

    // Add default $end / YYEOF token if user didn't declare token code 0
    if st.eoftoken_sym.is_none() {
        let yyeof = st.alloc_symbol(b"YYEOF", Loc::default(), true);
        let yc = st.symbols[yyeof].content_id;
        st.contents[yc].class = SymClass::Token;
        st.contents[yc].number = Some(0);
        st.contents[yc].code = Some(0);
        let end_alias = st.alloc_symbol(b"$end", Loc::default(), true);
        st.make_alias(yyeof, end_alias);
        st.eoftoken_sym = Some(yyeof);
    }

    // Determine start symbols (`reader.c:878-938`)
    let mut start_list: Vec<(usize, Loc)> = if st.start_symbols.is_empty() {
        let s = first_user_lhs.unwrap_or(st.rules[0].lhs_sym);
        let l = st.symbols[s].loc.clone();
        vec![(s, l)]
    } else {
        st.start_symbols
            .iter()
            .map(|&s| {
                let l = st.start_locs.get(&s).cloned().unwrap_or_else(|| st.symbols[s].loc.clone());
                (s, l)
            })
            .collect()
    };
    let multistart = start_list.len() > 1;
    let mut sw_tokens: Vec<usize> = Vec::new();
    if multistart {
        for &(s, _) in &start_list {
            let sid = st.symbol_id_get(s).unwrap_or(&st.symbols[s].tag).to_vec();
            let mut sw_name = b"YY_PARSE_".to_vec();
            sw_name.extend_from_slice(&sid);
            let sw_loc = st.symbols[s].loc.clone();
            let sw = st.alloc_symbol(&sw_name, sw_loc.clone(), false);
            st.set_symbol_class_decl(sw, SymClass::Token, Some(&sw_loc), false);
            st.symbols[sw].used_in_rule = true;
            sw_tokens.push(sw);
        }
    } else if !start_list.is_empty() {
        let (s, _) = start_list[0];
        let scid = st.symbols[s].content_id;
        if st.contents[scid].class == SymClass::Token {
            let tok_loc = st.symbols[s].loc.clone();
            let msg = format!(
                "the start symbol {} is a token",
                String::from_utf8_lossy(&st.symbols[s].tag)
            );
            st.complain(&tok_loc, msg.as_bytes());
            return;
        }
    }

    let eof_sym = st.eoftoken_sym.unwrap();
    let first_rule_rhs_loc = st.rules[0].rhs_loc.clone();
    let mut acc_rules = Vec::with_capacity(start_list.len());
    for (idx_s, (s, _)) in start_list.iter().enumerate() {
        let mut rhs = Vec::new();
        let mut rhs_locs = Vec::new();
        let mut rhs_named_refs = Vec::new();
        let mut rhs_named_ref_locs = Vec::new();
        let mut rhs_used = Vec::new();
        if multistart {
            rhs.push(sw_tokens[idx_s]);
            rhs_locs.push(Loc::default());
            rhs_named_refs.push(None);
            rhs_named_ref_locs.push(None);
            rhs_used.push(false);
        }
        rhs.push(*s);
        rhs_locs.push(Loc::default());
        rhs_named_refs.push(None);
        rhs_named_ref_locs.push(None);
        rhs_used.push(false);
        rhs.push(eof_sym);
        rhs_locs.push(Loc::default());
        rhs_named_refs.push(None);
        rhs_named_ref_locs.push(None);
        rhs_used.push(false);
        acc_rules.push(Rule {
            lhs: st.symbols[st.accept_sym].content_id,
            lhs_sym: st.accept_sym,
            lhs_loc: Loc::default(),
            rhs,
            rhs_locs,
            rhs_named_refs,
            rhs_named_ref_locs,
            rhs_used,
            lhs_named_ref: None,
            lhs_named_ref_loc: None,
            rhs_loc: first_rule_rhs_loc.clone(),
            prec_sym: None,
            dprec: 0,
            merger: 0,
            expected_sr: None,
            expected_rr: None,
            is_predicate: false,
            action: None,
            action_loc: Loc::default(),
            action_is_value_used: false,
            number: idx_s,
        });
    }
    let n_acc_rules = acc_rules.len();
    st.rules.splice(0..0, acc_rules);
    for (idx, rule) in st.rules.iter_mut().enumerate() {
        rule.number = idx;
    }

    // Check/pack symbols in order of appearance
    symbols_check_defined_and_pack(st);
    if multistart {
        st.start_sw_pairs = start_list
            .iter()
            .zip(sw_tokens.iter())
            .map(|((s, _), &sw)| (*s, sw))
            .collect();
        for idx_s in 0..st.start_sw_pairs.len() {
            let start_sym = st.start_sw_pairs[idx_s].0;
            let start_cid = st.symbols[start_sym].content_id;
            let act = if st.contents[start_cid].type_name.is_some() {
                let num = st.contents[start_cid].number.unwrap_or(0);
                let orig = if st.contents[start_cid].class == SymClass::Nterm {
                    "orig "
                } else {
                    ""
                };
                format!("{{ ]b4_accept([{orig}{num}])[; }}").into_bytes()
            } else {
                b"{ ]b4_accept[; }".to_vec()
            };
            st.rules[idx_s].action = Some(act);
            st.rules[idx_s].action_loc = st.rules[idx_s].rhs_loc.clone();
        }
    }
    for (s, _) in start_list.drain(..) {
        st.symbols[s].used_in_rule = true;
    }

    // Compute default rule precedences (last terminal with precedence on RHS if rule has no %prec and default_prec)
    if st.default_prec {
        for r in 0..st.rules.len() {
            if st.rules[r].prec_sym.is_none() {
                let mut chosen = None;
                for &rs in &st.rules[r].rhs {
                    let cid = st.symbols[rs].content_id;
                    if st.contents[cid].class == SymClass::Token && st.contents[cid].prec != 0 {
                        chosen = Some(rs);
                    }
                }
                st.rules[r].prec_sym = chosen;
            }
        }
    }

    // Link midrules (`pending_midrules` recorded parent rule's offset (+ n_acc_rules due to accept rules at 0..))
    let mut midrule_parent_map: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut slot_midrule_map: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for (mid_rule_idx, parent_rule_raw, rhs_pos, _, _, _) in &pending_midrules {
        midrule_parent_map.insert(
            *mid_rule_idx + n_acc_rules,
            (*parent_rule_raw + n_acc_rules, *rhs_pos + 1),
        );
        slot_midrule_map.insert(
            (*parent_rule_raw + n_acc_rules, *rhs_pos),
            *mid_rule_idx + n_acc_rules,
        );
    }

    // Install default { $$ = $1; } action for typed C++ rules when no explicit action exists
    let is_cxx = is_cxx_skeleton(st);
    for r in n_acc_rules..st.rules.len() {
        if st.rules[r].action.is_none() && !midrule_parent_map.contains_key(&r) {
            let lcid = st.symbols[st.rules[r].lhs_sym].content_id;
            if let Some(lhs_ty) = st.contents[lcid].type_name.clone() {
                if let Some(&first_rhs) = st.rules[r].rhs.first() {
                    let rcid = st.symbols[first_rhs].content_id;
                    if st.contents[rcid].type_name.as_deref() == Some(lhs_ty.as_slice()) && is_cxx {
                        st.rules[r].action = Some(b"{ $$ = $1; }".to_vec());
                        st.rules[r].action_loc = st.rules[r].rhs_loc.clone();
                    }
                }
            }
        }
    }

    // Translate rule actions (`scan-code.l`: checks refs, untyped vars, stray $/ @, automove, marks parent rhs_used)
    let n_rules_total = st.rules.len();
    for r in n_acc_rules..n_rules_total {
        if let Some(raw_act) = st.rules[r].action.clone() {
            let (pr, mr_idx, eff_rhs) = if let Some(&(pr, mr_1based)) = midrule_parent_map.get(&r) {
                (pr, mr_1based, st.rules[pr].rhs[..mr_1based - 1].to_vec())
            } else {
                (r, 0usize, st.rules[r].rhs.clone())
            };
            let eff_len = eff_rhs.len();
            let act_lhs_sym = st.rules[r].lhs_sym;
            let lhs_orig_num = st.contents[st.symbols[act_lhs_sym].content_id]
                .number
                .unwrap_or(0);
            let aloc = st.rules[r].action_loc.clone();
            let is_pred = st.rules[r].is_predicate;
            let (translated, used) = translate_rule_action(
                st,
                pr,
                mr_idx,
                eff_len,
                &eff_rhs,
                lhs_orig_num,
                act_lhs_sym,
                &raw_act,
                &aloc,
                is_pred,
            );
            st.rules[r].action = Some(translated);
            st.rules[r].action_is_value_used = used;
        }
    }

    // Promote midrules whose $$ or parent $n is used from "$@N" to "@N" (`reader.c:682`)
    for &(mid_rule_idx, parent_rule_raw, rhs_pos, _, _, _) in &pending_midrules {
        let mr = mid_rule_idx + 1;
        let pr = parent_rule_raw + 1;
        let used_by_parent = st.rules[pr].rhs_used.get(rhs_pos).copied().unwrap_or(false);
        if st.rules[mr].action_is_value_used || used_by_parent {
            let ms = st.rules[mr].lhs_sym;
            if st.symbols[ms].tag.starts_with(b"$@") {
                let new_tag = st.symbols[ms].tag[1..].to_vec();
                st.symbols[ms].tag = new_tag.clone();
                st.sym_by_tag.insert(new_tag, ms);
            }
        }
    }

    // Mark semantic type %printer / %destructor usage on packed symbols (`symtab.c:637-668`)
    for num in 0..st.nsyms {
        let s = st.packed_syms[num];
        let cid = st.symbols[s].content_id;
        if let Some(ref tn) = st.contents[cid].type_name {
            if let Some(&ti) = st.sem_type_by_tag.get(tn) {
                st.sem_types[ti].declared = true;
            }
        }
        for k in 0..2 {
            if st.contents[cid].props[k].code.is_none() {
                if let Some(ref tn) = st.contents[cid].type_name {
                    if let Some(&ti) = st.sem_type_by_tag.get(tn) {
                        if st.sem_types[ti].props[k].code.is_some() {
                            st.sem_types[ti].prop_used[k] = true;
                            continue;
                        }
                    }
                    if st.is_user_defined_sym(s) {
                        if let Some(&ti) = st.sem_type_by_tag.get(b"*".as_slice()) {
                            if st.sem_types[ti].props[k].code.is_some() {
                                st.sem_types[ti].prop_used[k] = true;
                            }
                        }
                    }
                } else if st.is_user_defined_sym(s) {
                    if let Some(&ti) = st.sem_type_by_tag.get(b"".as_slice()) {
                        if st.sem_types[ti].props[k].code.is_some() {
                            st.sem_types[ti].prop_used[k] = true;
                        }
                    }
                }
            }
        }
    }
    let mut sem_order: Vec<usize> = (0..st.sem_types.len()).collect();
    sem_order.sort_by(|&a, &b| {
        let la = &st.sem_types[a].loc;
        let lb = &st.sem_types[b].loc;
        (la.start.line, la.start.column, la.start.byte, &st.sem_types[a].tag)
            .cmp(&(lb.start.line, lb.start.column, lb.start.byte, &st.sem_types[b].tag))
    });
    for ti in sem_order {
        let sem = st.sem_types[ti].clone();
        let tag_s = String::from_utf8_lossy(&sem.tag).into_owned();
        if sem.declared || sem.tag.is_empty() || sem.tag == b"*" {
            for k in 0..2 {
                if sem.props[k].code.is_some() && !sem.prop_used[k] {
                    let what = if k == 0 { "%destructor" } else { "%printer" };
                    let loc = sem.loc.clone();
                    let msg = format!("useless {what} for type <{tag_s}>");
                    st.warn(&loc, WarnCat::Other, msg.as_bytes());
                }
            }
        } else {
            let loc = sem.loc.clone();
            let msg = format!("type <{tag_s}> is used, but is not associated to any symbol");
            st.warn(&loc, WarnCat::Other, msg.as_bytes());
        }
    }

    // Rule completion check (`reader.c:311-394`: default action type clashes & unset/unused values)
    for r in 1..st.rules.len() {
        let has_act = st.rules[r].action.is_some();
        let lhs_sym = st.rules[r].lhs_sym;
        let lcid = st.symbols[lhs_sym].content_id;
        let rhs_loc = st.rules[r].rhs_loc.clone();
        if !has_act {
            if let Some(lhs_ty) = st.contents[lcid].type_name.clone() {
                if let Some(&first_rhs) = st.rules[r].rhs.first() {
                    let rcid = st.symbols[first_rhs].content_id;
                    let rhs_ty = st.contents[rcid].type_name.as_deref().unwrap_or(b"");
                    if lhs_ty.as_slice() != rhs_ty {
                        let msg = format!(
                            "type clash on default action: <{}> != <{}>",
                            String::from_utf8_lossy(&lhs_ty),
                            String::from_utf8_lossy(rhs_ty),
                        );
                        st.warn(&rhs_loc, WarnCat::Other, msg.as_bytes());
                    }
                } else {
                    st.warn(
                        &rhs_loc,
                        WarnCat::Other,
                        b"empty rule for typed nonterminal, and no action",
                    );
                }
            }
        }

        // Check slot 0 ($$)
        let lhs_destr = st.effective_code_prop(lhs_sym, CodePropKind::Destructor).is_some();
        let mut lhs_mid_used = false;
        let parent_used_lhs = if let Some(&(pr, mr_1based)) = midrule_parent_map.get(&r) {
            let u = st.rules[pr].rhs_used.get(mr_1based - 1).copied().unwrap_or(false);
            if u {
                lhs_mid_used = true;
            }
            u
        } else {
            false
        };
        if !st.rules[r].action_is_value_used && (lhs_destr || parent_used_lhs) && has_act {
            let cat = if !lhs_destr && lhs_mid_used {
                WarnCat::MidruleValues
            } else {
                WarnCat::Other
            };
            st.warn(&rhs_loc, cat, b"unset value: $$");
        }

        // Check RHS slots 1..=len
        let rhs_len = st.rules[r].rhs.len();
        for idx in 0..rhs_len {
            let sym_idx = st.rules[r].rhs[idx];
            let used = st.rules[r].rhs_used[idx];
            let has_destr = st.effective_code_prop(sym_idx, CodePropKind::Destructor).is_some();
            let mr_val_used = slot_midrule_map
                .get(&(r, idx))
                .is_some_and(|&mr| st.rules[mr].action_is_value_used);
            if !used && (has_destr || mr_val_used) && (has_act || idx != 0) {
                let cat = if !has_destr && mr_val_used {
                    WarnCat::MidruleValues
                } else {
                    WarnCat::Other
                };
                let sloc = st.rules[r].rhs_locs[idx].clone();
                let msg = format!("unused value: ${}", idx + 1);
                st.warn(&sloc, cat, msg.as_bytes());
            }
        }
    }

    remap_rules_to_packed_syms(st);
}

fn is_cxx_skeleton(st: &BisonState) -> bool {
    if st.cfg.language.eq_ignore_ascii_case(b"c++") {
        return true;
    }
    if let Some(ref skel) = st.cfg.skeleton {
        return skel == b"lalr1.cc" || skel == b"glr.cc" || skel == b"glr2.cc";
    }
    false
}

fn init_cli_percent_defines(st: &mut BisonState) {
    let cli_defs = st.cfg.cli_defines.clone();
    for (k, kind, v, force, cli_loc) in cli_defs {
        st.muscle_percent_define_insert_how(&k, &cli_loc, kind, &v, if force { 1 } else { 0 });
    }
}

fn prepare_percent_define_defaults(st: &mut BisonState) {
    if st.cfg.locations_flag {
        st.muscle_percent_define_ensure(b"locations", &Loc::default(), true);
    }
    st.muscle_percent_define_default(b"lr.keep-unreachable-state", b"false");
    st.muscle_percent_define_default(b"lr.type", b"lalr");
    let lr_type = st
        .muscle_percent_define_get(b"lr.type")
        .unwrap_or_else(|| b"lalr".to_vec());
    if lr_type == b"canonical-lr" {
        st.muscle_percent_define_default(b"lr.default-reduction", b"accepting");
    } else {
        st.muscle_percent_define_default(b"lr.default-reduction", b"most");
    }
    st.muscle_percent_define_default(b"tool.xsltproc", b"xsltproc");
    st.muscle_percent_define_use(b"tool.xsltproc");

    // Check kind & allowed values matching muscle-tab.c (`lr.type`, `lr.default-reduction`, `lr.keep-unreachable-state`)
    check_percent_define_kind_and_values(
        st,
        b"lr.type",
        DefineKind::Keyword,
        Some(&[b"lalr", b"ielr", b"canonical-lr"]),
    );
    check_percent_define_kind_and_values(
        st,
        b"lr.default-reduction",
        DefineKind::Keyword,
        Some(&[b"most", b"consistent", b"accepting"]),
    );
    check_percent_define_bool(st, b"lr.keep-unreachable-state");
    if st.union_seen {
        st.muscle_percent_define_use(b"api.value.union.name");
    }
}

fn check_percent_define_kind_and_values(
    st: &mut BisonState,
    var: &[u8],
    expected_kind: DefineKind,
    allowed: Option<&[&[u8]]>,
) {
    let var_s = String::from_utf8_lossy(var);
    let kind_k = format!("percent_define_kind({var_s})");
    let loc = st
        .percent_define_raw_locs
        .get(var)
        .cloned()
        .unwrap_or_default();
    let expected_s = match expected_kind {
        DefineKind::Code => b"code".as_slice(),
        DefineKind::Keyword => b"keyword".as_slice(),
        DefineKind::String => b"string".as_slice(),
    };
    if let Some(actual_kind) = st.muscle_find(kind_k.as_bytes()) {
        if actual_kind != expected_s && !loc.is_empty() {
            let msg = match expected_kind {
                DefineKind::Code => format!("%define variable '{var_s}' requires '{{...}}' values"),
                DefineKind::Keyword => format!("%define variable '{var_s}' requires keyword values"),
                DefineKind::String => format!("%define variable '{var_s}' requires '\"...\"' values"),
            };
            st.warn(&loc, WarnCat::Deprecated, msg.as_bytes());
        }
    }
    if let Some(values) = allowed {
        let val = st.muscle_percent_define_get(var).unwrap_or_default();
        if !values.iter().any(|&v| v == val.as_slice()) {
            let msg = format!(
                "invalid value for %define variable '{var_s}': '{}'",
                String::from_utf8_lossy(&val)
            );
            st.complain(&loc, msg.as_bytes());
            for &av in values {
                let nmsg = format!("accepted value: '{}'", String::from_utf8_lossy(av));
                st.diags.push(QueuedDiag {
                    loc: (!loc.is_empty()).then(|| loc.clone()),
                    kind: DiagKind::Note,
                    silent: true,
                    show_caret: false,
                    msg: nmsg.into_bytes(),
                    suggest: None,
                    fixit: None,
                });
            }
        }
    }
}

fn check_percent_define_bool(st: &mut BisonState, var: &[u8]) {
    check_percent_define_kind_and_values(st, var, DefineKind::Keyword, None);
    let var_s = String::from_utf8_lossy(var);
    let val = st.muscle_percent_define_get(var).unwrap_or_default();
    if !val.is_empty() && val != b"true" && val != b"false" {
        let loc = st
            .percent_define_raw_locs
            .get(var)
            .cloned()
            .unwrap_or_default();
        let msg = format!("invalid value for %define Boolean variable '{var_s}'");
        st.complain(&loc, msg.as_bytes());
    }
}

fn is_grammar_declaration_start(k: &TokKind) -> bool {
    matches!(
        k,
        TokKind::PercentToken
            | TokKind::PercentNterm
            | TokKind::PercentType
            | TokKind::PercentLeft
            | TokKind::PercentRight
            | TokKind::PercentNonassoc
            | TokKind::PercentPrecedence
            | TokKind::PercentStart
            | TokKind::PercentCode
            | TokKind::PercentDestructor
            | TokKind::PercentPrinter
            | TokKind::PercentDefaultPrec
            | TokKind::PercentNoDefaultPrec
            | TokKind::PercentUnion
    )
}

fn sym_from_token(st: &mut BisonState, tok: &GramTok) -> usize {
    match tok.kind {
        TokKind::Ident => st.get_symbol(&tok.text, tok.loc.clone()),
        TokKind::StringLit => {
            let idx = st.get_symbol(&tok.text, tok.loc.clone());
            st.set_symbol_class(idx, SymClass::Token);
            idx
        }
        TokKind::TString => {
            let idx = st.get_symbol(&tok.text, tok.loc.clone());
            st.set_symbol_class(idx, SymClass::Token);
            st.symbols[idx].translatable = true;
            idx
        }
        TokKind::CharLit => {
            st.char_lit_locs.push(tok.loc.clone());
            let decoded = unquote_c_literal(&tok.text);
            let canonical_tag = format_char_tag(decoded.first().copied().unwrap_or(0));
            let idx = st.get_symbol(&canonical_tag, tok.loc.clone());
            st.set_symbol_class(idx, SymClass::Token);
            if let Some(&b) = decoded.first() {
                st.set_symbol_code(idx, b as i32, Some(&tok.loc));
            }
            idx
        }
        _ => st.get_symbol(&tok.text, tok.loc.clone()),
    }
}

fn format_char_tag(b: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'\'');
    match b {
        b'\'' => out.extend_from_slice(b"\\'"),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\t' => out.extend_from_slice(b"\\t"),
        b'\r' => out.extend_from_slice(b"\\r"),
        0x20..=0x7e => out.push(b),
        _ => {
            out.push(b'\\');
            out.push(b'0' + ((b >> 6) & 7));
            out.push(b'0' + ((b >> 3) & 7));
            out.push(b'0' + (b & 7));
        }
    }
    out.push(b'\'');
    out
}

fn format_tok_desc(tok: Option<&GramTok>) -> Vec<u8> {
    let Some(t) = tok else {
        return b"end of file".to_vec();
    };
    if t.kind == TokKind::PercentPercent {
        return b"%%".to_vec();
    }
    if t.kind == TokKind::TString {
        return b"translatable string".to_vec();
    }
    if !t.text.is_empty()
        && matches!(
            t.kind,
            TokKind::PercentToken
                | TokKind::PercentNterm
                | TokKind::PercentType
                | TokKind::PercentLeft
                | TokKind::PercentRight
                | TokKind::PercentNonassoc
                | TokKind::PercentPrecedence
                | TokKind::PercentStart
                | TokKind::PercentUnion
                | TokKind::PercentCode
                | TokKind::PercentDefine
                | TokKind::PercentDestructor
                | TokKind::PercentPrinter
                | TokKind::PercentDefaultPrec
                | TokKind::PercentNoDefaultPrec
                | TokKind::PercentErrorVerbose
                | TokKind::PercentExpect
                | TokKind::PercentExpectRr
                | TokKind::PercentFilePrefix
                | TokKind::PercentGlrParser
                | TokKind::PercentHeader
                | TokKind::PercentInitialAction
                | TokKind::PercentLanguage
                | TokKind::PercentLexParam
                | TokKind::PercentLocations
                | TokKind::PercentNamePrefix
                | TokKind::PercentNoLines
                | TokKind::PercentNondetParser
                | TokKind::PercentOutput
                | TokKind::PercentParam
                | TokKind::PercentParseParam
                | TokKind::PercentPureParser
                | TokKind::PercentRequire
                | TokKind::PercentSkeleton
                | TokKind::PercentTokenTable
                | TokKind::PercentVerbose
                | TokKind::PercentYacc
                | TokKind::PercentEmpty
                | TokKind::PercentPrec
                | TokKind::PercentDprec
                | TokKind::PercentMerge
        )
    {
        let mut out = vec![b'%'];
        out.extend_from_slice(&t.text);
        return out;
    }
    t.text.clone()
}

fn expect_braced_error(st: &mut BisonState, tokens: &[GramTok], pos: usize) -> usize {
    let loc = tokens
        .get(pos)
        .map(|t| t.loc.clone())
        .or_else(|| tokens.last().map(|t| Loc { start: t.loc.end.clone(), end: t.loc.end.clone() }))
        .unwrap_or_default();
    let before = tokens.get(pos).map(|t| format_tok_desc(Some(t)));
    let msg = st.diag.format_syntax_expected(&[b"{...}"], before.as_deref());
    st.complain(&loc, &msg);
    tokens.len()
}

fn parse_declaration(
    st: &mut BisonState,
    tokens: &[GramTok],
    tok_diags: &mut VecDeque<(usize, QueuedDiag)>,
    mut pos: usize,
    eof_loc: &Loc,
) -> usize {
    flush_tok_diags_up_to(st, tok_diags, pos);
    let tok = &tokens[pos];
    match &tok.kind {
        TokKind::Prologue => {
            let translated = translate_plain_code(&tok.text);
            if st.union_seen {
                st.post_prologue.push((translated, tok.loc.clone()));
            } else {
                st.pre_prologue.push((translated, tok.loc.clone()));
            }
            pos + 1
        }
        TokKind::Semicolon => pos + 1,
        TokKind::PercentFlag(var) => {
            let var = var.clone();
            let loc = tok.loc.clone();
            st.muscle_percent_define_ensure(&var, &loc, false);
            pos + 1
        }
        TokKind::PercentLocations => {
            st.muscle_percent_define_ensure(b"locations", &tok.loc, false);
            pos + 1
        }
        TokKind::PercentDefine => {
            let def_start = tok.loc.start.clone();
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Ident {
                let var = tokens[pos].text.clone();
                let vloc = Loc {
                    start: def_start.clone(),
                    end: tokens[pos].loc.end.clone(),
                };
                pos += 1;
                if pos < tokens.len() {
                    match tokens[pos].kind {
                        TokKind::Ident => {
                            let val = tokens[pos].text.clone();
                            let loc = Loc {
                                start: def_start,
                                end: tokens[pos].loc.end.clone(),
                            };
                            pos += 1;
                            st.muscle_percent_define_insert(
                                &var,
                                &loc,
                                DefineKind::Keyword,
                                &val,
                                false,
                            );
                        }
                        TokKind::StringLit => {
                            let val = unquote_c_literal(&tokens[pos].text);
                            let loc = Loc {
                                start: def_start,
                                end: tokens[pos].loc.end.clone(),
                            };
                            pos += 1;
                            st.muscle_percent_define_insert(
                                &var,
                                &loc,
                                DefineKind::String,
                                &val,
                                false,
                            );
                        }
                        TokKind::Braced => {
                            let inner = translate_braceless_raw(&tokens[pos].text);
                            let loc = Loc {
                                start: def_start,
                                end: tokens[pos].loc.end.clone(),
                            };
                            pos += 1;
                            st.muscle_percent_define_insert(
                                &var,
                                &loc,
                                DefineKind::Code,
                                &inner,
                                false,
                            );
                        }
                        _ => {
                            st.muscle_percent_define_insert(
                                &var,
                                &vloc,
                                DefineKind::Keyword,
                                b"",
                                false,
                            );
                        }
                    }
                } else {
                    st.muscle_percent_define_insert(&var, &vloc, DefineKind::Keyword, b"", false);
                }
            }
            pos
        }
        TokKind::PercentRequire => {
            let dloc = tokens[pos].loc.clone();
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                let ver = unquote_c_literal(&tokens[pos].text);
                if compare_bison_version(&ver, b"3.8.2") == core::cmp::Ordering::Greater {
                    let msg = format!(
                        "require bison {}, but have 3.8.2",
                        String::from_utf8_lossy(&ver)
                    );
                    st.complain(&dloc, msg.as_bytes());
                    st.exit_mismatch = true;
                    return tokens.len();
                }
                st.required_version = format_strversion_int(&ver);
                pos += 1;
            }
            pos
        }
        TokKind::PercentLanguage => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                let lang = unquote_c_literal(&tokens[pos].text).to_ascii_lowercase();
                if st.cfg.language == b"c" || lang != b"c" {
                    st.cfg.language = lang;
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentSkeleton => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                if st.cfg.skeleton.is_none() {
                    st.cfg.skeleton = Some(unquote_c_literal(&tokens[pos].text));
                    st.cfg.skeleton_from_grammar = true;
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentHeader => {
            st.cfg.header_flag = true;
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                if st.cfg.spec_header_file.is_none() {
                    st.cfg.spec_header_file = Some(unquote_c_literal(&tokens[pos].text));
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentOutput => {
            if tok.text != b"output" {
                let dloc = tok.loc.clone();
                let msg = format!(
                    "deprecated directive: {}, use '%output'",
                    String::from_utf8_lossy(&escape_quote_mem(&format!("%{}", String::from_utf8_lossy(&tok.text)).into_bytes()))
                );
                st.warn_with_fixit(
                    &dloc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%output",
                    &dloc,
                    b"%output",
                );
            }
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                if st.cfg.spec_outfile.is_none() {
                    st.cfg.spec_outfile = Some(unquote_c_literal(&tokens[pos].text));
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentFilePrefix => {
            let dloc = tok.loc.clone();
            let raw_dir = format!("%{}", String::from_utf8_lossy(&tok.text));
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                let full_loc = Loc {
                    start: dloc.start.clone(),
                    end: tokens[pos].loc.end.clone(),
                };
                if let Some(ref prev_loc) = st.spec_file_prefix_loc {
                    let prev_clone = prev_loc.clone();
                    let msg = format!(
                        "duplicate directive: {}",
                        String::from_utf8_lossy(&escape_quote_mem(raw_dir.as_bytes()))
                    );
                    st.diags.push(QueuedDiag {
                        loc: Some(full_loc.clone()),
                        kind: DiagKind::Warn(WarnCat::Other),
                        silent: false,
                        show_caret: true,
                        msg: msg.into_bytes(),
                        suggest: None,
                        fixit: Some((full_loc, Vec::new())),
                    });
                    st.note_at(&prev_clone, b"previous declaration");
                } else {
                    st.spec_file_prefix_loc = Some(full_loc);
                    if st.cfg.spec_file_prefix.is_none() {
                        st.cfg.spec_file_prefix = Some(unquote_c_literal(&tokens[pos].text));
                    }
                    if raw_dir != "%file-prefix" {
                        let msg = format!(
                            "deprecated directive: {}, use '%file-prefix'",
                            String::from_utf8_lossy(&escape_quote_mem(raw_dir.as_bytes()))
                        );
                        st.warn_with_fixit(
                            &dloc,
                            WarnCat::Deprecated,
                            msg.as_bytes(),
                            b"%file-prefix",
                            &dloc,
                            b"%file-prefix",
                        );
                    }
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentNamePrefix => {
            let dloc = tok.loc.clone();
            let raw_name = tok.text.clone();
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                let raw_lit = tokens[pos].text.clone();
                let val = unquote_c_literal(&raw_lit);
                let full_loc = Loc {
                    start: dloc.start,
                    end: tokens[pos].loc.end.clone(),
                };
                let old_s = format!(
                    "%{}\"{}\"",
                    String::from_utf8_lossy(&raw_name),
                    String::from_utf8_lossy(&val)
                );
                if st.spec_name_prefix_loc.is_some() {
                    let prev_loc = st
                        .spec_file_prefix_loc
                        .clone()
                        .or_else(|| st.spec_name_prefix_loc.clone())
                        .unwrap_or_default();
                    let msg = format!(
                        "duplicate directive: {}",
                        String::from_utf8_lossy(&escape_quote_mem(old_s.as_bytes()))
                    );
                    st.diags.push(QueuedDiag {
                        loc: Some(full_loc.clone()),
                        kind: DiagKind::Warn(WarnCat::Other),
                        silent: false,
                        show_caret: true,
                        msg: msg.into_bytes(),
                        suggest: None,
                        fixit: Some((full_loc, Vec::new())),
                    });
                    if !prev_loc.is_empty() {
                        st.note_at(&prev_loc, b"previous declaration");
                    }
                } else {
                    st.spec_name_prefix_loc = Some(full_loc.clone());
                    if st.cfg.spec_name_prefix.is_none() {
                        st.cfg.spec_name_prefix = Some(val.clone());
                    }
                    let new_s = format!("%define api.prefix {{{}}}", String::from_utf8_lossy(&val));
                    let msg = format!("deprecated directive: '{old_s}', use '{new_s}'");
                    st.warn_with_fixit(
                        &full_loc,
                        WarnCat::Deprecated,
                        msg.as_bytes(),
                        new_s.as_bytes(),
                        &full_loc,
                        new_s.as_bytes(),
                    );
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentGlrParser => {
            st.cfg.glr_parser = true;
            st.cfg.nondeterministic_parser = true;
            pos + 1
        }
        TokKind::PercentNondetParser => {
            st.cfg.nondeterministic_parser = true;
            pos + 1
        }
        TokKind::PercentVerbose => {
            st.cfg.report_states = true;
            pos + 1
        }
        TokKind::PercentYacc => {
            st.cfg.yacc_flag = true;
            if tok.text != b"yacc" {
                let msg = format!(
                    "deprecated directive: '%{}', use '%output \"y.tab.c\"'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%output \"y.tab.c\"",
                    &tok.loc,
                    b"%output \"y.tab.c\"",
                );
            }
            pos + 1
        }
        TokKind::PercentNoLines => {
            st.cfg.no_lines_flag = true;
            if tok.text.contains(&b'_') {
                let msg = format!(
                    "deprecated directive: '%{}', use '%no-lines'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%no-lines",
                    &tok.loc,
                    b"%no-lines",
                );
            }
            pos + 1
        }
        TokKind::PercentTokenTable => {
            st.cfg.token_table_flag = true;
            if tok.text.contains(&b'_') {
                let msg = format!(
                    "deprecated directive: '%{}', use '%token-table'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%token-table",
                    &tok.loc,
                    b"%token-table",
                );
            }
            pos + 1
        }
        TokKind::PercentPureParser => {
            let msg = format!(
                "deprecated directive: '%{}', use '%define api.pure'",
                String::from_utf8_lossy(&tok.text)
            );
            st.warn_with_fixit(
                &tok.loc,
                WarnCat::Deprecated,
                msg.as_bytes(),
                b"%define api.pure",
                &tok.loc,
                b"%define api.pure",
            );
            st.muscle_percent_define_insert(b"api.pure", &tok.loc, DefineKind::Keyword, b"", false);
            pos + 1
        }
        TokKind::PercentErrorVerbose => {
            let raw = format!("%{}", String::from_utf8_lossy(&tok.text));
            st.muscle_percent_define_insert(
                raw.as_bytes(),
                &tok.loc,
                DefineKind::Keyword,
                b"",
                false,
            );
            pos + 1
        }
        TokKind::PercentExpect => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                st.cfg.expected_sr = parse_uint(&tokens[pos].text);
                pos += 1;
            }
            pos
        }
        TokKind::PercentExpectRr => {
            if tok.text.contains(&b'_') {
                let msg = format!(
                    "deprecated directive: '%{}', use '%expect-rr'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%expect-rr",
                    &tok.loc,
                    b"%expect-rr",
                );
            }
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                st.cfg.expected_rr = parse_uint(&tokens[pos].text);
                pos += 1;
            }
            pos
        }
        TokKind::PercentDefaultPrec => {
            if tok.text.contains(&b'_') {
                let msg = format!(
                    "deprecated directive: '%{}', use '%default-prec'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%default-prec",
                    &tok.loc,
                    b"%default-prec",
                );
            }
            st.default_prec = true;
            pos + 1
        }
        TokKind::PercentNoDefaultPrec => {
            if tok.text.contains(&b'_') {
                let msg = format!(
                    "deprecated directive: '%{}', use '%no-default-prec'",
                    String::from_utf8_lossy(&tok.text)
                );
                st.warn_with_fixit(
                    &tok.loc,
                    WarnCat::Deprecated,
                    msg.as_bytes(),
                    b"%no-default-prec",
                    &tok.loc,
                    b"%no-default-prec",
                );
            }
            st.default_prec = false;
            pos + 1
        }
        TokKind::PercentInitialAction => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let raw = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                let tr = translate_symbol_action(st, &raw, &loc);
                st.muscle_code_grow(b"initial_action", &tr, &loc);
                st.initial_action = Some((raw, loc));
                pos += 1;
            } else {
                return expect_braced_error(st, tokens, pos);
            }
            pos
        }
        TokKind::PercentCode => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Ident {
                let qual = tokens[pos].text.clone();
                let qloc = tokens[pos].loc.clone();
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                    let (tr, adj_loc) = translate_braceless_code(&tokens[pos].text, &tokens[pos].loc);
                    let key = format!("percent_code({})", String::from_utf8_lossy(&qual));
                    st.muscle_code_grow(key.as_bytes(), &tr, &adj_loc);
                    st.percent_code_quals.push((qual, qloc));
                    pos += 1;
                } else {
                    return expect_braced_error(st, tokens, pos);
                }
            } else if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let (tr, adj_loc) = translate_braceless_code(&tokens[pos].text, &tokens[pos].loc);
                st.muscle_code_grow(b"percent_code()", &tr, &adj_loc);
                pos += 1;
            } else {
                return expect_braced_error(st, tokens, pos);
            }
            pos
        }
        TokKind::PercentUnion => {
            st.union_seen = true;
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Ident {
                let uname = tokens[pos].text.clone();
                let uloc = tokens[pos].loc.clone();
                st.muscle_percent_define_insert(
                    b"api.value.union.name",
                    &uloc,
                    DefineKind::Keyword,
                    &uname,
                    false,
                );
                pos += 1;
            }
            if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let (tr, adj_loc) = translate_braceless_code(&tokens[pos].text, &tokens[pos].loc);
                st.union_members.push((tr, adj_loc));
                pos += 1;
            } else {
                return expect_braced_error(st, tokens, pos);
            }
            pos
        }
        TokKind::PercentDestructor | TokKind::PercentPrinter => {
            let prop_kind = if tokens[pos].kind == TokKind::PercentDestructor {
                CodePropKind::Destructor
            } else {
                CodePropKind::Printer
            };
            let what = if prop_kind == CodePropKind::Destructor {
                "%destructor"
            } else {
                "%printer"
            };
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                pos += 1;
                let translated = translate_symbol_action(st, &code, &loc);
                let prop = CodeProp {
                    code: Some(code),
                    translated,
                    loc,
                };
                let mut targets = 0usize;
                while pos < tokens.len() {
                    match tokens[pos].kind {
                        TokKind::Tag => {
                            let tn = tokens[pos].text.clone();
                            let tloc = tokens[pos].loc.clone();
                            let tidx = st.get_sem_type(&tn);
                            if st.sem_types[tidx].loc.is_empty() {
                                st.sem_types[tidx].loc = tloc;
                            }
                            let k = prop_kind as usize;
                            if st.sem_types[tidx].props[k].code.is_some() {
                                let prev_loc = st.sem_types[tidx].props[k].loc.clone();
                                let msg = format!(
                                    "{what} redeclaration for <{}>",
                                    String::from_utf8_lossy(&tn)
                                );
                                st.complain(&prop.loc, msg.as_bytes());
                                if !prev_loc.is_empty() {
                                    st.note_at(&prev_loc, b"previous declaration");
                                }
                            } else {
                                st.sem_types[tidx].props[k] = prop.clone();
                            }
                            targets += 1;
                            pos += 1;
                        }
                        TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                            if is_rule_start(tokens, pos) {
                                break;
                            }
                            let sym_idx = sym_from_token(st, &tokens[pos]);
                            st.set_symbol_code_prop(sym_idx, prop_kind as usize, prop.clone());
                            targets += 1;
                            pos += 1;
                        }
                        _ => break,
                    }
                }
                if targets == 0 && pos >= tokens.len() {
                    st.complain(eof_loc, b"unexpected end of file");
                }
            } else {
                return expect_braced_error(st, tokens, pos);
            }
            pos
        }
        TokKind::PercentStart => {
            pos += 1;
            while pos < tokens.len() {
                flush_tok_diags_up_to(st, tok_diags, pos);
                if matches!(tokens[pos].kind, TokKind::Ident) {
                    if is_rule_start(tokens, pos) {
                        break;
                    }
                    let s = sym_from_token(st, &tokens[pos]);
                    let sloc = tokens[pos].loc.clone();
                    if let Some(prev) = st.start_locs.get(&s).cloned() {
                        st.diags.push(QueuedDiag {
                            loc: Some(sloc.clone()),
                            kind: DiagKind::Warn(WarnCat::Other),
                            silent: false,
                            show_caret: true,
                            msg: b"duplicate directive".to_vec(),
                            suggest: None,
                            fixit: Some((sloc, Vec::new())),
                        });
                        st.note_at(&prev, b"previous declaration");
                    } else {
                        st.start_locs.insert(s, sloc);
                        st.start_symbols.push(s);
                    }
                    pos += 1;
                } else {
                    break;
                }
            }
            pos
        }
        TokKind::PercentParam | TokKind::PercentLexParam | TokKind::PercentParseParam => {
            let k = tokens[pos].kind.clone();
            pos += 1;
            if pos >= tokens.len() || tokens[pos].kind != TokKind::Braced {
                return expect_braced_error(st, tokens, pos);
            }
            while pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let raw_inner = translate_braceless_raw(&tokens[pos].text);
                let s_trim = raw_inner
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .unwrap_or(raw_inner.len());
                let e_trim = raw_inner
                    .iter()
                    .rposition(|b| !b.is_ascii_whitespace())
                    .map(|p| p + 1)
                    .unwrap_or(s_trim);
                let inner = &raw_inner[s_trim..e_trim];
                if extract_param_name(inner).is_empty() {
                    st.complain(
                        &tokens[pos].loc,
                        b"missing identifier in parameter declaration",
                    );
                } else {
                    let escaped = m4_escape_bytes(inner);
                    if matches!(k, TokKind::PercentParam | TokKind::PercentParseParam) {
                        st.parse_params
                            .push((escaped.clone(), tokens[pos].loc.start.file.clone()));
                    }
                    if matches!(k, TokKind::PercentParam | TokKind::PercentLexParam) {
                        st.lex_params
                            .push((escaped, tokens[pos].loc.start.file.clone()));
                    }
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentToken | TokKind::PercentNterm => {
            let class = if tokens[pos].kind == TokKind::PercentToken {
                SymClass::Token
            } else {
                SymClass::Nterm
            };
            pos += 1;
            let mut cur_tag: Option<Vec<u8>> = None;
            while pos < tokens.len() {
                flush_tok_diags_up_to(st, tok_diags, pos);
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let id_pos = pos;
                        pos += 1;
                        let int_pos = if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            let p = pos;
                            pos += 1;
                            Some(p)
                        } else {
                            None
                        };
                        let alias_pos = if pos < tokens.len()
                            && matches!(tokens[pos].kind, TokKind::StringLit | TokKind::TString)
                        {
                            let p = pos;
                            pos += 1;
                            Some(p)
                        } else {
                            None
                        };
                        // `token_decl` reduces with lookahead at `pos`, so scanner diagnostics up
                        // to lookahead flush before `symbol_class_set`.
                        flush_tok_diags_up_to(st, tok_diags, pos);
                        let s = sym_from_token(st, &tokens[id_pos]);
                        let sloc = tokens[id_pos].loc.clone();
                        st.set_symbol_class_decl(s, class, Some(&sloc), true);
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        if let Some(ip) = int_pos {
                            if let Some(n) = parse_token_int(st, &tokens[ip].text, &tokens[ip].loc) {
                                st.set_symbol_code(s, n, Some(&tokens[ip].loc));
                            }
                        }
                        if let Some(ap) = alias_pos {
                            if class != SymClass::Token {
                                st.complain(
                                    &tokens[ap].loc,
                                    b"nonterminals cannot be given a string alias",
                                );
                            } else {
                                let alias_loc = tokens[ap].loc.clone();
                                let alias = sym_from_token(st, &tokens[ap]);
                                st.set_symbol_class(alias, SymClass::Token);
                                st.make_alias_at(s, alias, &alias_loc);
                            }
                        }
                    }
                    TokKind::CharLit => {
                        if class != SymClass::Token {
                            st.complain(
                                &tokens[pos].loc,
                                b"character literals cannot be nonterminals",
                            );
                            while pos < tokens.len()
                                && tokens[pos].kind != TokKind::Semicolon
                                && tokens[pos].kind != TokKind::PercentPercent
                                && !is_grammar_declaration_start(&tokens[pos].kind)
                                && !is_rule_start(tokens, pos)
                            {
                                pos += 1;
                            }
                            break;
                        }
                        let ch_pos = pos;
                        pos += 1;
                        let int_pos = if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            let p = pos;
                            pos += 1;
                            Some(p)
                        } else {
                            None
                        };
                        let alias_pos = if pos < tokens.len()
                            && matches!(tokens[pos].kind, TokKind::StringLit | TokKind::TString)
                        {
                            let p = pos;
                            pos += 1;
                            Some(p)
                        } else {
                            None
                        };
                        flush_tok_diags_up_to(st, tok_diags, pos);
                        let s = sym_from_token(st, &tokens[ch_pos]);
                        let sloc = tokens[ch_pos].loc.clone();
                        st.set_symbol_class_decl(s, class, Some(&sloc), true);
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        if let Some(ip) = int_pos {
                            if let Some(n) = parse_token_int(st, &tokens[ip].text, &tokens[ip].loc) {
                                st.set_symbol_code(s, n, Some(&tokens[ip].loc));
                            }
                        }
                        if let Some(ap) = alias_pos {
                            let alias_loc = tokens[ap].loc.clone();
                            let alias = sym_from_token(st, &tokens[ap]);
                            st.set_symbol_class(alias, SymClass::Token);
                            st.make_alias_at(s, alias, &alias_loc);
                        }
                    }
                    TokKind::StringLit | TokKind::TString => {
                        let actual: &[u8] = if tokens[pos].kind == TokKind::TString {
                            b"translatable string"
                        } else {
                            b"string"
                        };
                        let msg = st.diag.format_syntax_expected(
                            &[b"character literal", b"identifier", b"<tag>"],
                            Some(actual),
                        );
                        st.complain(&tokens[pos].loc, &msg);
                        while pos < tokens.len()
                            && tokens[pos].kind != TokKind::Semicolon
                            && tokens[pos].kind != TokKind::PercentPercent
                            && !is_grammar_declaration_start(&tokens[pos].kind)
                            && !is_rule_start(tokens, pos)
                        {
                            pos += 1;
                        }
                        break;
                    }
                    _ => break,
                }
            }
            pos
        }
        TokKind::PercentType => {
            pos += 1;
            let mut cur_tag: Option<Vec<u8>> = None;
            while pos < tokens.len() {
                flush_tok_diags_up_to(st, tok_diags, pos);
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let is_str = tokens[pos].kind == TokKind::StringLit;
                        let s = sym_from_token(st, &tokens[pos]);
                        let sloc = tokens[pos].loc.clone();
                        st.set_symbol_class_decl(s, SymClass::PctType, Some(&sloc), false);
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        pos += 1;
                        if is_str && pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            st.complain(&tokens[pos].loc, b"unexpected integer literal");
                            pos += 1;
                        }
                    }
                    _ => break,
                }
            }
            pos
        }
        TokKind::PercentLeft | TokKind::PercentRight | TokKind::PercentNonassoc | TokKind::PercentPrecedence => {
            let assoc = match tokens[pos].kind {
                TokKind::PercentLeft => Assoc::Left,
                TokKind::PercentRight => Assoc::Right,
                TokKind::PercentNonassoc => Assoc::Non,
                _ => Assoc::Precedence,
            };
            let dloc = tokens[pos].loc.clone();
            st.current_prec += 1;
            let prec = st.current_prec;
            pos += 1;
            let mut cur_tag: Option<Vec<u8>> = None;
            while pos < tokens.len() {
                flush_tok_diags_up_to(st, tok_diags, pos);
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let is_str = tokens[pos].kind == TokKind::StringLit;
                        let s = sym_from_token(st, &tokens[pos]);
                        let sloc = tokens[pos].loc.clone();
                        st.set_symbol_class_decl(s, SymClass::Token, Some(&sloc), false);
                        st.set_symbol_prec(s, prec, assoc, dloc.clone());
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        pos += 1;
                        if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            if is_str {
                                st.complain(&tokens[pos].loc, b"unexpected integer literal");
                            } else if let Some(n) = parse_token_int(st, &tokens[pos].text, &tokens[pos].loc) {
                                st.set_symbol_code(s, n, Some(&tokens[pos].loc));
                            }
                            pos += 1;
                        }
                    }
                    _ => break,
                }
            }
            pos
        }
        TokKind::Braced => {
            st.complain(&tok.loc, b"unexpected {...}");
            tokens.len()
        }
        _ => pos + 1,
    }
}

fn translate_braceless_raw(text: &[u8]) -> Vec<u8> {
    if text.len() >= 2 && text.starts_with(b"{") && text.ends_with(b"}") {
        text[1..text.len() - 1].to_vec()
    } else {
        text.to_vec()
    }
}

fn is_rule_start(tokens: &[GramTok], pos: usize) -> bool {
    if pos + 1 < tokens.len() && tokens[pos + 1].kind == TokKind::Colon {
        return true;
    }
    if pos + 2 < tokens.len()
        && tokens[pos + 1].kind == TokKind::BracketId
        && tokens[pos + 2].kind == TokKind::Colon
    {
        return true;
    }
    false
}

fn parse_rhs(
    st: &mut BisonState,
    tokens: &[GramTok],
    tok_diags: &mut VecDeque<(usize, QueuedDiag)>,
    mut pos: usize,
    lhs_sym: usize,
    lhs_loc: Loc,
    lhs_named_ref: Option<Vec<u8>>,
    lhs_named_ref_loc: Option<Loc>,
    sep_end: Boundary,
    pending_midrules: &mut Vec<(usize, usize, usize, Vec<u8>, Loc, Option<Vec<u8>>)>,
) -> usize {
    struct RhsItem {
        sym: Option<usize>,
        loc: Loc,
        named_ref: Option<Vec<u8>>,
        named_ref_loc: Option<Loc>,
        action: Option<(Vec<u8>, Loc, Option<(Vec<u8>, Loc)>, bool)>, // (code, loc, (tag, tag+code span), is_pred)
    }

    let mut items: Vec<RhsItem> = Vec::new();
    let mut prec_sym = None;
    let mut dprec = 0i32;
    let mut merger = 0i32;
    let mut expected_sr: Option<usize> = None;
    let mut expected_rr: Option<usize> = None;
    let mut percent_empty_loc: Option<Loc> = None;
    let mut rhs_span_start: Option<Boundary> = None;
    let mut rhs_span_end: Option<Boundary> = None;
    let mut note_rhs_span = |loc: &Loc| {
        if rhs_span_start.is_none() {
            rhs_span_start = Some(loc.start.clone());
        }
        rhs_span_end = Some(loc.end.clone());
    };

    while pos < tokens.len() {
        let k = &tokens[pos].kind;
        if matches!(k, TokKind::Pipe | TokKind::Semicolon | TokKind::PercentPercent) {
            break;
        }
        if is_grammar_declaration_start(k) || is_rule_start(tokens, pos) {
            break;
        }
        flush_tok_diags_up_to(st, tok_diags, pos);
        match &tokens[pos].kind {
            TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                let s = sym_from_token(st, &tokens[pos]);
                st.symbols[s].used_in_rule = true;
                let loc = tokens[pos].loc.clone();
                note_rhs_span(&loc);
                pos += 1;
                let (nr, nrl) = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                    let v = tokens[pos].text.clone();
                    let l = tokens[pos].loc.clone();
                    note_rhs_span(&l);
                    pos += 1;
                    (Some(v), Some(l))
                } else {
                    (None, None)
                };
                items.push(RhsItem {
                    sym: Some(s),
                    loc,
                    named_ref: nr,
                    named_ref_loc: nrl,
                    action: None,
                });
            }
            TokKind::PercentEmpty => {
                let loc = tokens[pos].loc.clone();
                note_rhs_span(&loc);
                st.diag.enable_warn_if_unset(WarnCat::EmptyRule);
                if let Some(ref first_loc) = percent_empty_loc {
                    st.diags.push(QueuedDiag {
                        loc: Some(loc.clone()),
                        kind: DiagKind::Error,
                        silent: false,
                        show_caret: true,
                        msg: b"only one %empty allowed per rule".to_vec(),
                        suggest: None,
                        fixit: Some((loc, Vec::new())),
                    });
                    st.note_at(first_loc, b"previous declaration");
                } else {
                    percent_empty_loc = Some(loc);
                }
                pos += 1;
            }
            TokKind::PercentPrec => {
                let prec_start = tokens[pos].loc.start.clone();
                note_rhs_span(&tokens[pos].loc);
                pos += 1;
                if pos < tokens.len()
                    && matches!(tokens[pos].kind, TokKind::Ident | TokKind::CharLit | TokKind::StringLit)
                {
                    flush_tok_diags_up_to(st, tok_diags, pos);
                    let ps = sym_from_token(st, &tokens[pos]);
                    let ploc = tokens[pos].loc.clone();
                    note_rhs_span(&ploc);
                    let span_loc = Loc {
                        start: prec_start,
                        end: ploc.end.clone(),
                    };
                    st.set_symbol_class_decl(ps, SymClass::Token, Some(&ploc), false);
                    st.prec_uses.push((ps, span_loc));
                    prec_sym = Some(ps);
                    pos += 1;
                }
            }
            TokKind::PercentDprec => {
                note_rhs_span(&tokens[pos].loc);
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    note_rhs_span(&tokens[pos].loc);
                    dprec = parse_uint(&tokens[pos].text).unwrap_or(0) as i32;
                    pos += 1;
                }
            }
            TokKind::PercentMerge => {
                note_rhs_span(&tokens[pos].loc);
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::Tag {
                    let merge_loc = tokens[pos].loc.clone();
                    note_rhs_span(&tokens[pos].loc);
                    let mname = tokens[pos].text.clone();
                    merger = st.register_merger(&mname, lhs_sym, merge_loc.clone());
                    st.merge_checks.push((merger, lhs_sym, merge_loc));
                    pos += 1;
                }
            }
            TokKind::PercentExpect => {
                note_rhs_span(&tokens[pos].loc);
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    note_rhs_span(&tokens[pos].loc);
                    expected_sr = parse_uint(&tokens[pos].text);
                    pos += 1;
                }
            }
            TokKind::PercentExpectRr => {
                if tokens[pos].text.contains(&b'_') {
                    let tloc = tokens[pos].loc.clone();
                    let msg = format!(
                        "deprecated directive: '%{}', use '%expect-rr'",
                        String::from_utf8_lossy(&tokens[pos].text)
                    );
                    st.warn_with_fixit(
                        &tloc,
                        WarnCat::Deprecated,
                        msg.as_bytes(),
                        b"%expect-rr",
                        &tloc,
                        b"%expect-rr",
                    );
                }
                note_rhs_span(&tokens[pos].loc);
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    note_rhs_span(&tokens[pos].loc);
                    expected_rr = parse_uint(&tokens[pos].text);
                    pos += 1;
                }
            }
            TokKind::Tag => {
                let tloc_start = tokens[pos].loc.start.clone();
                note_rhs_span(&tokens[pos].loc);
                let tag_name = tokens[pos].text.clone();
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                    let code = tokens[pos].text.clone();
                    let loc = tokens[pos].loc.clone();
                    note_rhs_span(&loc);
                    let span_loc = Loc {
                        start: tloc_start,
                        end: loc.end.clone(),
                    };
                    pos += 1;
                    let (nr, nrl) = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                        let v = tokens[pos].text.clone();
                        let l = tokens[pos].loc.clone();
                        note_rhs_span(&l);
                        pos += 1;
                        (Some(v), Some(l))
                    } else {
                        (None, None)
                    };
                    items.push(RhsItem {
                        sym: None,
                        loc: loc.clone(),
                        named_ref: nr,
                        named_ref_loc: nrl,
                        action: Some((code, loc, Some((tag_name, span_loc)), false)),
                    });
                }
            }
            TokKind::Braced => {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                note_rhs_span(&loc);
                pos += 1;
                let (nr, nrl) = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                    let v = tokens[pos].text.clone();
                    let l = tokens[pos].loc.clone();
                    note_rhs_span(&l);
                    pos += 1;
                    (Some(v), Some(l))
                } else {
                    (None, None)
                };
                items.push(RhsItem {
                    sym: None,
                    loc: loc.clone(),
                    named_ref: nr,
                    named_ref_loc: nrl,
                    action: Some((code, loc, None, false)),
                });
            }
            TokKind::Predicate => {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                note_rhs_span(&loc);
                pos += 1;
                items.push(RhsItem {
                    sym: None,
                    loc: loc.clone(),
                    named_ref: None,
                    named_ref_loc: None,
                    action: Some((code, loc, None, true)),
                });
            }
            _ => {
                pos += 1;
            }
        }
    }

    // Separate final rule action from any preceding midrule actions
    let mut final_action: Option<(Vec<u8>, Loc, Option<(Vec<u8>, Loc)>, bool)> = None;
    if let Some(last) = items.last() {
        if last.action.is_some() {
            final_action = items.pop().and_then(|x| x.action);
        }
    }
    if let Some((_, _, Some((ref tname, ref sloc)), _)) = final_action {
        let msg = format!(
            "only midrule actions can be typed: {}",
            String::from_utf8_lossy(tname)
        );
        st.warn(sloc, WarnCat::Other, msg.as_bytes());
    }

    // Emit midrule dummy rules BEFORE the parent rule (matches Bison rule ordering!)
    let parent_rule_raw = st.rules.len() + items.iter().filter(|i| i.action.is_some()).count();
    let mut final_rhs = Vec::new();
    let mut final_rhs_locs = Vec::new();
    let mut final_named_refs = Vec::new();
    let mut final_named_ref_locs = Vec::new();
    for item in items {
        if let Some((mcode, mloc, mtag_pair, is_pred)) = item.action {
            let dummy_sym = st.dummy_symbol_get(mloc.clone());
            let mut mtag = None;
            if let Some((ty, _sloc)) = mtag_pair {
                st.warn(
                    &mloc,
                    WarnCat::Yacc,
                    b"POSIX Yacc does not support typed midrule actions",
                );
                st.set_symbol_type(dummy_sym, &ty, mloc.clone());
                mtag = Some(ty);
            }
            let mid_idx = st.rules.len();
            let rhs_pos_len = final_rhs.len();
            pending_midrules.push((
                mid_idx,
                parent_rule_raw,
                rhs_pos_len,
                mcode.clone(),
                mloc.clone(),
                mtag,
            ));
            st.rules.push(Rule {
                lhs: st.symbols[dummy_sym].content_id,
                lhs_sym: dummy_sym,
                lhs_loc: mloc.clone(),
                rhs: Vec::new(),
                rhs_locs: Vec::new(),
                rhs_named_refs: Vec::new(),
                rhs_named_ref_locs: Vec::new(),
                rhs_used: Vec::new(),
                lhs_named_ref: None,
                lhs_named_ref_loc: None,
                rhs_loc: mloc.clone(),
                prec_sym: None,
                dprec: 0,
                merger: 0,
                expected_sr: None,
                expected_rr: None,
                is_predicate: is_pred,
                action: Some(mcode),
                action_loc: mloc.clone(),
                action_is_value_used: false,
                number: mid_idx,
            });
            final_rhs.push(dummy_sym);
            final_rhs_locs.push(mloc);
            final_named_refs.push(item.named_ref);
            final_named_ref_locs.push(item.named_ref_loc);
        } else if let Some(s) = item.sym {
            final_rhs.push(s);
            final_rhs_locs.push(item.loc);
            final_named_refs.push(item.named_ref);
            final_named_ref_locs.push(item.named_ref_loc);
        }
    }

    let rnum = st.rules.len();
    let rhs_loc = match (rhs_span_start, rhs_span_end) {
        (Some(start), Some(end)) => Loc { start, end },
        _ => Loc {
            start: sep_end.clone(),
            end: sep_end,
        },
    };
    if let Some(ref peloc) = percent_empty_loc {
        if !final_rhs.is_empty() {
            st.diags.push(QueuedDiag {
                loc: Some(peloc.clone()),
                kind: DiagKind::Error,
                silent: false,
                show_caret: true,
                msg: b"%empty on non-empty rule".to_vec(),
                suggest: None,
                fixit: Some((peloc.clone(), Vec::new())),
            });
        }
    } else if final_rhs.is_empty() && !st.has_queued_error() {
        let fix_loc = Loc {
            start: rhs_loc.start.clone(),
            end: rhs_loc.start.clone(),
        };
        st.warn_with_fixit(
            &rhs_loc,
            WarnCat::EmptyRule,
            b"empty rule without %empty",
            b"%empty",
            &fix_loc,
            b" %empty ",
        );
    }
    let (act, aloc, _atag, is_pred) = match final_action {
        Some((c, l, t, p)) => (Some(c), l, t, p),
        None => (None, Loc::default(), None, false),
    };
    let rhs_used = vec![false; final_rhs.len()];
    st.rules.push(Rule {
        lhs: st.symbols[lhs_sym].content_id,
        lhs_sym,
        lhs_loc,
        rhs: final_rhs,
        rhs_locs: final_rhs_locs,
        rhs_named_refs: final_named_refs,
        rhs_named_ref_locs: final_named_ref_locs,
        rhs_used,
        lhs_named_ref,
        lhs_named_ref_loc,
        rhs_loc,
        prec_sym,
        dprec,
        merger,
        expected_sr,
        expected_rr,
        is_predicate: is_pred,
        action: act,
        action_loc: aloc,
        action_is_value_used: false,
        number: rnum,
    });
    pos
}

fn edit_distance(a: &[u8], b: &[u8]) -> usize {
    let m = a.len();
    let n = b.len();
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        core::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

fn symbols_check_defined_and_pack(st: &mut BisonState) {
    // Sort builtins first (`first_seq == 0`), then user symbols by Bison `location_cmp` (`symtab.c:1000`).
    let mut order: Vec<usize> = (0..st.symbols.len()).collect();
    order.sort_by_key(|&i| {
        let s = &st.symbols[i];
        (
            if s.first_seq == 0 { 0usize } else { 1usize },
            s.loc.start.line,
            s.loc.start.column,
            s.loc.start.byte,
            s.first_seq,
            i,
        )
    });

    // Check for symbols used without being defined as tokens or having rules (`symtab.c:383`)
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    for &i in &order {
        let s = &st.symbols[i];
        let cid = s.content_id;
        if s.first_seq > 0
            && !s.tag.starts_with(b"$")
            && matches!(st.contents[cid].class, SymClass::Token | SymClass::Nterm)
        {
            candidates.push(s.tag.clone());
        }
    }
    for &i in &order {
        let cid = st.symbols[i].content_id;
        if st.symbols[i].first_seq > 0
            && !st.symbols[i].is_alias
            && matches!(st.contents[cid].class, SymClass::Unknown | SymClass::PctType)
        {
            let tag = st.symbols[i].tag.clone();
            let loc = st.symbols[i].loc.clone();
            let needed = st.symbols[i].used_in_rule;
            let mut best: Option<&[u8]> = None;
            let mut best_dist = usize::MAX;
            for cand in &candidates {
                let d = edit_distance(&tag, cand);
                let max_len = tag.len().max(cand.len());
                if d > 0 && d * 3 <= max_len.max(3) * 2 && d < best_dist {
                    best_dist = d;
                    best = Some(cand.as_slice());
                }
            }
            let kind = if needed {
                DiagKind::Error
            } else {
                DiagKind::Warn(WarnCat::Other)
            };
            if let Some(b) = best {
                let msg = format!(
                    "symbol '{}' is used, but is not defined as a token and has no rules; did you mean '{}'?",
                    String::from_utf8_lossy(&tag),
                    String::from_utf8_lossy(b)
                );
                st.diags.push(QueuedDiag {
                    loc: (!loc.is_empty()).then(|| loc.clone()),
                    kind,
                    silent: false,
                    show_caret: true,
                    msg: msg.into_bytes(),
                    suggest: (!loc.is_empty()).then(|| (loc.clone(), b.to_vec())),
                    fixit: None,
                });
            } else {
                let msg = format!(
                    "symbol '{}' is used, but is not defined as a token and has no rules",
                    String::from_utf8_lossy(&tag)
                );
                st.diags.push(QueuedDiag {
                    loc: (!loc.is_empty()).then(|| loc.clone()),
                    kind,
                    silent: false,
                    show_caret: true,
                    msg: msg.into_bytes(),
                    suggest: None,
                    fixit: None,
                });
            }
        }
    }

    for &i in &order {
        let cid = st.symbols[i].content_id;
        if st.contents[cid].class == SymClass::Unknown || st.contents[cid].class == SymClass::PctType {
            st.contents[cid].class = SymClass::Nterm;
        }
        if st.contents[cid].class == SymClass::Token
            && st.symbols[i].tag.starts_with(b"\"")
            && !st.symbols[i].is_alias
            && st.symbols[i].first_seq > 0
        {
            let msg = format!(
                "string literal {} not attached to a symbol",
                String::from_utf8_lossy(&st.symbols[i].tag)
            );
            let loc = st.symbols[i].loc.clone();
            st.diags.push(QueuedDiag {
                loc: (!loc.is_empty()).then_some(loc),
                kind: DiagKind::Warn(WarnCat::DanglingAlias),
                silent: false,
                show_caret: true,
                msg: msg.into_bytes(),
                suggest: None,
                fixit: None,
            });
        }
        if st.contents[cid].number.is_none() {
            if st.contents[cid].class == SymClass::Token {
                st.contents[cid].number = Some(st.ntokens);
                st.ntokens += 1;
            } else {
                st.contents[cid].number = Some(st.nnterms);
                st.nnterms += 1;
            }
        }
    }

    let total_raw = st.ntokens + st.nnterms;
    let mut slots: Vec<Option<usize>> = vec![None; total_raw];
    for &i in &order {
        let cid = st.symbols[i].content_id;
        let is_nterm = st.contents[cid].class == SymClass::Nterm;
        if let Some(num) = st.contents[cid].number {
            let packed = if is_nterm { st.ntokens + num } else { num };
            let chosen_sym = st.contents[cid].symbol_idx;
            if slots[packed].is_none() {
                slots[packed] = Some(chosen_sym);
            }
        }
    }

    st.packed_syms.clear();
    let mut new_ntokens = 0usize;
    let mut new_nnterms = 0usize;
    for (old_pos, slot) in slots.into_iter().enumerate() {
        if let Some(sym_idx) = slot {
            let new_num = st.packed_syms.len();
            let cid = st.symbols[sym_idx].content_id;
            st.contents[cid].number = Some(new_num);
            st.packed_syms.push(sym_idx);
            if old_pos < st.ntokens {
                new_ntokens += 1;
            } else {
                new_nnterms += 1;
            }
        }
    }
    st.ntokens = new_ntokens;
    st.nnterms = new_nnterms;
    st.nsyms = st.packed_syms.len();

    // Assign token codes matching symtab.c:symbols_token_translations_init
    let mut code_256_avail = true;
    let mut max_c = 0i32;
    for num in 0..st.ntokens {
        let s = st.packed_syms[num];
        let cid = st.symbols[s].content_id;
        if let Some(c) = st.contents[cid].code {
            if c > max_c {
                max_c = c;
            }
            if c == 256 {
                code_256_avail = false;
            }
        }
    }
    let err_cid = st.symbols[st.errtoken_sym].content_id;
    if code_256_avail && st.contents[err_cid].code.is_none() {
        st.contents[err_cid].code = Some(256);
    }
    if max_c < 256 {
        max_c = 256;
    }
    for num in 0..st.ntokens {
        let s = st.packed_syms[num];
        let cid = st.symbols[s].content_id;
        if st.contents[cid].code.is_none() {
            max_c += 1;
            st.contents[cid].code = Some(max_c);
        }
        if let Some(c) = st.contents[cid].code {
            if c > max_c {
                max_c = c;
            }
        }
    }
    st.max_code = max_c;

    let undef_num = st.contents[st.symbols[st.undeftoken_sym].content_id]
        .number
        .unwrap_or(2);
    st.token_translations = vec![undef_num; (max_c as usize) + 1];
    for &s in &order {
        let cid = st.symbols[s].content_id;
        if st.contents[cid].class == SymClass::Token && !st.symbols[s].is_alias {
            if let Some(c) = st.contents[cid].code {
                if c >= 0 && (c as usize) <= max_c as usize {
                    let prev_num = st.token_translations[c as usize];
                    if prev_num != undef_num {
                        let first_sym = st.packed_syms[prev_num];
                        let second_sym = s;
                        let (first, second) = if (
                            st.symbols[first_sym].loc.start.line,
                            st.symbols[first_sym].loc.start.column,
                        ) <= (
                            st.symbols[second_sym].loc.start.line,
                            st.symbols[second_sym].loc.start.column,
                        ) {
                            (first_sym, second_sym)
                        } else {
                            (second_sym, first_sym)
                        };
                        let msg = format!(
                            "code {} reassigned to token {}",
                            c,
                            String::from_utf8_lossy(&st.symbols[second].tag)
                        );
                        st.diags.push(QueuedDiag {
                            loc: (!st.symbols[second].loc.is_empty())
                                .then(|| st.symbols[second].loc.clone()),
                            kind: DiagKind::Error,
                            silent: false,
                            show_caret: true,
                            msg: msg.into_bytes(),
                            suggest: None,
                            fixit: None,
                        });
                        if !st.symbols[first].loc.is_empty() {
                            let nmsg = format!(
                                "previous declaration for {}",
                                String::from_utf8_lossy(&st.symbols[first].tag)
                            );
                            st.diags.push(QueuedDiag {
                                loc: Some(st.symbols[first].loc.clone()),
                                kind: DiagKind::Note,
                                silent: false,
                                show_caret: true,
                                msg: nmsg.into_bytes(),
                                suggest: None,
                                fixit: None,
                            });
                        }
                    } else {
                        st.token_translations[c as usize] = st.contents[cid].number.unwrap_or(0);
                    }
                }
            }
        }
    }
    // If any token is internationalizable, internal tokens should be too (`symtab.c:1154-1162`).
    let has_translations = (0..st.ntokens).any(|i| st.symbols[st.packed_syms[i]].translatable);
    if has_translations {
        if let Some(eof) = st.eoftoken_sym {
            let eof_is_user_defined = st.symbols[eof]
                .alias
                .is_none_or(|a| st.symbols[a].tag != b"$end");
            if !eof_is_user_defined {
                if let Some(a) = st.symbols[eof].alias {
                    st.symbols[a].translatable = true;
                }
            }
        }
        if let Some(a) = st.symbols[st.undeftoken_sym].alias {
            st.symbols[a].translatable = true;
        }
        if let Some(a) = st.symbols[st.errtoken_sym].alias {
            st.symbols[a].translatable = true;
        }
    }
}

fn remap_rules_to_packed_syms(st: &mut BisonState) {
    // Remap all rule LHS and RHS symbol indices to packed symbol numbers (still storing sym_idx in rule structs, and also compute number arrays).
    for r in &mut st.rules {
        r.lhs = st.contents[st.symbols[r.lhs_sym].content_id].number.unwrap();
        r.lhs_sym = st.packed_syms[r.lhs];
        for s in &mut r.rhs {
            let num = st.contents[st.symbols[*s].content_id].number.unwrap();
            *s = st.packed_syms[num];
        }
    }
}

// ---------- Reduce Grammar & LR Automaton & Tables ----------

struct Automaton {
    // Symbols indexed 0..nsyms (tokens 0..ntokens, nonterms ntokens..nsyms)
    nnterms: usize,
    nrules: usize,
    ritem: Vec<i32>, // symbols >= 0, end-of-rule coded as -(r as i32) - 1 (same as ITEM_NUMBER_AS_RULE_NUMBER)
    item_to_rule: Vec<usize>,
    rule_rhs_offsets: Vec<usize>,
    derives: Vec<Vec<usize>>,
    nullable: Vec<bool>,
    states: Vec<LrState>,
    final_state: usize,
    n_sr_conflicts: usize,
    n_rr_conflicts: usize,
    sr_conflict_states: Vec<(usize, usize)>,
    rr_conflict_states: Vec<(usize, usize)>,
    yydefact: Vec<i32>,
    yydefgoto: Vec<i32>,
    pact: Vec<i32>,
    pact_ninf: i32,
    pgoto: Vec<i32>,
    table: Vec<i32>,
    table_ninf: i32,
    check: Vec<i32>,
    high: usize,
    conflict_table: Vec<i32>,
    conflict_list: Vec<i32>,
    unused_tokens: Vec<usize>,
    rule_useful_in_parser: Vec<bool>,
}

#[derive(Clone, Debug)]
pub(crate) struct Transition {
    pub sym: usize,
    pub target: usize,
    pub disabled: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Reductions {
    pub rules: Vec<usize>,
    pub lookaheads: Vec<Vec<u64>>, // bitset per reduction rule over 0..ntokens
}

#[derive(Clone, Debug)]
pub(crate) struct LrState {
    pub number: usize,
    pub accessing_symbol: usize,
    pub items: Vec<usize>, // sorted indices into ritem
    pub transitions: Vec<Transition>,
    pub reductions: Reductions,
    pub consistent: bool,
    pub errs: Vec<usize>, // %nonassoc error token numbers
    pub solved_conflicts: String,
    pub solved_conflicts_xml: String,
}

pub(crate) fn bitset_words(bits: usize) -> usize {
    (bits + 63) / 64
}

#[inline]
pub(crate) fn bs_test(bs: &[u64], bit: usize) -> bool {
    (bs[bit / 64] >> (bit % 64)) & 1 != 0
}

#[inline]
pub(crate) fn bs_set(bs: &mut [u64], bit: usize) {
    bs[bit / 64] |= 1u64 << (bit % 64);
}

#[inline]
fn bs_reset(bs: &mut [u64], bit: usize) {
    bs[bit / 64] &= !(1u64 << (bit % 64));
}

#[inline]
pub(crate) fn bs_or(dst: &mut [u64], src: &[u64]) -> bool {
    let mut changed = false;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        let next = *d | s;
        if next != *d {
            *d = next;
            changed = true;
        }
    }
    changed
}

#[inline]
pub(crate) fn bs_disjoint(a: &[u64], b: &[u64]) -> bool {
    a.iter().zip(b.iter()).all(|(&x, &y)| (x & y) == 0)
}

fn emit_reduced_grammar_trace(
    st: &BisonState,
    sys: &mut dyn Sys,
    orig_ranges: &[(usize, usize)],
    useful_flags: &[bool],
) {
    let assoc_code = |a: Assoc| -> usize {
        match a {
            Assoc::Undef => 0,
            Assoc::Right => 1,
            Assoc::Left => 2,
            Assoc::Non => 3,
            Assoc::Precedence => 4,
        }
    };
    let ntok = st.ntokens;
    let nnterms = st.nnterms;
    let nsyms = st.nsyms;
    let total_rules = st.rules.len();
    let useful_nrules = total_rules - st.nuseless_productions;
    let useful_nritems: usize = st.rules[..useful_nrules].iter().map(|r| r.rhs.len() + 1).sum();

    let mut out = String::new();
    out.push_str("Reduced Grammar\n\n");
    out.push_str(&format!(
        "ntokens = {ntok}, nnterms = {nnterms}, nsyms = {nsyms}, nrules = {useful_nrules}, nritems = {useful_nritems}\n\n"
    ));

    out.push_str("Tokens\n------\n\nValue  Sprec  Sassoc  Tag\n");
    for i in 0..ntok {
        let s = st.packed_syms[i];
        let cid = st.symbols[s].content_id;
        let sprec = st.contents[cid].prec;
        let sassoc = assoc_code(st.contents[cid].assoc);
        let tag = String::from_utf8_lossy(&st.symbols[s].tag);
        out.push_str(&format!("{i:5}  {sprec:5}   {sassoc:5}  {tag}\n"));
    }
    out.push_str("\n\n");

    out.push_str("Nonterminals\n------------\n\nValue  Tag\n");
    for i in ntok..nsyms {
        let s = st.packed_syms[i];
        let tag = String::from_utf8_lossy(&st.symbols[s].tag);
        out.push_str(&format!("{i:5}  {tag}\n"));
    }
    out.push_str("\n\n");

    out.push_str("Rules\n-----\n\nNum (Prec, Assoc, Useful, UselessChain) Lhs -> (Ritem Range) Rhs\n");
    for (i, r) in st.rules.iter().enumerate() {
        let (rprec, rassoc) = match r.prec_sym {
            Some(ps) => {
                let pcid = st.symbols[ps].content_id;
                (st.contents[pcid].prec, assoc_code(st.contents[pcid].assoc))
            }
            None => (0, 0),
        };
        let u_s = if useful_flags[i] { "t" } else { "f" };
        let uc_s = if r.rhs.len() == 1 && r.action.is_none() {
            "t"
        } else {
            "f"
        };
        let (off, len) = orig_ranges[i];
        let end_off = (off + len).saturating_sub(1);
        out.push_str(&format!(
            "{i:3} ({rprec:2}, {rassoc:2}, {u_s:>2}, {uc_s:>2})   {:2} -> ({off:2}-{end_off:2})",
            r.lhs
        ));
        for &rs in &r.rhs {
            let num = st.contents[st.symbols[rs].content_id].number.unwrap_or(0);
            out.push_str(&format!(" {num:3}"));
        }
        out.push('\n');
    }
    out.push_str("\n\n");

    out.push_str("Rules interpreted\n-----------------\n\n");
    for (r_idx, r) in st.rules.iter().enumerate() {
        let ltag = String::from_utf8_lossy(&st.symbols[r.lhs_sym].tag);
        out.push_str(&format!("{r_idx:<5}  {ltag}:"));
        if r.rhs.is_empty() {
            out.push_str(" %empty");
        } else {
            for &rs in &r.rhs {
                let rtag = String::from_utf8_lossy(&st.symbols[rs].tag);
                out.push(' ');
                out.push_str(&rtag);
            }
        }
        out.push('\n');
    }
    out.push_str("\n\n");
    let gname = String::from_utf8_lossy(&st.grammar_file);
    out.push_str(&format!(
        "reduced {gname} defines {ntok} terminals, {nnterms} nonterminals, and {useful_nrules} productions.\n"
    ));
    emit_stderr(sys, out.as_bytes());
}

fn build_automaton(st: &mut BisonState, sys: &mut dyn Sys) -> Result<Automaton, ()> {
    // 1. Reduce grammar (remove useless nonterminals & productions while recording original mappings)
    let ntok = st.ntokens;
    let orig_nsyms = st.nsyms;
    let orig_nnterms = st.nnterms;
    let orig_nrules = st.rules.len();

    let mut rule_lhs_num = vec![0usize; orig_nrules];
    let mut rule_rhs_nums: Vec<Vec<usize>> = Vec::with_capacity(orig_nrules);
    let mut orig_ritem_ranges: Vec<(usize, usize)> = Vec::with_capacity(orig_nrules);
    let mut orig_ritem_cursor = 0usize;
    for (r, rule) in st.rules.iter().enumerate() {
        rule_lhs_num[r] = st.contents[st.symbols[rule.lhs_sym].content_id].number.unwrap();
        let rhs: Vec<usize> = rule
            .rhs
            .iter()
            .map(|&s| st.contents[st.symbols[s].content_id].number.unwrap())
            .collect();
        orig_ritem_ranges.push((orig_ritem_cursor, rhs.len()));
        orig_ritem_cursor += rhs.len() + 1;
        rule_rhs_nums.push(rhs);
    }

    // Bottom-up: generating symbols (N) & generating productions (P)
    let mut generating = vec![false; orig_nsyms];
    for t in 0..ntok {
        generating[t] = true;
    }
    loop {
        let mut changed = false;
        for r in 0..orig_nrules {
            let lhs = rule_lhs_num[r];
            if !generating[lhs] && rule_rhs_nums[r].iter().all(|&s| generating[s]) {
                generating[lhs] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut useful_prod = vec![false; orig_nrules];
    for r in 0..orig_nrules {
        if generating[rule_lhs_num[r]] && rule_rhs_nums[r].iter().all(|&s| generating[s]) {
            useful_prod[r] = true;
        }
    }

    // Top-down: reachable from $accept (`ntok`) using useful productions ONLY if `$accept` derives a sentence (`reduce.c:163`)
    let mut useful_sym = vec![false; orig_nsyms];
    for t in 0..ntok {
        useful_sym[t] = false;
    }
    if generating[ntok] {
        useful_sym[ntok] = true;
        loop {
            let mut changed = false;
            for r in 0..orig_nrules {
                if useful_prod[r] && useful_sym[rule_lhs_num[r]] {
                    for &s in &rule_rhs_nums[r] {
                        if !useful_sym[s] {
                            useful_sym[s] = true;
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
    useful_sym[0] = true;
    useful_sym[1] = true;
    if ntok > 2 {
        useful_sym[2] = true;
    }

    let mut final_useful_prod = vec![false; orig_nrules];
    for r in 0..orig_nrules {
        final_useful_prod[r] =
            useful_prod[r] && useful_sym[rule_lhs_num[r]] && rule_rhs_nums[r].iter().all(|&s| useful_sym[s]);
    }

    // A token used in %prec should not be reported unused (`reduce.c:206-209`).
    let mut precsym_used = vec![false; ntok];
    for r in 0..orig_nrules {
        if let Some(ps) = st.rules[r].prec_sym {
            if let Some(pnum) = st.contents[st.symbols[ps].content_id].number {
                if pnum < ntok {
                    precsym_used[pnum] = true;
                }
            }
        }
    }
    let unused_tokens: Vec<usize> = (3..ntok)
        .filter(|&t| !useful_sym[t] && !precsym_used[t])
        .collect();
    let useless_nterms: Vec<usize> = (ntok..orig_nsyms).filter(|&v| !useful_sym[v]).collect();
    let useless_rules: Vec<usize> = (0..orig_nrules).filter(|&r| !final_useful_prod[r]).collect();

    if !useless_nterms.is_empty() || !useless_rules.is_empty() {
        // Summary warnings first (`reduce_print`, `reduce.c:353-365`)
        if !useless_nterms.is_empty() {
            let n = useless_nterms.len();
            let msg = if n == 1 {
                "1 nonterminal useless in grammar".to_string()
            } else {
                format!("{n} nonterminals useless in grammar")
            };
            st.warn(&Loc::default(), WarnCat::Other, msg.as_bytes());
        }
        if !useless_rules.is_empty() {
            let n = useless_rules.len();
            let msg = if n == 1 {
                "1 rule useless in grammar".to_string()
            } else {
                format!("{n} rules useless in grammar")
            };
            st.warn(&Loc::default(), WarnCat::Other, msg.as_bytes());
        }

        // Check that start symbols have non-empty languages (`reduce.c:386-396`)
        let mut start_failed = false;
        let check_starts: Vec<usize> = if !st.start_symbols.is_empty() {
            st.start_symbols.clone()
        } else if orig_nrules > 0 {
            st.rules[0]
                .rhs
                .first()
                .copied()
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        for start_sym_idx in check_starts {
            let snum = st.contents[st.symbols[start_sym_idx].content_id]
                .number
                .unwrap_or(0);
            if snum < ntok || !generating[snum] {
                start_failed = true;
                let msg = format!(
                    "start symbol {} does not derive any sentence",
                    String::from_utf8_lossy(&st.symbols[start_sym_idx].tag)
                );
                let sloc = st
                    .start_locs
                    .get(&start_sym_idx)
                    .cloned()
                    .unwrap_or_else(|| st.symbols[start_sym_idx].loc.clone());
                st.complain(&sloc, msg.as_bytes());
            }
        }
        if start_failed || orig_nrules == 0 {
            return Err(());
        }

        for &v in &useless_nterms {
            if v == ntok {
                continue;
            }
            let s = st.packed_syms[v];
            let tag = st.symbols[s].tag.clone();
            if !tag.starts_with(b"$") {
                let loc = st.symbols[s].loc.clone();
                let msg = format!(
                    "nonterminal useless in grammar: {}",
                    String::from_utf8_lossy(&tag)
                );
                st.warn(&loc, WarnCat::Other, msg.as_bytes());
            }
        }
        for &r in &useless_rules {
            if r == 0 || !useful_sym[rule_lhs_num[r]] {
                continue;
            }
            let loc = st.rules[r].rhs_loc.clone();
            st.warn(&loc, WarnCat::Other, b"rule useless in grammar");
        }
    }

    // Compact useful nonterminals and rules (keeping useless ones after useful in st arrays like Bison reduce.c)
    let mut nterm_map = vec![0usize; orig_nnterms];
    let mut useful_nterms_list = Vec::new();
    let mut useless_nterms_list = Vec::new();
    for v in 0..orig_nnterms {
        let orig_sym = ntok + v;
        if useful_sym[orig_sym] {
            nterm_map[v] = ntok + useful_nterms_list.len();
            useful_nterms_list.push(st.packed_syms[orig_sym]);
        } else {
            useless_nterms_list.push(st.packed_syms[orig_sym]);
        }
    }
    let new_nnterms = useful_nterms_list.len();
    for (u_i, &sym_idx) in useless_nterms_list.iter().enumerate() {
        let orig_num = st.contents[st.symbols[sym_idx].content_id].number.unwrap();
        nterm_map[orig_num - ntok] = ntok + new_nnterms + u_i;
    }

    // Reorder packed_syms & update st.contents[..].number ONLY if anything was useless
    let mut sorted_orig_ranges: Vec<(usize, usize)> = Vec::with_capacity(orig_nrules);
    let mut sorted_useful_flags: Vec<bool> = Vec::with_capacity(orig_nrules);
    if !useless_nterms_list.is_empty() || !useless_rules.is_empty() {
        let mut new_packed = st.packed_syms[..ntok].to_vec();
        new_packed.extend_from_slice(&useful_nterms_list);
        new_packed.extend_from_slice(&useless_nterms_list);
        for (idx, &sym_idx) in new_packed.iter().enumerate() {
            let cid = st.symbols[sym_idx].content_id;
            st.contents[cid].number = Some(idx);
        }
        st.packed_syms = new_packed;
        st.nnterms = new_nnterms;
        st.nuseless_nonterminals = useless_nterms_list.len();
        st.nsyms = ntok + new_nnterms;

        let mut new_rules = Vec::with_capacity(orig_nrules);
        let mut bad_rules = Vec::new();
        let mut bad_ranges = Vec::new();
        for (r, rule) in st.rules.iter().enumerate() {
            if final_useful_prod[r] {
                new_rules.push(rule.clone());
                sorted_orig_ranges.push(orig_ritem_ranges[r]);
                sorted_useful_flags.push(true);
            } else {
                bad_rules.push(rule.clone());
                bad_ranges.push(orig_ritem_ranges[r]);
            }
        }
        let useful_rc = new_rules.len();
        st.nuseless_productions = bad_rules.len();
        new_rules.extend(bad_rules);
        sorted_orig_ranges.extend(bad_ranges);
        sorted_useful_flags.resize(new_rules.len(), false);
        for (idx, rule) in new_rules.iter_mut().enumerate() {
            rule.number = idx;
            rule.lhs = st.contents[st.symbols[rule.lhs_sym].content_id].number.unwrap();
        }
        st.rules = new_rules;
        st.nterm_map = nterm_map;
        let _ = useful_rc;
    } else {
        st.nuseless_nonterminals = 0;
        st.nuseless_productions = 0;
        st.nterm_map = nterm_map;
        sorted_orig_ranges = orig_ritem_ranges;
        sorted_useful_flags.resize(orig_nrules, true);
    }

    if st.diag.trace.grammar {
        st.flush_diags(sys);
        emit_reduced_grammar_trace(st, sys, &sorted_orig_ranges, &sorted_useful_flags);
    }

    let nsyms = st.nsyms;
    let nnterms = st.nnterms;
    let nrules = st.rules.len() - st.nuseless_productions;

    // 2. Build ritem and derives for useful rules
    let mut ritem = Vec::new();
    let mut item_to_rule = Vec::new();
    let mut rule_rhs_offsets = Vec::with_capacity(nrules);
    let mut derives: Vec<Vec<usize>> = vec![Vec::new(); nnterms];
    for r in 0..nrules {
        rule_rhs_offsets.push(ritem.len());
        for &rhs_sym in &st.rules[r].rhs {
            let sym_num = st.contents[st.symbols[rhs_sym].content_id].number.unwrap();
            ritem.push(sym_num as i32);
            item_to_rule.push(r);
        }
        ritem.push(-(r as i32) - 1);
        item_to_rule.push(r);
        let lhs_num = st.contents[st.symbols[st.rules[r].lhs_sym].content_id]
            .number
            .unwrap();
        derives[lhs_num - ntok].push(r);
    }

    if st.diag.trace.sets {
        st.flush_diags(sys);
    }
    let sets_sym_tag = |num: usize| -> String {
        String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned()
    };
    let sets_empty = if is_utf8_locale(sys) { "ε" } else { "%empty" };
    let fmt_rule_rhs = |out: &mut String, r: usize| {
        let mut idx = rule_rhs_offsets[r];
        if ritem[idx] >= 0 {
            while ritem[idx] >= 0 {
                out.push(' ');
                out.push_str(&sets_sym_tag(ritem[idx] as usize));
                idx += 1;
            }
        } else {
            out.push(' ');
            out.push_str(sets_empty);
        }
    };

    if st.diag.trace.sets {
        let mut out = String::from("DERIVES\n");
        for i in ntok..nsyms {
            out.push_str(&format!("  {} derives\n", sets_sym_tag(i)));
            for &r in &derives[i - ntok] {
                out.push_str(&format!("    {r:3} "));
                fmt_rule_rhs(&mut out, r);
                out.push('\n');
            }
        }
        out.push_str("\n\n");
        emit_stderr(sys, out.as_bytes());
    }

    // 3. nullable
    let mut nullable = vec![false; nnterms];
    loop {
        let mut changed = false;
        for r in 0..nrules {
            let lhs = st.rules[r].lhs - ntok;
            if !nullable[lhs] {
                let mut all_null = true;
                let mut idx = rule_rhs_offsets[r];
                while ritem[idx] >= 0 {
                    let s = ritem[idx] as usize;
                    if s < ntok || !nullable[s - ntok] {
                        all_null = false;
                        break;
                    }
                    idx += 1;
                }
                if all_null {
                    nullable[lhs] = true;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    if st.diag.trace.sets {
        let mut out = String::from("NULLABLE\n");
        for i in ntok..nsyms {
            let yn = if nullable[i - ntok] { "yes" } else { "no" };
            out.push_str(&format!("  {}: {yn}\n", sets_sym_tag(i)));
        }
        out.push_str("\n\n");
        emit_stderr(sys, out.as_bytes());
    }

    // 4. closure FIRSTS (first nonterminal derivations for nonterminal `ntok..nsyms`, reflexive + transitive over leftmost symbols of rules)
    let nw_rules = bitset_words(nrules);
    let nw_nterms = bitset_words(nnterms);
    let mut firsts = vec![vec![0u64; nw_nterms]; nnterms];
    for i in 0..nnterms {
        for &r in &derives[i] {
            let item = ritem[rule_rhs_offsets[r]];
            if item >= 0 && (item as usize) >= ntok {
                bs_set(&mut firsts[i], (item as usize) - ntok);
            }
        }
    }
    let dump_matrix = |title: &str, mat: &[Vec<u64>]| -> String {
        let mut s = format!("{title} BEGIN\n");
        s.push_str("   ");
        for i in 0..nnterms {
            if i / 10 != 0 {
                s.push((b'0' + (i / 10) as u8) as char);
            } else {
                s.push(' ');
            }
        }
        s.push('\n');
        s.push_str("   ");
        for i in 0..nnterms {
            s.push((b'0' + (i % 10) as u8) as char);
        }
        s.push('\n');
        s.push_str("  .");
        for _ in 0..nnterms {
            s.push('-');
        }
        s.push_str(".\n");
        for i in 0..nnterms {
            s.push_str(&format!("{i:2}|"));
            for j in 0..nnterms {
                s.push(if bs_test(&mat[i], j) { '1' } else { ' ' });
            }
            s.push_str("|\n");
        }
        s.push_str("  `");
        for _ in 0..nnterms {
            s.push('-');
        }
        s.push_str("'\n");
        s.push_str(&format!("{title} END\n\n"));
        s
    };
    if st.diag.trace.sets {
        let s = dump_matrix("RTC: Firsts Input", &firsts);
        emit_stderr(sys, s.as_bytes());
    }
    for i in 0..nnterms {
        bs_set(&mut firsts[i], i);
    }
    for j in 0..nnterms {
        for i in 0..nnterms {
            if bs_test(&firsts[i], j) {
                let fj = firsts[j].clone();
                bs_or(&mut firsts[i], &fj);
            }
        }
    }
    if st.diag.trace.sets {
        let mut out = dump_matrix("RTC: Firsts Output", &firsts);
        out.push_str("FIRSTS\n");
        for i in 0..nnterms {
            out.push_str(&format!("  {} firsts\n", sets_sym_tag(ntok + i)));
            for j in 0..nnterms {
                if bs_test(&firsts[i], j) {
                    out.push_str(&format!("    {}\n", sets_sym_tag(ntok + j)));
                }
            }
        }
        out.push_str("\n\n");
        emit_stderr(sys, out.as_bytes());
    }
    let mut fderives = vec![vec![0u64; nw_rules]; nnterms];
    for i in 0..nnterms {
        for j in 0..nnterms {
            if bs_test(&firsts[i], j) {
                for &r in &derives[j] {
                    bs_set(&mut fderives[i], r);
                }
            }
        }
    }
    if st.diag.trace.sets {
        let mut out = String::from("FDERIVES\n");
        for i in 0..nnterms {
            out.push_str(&format!("  {} derives\n", sets_sym_tag(ntok + i)));
            for r in 0..nrules {
                if bs_test(&fderives[i], r) {
                    out.push_str(&format!("    {r:3} "));
                    fmt_rule_rhs(&mut out, r);
                    out.push('\n');
                }
            }
        }
        out.push_str("\n\n");
        emit_stderr(sys, out.as_bytes());
    }

    // Helper: compute closure(core) -> sorted itemset (`ritem` indices) using two-pointer merge (`closure.c:196`)
    let closure = |core: &[usize]| -> Vec<usize> {
        let mut ruleset = vec![0u64; nw_rules];
        for &it in core {
            let sym = ritem[it];
            if sym >= 0 && (sym as usize) >= ntok {
                bs_or(&mut ruleset, &fderives[(sym as usize) - ntok]);
            }
        }
        let mut res = Vec::with_capacity(core.len() + 16);
        let mut c_idx = 0usize;
        let core_len = core.len();
        for (wi, &word) in ruleset.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let r = wi * 64 + bit;
                if r >= nrules {
                    break;
                }
                let itemno = rule_rhs_offsets[r];
                while c_idx < core_len && core[c_idx] < itemno {
                    res.push(core[c_idx]);
                    c_idx += 1;
                }
                if c_idx < core_len && core[c_idx] == itemno {
                    c_idx += 1;
                }
                res.push(itemno);
            }
        }
        while c_idx < core_len {
            res.push(core[c_idx]);
            c_idx += 1;
        }
        res
    };

    // 5. Generate LR(0) states (matches lr0.c BFS & state hash)
    let mut state_map: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
    let mut states: Vec<LrState> = Vec::new();
    let mut final_state = 0usize;

    let init_core: Vec<usize> = derives[0].iter().map(|&r| rule_rhs_offsets[r]).collect();
    state_map.insert(init_core.clone(), 0);
    states.push(LrState {
        number: 0,
        accessing_symbol: 0,
        items: init_core,
        transitions: Vec::new(),
        reductions: Reductions {
            rules: Vec::new(),
            lookaheads: Vec::new(),
        },
        consistent: false,
        errs: Vec::new(),
        solved_conflicts: String::new(),
        solved_conflicts_xml: String::new(),
    });

    let mut q = 0usize;
    while q < states.len() {
        let closed = closure(&states[q].items);

        let mut reds = Vec::new();
        let mut shift_buckets: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &it in &closed {
            let val = ritem[it];
            if val < 0 {
                let r = (-val - 1) as usize;
                reds.push(r);
                if r == 0 {
                    final_state = q;
                }
            } else {
                shift_buckets.entry(val as usize).or_default().push(it + 1);
            }
        }

        let mut trans = Vec::with_capacity(shift_buckets.len());
        for (sym, kernel) in shift_buckets {
            let target = if let Some(&sid) = state_map.get(&kernel) {
                sid
            } else {
                let sid = states.len();
                state_map.insert(kernel.clone(), sid);
                states.push(LrState {
                    number: sid,
                    accessing_symbol: sym,
                    items: kernel,
                    transitions: Vec::new(),
                    reductions: Reductions {
                        rules: Vec::new(),
                        lookaheads: Vec::new(),
                    },
                    consistent: false,
                    errs: Vec::new(),
                    solved_conflicts: String::new(),
                    solved_conflicts_xml: String::new(),
                });
                sid
            };
            trans.push(Transition {
                sym,
                target,
                disabled: false,
            });
        }
        states[q].transitions = trans;
        states[q].reductions.rules = reds;
        q += 1;
    }

    let lr_type = st
        .muscle_percent_define_get(b"lr.type")
        .unwrap_or_else(|| b"lalr".to_vec());
    let keep_unreachable_val = st
        .muscle_percent_define_get(b"lr.keep-unreachable-state")
        .unwrap_or_else(|| b"false".to_vec());
    let keep_unreachable = keep_unreachable_val.is_empty() || keep_unreachable_val == b"true";
    let default_red_mode = st
        .muscle_percent_define_get(b"lr.default-reduction")
        .unwrap_or_else(|| b"most".to_vec());
    let default_red_only_accept = default_red_mode == b"accepting";
    let nw_tok = bitset_words(ntok);

    if lr_type == b"canonical-lr" {
        // Compute nullable + FIRST token bitsets for nonterminals 0..nnterms
        let mut first_toks = vec![vec![0u64; nw_tok]; nnterms];
        loop {
            let mut changed = false;
            for r in 0..nrules {
                let lhs = st.rules[r].lhs - ntok;
                let mut idx = rule_rhs_offsets[r];
                while ritem[idx] >= 0 {
                    let sym = ritem[idx] as usize;
                    if sym < ntok {
                        if !bs_test(&first_toks[lhs], sym) {
                            bs_set(&mut first_toks[lhs], sym);
                            changed = true;
                        }
                        break;
                    } else {
                        let b = first_toks[sym - ntok].clone();
                        if bs_or(&mut first_toks[lhs], &b) {
                            changed = true;
                        }
                        if !nullable[sym - ntok] {
                            break;
                        }
                    }
                    idx += 1;
                }
            }
            if !changed {
                break;
            }
        }

        // Precompute tail FIRST bitsets for Canonical LR(1) closure
        let mut tail_first_toks = vec![vec![0u64; nw_tok]; ritem.len()];
        let mut tail_all_null = vec![false; ritem.len()];
        for it in 0..ritem.len() {
            if ritem[it] >= 0 && (ritem[it] as usize) >= ntok {
                let mut p = it + 1;
                let mut all_null = true;
                while ritem[p] >= 0 {
                    let s = ritem[p] as usize;
                    if s < ntok {
                        bs_set(&mut tail_first_toks[it], s);
                        all_null = false;
                        break;
                    } else {
                        bs_or(&mut tail_first_toks[it], &first_toks[s - ntok]);
                        if !nullable[s - ntok] {
                            all_null = false;
                            break;
                        }
                    }
                    p += 1;
                }
                tail_all_null[it] = all_null;
            }
        }

        // Canonical LR(1) closure over (ritem_idx -> lookahead bitset) using flat rule arrays
        let lr1_closure = |kernel: &[(usize, Vec<u64>)]| -> Vec<(usize, Vec<u64>)> {
            let mut rule_la: Vec<Option<Vec<u64>>> = vec![None; nrules];
            let mut in_work = vec![false; nrules];
            let mut work_rules: VecDeque<usize> = VecDeque::new();
            let mut extra_kern: Vec<(usize, Vec<u64>)> = Vec::new();
            let mut touched_rules: Vec<usize> = Vec::new();

            for (it, la) in kernel {
                let is_start = rule_rhs_offsets[item_to_rule[*it]] == *it;
                if is_start {
                    let r = item_to_rule[*it];
                    let entry = match &mut rule_la[r] {
                        Some(v) => v,
                        slot @ None => {
                            touched_rules.push(r);
                            slot.insert(vec![0u64; nw_tok])
                        }
                    };
                    if bs_or(entry, la) && ritem[*it] >= 0 && (ritem[*it] as usize) >= ntok && !in_work[r] {
                        in_work[r] = true;
                        work_rules.push_back(r);
                    }
                } else {
                    extra_kern.push((*it, la.clone()));
                    let val = ritem[*it];
                    if val >= 0 && (val as usize) >= ntok {
                        let sym_nt = (val as usize) - ntok;
                        for &r in &derives[sym_nt] {
                            let entry = match &mut rule_la[r] {
                                Some(v) => v,
                                slot @ None => {
                                    touched_rules.push(r);
                                    slot.insert(vec![0u64; nw_tok])
                                }
                            };
                            let mut changed = bs_or(entry, &tail_first_toks[*it]);
                            if tail_all_null[*it] && bs_or(entry, la) {
                                changed = true;
                            }
                            let target_it = rule_rhs_offsets[r];
                            if changed
                                && ritem[target_it] >= 0
                                && (ritem[target_it] as usize) >= ntok
                                && !in_work[r]
                            {
                                in_work[r] = true;
                                work_rules.push_back(r);
                            }
                        }
                    }
                }
            }
            while let Some(r_src) = work_rules.pop_front() {
                in_work[r_src] = false;
                let it = rule_rhs_offsets[r_src];
                let sym_nt = (ritem[it] as usize) - ntok;
                let la = rule_la[r_src].as_ref().unwrap().clone();
                for &r in &derives[sym_nt] {
                    let entry = match &mut rule_la[r] {
                        Some(v) => v,
                        slot @ None => {
                            touched_rules.push(r);
                            slot.insert(vec![0u64; nw_tok])
                        }
                    };
                    let mut changed = bs_or(entry, &tail_first_toks[it]);
                    if tail_all_null[it] && bs_or(entry, &la) {
                        changed = true;
                    }
                    let target_it = rule_rhs_offsets[r];
                    if changed
                        && ritem[target_it] >= 0
                        && (ritem[target_it] as usize) >= ntok
                        && !in_work[r]
                    {
                        in_work[r] = true;
                        work_rules.push_back(r);
                    }
                }
            }
            touched_rules.sort_unstable();
            let mut out = Vec::with_capacity(extra_kern.len() + touched_rules.len());
            let mut ei = 0usize;
            let mut ti = 0usize;
            while ei < extra_kern.len() && ti < touched_rules.len() {
                let r_it = rule_rhs_offsets[touched_rules[ti]];
                if extra_kern[ei].0 < r_it {
                    out.push((extra_kern[ei].0, core::mem::take(&mut extra_kern[ei].1)));
                    ei += 1;
                } else {
                    out.push((r_it, rule_la[touched_rules[ti]].take().unwrap()));
                    ti += 1;
                }
            }
            while ei < extra_kern.len() {
                out.push((extra_kern[ei].0, core::mem::take(&mut extra_kern[ei].1)));
                ei += 1;
            }
            while ti < touched_rules.len() {
                let r_it = rule_rhs_offsets[touched_rules[ti]];
                out.push((r_it, rule_la[touched_rules[ti]].take().unwrap()));
                ti += 1;
            }
            out
        };

        // Map (lr0_state, kernel_lookaheads) -> final state id, indexed directly by lr0_state
        let n_lr0 = states.len();
        let mut lr1_kernels: Vec<Vec<(usize, Vec<u64>)>> = vec![Vec::new(); n_lr0];
        let mut lr1_by_lr0: Vec<Vec<(Vec<(usize, Vec<u64>)>, usize)>> = vec![Vec::new(); n_lr0];
        let mut lr0_claimed = vec![false; n_lr0];
        let mut eof_la = vec![0u64; nw_tok];
        bs_set(&mut eof_la, 0);
        lr1_kernels[0] = states[0].items.iter().map(|&it| (it, eof_la.clone())).collect();
        lr1_by_lr0[0].push((lr1_kernels[0].clone(), 0));
        lr0_claimed[0] = true;

        // Clear transitions on LR(0) templates before BFS reconstruction; store split target mapping
        let orig_lr0_trans: Vec<Vec<Transition>> =
            states.iter().map(|s| s.transitions.clone()).collect();
        let mut q = 0usize;
        while q < states.len() {
            let closed = lr1_closure(&lr1_kernels[q]);
            let mut shift_buckets: BTreeMap<usize, Vec<(usize, Vec<u64>)>> = BTreeMap::new();
            let mut reds = Vec::new();
            let mut red_las = Vec::new();
            for (it, la) in closed {
                let val = ritem[it];
                if val < 0 {
                    let r = (-val - 1) as usize;
                    reds.push(r);
                    red_las.push(la);
                } else {
                    shift_buckets
                        .entry(val as usize)
                        .or_default()
                        .push((it + 1, la));
                }
            }
            // Match transition order of original LR(0) state where q < n_lr0, else sorted by sym
            let lr0_equiv = if q < n_lr0 { q } else { 0 };
            let mut trans = Vec::new();
            let mut order_syms: Vec<usize> = if q < n_lr0 {
                orig_lr0_trans[lr0_equiv].iter().map(|t| t.sym).collect()
            } else {
                shift_buckets.keys().copied().collect()
            };
            if q >= n_lr0 {
                order_syms.sort_unstable();
            }
            let lr0_map_by_sym: BTreeMap<usize, usize> = if q < n_lr0 {
                orig_lr0_trans[lr0_equiv]
                    .iter()
                    .map(|t| (t.sym, t.target))
                    .collect()
            } else {
                BTreeMap::new()
            };
            for sym in order_syms {
                let Some(next_kern) = shift_buckets.remove(&sym) else {
                    continue;
                };
                let next_lr0 = if let Some(&lt) = lr0_map_by_sym.get(&sym) {
                    lt
                } else {
                    let bare: Vec<usize> = next_kern.iter().map(|&(it, _)| it).collect();
                    *state_map.get(&bare).unwrap_or(&0)
                };
                let target = if let Some(&(_, sid)) = lr1_by_lr0[next_lr0]
                    .iter()
                    .find(|(k, _)| *k == next_kern)
                {
                    sid
                } else if !lr0_claimed[next_lr0] {
                    lr0_claimed[next_lr0] = true;
                    lr1_kernels[next_lr0] = next_kern.clone();
                    lr1_by_lr0[next_lr0].push((next_kern, next_lr0));
                    next_lr0
                } else {
                    let sid = states.len();
                    let items_only: Vec<usize> = next_kern.iter().map(|&(it, _)| it).collect();
                    lr1_kernels.push(next_kern.clone());
                    lr1_by_lr0[next_lr0].push((next_kern, sid));
                    states.push(LrState {
                        number: sid,
                        accessing_symbol: sym,
                        items: items_only,
                        transitions: Vec::new(),
                        reductions: Reductions {
                            rules: Vec::new(),
                            lookaheads: Vec::new(),
                        },
                        consistent: false,
                        errs: Vec::new(),
                        solved_conflicts: String::new(),
                        solved_conflicts_xml: String::new(),
                    });
                    sid
                };
                trans.push(Transition {
                    sym,
                    target,
                    disabled: false,
                });
            }
            let r_cnt = reds.len();
            let has_shift = trans.iter().any(|t| t.sym < ntok);
            let consistent = !(r_cnt > 1
                || (r_cnt == 1 && has_shift)
                || (r_cnt == 1 && reds[0] != 0 && default_red_only_accept));
            states[q].transitions = trans;
            states[q].reductions.rules = reds;
            states[q].consistent = consistent;
            if !consistent && r_cnt > 0 {
                states[q].reductions.lookaheads = red_las;
            }
            q += 1;
        }
    } else {
        // 6. LALR(1) lookahead computation (with optional IELR(1) splitting)
        let (goto_map, goto_from, goto_to, goto_follows) = compute_lalr_lookaheads(
            ntok,
            nnterms,
            ritem.as_slice(),
            &rule_rhs_offsets,
            &derives,
            &nullable,
            default_red_only_accept,
            &mut states,
        );
        if lr_type == b"ielr" {
            let rule_lhs: Vec<usize> = (0..nrules).map(|r| st.rules[r].lhs).collect();
            let rule_prec: Vec<usize> = (0..nrules)
                .map(|r| {
                    st.rules[r]
                        .prec_sym
                        .map(|ps| st.contents[st.symbols[ps].content_id].prec)
                        .unwrap_or(0)
                })
                .collect();
            let rule_is_initial: Vec<bool> = (0..nrules).map(|r| st.rules[r].lhs == ntok).collect();
            let mut tok_prec = vec![0usize; ntok];
            let mut tok_assoc = vec![0u8; ntok];
            for t in 0..ntok {
                let cid = st.symbols[st.packed_syms[t]].content_id;
                tok_prec[t] = st.contents[cid].prec;
                tok_assoc[t] = match st.contents[cid].assoc {
                    Assoc::Undef => 0,
                    Assoc::Right => 1,
                    Assoc::Left => 2,
                    Assoc::Non => 3,
                    Assoc::Precedence => 4,
                };
            }
            let inp = crate::bison_ielr::IelrInput {
                ntok,
                ritem: &ritem,
                rule_rhs_offsets: &rule_rhs_offsets,
                rule_lhs: &rule_lhs,
                rule_prec: &rule_prec,
                rule_is_initial: &rule_is_initial,
                tok_prec: &tok_prec,
                tok_assoc: &tok_assoc,
                derives: &derives,
                nullable: &nullable,
                lalr_goto_map: &goto_map,
                lalr_goto_from: &goto_from,
                lalr_goto_to: &goto_to,
                lalr_goto_follows: &goto_follows,
            };
            crate::bison_ielr::run_ielr(&inp, &mut states);
            let _ = compute_lalr_lookaheads(
                ntok,
                nnterms,
                ritem.as_slice(),
                &rule_rhs_offsets,
                &derives,
                &nullable,
                default_red_only_accept,
                &mut states,
            );
        }
    }

    let mut nstates = states.len();

    // 7. Resolve conflicts via precedence / associativity (conflicts.c)
    let sym_tags: Vec<String> = (0..nsyms)
        .map(|num| String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned())
        .collect();
    let mut rule_useful_in_parser = vec![false; nrules];
    let mut n_sr_conflicts = 0usize;
    let mut n_rr_conflicts = 0usize;
    let mut sr_conflict_states = Vec::new();
    let mut rr_conflict_states = Vec::new();
    st.prec_rel_used = vec![false; nsyms];
    st.assoc_used = vec![false; nsyms];

    for s in 0..nstates {
        if states[s].consistent {
            continue;
        }
        let mut shift_set = vec![0u64; nw_tok];
        for t in &states[s].transitions {
            if t.sym < ntok {
                bs_set(&mut shift_set, t.sym);
            }
        }
        let mut state_errs = Vec::new();
        let reds_num = states[s].reductions.rules.len();
        for ri in 0..reds_num {
            let r_idx = states[s].reductions.rules[ri];
            if let Some(prec_s) = st.rules[r_idx].prec_sym {
                let rcid = st.symbols[prec_s].content_id;
                let redprec = st.contents[rcid].prec;
                let rp_num = st.contents[rcid].number.unwrap_or(0);
                if redprec != 0 && !bs_disjoint(&states[s].reductions.lookaheads[ri], &shift_set) {
                    let prec_tag = String::from_utf8_lossy(&st.symbols[prec_s].tag).into_owned();
                    for tok_num in 0..ntok {
                        if !bs_test(&states[s].reductions.lookaheads[ri], tok_num)
                            || !bs_test(&shift_set, tok_num)
                        {
                            continue;
                        }
                        let tcid = st.symbols[st.packed_syms[tok_num]].content_id;
                        let tprec = st.contents[tcid].prec;
                        let tassoc = st.contents[tcid].assoc;
                        if tprec == 0 {
                            continue;
                        }
                        let ttag = &sym_tags[tok_num];
                        if tprec < redprec {
                            if rp_num < st.prec_rel_used.len() {
                                st.prec_rel_used[rp_num] = true;
                            }
                            if tok_num < st.prec_rel_used.len() {
                                st.prec_rel_used[tok_num] = true;
                            }
                            states[s].solved_conflicts.push_str(&format!(
                                "    Conflict between rule {r_idx} and token {ttag} resolved as reduce ({ttag} < {prec_tag}).\n"
                            ));
                            if st.cfg.xml_flag {
                                states[s].solved_conflicts_xml.push_str(&format!(
                                    "        <resolution rule=\"{r_idx}\" symbol=\"{}\" type=\"reduce\">{} &lt; {}</resolution>\n",
                                    xml_esc_str(ttag), xml_esc_str(ttag), xml_esc_str(&prec_tag)
                                ));
                            }
                            bs_reset(&mut shift_set, tok_num);
                            for tr in &mut states[s].transitions {
                                if !tr.disabled && tr.sym == tok_num {
                                    tr.disabled = true;
                                }
                            }
                        } else if tprec > redprec {
                            if rp_num < st.prec_rel_used.len() {
                                st.prec_rel_used[rp_num] = true;
                            }
                            if tok_num < st.prec_rel_used.len() {
                                st.prec_rel_used[tok_num] = true;
                            }
                            states[s].solved_conflicts.push_str(&format!(
                                "    Conflict between rule {r_idx} and token {ttag} resolved as shift ({prec_tag} < {ttag}).\n"
                            ));
                            if st.cfg.xml_flag {
                                states[s].solved_conflicts_xml.push_str(&format!(
                                    "        <resolution rule=\"{r_idx}\" symbol=\"{}\" type=\"shift\">{} &lt; {}</resolution>\n",
                                    xml_esc_str(ttag), xml_esc_str(&prec_tag), xml_esc_str(ttag)
                                ));
                            }
                            bs_reset(&mut states[s].reductions.lookaheads[ri], tok_num);
                        } else {
                            if rp_num < st.assoc_used.len() {
                                st.assoc_used[rp_num] = true;
                            }
                            if tok_num < st.assoc_used.len() {
                                st.assoc_used[tok_num] = true;
                            }
                            match tassoc {
                                Assoc::Right => {
                                    states[s].solved_conflicts.push_str(&format!(
                                        "    Conflict between rule {r_idx} and token {ttag} resolved as shift (%right {ttag}).\n"
                                    ));
                                    if st.cfg.xml_flag {
                                        states[s].solved_conflicts_xml.push_str(&format!(
                                            "        <resolution rule=\"{r_idx}\" symbol=\"{}\" type=\"shift\">%right {}</resolution>\n",
                                            xml_esc_str(ttag), xml_esc_str(ttag)
                                        ));
                                    }
                                    bs_reset(&mut states[s].reductions.lookaheads[ri], tok_num);
                                }
                                Assoc::Left => {
                                    states[s].solved_conflicts.push_str(&format!(
                                        "    Conflict between rule {r_idx} and token {ttag} resolved as reduce (%left {ttag}).\n"
                                    ));
                                    if st.cfg.xml_flag {
                                        states[s].solved_conflicts_xml.push_str(&format!(
                                            "        <resolution rule=\"{r_idx}\" symbol=\"{}\" type=\"reduce\">%left {}</resolution>\n",
                                            xml_esc_str(ttag), xml_esc_str(ttag)
                                        ));
                                    }
                                    bs_reset(&mut shift_set, tok_num);
                                    for tr in &mut states[s].transitions {
                                        if !tr.disabled && tr.sym == tok_num {
                                            tr.disabled = true;
                                        }
                                    }
                                }
                                Assoc::Non => {
                                    states[s].solved_conflicts.push_str(&format!(
                                        "    Conflict between rule {r_idx} and token {ttag} resolved as an error (%nonassoc {ttag}).\n"
                                    ));
                                    if st.cfg.xml_flag {
                                        states[s].solved_conflicts_xml.push_str(&format!(
                                            "        <resolution rule=\"{r_idx}\" symbol=\"{}\" type=\"error\">%nonassoc {}</resolution>\n",
                                            xml_esc_str(ttag), xml_esc_str(ttag)
                                        ));
                                    }
                                    bs_reset(&mut shift_set, tok_num);
                                    for tr in &mut states[s].transitions {
                                        if !tr.disabled && tr.sym == tok_num {
                                            tr.disabled = true;
                                        }
                                    }
                                    bs_reset(&mut states[s].reductions.lookaheads[ri], tok_num);
                                    state_errs.push(tok_num);
                                }
                                Assoc::Precedence | Assoc::Undef => {}
                            }
                        }
                    }
                }
            }
        }
        states[s].errs = state_errs;

        // Count remaining unresolved conflicts per token in state `s`
        let mut sr_here = 0usize;
        let mut rr_here = 0usize;
        for tok_num in 0..ntok {
            let has_s = bs_test(&shift_set, tok_num);
            let mut red_cnt = 0usize;
            for ri in 0..reds_num {
                if bs_test(&states[s].reductions.lookaheads[ri], tok_num) {
                    red_cnt += 1;
                }
            }
            if has_s && red_cnt > 0 {
                sr_here += 1;
            }
            if has_s && red_cnt > 1 {
                rr_here += red_cnt - 1;
            } else if !has_s && red_cnt > 1 {
                rr_here += red_cnt - 1;
            }
        }
        if sr_here > 0 {
            n_sr_conflicts += sr_here;
            sr_conflict_states.push((s, sr_here));
        }
        if rr_here > 0 {
            n_rr_conflicts += rr_here;
            rr_conflict_states.push((s, rr_here));
        }
    }

    // 7b. Prune states rendered unreachable by conflict resolution unless lr.keep-unreachable-state is enabled (`main.c:152`)
    if !keep_unreachable {
        let mut reach = vec![false; nstates];
        let mut stack = vec![0usize];
        reach[0] = true;
        while let Some(cur) = stack.pop() {
            for t in &states[cur].transitions {
                if !t.disabled && !reach[t.target] {
                    reach[t.target] = true;
                    stack.push(t.target);
                }
            }
        }
        if reach.iter().any(|&b| !b) {
            let mut old_to_new = vec![usize::MAX; nstates];
            let mut new_states = Vec::with_capacity(nstates);
            for (old_s, st_item) in states.into_iter().enumerate() {
                if reach[old_s] {
                    let ns = new_states.len();
                    old_to_new[old_s] = ns;
                    new_states.push(st_item);
                }
            }
            nstates = new_states.len();
            for (ns, s_item) in new_states.iter_mut().enumerate() {
                s_item.number = ns;
                s_item.transitions.retain(|t| !t.disabled && old_to_new[t.target] != usize::MAX);
                for t in &mut s_item.transitions {
                    t.target = old_to_new[t.target];
                }
            }
            states = new_states;
            if final_state < old_to_new.len() && old_to_new[final_state] != usize::MAX {
                final_state = old_to_new[final_state];
            }
            sr_conflict_states = sr_conflict_states
                .into_iter()
                .filter_map(|(s, c)| (old_to_new[s] != usize::MAX).then(|| (old_to_new[s], c)))
                .collect();
            rr_conflict_states = rr_conflict_states
                .into_iter()
                .filter_map(|(s, c)| (old_to_new[s] != usize::MAX).then(|| (old_to_new[s], c)))
                .collect();
            n_sr_conflicts = sr_conflict_states.iter().map(|&(_, c)| c).sum();
            n_rr_conflicts = rr_conflict_states.iter().map(|&(_, c)| c).sum();
        }
    }

    // Build final goto map after any state splitting/pruning (`step 8` uses this)
    let mut goto_from = Vec::new();
    let mut goto_to = Vec::new();
    let mut goto_map = vec![0usize; nnterms + 1];
    for v in 0..nnterms {
        goto_map[v] = goto_from.len();
        let sym = ntok + v;
        for s in 0..nstates {
            if let Some(t) = states[s].transitions.iter().find(|t| !t.disabled && t.sym == sym) {
                goto_from.push(s);
                goto_to.push(t.target);
            }
        }
    }
    goto_map[nnterms] = goto_from.len();

    // 8. Pack tables (matches tables.c)
    let nvectors = nstates + nnterms;
    let mut froms: Vec<Vec<i32>> = vec![Vec::new(); nvectors];
    let mut tos: Vec<Vec<i32>> = vec![Vec::new(); nvectors];
    let mut conflict_tos: Vec<Vec<i32>> = vec![Vec::new(); nvectors];
    let mut tally = vec![0usize; nvectors];
    let mut width = vec![0i32; nvectors];
    let mut yydefact = vec![0i32; nstates];
    let mut conflict_list: Vec<i32> = vec![0];
    let err_tok_num = st.contents[st.symbols[st.errtoken_sym].content_id].number.unwrap();
    let nondet = st.cfg.nondeterministic_parser;

    for s in 0..nstates {
        let mut actrow = vec![0i32; ntok];
        let mut conflrow = vec![0i32; ntok];
        let mut conflicted = false;

        if !states[s].reductions.lookaheads.is_empty() {
            let r_cnt = states[s].reductions.rules.len();
            for ri in (0..r_cnt).rev() {
                let r_num = states[s].reductions.rules[ri];
                let action_val = -(r_num as i32) - 1;
                for j in 0..ntok {
                    if bs_test(&states[s].reductions.lookaheads[ri], j) {
                        if actrow[j] != 0 {
                            conflicted = true;
                            conflrow[j] = 1;
                        }
                        actrow[j] = action_val;
                    }
                }
            }
        }

        let mut nodefault = default_red_only_accept && !states[s].consistent;
        for tr in &states[s].transitions {
            if !tr.disabled && tr.sym < ntok {
                if actrow[tr.sym] != 0 {
                    conflicted = true;
                    conflrow[tr.sym] = 1;
                }
                actrow[tr.sym] = tr.target as i32;
                if tr.sym == err_tok_num {
                    nodefault = true;
                }
            }
        }
        for &etok in &states[s].errs {
            actrow[etok] = ACTION_NUMBER_MINIMUM;
        }
        if default_red_mode != b"most" && !states[s].consistent {
            nodefault = true;
        }

        let mut default_red: Option<usize> = None;
        if !states[s].reductions.rules.is_empty() && !nodefault {
            if states[s].consistent {
                default_red = Some(states[s].reductions.rules[0]);
            } else {
                let mut best_cnt = 0usize;
                for &r_num in &states[s].reductions.rules {
                    let target_act = -(r_num as i32) - 1;
                    let cnt = actrow.iter().filter(|&&a| a == target_act).count();
                    if cnt > best_cnt {
                        best_cnt = cnt;
                        default_red = Some(r_num);
                    }
                }
                if let Some(dr) = default_red {
                    let target_act = -(dr as i32) - 1;
                    for j in 0..ntok {
                        if actrow[j] == target_act && !(nondet && conflrow[j] != 0) {
                            actrow[j] = 0;
                        }
                    }
                }
            }
        }
        if default_red.is_none() {
            for a in &mut actrow {
                if *a == ACTION_NUMBER_MINIMUM {
                    *a = 0;
                }
            }
        }

        if nondet && conflicted {
            for j in 0..ntok {
                if conflrow[j] != 0 {
                    let head = conflict_list.len();
                    conflrow[j] = head as i32;
                    for (ri, &r_num) in states[s].reductions.rules.iter().enumerate() {
                        let la = &states[s].reductions.lookaheads[ri];
                        if !la.is_empty() && bs_test(la, j) && actrow[j] != -(r_num as i32) - 1 {
                            conflict_list.push((r_num + 1) as i32);
                        }
                    }
                    let count = conflict_list.len() - head;
                    conflict_list.push(0);
                    let _ = bison_conflict_range(head, count + 1, conflict_list.len());
                }
            }
        }

        yydefact[s] = default_red.map(|r| (r + 1) as i32).unwrap_or(0);
        if nondet {
            for r in &mut rule_useful_in_parser {
                *r = true;
            }
        } else {
            for &a in &actrow {
                if a < 0 && a != ACTION_NUMBER_MINIMUM {
                    rule_useful_in_parser[(-a - 1) as usize] = true;
                }
            }
            if let Some(dr) = default_red {
                rule_useful_in_parser[dr] = true;
            }
        }

        for j in 0..ntok {
            if actrow[j] != 0 {
                froms[s].push(j as i32);
                tos[s].push(actrow[j]);
                if nondet {
                    conflict_tos[s].push(conflrow[j]);
                }
            }
        }
        if !froms[s].is_empty() {
            tally[s] = froms[s].len();
            width[s] = froms[s][froms[s].len() - 1] - froms[s][0] + 1;
        }
    }

    let mut yydefgoto = vec![0i32; nnterms];
    for v in 0..nnterms {
        let begin = goto_map[v];
        let end = goto_map[v + 1];
        let mut def_s = 0usize;
        if begin != end {
            let mut counts = vec![0usize; nstates];
            for i in begin..end {
                counts[goto_to[i]] += 1;
            }
            let mut max = 0usize;
            for s in 0..nstates {
                if counts[s] > max {
                    max = counts[s];
                    def_s = s;
                }
            }
        }
        yydefgoto[v] = def_s as i32;
        let symno = nstates + v;
        for i in begin..end {
            if goto_to[i] != def_s {
                froms[symno].push(goto_from[i] as i32);
                tos[symno].push(goto_to[i] as i32);
            }
        }
        if !froms[symno].is_empty() {
            tally[symno] = froms[symno].len();
            width[symno] = froms[symno][froms[symno].len() - 1] - froms[symno][0] + 1;
        }
    }

    // sort_actions
    let mut order: Vec<usize> = Vec::new();
    for i in 0..nvectors {
        if tally[i] > 0 {
            let t = tally[i];
            let w = width[i];
            let mut j = order.len() as isize - 1;
            while j >= 0 && width[order[j as usize]] < w {
                j -= 1;
            }
            while j >= 0 && width[order[j as usize]] == w && tally[order[j as usize]] < t {
                j -= 1;
            }
            order.insert((j + 1) as usize, i);
        }
    }

    // pack_table
    let mut base = vec![BASE_MINIMUM; nvectors];
    let mut table = vec![0i32; 32768];
    let mut conflict_table = vec![0i32; 32768];
    let mut check = vec![-1i32; 32768];
    let mut pos_set: BTreeSet<i32> = BTreeSet::new();
    let mut lowzero = 0usize;
    let mut high = 0usize;

    for idx_in_order in 0..order.len() {
        let vec_id = order[idx_in_order];
        // matching_state check
        let mut matched: Option<usize> = None;
        if vec_id < nstates {
            let t = tally[vec_id];
            let w = width[vec_id];
            let has_confl = !conflict_tos[vec_id].is_empty()
                && conflict_tos[vec_id].iter().any(|&c| c != 0);
            if !has_confl {
                for prev in (0..idx_in_order).rev() {
                    let j = order[prev];
                    if width[j] != w || tally[j] != t {
                        break;
                    }
                    let mut same = true;
                    for k in 0..t {
                        if tos[j][k] != tos[vec_id][k]
                            || froms[j][k] != froms[vec_id][k]
                            || (!conflict_tos[j].is_empty() && conflict_tos[j][k] != 0)
                        {
                            same = false;
                            break;
                        }
                    }
                    if same {
                        matched = Some(j);
                        break;
                    }
                }
            }
        }
        let place = if let Some(ms) = matched {
            base[ms]
        } else {
            let from = &froms[vec_id];
            let to = &tos[vec_id];
            let cto = &conflict_tos[vec_id];
            let mut res = (lowzero as i32) - from[0];
            loop {
                let mut ok = !pos_set.contains(&res);
                if ok {
                    for &f in from {
                        let desired = (res + f) as usize;
                        if desired >= table.len() {
                            let new_len = (desired + 1).next_power_of_two().max(table.len() * 2);
                            table.resize(new_len, 0);
                            conflict_table.resize(new_len, 0);
                            check.resize(new_len, -1);
                        }
                        if bison_pack_slot(res as isize, f as usize, table.len()) != Some(desired)
                            || table[desired] != 0
                        {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    for k in 0..from.len() {
                        let loc = (res + from[k]) as usize;
                        table[loc] = to[k];
                        if nondet && !cto.is_empty() {
                            conflict_table[loc] = cto[k];
                        }
                        check[loc] = from[k];
                        if loc > high {
                            high = loc;
                        }
                    }
                    while lowzero < table.len() && table[lowzero] != 0 {
                        lowzero += 1;
                    }
                    break res;
                }
                res += 1;
            }
        };
        pos_set.insert(place);
        base[vec_id] = place;
    }

    let pact_ninf = table_ninf_remap(&mut base, nvectors, BASE_MINIMUM);
    let table_ninf = table_ninf_remap(&mut table, high + 1, ACTION_NUMBER_MINIMUM);
    let pact = base[..nstates].to_vec();
    let pgoto = base[nstates..nvectors].to_vec();

    Ok(Automaton {
        nnterms,
        nrules,
        ritem,
        item_to_rule,
        rule_rhs_offsets,
        derives,
        nullable,
        states,
        final_state,
        n_sr_conflicts,
        n_rr_conflicts,
        sr_conflict_states,
        rr_conflict_states,
        yydefact,
        yydefgoto,
        pact,
        pact_ninf,
        pgoto,
        table: table[..=high].to_vec(),
        table_ninf,
        check: check[..=high].to_vec(),
        high,
        conflict_table: conflict_table[..=high].to_vec(),
        conflict_list,
        unused_tokens,
        rule_useful_in_parser,
    })
}

fn table_ninf_remap(tab: &mut [i32], size: usize, ninf: i32) -> i32 {
    let mut res = 0i32;
    for &v in &tab[..size] {
        if v < res && v != ninf {
            res = v;
        }
    }
    res -= 1;
    for v in &mut tab[..size] {
        if *v == ninf {
            *v = res;
        }
    }
    res
}

fn compute_lalr_lookaheads(
    ntok: usize,
    nnterms: usize,
    ritem: &[i32],
    rule_rhs_offsets: &[usize],
    derives: &[Vec<usize>],
    nullable: &[bool],
    default_red_only_accept: bool,
    states: &mut [LrState],
) -> (Vec<usize>, Vec<usize>, Vec<usize>, Vec<Vec<u64>>) {
    let nw_tok = bitset_words(ntok);
    for s in 0..states.len() {
        let r_cnt = states[s].reductions.rules.len();
        let has_shift = states[s].transitions.iter().any(|t| t.sym < ntok);
        let consistent = !(r_cnt > 1
            || (r_cnt == 1 && has_shift)
            || (r_cnt == 1 && states[s].reductions.rules[0] != 0 && default_red_only_accept));
        states[s].consistent = consistent;
        if !consistent && r_cnt > 0 {
            states[s].reductions.lookaheads = vec![vec![0u64; nw_tok]; r_cnt];
        } else {
            states[s].reductions.lookaheads.clear();
        }
    }

    let nstates_lalr = states.len();
    let mut goto_from = Vec::new();
    let mut goto_to = Vec::new();
    let mut goto_map = vec![0usize; nnterms + 1];
    for v in 0..nnterms {
        goto_map[v] = goto_from.len();
        let sym = ntok + v;
        for s in 0..nstates_lalr {
            if let Some(t) = states[s].transitions.iter().find(|t| t.sym == sym) {
                goto_from.push(s);
                goto_to.push(t.target);
            }
        }
    }
    goto_map[nnterms] = goto_from.len();
    let ngotos = goto_from.len();

    let map_goto = |src: usize, sym: usize| -> usize {
        let begin = goto_map[sym - ntok];
        let end = goto_map[sym - ntok + 1];
        goto_from[begin..end]
            .binary_search(&src)
            .map(|off| begin + off)
            .unwrap()
    };

    let mut goto_follows = vec![vec![0u64; nw_tok]; ngotos];
    let mut reads_adj = vec![Vec::new(); ngotos];
    for g in 0..ngotos {
        let dst = goto_to[g];
        for t in &states[dst].transitions {
            if t.sym < ntok {
                bs_set(&mut goto_follows[g], t.sym);
            } else if nullable[t.sym - ntok] {
                let g2 = map_goto(dst, t.sym);
                reads_adj[g].push(g2);
            }
        }
    }
    relation_digraph(&reads_adj, &mut goto_follows);

    let mut includes_adj = vec![Vec::new(); ngotos];
    let mut lookback: BTreeMap<(usize, usize), Vec<usize>> = BTreeMap::new();
    for g in 0..ngotos {
        let src = goto_from[g];
        let dst = goto_to[g];
        let var = states[dst].accessing_symbol - ntok;
        for &r in &derives[var] {
            let mut path = vec![src];
            let mut cur = src;
            let mut idx = rule_rhs_offsets[r];
            while ritem[idx] >= 0 {
                let sym = ritem[idx] as usize;
                cur = states[cur]
                    .transitions
                    .iter()
                    .find(|t| t.sym == sym)
                    .unwrap()
                    .target;
                path.push(cur);
                idx += 1;
            }
            if !states[cur].consistent {
                if let Some(ri) = states[cur].reductions.rules.iter().position(|&rr| rr == r) {
                    lookback.entry((cur, ri)).or_default().push(g);
                }
            }
            let rhs_len = path.len() - 1;
            let mut p = rhs_len as isize - 1;
            while p >= 0 {
                let sym = ritem[rule_rhs_offsets[r] + p as usize] as usize;
                if sym < ntok {
                    break;
                }
                let g2 = map_goto(path[p as usize], sym);
                if !includes_adj[g2].contains(&g) {
                    includes_adj[g2].push(g);
                }
                if !nullable[sym - ntok] {
                    break;
                }
                p -= 1;
            }
        }
    }
    relation_digraph(&includes_adj, &mut goto_follows);

    for ((s, ri), gotos) in lookback {
        for g in gotos {
            bs_or(&mut states[s].reductions.lookaheads[ri], &goto_follows[g]);
        }
    }

    (goto_map, goto_from, goto_to, goto_follows)
}

pub(crate) fn relation_digraph(adj: &[Vec<usize>], sets: &mut [Vec<u64>]) {
    let n = adj.len();
    let mut index = vec![0usize; n];
    let mut stack = Vec::with_capacity(n);
    for i in 0..n {
        if index[i] == 0 && !adj[i].is_empty() {
            traverse_scc(i, adj, sets, &mut index, &mut stack);
        }
    }
}

fn traverse_scc(
    x: usize,
    adj: &[Vec<usize>],
    sets: &mut [Vec<u64>],
    index: &mut [usize],
    stack: &mut Vec<usize>,
) {
    stack.push(x);
    let d = stack.len();
    index[x] = d;

    for &y in &adj[x] {
        if index[y] == 0 {
            traverse_scc(y, adj, sets, index, stack);
        }
        if index[y] < index[x] {
            index[x] = index[y];
        }
        let fy = sets[y].clone();
        bs_or(&mut sets[x], &fy);
    }

    if index[x] == d {
        loop {
            let z = stack.pop().unwrap();
            index[z] = usize::MAX;
            if z != x {
                sets[z] = sets[x].clone();
            } else {
                break;
            }
        }
    }
}

// ---------- Output Muscles, Skeleton Expansion, Reports ----------

struct OutputNames {
    dir_prefix: Vec<u8>,
    all_but_ext: Vec<u8>,
    parser_file: Vec<u8>,
    header_file: Option<Vec<u8>>,
    verbose_file: Option<Vec<u8>>,
    graph_file: Option<Vec<u8>>,
    xml_file: Option<Vec<u8>>,
    html_file: Option<Vec<u8>>,
    skeleton: Vec<u8>,
}

fn split_file_name(name: &[u8]) -> (usize, Option<usize>, Option<usize>) {
    let base = name.iter().rposition(|&b| b == b'/').map(|p| p + 1).unwrap_or(0);
    let ext = name[base..].iter().rposition(|&b| b == b'.').map(|p| base + p);
    let tab = if let Some(ep) = ext {
        let stem = &name[base..ep];
        if stem.ends_with(b".tab") || stem.ends_with(b"_tab") {
            if stem.len() > 4 {
                Some(ep - 4)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    (base, tab, ext)
}

fn compute_output_names(st: &BisonState) -> OutputNames {
    let lang = st.cfg.language.to_ascii_lowercase();
    let (def_skel, def_src_ext, def_hdr_ext) = match lang.as_slice() {
        b"c++" => (b"c++-skel.m4".as_slice(), b".cc".as_slice(), b".hh".as_slice()),
        b"d" => (b"d-skel.m4".as_slice(), b".d".as_slice(), b".d".as_slice()),
        b"java" => (b"java-skel.m4".as_slice(), b".java".as_slice(), b".java".as_slice()),
        _ => (b"c-skel.m4".as_slice(), b".c".as_slice(), b".h".as_slice()),
    };
    let skeleton = st
        .cfg
        .skeleton
        .clone()
        .unwrap_or_else(|| def_skel.to_vec());

    let (dir_prefix, all_but_tab_ext, all_but_ext, src_ext, header_ext) =
        if let Some(ref out) = st.cfg.spec_outfile {
            let (base, tab, ext) = split_file_name(out);
            let dp = out[..base].to_vec();
            let abe = ext.map(|e| out[..e].to_vec()).unwrap_or_else(|| out.clone());
            let abte = tab
                .or(ext)
                .map(|e| out[..e].to_vec())
                .unwrap_or_else(|| out.clone());
            let se = ext.map(|e| out[e..].to_vec()).unwrap_or_else(|| def_src_ext.to_vec());
            let he: Vec<u8> = se
                .iter()
                .map(|&b| match b {
                    b'c' => b'h',
                    b'C' => b'H',
                    other => other,
                })
                .collect();
            (dp, abte, abe, se, he)
        } else {
            let (base, tab, ext) = split_file_name(&st.grammar_file);
            let gf_ext = ext.map(|e| &st.grammar_file[e..]).unwrap_or(b"");
            let (dp, abte) = if let Some(ref pfx) = st.cfg.spec_file_prefix {
                let pbase = pfx.iter().rposition(|&b| b == b'/').map(|p| p + 1).unwrap_or(0);
                (pfx[..pbase].to_vec(), pfx.clone())
            } else if st.cfg.yacc_flag {
                (Vec::new(), b"y".to_vec())
            } else {
                let end = tab.or(ext).unwrap_or(st.grammar_file.len());
                (Vec::new(), st.grammar_file[base..end].to_vec())
            };
            let mut abe = abte.clone();
            if lang != b"java" {
                abe.extend_from_slice(b".tab");
            }
            let (se, he) = if st.cfg.yacc_flag || gf_ext == b".y" || gf_ext.is_empty() {
                (def_src_ext.to_vec(), def_hdr_ext.to_vec())
            } else {
                let se: Vec<u8> = gf_ext
                    .iter()
                    .map(|&b| match b {
                        b'y' => b'c',
                        b'Y' => b'C',
                        o => o,
                    })
                    .collect();
                let he: Vec<u8> = gf_ext
                    .iter()
                    .map(|&b| match b {
                        b'y' => b'h',
                        b'Y' => b'H',
                        o => o,
                    })
                    .collect();
                (se, he)
            };
            (dp, abte, abe, se, he)
        };

    let parser_file = st.cfg.spec_outfile.clone().unwrap_or_else(|| {
        let mut p = all_but_ext.clone();
        p.extend_from_slice(&src_ext);
        p
    });
    let header_file = if st.cfg.header_flag {
        Some(st.cfg.spec_header_file.clone().unwrap_or_else(|| {
            let mut p = all_but_ext.clone();
            p.extend_from_slice(&header_ext);
            p
        }))
    } else {
        None
    };
    let verbose_file = if st.cfg.has_report() || st.cfg.verbose_flag {
        Some(st.cfg.spec_verbose_file.clone().unwrap_or_else(|| {
            let mut p = all_but_tab_ext.clone();
            p.extend_from_slice(b".output");
            p
        }))
    } else {
        None
    };
    let graph_file = if st.cfg.graph_flag {
        Some(st.cfg.spec_graph_file.clone().unwrap_or_else(|| {
            let mut p = all_but_tab_ext.clone();
            p.extend_from_slice(b".gv");
            p
        }))
    } else {
        None
    };
    let xml_file = if st.cfg.xml_flag || st.cfg.html_flag {
        Some(st.cfg.spec_xml_file.clone().unwrap_or_else(|| {
            let mut p = all_but_tab_ext.clone();
            p.extend_from_slice(b".xml");
            p
        }))
    } else {
        None
    };
    let html_file = if st.cfg.html_flag {
        Some(st.cfg.spec_html_file.clone().unwrap_or_else(|| {
            let mut p = all_but_tab_ext.clone();
            p.extend_from_slice(b".html");
            p
        }))
    } else {
        None
    };

    OutputNames {
        dir_prefix,
        all_but_ext,
        parser_file,
        header_file,
        verbose_file,
        graph_file,
        xml_file,
        html_file,
        skeleton,
    }
}

fn format_int_table(name: &[u8], data: &[i32], first: i32, begin: usize, end: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut min = first;
    let mut max = first;
    let mut body = format!("{first:6}").into_bytes();
    let mut j = 1usize;
    for &val in &data[begin..end] {
        body.push(b',');
        if j >= 10 {
            body.extend_from_slice(b"\n  ");
            j = 1;
        } else {
            j += 1;
        }
        body.extend_from_slice(format!("{val:6}").as_bytes());
        if val < min {
            min = val;
        }
        if val > max {
            max = val;
        }
    }
    let mut min_k = name.to_vec();
    min_k.extend_from_slice(b"_min");
    let mut max_k = name.to_vec();
    max_k.extend_from_slice(b"_max");
    vec![
        (name.to_vec(), body),
        (min_k, format!("{min}").into_bytes()),
        (max_k, format!("{max}").into_bytes()),
    ]
}

fn symbol_tag_for_parser(st: &BisonState, sym_idx: usize) -> &[u8] {
    if let Some(eof) = st.eoftoken_sym {
        let eof_is_user = st.symbols[eof]
            .alias
            .is_none_or(|a| st.symbols[a].tag != b"$end");
        if !eof_is_user && st.symbols[sym_idx].content_id == st.symbols[eof].content_id {
            return b"\"end of file\"";
        }
    }
    if st.symbols[sym_idx].content_id == st.symbols[st.undeftoken_sym].content_id {
        return b"\"invalid token\"";
    }
    &st.symbols[sym_idx].tag
}

fn prepare_symbol_names_muscle(st: &mut BisonState, muscle_name: &[u8]) {
    let quote = muscle_name == b"tname";
    let mut col = 2usize;
    let mut out = Vec::new();
    let mut has_translations = false;
    for i in 0..st.nsyms {
        let s = st.packed_syms[i];
        let tag = symbol_tag_for_parser(st, s);
        let translatable = !quote && st.symbols[s].translatable;
        if translatable {
            has_translations = true;
        }
        let cp = if tag.starts_with(b"\"") && !quote {
            escape_trigraphs_only(tag)
        } else {
            c_escape_str(tag, true)
        };
        let width = cp.len() + 2 + if translatable { 4 } else { 0 };
        if col + width > 75 {
            out.extend_from_slice(b"\n ");
            col = 1;
        }
        if i > 0 {
            out.push(b' ');
        }
        if translatable {
            out.extend_from_slice(b"]b4_symbol_translate([");
        }
        out.extend_from_slice(&m4_escape_bytes(&cp));
        if translatable {
            out.extend_from_slice(b"])[");
        }
        out.push(b',');
        col += width;
    }
    out.extend_from_slice(b" ]b4_null[");
    st.muscle_insert(muscle_name, &out);
    st.muscle_insert(
        b"has_translations_flag",
        if has_translations { b"1" } else { b"0" },
    );
}

fn escape_trigraphs_only(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if i + 2 < s.len()
            && s[i] == b'?'
            && s[i + 1] == b'?'
            && matches!(
                s[i + 2],
                b'!' | b'\'' | b'(' | b')' | b'-' | b'/' | b'<' | b'=' | b'>'
            )
        {
            out.extend_from_slice(b"?\"\"?");
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

fn prepare_muscles(st: &mut BisonState, auto: &Automaton, names: &OutputNames, datadir: &[u8]) {
    st.muscle_percent_define_use(b"lr.keep-unreachable-state");
    st.muscle_percent_define_use(b"lr.type");
    st.muscle_percent_define_use(b"lr.default-reduction");
    let pre = st.pre_prologue.clone();
    for (tr, loc) in pre {
        st.muscle_code_grow(b"pre_prologue", &tr, &loc);
    }
    let post = st.post_prologue.clone();
    for (tr, loc) in post {
        st.muscle_code_grow(b"post_prologue", &tr, &loc);
    }
    let umem = st.union_members.clone();
    for (tr, loc) in umem {
        st.muscle_code_grow(b"union_members", &tr, &loc);
    }
    if let Some((ep, loc)) = st.epilogue.clone() {
        st.muscle_code_grow(b"epilogue", &ep, &loc);
    }
    if !st.percent_code_quals.is_empty() {
        let mut qlist = Vec::new();
        for (i, (q, qloc)) in st.percent_code_quals.iter().enumerate() {
            if i > 0 {
                qlist.push(b',');
            }
            let enc = encode_loc(&st.cfg.file_prefix_map, qloc);
            qlist.extend_from_slice(b"[[[[");
            qlist.extend_from_slice(&m4_escape_bytes(q));
            qlist.extend_from_slice(b"]], ");
            qlist.extend_from_slice(&enc);
            qlist.extend_from_slice(b"]]");
        }
        st.muscle_insert(b"percent_code_user_qualifiers", &qlist);
    }
    if !st.percent_define_user_vars.is_empty() {
        let mut dlist = Vec::new();
        for (i, (var, vloc)) in st.percent_define_user_vars.iter().enumerate() {
            if i > 0 {
                dlist.push(b',');
            }
            let enc = encode_loc(&st.cfg.file_prefix_map, vloc);
            dlist.extend_from_slice(b"[[[[");
            dlist.extend_from_slice(&m4_escape_bytes(var));
            dlist.extend_from_slice(b"]], ");
            dlist.extend_from_slice(&enc);
            dlist.extend_from_slice(b"]]");
        }
        st.muscle_insert(b"percent_define_user_variables", &dlist);
    }
    if !st.parse_params.is_empty() {
        let mut plist = Vec::new();
        for (i, (p, _)) in st.parse_params.iter().enumerate() {
            if i > 0 {
                plist.extend_from_slice(b",\n");
            }
            let name = extract_param_name(p);
            plist.push(b'[');
            plist.extend_from_slice(&m4_quote_escaped(p));
            plist.extend_from_slice(b", ");
            plist.extend_from_slice(&m4_quote_escaped(name));
            plist.push(b']');
        }
        st.muscle_insert(b"parse_param", &plist);
    }
    if !st.lex_params.is_empty() {
        let mut llist = Vec::new();
        for (i, (p, _)) in st.lex_params.iter().enumerate() {
            if i > 0 {
                llist.extend_from_slice(b",\n");
            }
            let name = extract_param_name(p);
            llist.push(b'[');
            llist.extend_from_slice(&m4_quote_escaped(p));
            llist.extend_from_slice(b", ");
            llist.extend_from_slice(&m4_quote_escaped(name));
            llist.push(b']');
        }
        st.muscle_insert(b"lex_param", &llist);
    }

    st.muscle_insert(b"union_seen", if st.union_seen { b"1" } else { b"0" });
    prepare_symbol_names_muscle(st, b"tname");
    prepare_symbol_names_muscle(st, b"symbol_names");
    if (0..st.ntokens).any(|i| st.symbols[st.packed_syms[i]].translatable) {
        let flags: Vec<i32> = (0..st.ntokens)
            .map(|i| {
                if st.symbols[st.packed_syms[i]].translatable {
                    1
                } else {
                    0
                }
            })
            .collect();
        for (k, v) in format_int_table(b"translatable", &flags, flags[0], 1, flags.len()) {
            st.muscle_insert(&k, &v);
        }
    }
    st.muscle_insert(b"tokens_number", format!("{}", st.ntokens).as_bytes());
    st.muscle_insert(b"nterms_number", format!("{}", st.nnterms).as_bytes());
    st.muscle_insert(b"symbols_number", format!("{}", st.nsyms).as_bytes());
    st.muscle_insert(b"code_max", format!("{}", st.max_code).as_bytes());

    let trans_i32: Vec<i32> = st.token_translations.iter().map(|&x| x as i32).collect();
    for (k, v) in format_int_table(b"translate", &trans_i32, trans_i32[0], 1, trans_i32.len()) {
        st.muscle_insert(&k, &v);
    }

    let toknums: Vec<i32> = (0..st.ntokens)
        .map(|i| {
            st.contents[st.symbols[st.packed_syms[i]].content_id]
                .code
                .unwrap_or(0)
        })
        .collect();
    for (k, v) in format_int_table(b"toknum", &toknums, toknums[0], 1, toknums.len()) {
        st.muscle_insert(&k, &v);
    }

    // Rules tables
    let nrules = auto.nrules;
    let nritems = auto.ritem.len();
    let mut prhs = vec![0i32; nrules];
    let mut rline = vec![0i32; nrules];
    let mut r1 = vec![0i32; nrules];
    let mut r2 = vec![0i32; nrules];
    let mut dprec = vec![0i32; nrules];
    let mut merger = vec![0i32; nrules];
    let mut immediate = vec![0i32; nrules];
    for r in 0..nrules {
        prhs[r] = auto.rule_rhs_offsets[r] as i32;
        rline[r] = st.rules[r].rhs_loc.start.line as i32;
        r1[r] = st.rules[r].lhs as i32;
        r2[r] = st.rules[r].rhs.len() as i32;
        dprec[r] = st.rules[r].dprec;
        merger[r] = st.rules[r].merger;
        immediate[r] = if st.rules[r].is_predicate { 1 } else { 0 };
    }
    let rhs_i32: Vec<i32> = auto.ritem.iter().map(|&v| if v < 0 { -1 } else { v }).collect();
    for (k, v) in format_int_table(b"rhs", &rhs_i32, rhs_i32[0], 1, nritems) {
        st.muscle_insert(&k, &v);
    }
    for (tbl_name, arr) in [
        (b"prhs".as_slice(), &prhs),
        (b"rline".as_slice(), &rline),
        (b"r1".as_slice(), &r1),
        (b"r2".as_slice(), &r2),
        (b"dprec".as_slice(), &dprec),
        (b"merger".as_slice(), &merger),
        (b"immediate".as_slice(), &immediate),
    ] {
        for (k, v) in format_int_table(tbl_name, arr, 0, 0, arr.len()) {
            st.muscle_insert(&k, &v);
        }
    }
    st.muscle_insert(b"rules_number", format!("{nrules}").as_bytes());
    st.muscle_insert(
        b"max_left_semantic_context",
        format!("{}", st.max_left_semantic_context).as_bytes(),
    );

    // States tables
    let stos: Vec<i32> = auto.states.iter().map(|s| s.accessing_symbol as i32).collect();
    for (k, v) in format_int_table(b"stos", &stos, stos[0], 1, stos.len()) {
        st.muscle_insert(&k, &v);
    }
    st.muscle_insert(b"last", format!("{}", auto.high).as_bytes());
    st.muscle_insert(b"final_state_number", format!("{}", auto.final_state).as_bytes());
    st.muscle_insert(b"states_number", format!("{}", auto.states.len()).as_bytes());

    // Action tables
    for (k, v) in format_int_table(b"defact", &auto.yydefact, auto.yydefact[0], 1, auto.yydefact.len()) {
        st.muscle_insert(&k, &v);
    }
    for (k, v) in format_int_table(b"defgoto", &auto.yydefgoto, auto.yydefgoto[0], 1, auto.yydefgoto.len()) {
        st.muscle_insert(&k, &v);
    }
    for (k, v) in format_int_table(b"pact", &auto.pact, auto.pact[0], 1, auto.pact.len()) {
        st.muscle_insert(&k, &v);
    }
    st.muscle_insert(b"pact_ninf", format!("{}", auto.pact_ninf).as_bytes());
    for (k, v) in format_int_table(b"pgoto", &auto.pgoto, auto.pgoto[0], 1, auto.pgoto.len()) {
        st.muscle_insert(&k, &v);
    }
    for (k, v) in format_int_table(b"table", &auto.table, auto.table[0], 1, auto.table.len()) {
        st.muscle_insert(&k, &v);
    }
    st.muscle_insert(b"table_ninf", format!("{}", auto.table_ninf).as_bytes());
    for (k, v) in format_int_table(b"check", &auto.check, auto.check[0], 1, auto.check.len()) {
        st.muscle_insert(&k, &v);
    }
    for (k, v) in format_int_table(
        b"conflict_list_heads",
        &auto.conflict_table,
        auto.conflict_table[0],
        1,
        auto.conflict_table.len(),
    ) {
        st.muscle_insert(&k, &v);
    }
    for (k, v) in format_int_table(
        b"conflicting_rules",
        &auto.conflict_list,
        0,
        1,
        auto.conflict_list.len(),
    ) {
        st.muscle_insert(&k, &v);
    }

    // Symbol definitions
    for i in st.ntokens..(st.nsyms + st.nuseless_nonterminals) {
        let mapped = st.nterm_map.get(i - st.ntokens).copied().unwrap_or(i);
        let key = format!("symbol(orig {i}, number)");
        st.muscle_insert(key.as_bytes(), format!("{mapped}").as_bytes());
    }
    for i in 0..st.nsyms {
        let s = st.packed_syms[i];
        let id = st.symbol_id_get(s).map(|x| x.to_vec());
        let tag = symbol_tag_for_parser(st, s).to_vec();
        let cid = st.symbols[s].content_id;
        let code = st.contents[cid].code.unwrap_or(-1);
        let num = st.contents[cid].number.unwrap_or(i);
        let ty = st.contents[cid].type_name.clone();

        st.muscle_insert(
            format!("symbol({i}, has_id)").as_bytes(),
            if id.is_some() { b"1" } else { b"0" },
        );
        st.muscle_insert(
            format!("symbol({i}, id)").as_bytes(),
            &m4_escape_bytes(id.as_deref().unwrap_or(b"")),
        );
        st.muscle_insert(format!("symbol({i}, tag)").as_bytes(), &m4_escape_bytes(&tag));
        st.muscle_insert(
            format!("symbol({i}, code)").as_bytes(),
            format!("{code}").as_bytes(),
        );
        st.muscle_insert(
            format!("symbol({i}, is_token)").as_bytes(),
            if i < st.ntokens { b"1" } else { b"0" },
        );
        st.muscle_insert(
            format!("symbol({i}, number)").as_bytes(),
            format!("{num}").as_bytes(),
        );
        st.muscle_insert(
            format!("symbol({i}, has_type)").as_bytes(),
            if ty.is_some() { b"1" } else { b"0" },
        );
        st.muscle_insert(
            format!("symbol({i}, type)").as_bytes(),
            &m4_escape_bytes(ty.as_deref().unwrap_or(b"")),
        );

        for (kind, pname) in [(CodePropKind::Destructor, "destructor"), (CodePropKind::Printer, "printer")] {
            if let Some(cp) = st.effective_code_prop(s, kind).cloned() {
                st.muscle_insert(format!("symbol({i}, has_{pname})").as_bytes(), b"1");
                let c_file = c_escape_str(&st.map_file_name(&cp.loc.start.file), true);
                st.muscle_insert(
                    format!("symbol({i}, {pname}_file)").as_bytes(),
                    &m4_escape_bytes(&c_file),
                );
                st.muscle_insert(
                    format!("symbol({i}, {pname}_line)").as_bytes(),
                    format!("{}", cp.loc.start.line).as_bytes(),
                );
                st.muscle_insert(
                    format!("symbol({i}, {pname}_loc)").as_bytes(),
                    &encode_loc(&st.cfg.file_prefix_map, &cp.loc),
                );
                let mut padded = vec![b' '; cp.loc.start.column.saturating_sub(1)];
                padded.extend_from_slice(&cp.translated);
                st.muscle_insert(format!("symbol({i}, {pname})").as_bytes(), &padded);
            } else {
                st.muscle_insert(format!("symbol({i}, has_{pname})").as_bytes(), b"0");
            }
        }
    }

    // Metadata / flags / file names
    st.muscle_insert(b"version_string", b"3.8.2");
    st.muscle_insert(b"version", format!("{}", format_strversion_int(b"3.8.2")).as_bytes());
    st.muscle_insert(
        b"required_version",
        format!("{}", st.required_version).as_bytes(),
    );
    st.muscle_insert(b"header_flag", if st.cfg.header_flag { b"1" } else { b"0" });
    st.muscle_insert(b"glr_flag", if st.cfg.glr_parser { b"1" } else { b"0" });
    st.muscle_insert(
        b"nondeterministic_flag",
        if st.cfg.nondeterministic_parser { b"1" } else { b"0" },
    );
    st.muscle_insert(b"synclines_flag", if !st.cfg.no_lines_flag { b"1" } else { b"0" });
    st.muscle_insert(b"tag_seen_flag", if st.tag_seen { b"1" } else { b"0" });
    st.muscle_insert(
        b"token_table_flag",
        if st.cfg.token_table_flag { b"1" } else { b"0" },
    );
    st.muscle_insert(b"use_push_for_pull_flag", b"0");
    st.muscle_insert(b"yacc_flag", if st.cfg.yacc_flag { b"1" } else { b"0" });
    if let Some(ref p) = st.cfg.spec_name_prefix {
        st.muscle_insert(b"prefix", &m4_escape_bytes(p));
    }
    st.muscle_insert(b"file_name_all_but_ext", &m4_escape_bytes(&names.all_but_ext));
    st.muscle_insert(b"dir_prefix", &m4_escape_bytes(&names.dir_prefix));
    let mapped_dp = st.map_file_name(&names.dir_prefix);
    st.muscle_insert(b"mapped_dir_prefix", &m4_escape_bytes(&mapped_dp));
    st.muscle_insert(b"parser_file_name", &m4_escape_bytes(&names.parser_file));
    let shf = names.header_file.as_deref().unwrap_or(b"");
    let mapped_shf = st.map_file_name(shf);
    st.muscle_insert(b"spec_header_file", &m4_escape_bytes(shf));
    st.muscle_insert(b"spec_mapped_header_file", &m4_escape_bytes(&mapped_shf));
    st.muscle_insert(
        b"spec_file_prefix",
        &m4_escape_bytes(st.cfg.spec_file_prefix.as_deref().unwrap_or(b"")),
    );
    st.muscle_insert(
        b"spec_graph_file",
        &m4_escape_bytes(names.graph_file.as_deref().unwrap_or(b"")),
    );
    st.muscle_insert(
        b"spec_name_prefix",
        &m4_escape_bytes(st.cfg.spec_name_prefix.as_deref().unwrap_or(b"")),
    );
    st.muscle_insert(
        b"spec_outfile",
        &m4_escape_bytes(st.cfg.spec_outfile.as_deref().unwrap_or(b"")),
    );
    st.muscle_insert(
        b"spec_verbose_file",
        &m4_escape_bytes(names.verbose_file.as_deref().unwrap_or(b"")),
    );
    let c_fname = c_escape_str(&st.map_file_name(&st.grammar_file), true);
    st.muscle_insert(b"file_name", &m4_escape_bytes(&c_fname));
    if st.cfg.skeleton.is_some() {
        let q = c_escape_str(&names.skeleton, true);
        st.muscle_insert(b"skeleton", &m4_escape_bytes(&q));
    }
    let mut skeldir = datadir.to_vec();
    if !skeldir.ends_with(b"/") {
        skeldir.push(b'/');
    }
    skeldir.extend_from_slice(b"skeletons");
    st.muscle_insert(b"skeletonsdir", &m4_escape_bytes(&skeldir));
    st.muscle_insert(b"pkgdatadir", &m4_escape_bytes(datadir));
}

fn extract_param_name(decl: &[u8]) -> &[u8] {
    let trimmed = decl.trim_ascii_end();
    let mut end = trimmed.len();
    while end > 0 && !matches!(trimmed[end - 1], b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9') {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && matches!(trimmed[start - 1], b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9') {
        start -= 1;
    }
    &trimmed[start..end]
}

fn build_muscles_m4_stream(st: &BisonState, auto: &Automaton) -> Vec<u8> {
    let mut out = Vec::with_capacity(16384);
    out.extend_from_slice(b"m4_init()\n");

    // b4_mergers
    out.extend_from_slice(b"m4_define([b4_mergers], \n[[");
    for (idx, m) in st.mergers.iter().enumerate() {
        let sym_num = st.contents[st.symbols[m.sym_idx].content_id]
            .number
            .unwrap_or(0);
        out.extend_from_slice(format!("]b4_call_merger([{}], [", idx + 1).as_bytes());
        out.extend_from_slice(&m4_escape_bytes(&m.name));
        out.extend_from_slice(format!("], [{sym_num}])[\n").as_bytes());
    }
    out.extend_from_slice(b"]])\n\n");

    // b4_symbol_numbers
    out.extend_from_slice(b"m4_define([b4_symbol_numbers],\n[");
    for i in 0..st.nsyms {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(format!("[{i}]").as_bytes());
    }
    out.extend_from_slice(b"])\n\n");

    // b4_type_names
    let mut grouped: BTreeMap<Option<Vec<u8>>, Vec<usize>> = BTreeMap::new();
    for i in 0..st.nsyms {
        let s = st.packed_syms[i];
        let cid = st.symbols[s].content_id;
        grouped
            .entry(st.contents[cid].type_name.clone())
            .or_default()
            .push(i);
    }
    out.extend_from_slice(b"m4_define([b4_type_names],\n[");
    for (gi, (_, nums)) in grouped.iter().enumerate() {
        if gi > 0 {
            out.extend_from_slice(b",\n");
        }
        out.push(b'[');
        for (ni, &n) in nums.iter().enumerate() {
            if ni > 0 {
                out.extend_from_slice(b", ");
            }
            out.extend_from_slice(format!("{n}").as_bytes());
        }
        out.push(b']');
    }
    out.extend_from_slice(b"])\n\n");

    if st.start_sw_pairs.len() > 1 {
        out.extend_from_slice(b"m4_define([b4_start_symbols],\n[");
        for (idx, &(s_sym, sw_sym)) in st.start_sw_pairs.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b", ");
            }
            let s_num = st.contents[st.symbols[s_sym].content_id].number.unwrap_or(0);
            let sw_num = st.contents[st.symbols[sw_sym].content_id].number.unwrap_or(0);
            out.extend_from_slice(format!("[{s_num}, {sw_num}]").as_bytes());
        }
        out.extend_from_slice(b"])\n\n");
    }

    // b4_actions
    out.extend_from_slice(b"m4_define([b4_actions], \n[");
    for r in 0..auto.nrules {
        let rule = &st.rules[r];
        if let Some(ref act) = rule.action {
            let mac = if rule.is_predicate {
                b"b4_predicate_case".as_slice()
            } else {
                b"b4_case".as_slice()
            };
            out.extend_from_slice(mac);
            out.extend_from_slice(format!("({}, [", r + 1).as_bytes());
            if !st.cfg.no_lines_flag && rule.action_loc.start.line > 0 {
                out.extend_from_slice(b"b4_syncline(");
                out.extend_from_slice(format!("{}, ", rule.action_loc.start.line).as_bytes());
                let mapped = st.map_file_name(&rule.action_loc.start.file);
                let c_q = c_escape_str(&mapped, true);
                out.extend_from_slice(&m4_quote_escaped(&c_q));
                out.extend_from_slice(b")dnl\n");
            }
            out.push(b'[');
            out.resize(out.len() + rule.action_loc.start.column.saturating_sub(1), b' ');
            out.extend_from_slice(act);
            out.extend_from_slice(b"]],\n[[");
            out.extend_from_slice(&m4_escape_bytes(&st.symbols[rule.lhs_sym].tag));
            out.push(b':');
            if rule.rhs.is_empty() {
                out.extend_from_slice(b" %empty");
            } else {
                for &rs in &rule.rhs {
                    out.push(b' ');
                    out.extend_from_slice(&m4_escape_bytes(&st.symbols[rs].tag));
                }
            }
            out.extend_from_slice(b"]])\n\n");
        }
    }
    out.extend_from_slice(b"])\n\n");

    for entry in &st.muscles {
        out.extend_from_slice(b"m4_define([b4_");
        out.extend_from_slice(&m4_escape_bytes(&entry.key));
        out.extend_from_slice(b"],\n[[");
        out.extend_from_slice(&entry.value);
        out.extend_from_slice(b"]])\n\n\n");
    }
    out
}

fn scan_skel(
    sys: &mut dyn Sys,
    cfg: &Config,
    grammar_file: &[u8],
    diag: &mut DiagState,
    outputs: &mut OutputRegistry,
    m4_out: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ()> {
    let mut files: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut cur_name: Option<Vec<u8>> = None;
    let mut cur_buf: Vec<u8> = Vec::new();
    let mut out_lineno = 1usize;

    let mut i = 0usize;
    while i < m4_out.len() {
        let b = m4_out[i];
        if b != b'@' {
            if cur_name.is_some() {
                cur_buf.push(b);
                if b == b'\n' {
                    out_lineno += 1;
                }
            }
            i += 1;
            continue;
        }
        if m4_out[i..].starts_with(b"@@") {
            if cur_name.is_some() {
                cur_buf.push(b'@');
            }
            i += 2;
        } else if m4_out[i..].starts_with(b"@{") {
            if cur_name.is_some() {
                cur_buf.push(b'[');
            }
            i += 2;
        } else if m4_out[i..].starts_with(b"@}") {
            if cur_name.is_some() {
                cur_buf.push(b']');
            }
            i += 2;
        } else if m4_out[i..].starts_with(b"@'") || m4_out[i..].starts_with(b"@\n") {
            i += 2;
        } else if m4_out[i..].starts_with(b"@oline@") {
            if cur_name.is_some() {
                cur_buf.extend_from_slice(format!("{}", out_lineno + 1).as_bytes());
            }
            i += 7;
        } else if m4_out[i..].starts_with(b"@ofile@") {
            if let Some(ref name) = cur_name {
                let mapped = map_path_slice(&cfg.file_prefix_map, name);
                let c_q = c_escape_str(&mapped, false);
                cur_buf.extend_from_slice(&c_q);
            }
            i += 7;
        } else if m4_out[i..].starts_with(b"@output(") {
            let (args, next_i) = parse_at_args(b"@output", m4_out, i + 8, diag, sys)?;
            if args.is_empty() {
                diag.emit(
                    sys,
                    None,
                    DiagKind::Fatal,
                    false,
                    false,
                    b"too few arguments for @output directive in skeleton",
                );
                return Err(());
            }
            if args.len() > 2 {
                diag.emit(
                    sys,
                    None,
                    DiagKind::Fatal,
                    false,
                    false,
                    b"too many arguments for @output directive in skeleton",
                );
                return Err(());
            }
            if let Some(prev_name) = cur_name.take() {
                files.push((prev_name, core::mem::take(&mut cur_buf)));
            }
            let a0 = args.first().map(Vec::as_slice).unwrap_or(b"");
            let a1 = args.get(1).map(Vec::as_slice).unwrap_or(b"");
            let fname = xpath_join_bytes(a0, a1);
            if !fname.is_empty() {
                let _ = outputs.check_and_register(&fname, grammar_file, diag, sys);
                cur_name = Some(fname);
                out_lineno = 1;
            }
            i = next_i;
        } else if m4_out[i..].starts_with(b"@basename(") {
            let (args, next_i) = parse_at_args(b"@basename", m4_out, i + 10, diag, sys)?;
            if args.is_empty() {
                diag.emit(
                    sys,
                    None,
                    DiagKind::Fatal,
                    false,
                    false,
                    b"too few arguments for @basename directive in skeleton",
                );
                return Err(());
            }
            if args.len() > 1 {
                diag.emit(
                    sys,
                    None,
                    DiagKind::Fatal,
                    false,
                    false,
                    b"too many arguments for @basename directive in skeleton",
                );
                return Err(());
            }
            if cur_name.is_some() {
                if let Some(arg) = args.into_iter().next() {
                    let base = arg.rsplit(|&c| c == b'/').next().unwrap_or(&arg);
                    cur_buf.extend_from_slice(base);
                }
            }
            i = next_i;
        } else if m4_out[i..].starts_with(b"@complain(") {
            let (args, next_i) = parse_at_args(b"@complain", m4_out, i + 10, diag, sys)?;
            if args.len() < 4 {
                diag.emit(
                    sys,
                    None,
                    DiagKind::Fatal,
                    false,
                    false,
                    b"too few arguments for @complain directive in skeleton",
                );
                return Err(());
            }
            let kind = &args[0];
            let loc = if !args[1].is_empty() {
                parse_loc_strings(&args[1], &args[2])
            } else {
                None
            };
            let msg = format_complain_args(&args[3], &args[4..]);
            match kind.as_slice() {
                b"complain" => {
                    diag.emit(sys, loc.as_ref(), DiagKind::Error, false, true, &msg);
                }
                b"deprecated" => {
                    diag.emit(
                        sys,
                        loc.as_ref(),
                        DiagKind::Warn(WarnCat::Deprecated),
                        false,
                        true,
                        &msg,
                    );
                }
                b"fatal" => {
                    diag.emit(sys, loc.as_ref(), DiagKind::Fatal, false, true, &msg);
                    return Err(());
                }
                b"note" => {
                    diag.emit(sys, loc.as_ref(), DiagKind::Note, true, false, &msg);
                }
                b"warn" => {
                    diag.emit(
                        sys,
                        loc.as_ref(),
                        DiagKind::Warn(WarnCat::Other),
                        false,
                        true,
                        &msg,
                    );
                }
                other => {
                    let m = format!(
                        "invalid @complain kind in skeleton: {}",
                        String::from_utf8_lossy(other)
                    );
                    diag.emit(sys, None, DiagKind::Fatal, false, false, m.as_bytes());
                    return Err(());
                }
            }
            i = next_i;
        } else {
            let mut end = i + 1;
            while end < m4_out.len()
                && !matches!(
                    m4_out[end],
                    b'@' | b'{' | b'}' | b'\'' | b'(' | b'\n' | b',' | b')'
                )
            {
                end += 1;
            }
            let bad = &m4_out[i..end];
            let m = format!("invalid @ in skeleton: {}", String::from_utf8_lossy(bad));
            diag.emit(sys, None, DiagKind::Fatal, false, false, m.as_bytes());
            return Err(());
        }
    }
    if let Some(prev_name) = cur_name.take() {
        files.push((prev_name, cur_buf));
    }
    Ok(files)
}

fn xpath_join_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    if b.is_empty() {
        a.to_vec()
    } else if a.is_empty() || b.starts_with(b"/") {
        b.to_vec()
    } else {
        let mut out = a.to_vec();
        if !out.ends_with(b"/") {
            out.push(b'/');
        }
        out.extend_from_slice(b);
        out
    }
}

fn format_complain_args(fmt: &[u8], rest: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fmt.len());
    let mut ai = 0usize;
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'%' && i + 1 < fmt.len() {
            if fmt[i + 1] == b's' {
                if let Some(a) = rest.get(ai) {
                    out.extend_from_slice(a);
                }
                ai += 1;
                i += 2;
                continue;
            }
            if fmt[i + 1] == b'%' {
                out.push(b'%');
                i += 2;
                continue;
            }
        }
        out.push(fmt[i]);
        i += 1;
    }
    out
}

fn parse_at_args(
    directive: &[u8],
    src: &[u8],
    mut i: usize,
    diag: &mut DiagState,
    sys: &mut dyn Sys,
) -> Result<(Vec<Vec<u8>>, usize), ()> {
    let mut args = Vec::new();
    let mut cur = Vec::new();
    let mut closed = false;
    while i < src.len() {
        if src[i..].starts_with(b"@@") {
            cur.push(b'@');
            i += 2;
        } else if src[i..].starts_with(b"@{") {
            cur.push(b'[');
            i += 2;
        } else if src[i..].starts_with(b"@}") {
            cur.push(b']');
            i += 2;
        } else if src[i..].starts_with(b"@'") || src[i..].starts_with(b"@\n") {
            i += 2;
        } else if src[i..].starts_with(b"@,") {
            args.push(core::mem::take(&mut cur));
            if args.len() >= 8 {
                let m = format!(
                    "too many arguments for {} directive in skeleton",
                    String::from_utf8_lossy(directive)
                );
                diag.emit(sys, None, DiagKind::Fatal, false, false, m.as_bytes());
                return Err(());
            }
            i += 2;
            while i < src.len() && matches!(src[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
        } else if src[i..].starts_with(b"@)") {
            args.push(cur);
            i += 2;
            closed = true;
            break;
        } else if src[i] == b'@' {
            let end = (i + 2).min(src.len());
            let m = format!(
                "invalid @ in skeleton: {}",
                String::from_utf8_lossy(&src[i..end])
            );
            diag.emit(sys, None, DiagKind::Fatal, false, false, m.as_bytes());
            return Err(());
        } else {
            cur.push(src[i]);
            i += 1;
        }
    }
    if !closed {
        let m = format!(
            "unclosed {} directive in skeleton",
            String::from_utf8_lossy(directive)
        );
        diag.emit(sys, None, DiagKind::Fatal, false, false, m.as_bytes());
        return Err(());
    }
    Ok((args, i))
}

// ---------- Reports: .output, .gv/.dot, .xml ----------

fn is_utf8_locale(sys: &dyn Sys) -> bool {
    let eff = sys
        .env_var(b"LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| sys.env_var(b"LC_CTYPE").filter(|v| !v.is_empty()))
        .or_else(|| sys.env_var(b"LANG").filter(|v| !v.is_empty()))
        .unwrap_or_default();
    let s = String::from_utf8_lossy(&eff).to_ascii_lowercase();
    s.contains("utf-8") || s.contains("utf8")
}

fn render_verbose_output(
    st: &BisonState,
    auto: &Automaton,
    utf8: bool,
    sys: &mut dyn Sys,
    cex_opt: Option<&crate::bison_cex::CexContext<'_>>,
) -> Vec<u8> {
    let mut out = String::new();
    let dot_g = if utf8 { "•" } else { "." };
    let empty_g = if utf8 { "ε" } else { "%empty" };
    let sym_tag = |num: usize| -> String {
        String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned()
    };

    if st.nuseless_nonterminals > 0 {
        out.push_str("Nonterminals useless in grammar\n\n");
        for v in st.nsyms..(st.nsyms + st.nuseless_nonterminals) {
            out.push_str("    ");
            out.push_str(&sym_tag(v));
            out.push('\n');
        }
        out.push_str("\n\n");
    }
    if !auto.unused_tokens.is_empty() {
        out.push_str("Terminals unused in grammar\n\n");
        for &t in &auto.unused_tokens {
            out.push_str("    ");
            out.push_str(&sym_tag(t));
            out.push('\n');
        }
        out.push_str("\n\n");
    }
    if st.nuseless_productions > 0 {
        out.push_str("Rules useless in grammar\n\n");
        let useless_rules: Vec<usize> = (auto.nrules..st.rules.len()).collect();
        format_rule_list(&mut out, st, auto, &useless_rules, empty_g);
        out.push_str("\n\n");
    }

    let useless_in_parser: Vec<usize> = (0..auto.nrules)
        .filter(|&r| !auto.rule_useful_in_parser[r])
        .collect();
    if !useless_in_parser.is_empty() {
        out.push_str("Rules useless in parser due to conflicts\n\n");
        format_rule_list(&mut out, st, auto, &useless_in_parser, empty_g);
        out.push_str("\n\n");
    }

    if !auto.sr_conflict_states.is_empty() || !auto.rr_conflict_states.is_empty() {
        for s in 0..auto.states.len() {
            let sr = auto
                .sr_conflict_states
                .iter()
                .find(|&&(st_id, _)| st_id == s)
                .map(|&(_, c)| c)
                .unwrap_or(0);
            let rr = auto
                .rr_conflict_states
                .iter()
                .find(|&&(st_id, _)| st_id == s)
                .map(|&(_, c)| c)
                .unwrap_or(0);
            if sr > 0 || rr > 0 {
                out.push_str(&format!("State {s} conflicts:"));
                if sr > 0 {
                    out.push_str(&format!(" {sr} shift/reduce"));
                    if rr > 0 {
                        out.push(',');
                    }
                }
                if rr > 0 {
                    out.push_str(&format!(" {rr} reduce/reduce"));
                }
                out.push('\n');
            }
        }
        out.push_str("\n\n");
    }

    // Grammar
    out.push_str("Grammar\n\n");
    let useful_indices: Vec<usize> = (0..auto.nrules).collect();
    format_rule_list(&mut out, st, auto, &useful_indices, empty_g);
    out.push_str("\n\n");

    // Precompute rule membership indices in one O(nrules * rhs_len) pass
    let mut sym_on_right: Vec<Vec<usize>> = vec![Vec::new(); st.nsyms];
    let mut nterm_on_left: Vec<Vec<usize>> = vec![Vec::new(); auto.nnterms];
    for r in 0..auto.nrules {
        let lhs_num = st.rules[r].lhs;
        if lhs_num >= st.ntokens {
            nterm_on_left[lhs_num - st.ntokens].push(r);
        }
        let mut last_pushed_sym: Option<usize> = None;
        let mut rhs_nums: Vec<usize> = st.rules[r]
            .rhs
            .iter()
            .filter_map(|&rs| st.contents[st.symbols[rs].content_id].number)
            .collect();
        rhs_nums.sort_unstable();
        for s_num in rhs_nums {
            if last_pushed_sym != Some(s_num) {
                sym_on_right[s_num].push(r);
                last_pushed_sym = Some(s_num);
            }
        }
    }

    // Terminals
    out.push_str("Terminals, with rules where they appear\n\n");
    for code in 0..st.token_translations.len() {
        let tnum = st.token_translations[code];
        let undef_num = st.contents[st.symbols[st.undeftoken_sym].content_id].number.unwrap();
        if tnum != undef_num {
            let s = st.packed_syms[tnum];
            let cid = st.symbols[s].content_id;
            out.push_str(&format!("    {}", sym_tag(tnum)));
            if let Some(ref ty) = st.contents[cid].type_name {
                out.push_str(&format!(" <{}>", String::from_utf8_lossy(ty)));
            }
            out.push_str(&format!(" ({code})"));
            for &r in &sym_on_right[tnum] {
                out.push_str(&format!(" {r}"));
            }
            out.push('\n');
        }
    }
    out.push_str("\n\n");

    // Nonterminals
    out.push_str("Nonterminals, with rules where they appear\n\n");
    for v in st.ntokens..st.nsyms {
        let s = st.packed_syms[v];
        let cid = st.symbols[s].content_id;
        out.push_str(&format!("    {}", sym_tag(v)));
        if let Some(ref ty) = st.contents[cid].type_name {
            out.push_str(&format!(" <{}>", String::from_utf8_lossy(ty)));
        }
        out.push_str(&format!(" ({v})\n"));
        let on_left = &nterm_on_left[v - st.ntokens];
        if !on_left.is_empty() {
            out.push_str("        on left:");
            for &r in on_left {
                out.push_str(&format!(" {r}"));
            }
            out.push('\n');
        }
        let on_right = &sym_on_right[v];
        if !on_right.is_empty() {
            out.push_str("        on right:");
            for &r in on_right {
                out.push_str(&format!(" {r}"));
            }
            out.push('\n');
        }
    }

    // States
    let nw_rules = bitset_words(auto.nrules);
    let derives = &auto.derives;
    let mut firsts = vec![vec![0u64; bitset_words(auto.nnterms)]; auto.nnterms];
    for i in 0..auto.nnterms {
        bs_set(&mut firsts[i], i);
        for &r in &derives[i] {
            let item = auto.ritem[auto.rule_rhs_offsets[r]];
            if item >= 0 && (item as usize) >= st.ntokens {
                bs_set(&mut firsts[i], (item as usize) - st.ntokens);
            }
        }
    }
    for j in 0..auto.nnterms {
        for i in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                let fj = firsts[j].clone();
                bs_or(&mut firsts[i], &fj);
            }
        }
    }
    let mut fderives = vec![vec![0u64; nw_rules]; auto.nnterms];
    for i in 0..auto.nnterms {
        for j in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                for &r in &derives[j] {
                    bs_set(&mut fderives[i], r);
                }
            }
        }
    }

    for state in &auto.states {
        out.push_str("\n\n");
        out.push_str(&format!("State {}\n", state.number));

        let sitems = if st.cfg.report_itemsets {
            let mut ruleset = vec![0u64; nw_rules];
            for &it in &state.items {
                let sym = auto.ritem[it];
                if sym >= 0 && (sym as usize) >= st.ntokens {
                    bs_or(&mut ruleset, &fderives[(sym as usize) - st.ntokens]);
                }
            }
            let core = &state.items;
            let core_len = core.len();
            let mut c_idx = 0usize;
            let mut res = Vec::with_capacity(core_len + 16);
            for (wi, &word) in ruleset.iter().enumerate() {
                let mut w = word;
                while w != 0 {
                    let b = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let r = wi * 64 + b;
                    if r >= auto.nrules {
                        break;
                    }
                    let itemno = auto.rule_rhs_offsets[r];
                    while c_idx < core_len && core[c_idx] < itemno {
                        res.push(core[c_idx]);
                        c_idx += 1;
                    }
                    if c_idx < core_len && core[c_idx] == itemno {
                        c_idx += 1;
                    }
                    res.push(itemno);
                }
            }
            while c_idx < core_len {
                res.push(core[c_idx]);
                c_idx += 1;
            }
            res
        } else {
            state.items.clone()
        };

        if !sitems.is_empty() {
            out.push('\n');
            let mut prev_lhs: Option<usize> = None;
            for &it in &sitems {
                let r = find_item_rule(auto, it);
                let lhs = st.rules[r].lhs;
                let lhs_tag = sym_tag(lhs);
                if prev_lhs == Some(lhs) {
                    out.push_str(&format!("  {r:3} {}|", " ".repeat(lhs_tag.len())));
                } else {
                    out.push_str(&format!("  {r:3} {lhs_tag}:"));
                }
                prev_lhs = Some(lhs);
                let roff = auto.rule_rhs_offsets[r];
                if auto.ritem[roff] >= 0 {
                    for idx in roff..it {
                        out.push_str(&format!(" {}", sym_tag(auto.ritem[idx] as usize)));
                    }
                    out.push_str(&format!(" {dot_g}"));
                    let mut idx = it;
                    while auto.ritem[idx] >= 0 {
                        out.push_str(&format!(" {}", sym_tag(auto.ritem[idx] as usize)));
                        idx += 1;
                    }
                } else {
                    out.push_str(&format!(" {empty_g} {dot_g}"));
                }
                if st.cfg.report_lookaheads && auto.ritem[it] < 0 {
                    if let Some(ri) = state.reductions.rules.iter().position(|&rr| rr == r) {
                        if let Some(la) = state.reductions.lookaheads.get(ri) {
                            let mut la_tags = Vec::new();
                            for tok_num in 0..st.ntokens {
                                if bs_test(la, tok_num) {
                                    la_tags.push(sym_tag(tok_num));
                                }
                            }
                            out.push_str("  [");
                            out.push_str(&la_tags.join(", "));
                            out.push(']');
                        }
                    }
                }
                out.push('\n');
            }
        }

        // Shifts
        let shifts: Vec<&Transition> = state
            .transitions
            .iter()
            .filter(|t| !t.disabled && t.sym < st.ntokens)
            .collect();
        if !shifts.is_empty() {
            let w = shifts.iter().map(|t| sym_tag(t.sym).len()).max().unwrap_or(0) + 2;
            out.push('\n');
            for tr in shifts {
                let tag = sym_tag(tr.sym);
                out.push_str(&format!(
                    "    {tag}{}shift, and go to state {}\n",
                    " ".repeat(w - tag.len()),
                    tr.target
                ));
            }
        }

        // Explicit errors (%nonassoc)
        if !state.errs.is_empty() {
            let w = state.errs.iter().map(|&t| sym_tag(t).len()).max().unwrap_or(0) + 2;
            out.push('\n');
            for &et in &state.errs {
                let tag = sym_tag(et);
                out.push_str(&format!(
                    "    {tag}{}error (nonassociative)\n",
                    " ".repeat(w - tag.len())
                ));
            }
        }

        // Reductions
        if !state.reductions.rules.is_empty() {
            let def_r = if auto.yydefact[state.number] != 0 {
                Some((auto.yydefact[state.number] - 1) as usize)
            } else {
                None
            };
            let mut no_red = vec![false; st.ntokens];
            for tr in &state.transitions {
                if !tr.disabled && tr.sym < st.ntokens {
                    no_red[tr.sym] = true;
                }
            }
            for &et in &state.errs {
                no_red[et] = true;
            }
            let mut width = if def_r.is_some() { "$default".len() } else { 0 };
            if !state.reductions.lookaheads.is_empty() {
                for tok_num in 0..st.ntokens {
                    let mut count = no_red[tok_num];
                    for (ri, &r_num) in state.reductions.rules.iter().enumerate() {
                        if bs_test(&state.reductions.lookaheads[ri], tok_num) {
                            if !count {
                                if Some(r_num) != def_r {
                                    width = width.max(sym_tag(tok_num).len());
                                }
                                count = true;
                            } else {
                                width = width.max(sym_tag(tok_num).len());
                            }
                        }
                    }
                }
            }
            if width > 0 {
                width += 2;
                out.push('\n');
                if !state.reductions.lookaheads.is_empty() {
                    for tok_num in 0..st.ntokens {
                        let mut defaulted = false;
                        let mut count = no_red[tok_num];
                        for (ri, &r_num) in state.reductions.rules.iter().enumerate() {
                            if bs_test(&state.reductions.lookaheads[ri], tok_num) {
                                let ttag = sym_tag(tok_num);
                                if !count {
                                    if Some(r_num) != def_r {
                                        format_red_line(&mut out, width, &ttag, r_num, &sym_tag(st.rules[r_num].lhs), true);
                                    } else {
                                        defaulted = true;
                                    }
                                    count = true;
                                } else {
                                    if defaulted {
                                        if let Some(dr) = def_r {
                                            format_red_line(&mut out, width, &ttag, dr, &sym_tag(st.rules[dr].lhs), true);
                                        }
                                        defaulted = false;
                                    }
                                    format_red_line(&mut out, width, &ttag, r_num, &sym_tag(st.rules[r_num].lhs), false);
                                }
                            }
                        }
                    }
                }
                if let Some(dr) = def_r {
                    format_red_line(&mut out, width, "$default", dr, &sym_tag(st.rules[dr].lhs), true);
                }
            }
        }

        // Gotos
        let gotos: Vec<&Transition> = state
            .transitions
            .iter()
            .filter(|t| !t.disabled && t.sym >= st.ntokens)
            .collect();
        if !gotos.is_empty() {
            let w = gotos.iter().map(|t| sym_tag(t.sym).len()).max().unwrap_or(0) + 2;
            out.push('\n');
            for tr in gotos {
                let tag = sym_tag(tr.sym);
                out.push_str(&format!(
                    "    {tag}{}go to state {}\n",
                    " ".repeat(w - tag.len()),
                    tr.target
                ));
            }
        }

        if st.cfg.report_solved && !state.solved_conflicts.is_empty() {
            out.push('\n');
            out.push_str(&state.solved_conflicts);
        }
        if st.cfg.report_cex {
            if let Some(cex) = cex_opt {
                let s_id = state.number;
                let has_conf = auto.sr_conflict_states.iter().any(|&(id, _)| id == s_id)
                    || auto.rr_conflict_states.iter().any(|&(id, _)| id == s_id);
                if has_conf {
                    let mut cex_str = String::new();
                    cex.report_state(state, sys, None, "    ", Some(&mut cex_str));
                    if !cex_str.is_empty() {
                        out.push('\n');
                        out.push_str(&cex_str);
                    }
                }
            }
        }
    }
    out.into_bytes()
}

fn format_red_line(
    out: &mut String,
    width: usize,
    la: &str,
    rule_num: usize,
    lhs_tag: &str,
    enabled: bool,
) {
    out.push_str(&format!("    {la}{}", " ".repeat(width - la.len())));
    if !enabled {
        out.push('[');
    }
    if rule_num == 0 {
        out.push_str("accept");
    } else {
        out.push_str(&format!("reduce using rule {rule_num} ({lhs_tag})"));
    }
    if !enabled {
        out.push(']');
    }
    out.push('\n');
}

fn format_rule_list(
    out: &mut String,
    st: &BisonState,
    _auto: &Automaton,
    indices: &[usize],
    empty_g: &str,
) {
    let mut prev_lhs: Option<usize> = None;
    for &r in indices {
        let rule = &st.rules[r];
        let lhs_tag = String::from_utf8_lossy(&st.symbols[rule.lhs_sym].tag).into_owned();
        if let Some(pl) = prev_lhs {
            if pl != rule.lhs {
                out.push('\n');
            }
        }
        if prev_lhs == Some(rule.lhs) {
            out.push_str(&format!("  {r:3} {}|", " ".repeat(lhs_tag.len())));
        } else {
            out.push_str(&format!("  {r:3} {lhs_tag}:"));
        }
        prev_lhs = Some(rule.lhs);
        if rule.rhs.is_empty() {
            out.push_str(&format!(" {empty_g}"));
        } else {
            for &rs in &rule.rhs {
                out.push(' ');
                out.push_str(&String::from_utf8_lossy(&st.symbols[rs].tag));
            }
        }
        out.push('\n');
    }
}

fn find_item_rule(auto: &Automaton, item_idx: usize) -> usize {
    auto.item_to_rule[item_idx]
}

fn escape_dot_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

fn state_closure_items(st: &BisonState, auto: &Automaton) -> Vec<Vec<usize>> {
    let nw_rules = bitset_words(auto.nrules);
    let mut derives = vec![Vec::new(); auto.nnterms];
    for r in 0..auto.nrules {
        derives[st.rules[r].lhs - st.ntokens].push(r);
    }
    let mut firsts = vec![vec![0u64; bitset_words(auto.nnterms)]; auto.nnterms];
    for i in 0..auto.nnterms {
        bs_set(&mut firsts[i], i);
        for &r in &derives[i] {
            let item = auto.ritem[auto.rule_rhs_offsets[r]];
            if item >= 0 && (item as usize) >= st.ntokens {
                bs_set(&mut firsts[i], (item as usize) - st.ntokens);
            }
        }
    }
    for j in 0..auto.nnterms {
        for i in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                let fj = firsts[j].clone();
                bs_or(&mut firsts[i], &fj);
            }
        }
    }
    let mut fderives = vec![vec![0u64; nw_rules]; auto.nnterms];
    for i in 0..auto.nnterms {
        for j in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                for &r in &derives[j] {
                    bs_set(&mut fderives[i], r);
                }
            }
        }
    }
    let mut item_mark = vec![0usize; auto.ritem.len()];
    let mut mgen = 0usize;
    let mut result = Vec::with_capacity(auto.states.len());
    for state in &auto.states {
        mgen += 1;
        let mut ruleset = vec![0u64; nw_rules];
        for &it in &state.items {
            item_mark[it] = mgen;
            let sym = auto.ritem[it];
            if sym >= 0 && (sym as usize) >= st.ntokens {
                bs_or(&mut ruleset, &fderives[(sym as usize) - st.ntokens]);
            }
        }
        for (wi, &word) in ruleset.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let b = w.trailing_zeros() as usize;
                w &= w - 1;
                let r = wi * 64 + b;
                if r < auto.nrules {
                    item_mark[auto.rule_rhs_offsets[r]] = mgen;
                }
            }
        }
        result.push(
            item_mark
                .iter()
                .enumerate()
                .filter_map(|(idx, &m)| (m == mgen).then_some(idx))
                .collect(),
        );
    }
    result
}

fn render_dot_output(st: &BisonState, auto: &Automaton) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("// Generated by GNU Bison 3.8.2.\n");
    out.push_str("// Report bugs to <bug-bison@gnu.org>.\n");
    out.push_str("// Home page: <https://www.gnu.org/software/bison/>.\n\n");
    let gquoted = String::from_utf8_lossy(&c_escape_str(&st.grammar_file, false)).into_owned();
    out.push_str(&format!("digraph {gquoted}\n{{\n"));
    out.push_str("  node [fontname = courier, shape = box, colorscheme = paired6]\n");
    out.push_str("  edge [fontname = courier]\n\n");

    let sym_tag = |num: usize| -> String {
        String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned()
    };
    let all_closed = if st.cfg.report_itemsets {
        Some(state_closure_items(st, auto))
    } else {
        None
    };

    for state in &auto.states {
        let mut label = format!("State {}\\n\\l", state.number);
        let sitems = all_closed
            .as_ref()
            .map(|c| c[state.number].as_slice())
            .unwrap_or(state.items.as_slice());
        let mut prev_lhs: Option<usize> = None;
        for &it in sitems {
            let r = find_item_rule(auto, it);
            let lhs = st.rules[r].lhs;
            let lhs_tag = sym_tag(lhs);
            if prev_lhs == Some(lhs) {
                label.push_str(&format!("{r:3} {}| ", " ".repeat(lhs_tag.len())));
            } else {
                label.push_str(&format!("{r:3} {}: ", escape_dot_label(&lhs_tag)));
            }
            prev_lhs = Some(lhs);
            let roff = auto.rule_rhs_offsets[r];
            for idx in roff..it {
                label.push_str(&format!("{} ", escape_dot_label(&sym_tag(auto.ritem[idx] as usize))));
            }
            label.push('\u{2022}');
            if auto.ritem[roff] >= 0 {
                let mut idx = it;
                while auto.ritem[idx] >= 0 {
                    label.push_str(&format!(" {}", escape_dot_label(&sym_tag(auto.ritem[idx] as usize))));
                    idx += 1;
                }
            } else {
                label.push_str(" %empty");
            }
            if st.cfg.report_lookaheads && auto.ritem[it] < 0 {
                if let Some(ri) = state.reductions.rules.iter().position(|&rr| rr == r) {
                    if let Some(la) = state.reductions.lookaheads.get(ri) {
                        let mut la_tags = Vec::new();
                        for t in 0..st.ntokens {
                            if bs_test(la, t) {
                                la_tags.push(escape_dot_label(&sym_tag(t)));
                            }
                        }
                        label.push_str("  [");
                        label.push_str(&la_tags.join(", "));
                        label.push(']');
                    }
                }
            }
            label.push_str("\\l");
        }
        out.push_str(&format!("  {} [label=\"{label}\"]\n", state.number));

        for tr in &state.transitions {
            if !tr.disabled {
                let style = if tr.sym < st.ntokens { "solid" } else { "dashed" };
                let tname = escape_dot_label(&sym_tag(tr.sym));
                if tr.sym == st.contents[st.symbols[st.errtoken_sym].content_id].number.unwrap()
                    && sym_tag(tr.sym) == "error"
                {
                    out.push_str(&format!("  {} -> {} [style=dotted]\n", state.number, tr.target));
                } else {
                    out.push_str(&format!(
                        "  {} -> {} [style={style} label=\"{tname}\"]\n",
                        state.number, tr.target
                    ));
                }
            }
        }

        // Reduction edges
        let mut no_red = vec![false; st.ntokens];
        for tr in &state.transitions {
            if !tr.disabled && tr.sym < st.ntokens {
                no_red[tr.sym] = true;
            }
        }
        for &et in &state.errs {
            no_red[et] = true;
        }
        let def_r = if auto.yydefact[state.number] != 0 {
            Some((auto.yydefact[state.number] - 1) as usize)
        } else {
            None
        };
        for (ri, &r_num) in state.reductions.rules.iter().enumerate() {
            let defaulted = def_r == Some(r_num);
            let mut disabled_toks = Vec::new();
            let mut enabled_toks = Vec::new();
            if let Some(la) = state.reductions.lookaheads.get(ri) {
                for tok_num in 0..st.ntokens {
                    if bs_test(la, tok_num) {
                        if no_red[tok_num] {
                            disabled_toks.push(escape_dot_label(&sym_tag(tok_num)));
                        } else {
                            if !defaulted {
                                enabled_toks.push(escape_dot_label(&sym_tag(tok_num)));
                            }
                            no_red[tok_num] = true;
                        }
                    }
                }
            }
            for (enabled, toks_list) in [(false, disabled_toks), (true, enabled_toks)] {
                let show = if enabled {
                    !toks_list.is_empty() || defaulted
                } else {
                    !toks_list.is_empty()
                };
                if show {
                    let ed = if enabled { "" } else { "d" };
                    let lbl_part = if !toks_list.is_empty() {
                        format!("label=\"[{}]\", ", toks_list.join(", "))
                    } else {
                        String::new()
                    };
                    out.push_str(&format!(
                        "  {} -> \"{}R{r_num}{ed}\" [{lbl_part}style=solid]\n",
                        state.number, state.number
                    ));
                    let r_lbl = if r_num == 0 {
                        "Acc".to_string()
                    } else {
                        format!("R{r_num}")
                    };
                    let color = if !enabled {
                        "5"
                    } else if r_num == 0 {
                        "1"
                    } else {
                        "3"
                    };
                    out.push_str(&format!(
                        " \"{}R{r_num}{ed}\" [label=\"{r_lbl}\", fillcolor={color}, shape=diamond, style=filled]\n",
                        state.number
                    ));
                }
            }
        }
    }
    out.push_str("}\n");
    out.into_bytes()
}

fn xml_esc_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn render_xml_output(st: &BisonState, auto: &Automaton) -> Vec<u8> {
    let mut out = String::new();
    let sym_tag = |num: usize| -> String {
        String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned()
    };

    out.push_str("<?xml version=\"1.0\"?>\n\n");
    out.push_str("<bison-xml-report version=\"3.8.2\" bug-report=\"bug-bison@gnu.org\" url=\"https://www.gnu.org/software/bison/\">\n\n");
    out.push_str(&format!(
        "  <filename>{}</filename>\n",
        xml_esc_str(&String::from_utf8_lossy(&st.grammar_file))
    ));
    out.push_str("\n  <grammar>\n");
    if st.rules.is_empty() {
        out.push_str("    <rules/>\n");
    } else {
        out.push_str("    <rules>\n");
        for (r_idx, rule) in st.rules.iter().enumerate() {
            let usefulness = if r_idx >= auto.nrules {
                "useless-in-grammar"
            } else if !auto.rule_useful_in_parser[r_idx] {
                "useless-in-parser"
            } else {
                "useful"
            };
            out.push_str(&format!(
                "      <rule number=\"{}\" usefulness=\"{usefulness}\"",
                rule.number
            ));
            if let Some(ps) = rule.prec_sym {
                let _ = ps;
            }
            out.push_str(">\n");
            out.push_str(&format!(
                "        <lhs>{}</lhs>\n",
                String::from_utf8_lossy(&st.symbols[rule.lhs_sym].tag)
            ));
            out.push_str("        <rhs>\n");
            if rule.rhs.is_empty() {
                out.push_str("          <empty/>\n");
            } else {
                for &rs in &rule.rhs {
                    out.push_str(&format!(
                        "          <symbol>{}</symbol>\n",
                        xml_esc_str(&String::from_utf8_lossy(&st.symbols[rs].tag))
                    ));
                }
            }
            out.push_str("        </rhs>\n");
            out.push_str("      </rule>\n");
        }
        out.push_str("    </rules>\n");
    }
    out.push_str("    <terminals>\n");
    let undef_num = st.contents[st.symbols[st.undeftoken_sym].content_id].number.unwrap();
    for code in 0..st.token_translations.len() {
        let tnum = st.token_translations[code];
        if tnum != undef_num {
            let s = st.packed_syms[tnum];
            let cid = st.symbols[s].content_id;
            let ty = st.contents[cid]
                .type_name
                .as_deref()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default();
            let unused = auto.unused_tokens.contains(&tnum);
            out.push_str(&format!(
                "      <terminal symbol-number=\"{tnum}\" token-number=\"{code}\" name=\"{}\" type=\"{}\" usefulness=\"{}\"",
                xml_esc_str(&sym_tag(tnum)),
                xml_esc_str(&ty),
                if unused { "unused-in-grammar" } else { "useful" }
            ));
            if st.contents[cid].prec != 0 {
                out.push_str(&format!(" prec=\"{}\"", st.contents[cid].prec));
            }
            if st.contents[cid].assoc != Assoc::Undef {
                out.push_str(&format!(" assoc=\"{}\"", st.contents[cid].assoc.xml_name()));
            }
            out.push_str("/>\n");
        }
    }
    out.push_str("    </terminals>\n");
    out.push_str("    <nonterminals>\n");
    for v in st.ntokens..(st.nsyms + st.nuseless_nonterminals) {
        let s = st.packed_syms[v];
        let cid = st.symbols[s].content_id;
        let ty = st.contents[cid]
            .type_name
            .as_deref()
            .map(|x| String::from_utf8_lossy(x).into_owned())
            .unwrap_or_default();
        let useless = v >= st.nsyms;
        out.push_str(&format!(
            "      <nonterminal symbol-number=\"{v}\" name=\"{}\" type=\"{}\" usefulness=\"{}\"/>\n",
            xml_esc_str(&sym_tag(v)),
            xml_esc_str(&ty),
            if useless { "useless-in-grammar" } else { "useful" }
        ));
    }
    out.push_str("    </nonterminals>\n");
    out.push_str("  </grammar>\n");

    out.push_str("\n  <automaton>\n");
    let mut item_mark = vec![0usize; auto.ritem.len()];
    let mut mgen = 0usize;
    let nw_rules = bitset_words(auto.nrules);
    let mut derives = vec![Vec::new(); auto.nnterms];
    for r in 0..auto.nrules {
        derives[st.rules[r].lhs - st.ntokens].push(r);
    }
    let mut firsts = vec![vec![0u64; bitset_words(auto.nnterms)]; auto.nnterms];
    for i in 0..auto.nnterms {
        bs_set(&mut firsts[i], i);
        for &r in &derives[i] {
            let item = auto.ritem[auto.rule_rhs_offsets[r]];
            if item >= 0 && (item as usize) >= st.ntokens {
                bs_set(&mut firsts[i], (item as usize) - st.ntokens);
            }
        }
    }
    for j in 0..auto.nnterms {
        for i in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                let fj = firsts[j].clone();
                bs_or(&mut firsts[i], &fj);
            }
        }
    }
    let mut fderives = vec![vec![0u64; nw_rules]; auto.nnterms];
    for i in 0..auto.nnterms {
        for j in 0..auto.nnterms {
            if bs_test(&firsts[i], j) {
                for &r in &derives[j] {
                    bs_set(&mut fderives[i], r);
                }
            }
        }
    }

    for state in &auto.states {
        out.push_str(&format!("\n    <state number=\"{}\">\n", state.number));
        mgen += 1;
        let mut ruleset = vec![0u64; nw_rules];
        for &it in &state.items {
            item_mark[it] = mgen;
            let sym = auto.ritem[it];
            if sym >= 0 && (sym as usize) >= st.ntokens {
                bs_or(&mut ruleset, &fderives[(sym as usize) - st.ntokens]);
            }
        }
        for (wi, &word) in ruleset.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let b = w.trailing_zeros() as usize;
                w &= w - 1;
                let r = wi * 64 + b;
                if r < auto.nrules {
                    item_mark[auto.rule_rhs_offsets[r]] = mgen;
                }
            }
        }
        let closed_items: Vec<usize> = item_mark
            .iter()
            .enumerate()
            .filter_map(|(idx, &m)| (m == mgen).then_some(idx))
            .collect();
        if closed_items.is_empty() {
            out.push_str("      <itemset/>\n");
        } else {
            out.push_str("      <itemset>\n");
            for it in closed_items {
                let r = find_item_rule(auto, it);
                let dot = it - auto.rule_rhs_offsets[r];
                if auto.ritem[it] < 0 {
                    if let Some(ri) = state.reductions.rules.iter().position(|&rr| rr == r) {
                        if let Some(la) = state.reductions.lookaheads.get(ri) {
                            out.push_str(&format!("        <item rule-number=\"{r}\" dot=\"{dot}\">\n"));
                            out.push_str("          <lookaheads>\n");
                            for t in 0..st.ntokens {
                                if bs_test(la, t) {
                                    out.push_str(&format!(
                                        "            <symbol>{}</symbol>\n",
                                        xml_esc_str(&sym_tag(t))
                                    ));
                                }
                            }
                            out.push_str("          </lookaheads>\n");
                            out.push_str("        </item>\n");
                            continue;
                        }
                    }
                }
                out.push_str(&format!("        <item rule-number=\"{r}\" dot=\"{dot}\"/>\n"));
            }
            out.push_str("      </itemset>\n");
        }

        out.push_str("      <actions>\n");
        let active_trans: Vec<&Transition> = state.transitions.iter().filter(|t| !t.disabled).collect();
        if active_trans.is_empty() {
            out.push_str("        <transitions/>\n");
        } else {
            out.push_str("        <transitions>\n");
            for tr in active_trans.iter().filter(|t| t.sym < st.ntokens) {
                out.push_str(&format!(
                    "          <transition type=\"shift\" symbol=\"{}\" state=\"{}\"/>\n",
                    xml_esc_str(&sym_tag(tr.sym)),
                    tr.target
                ));
            }
            for tr in active_trans.iter().filter(|t| t.sym >= st.ntokens) {
                out.push_str(&format!(
                    "          <transition type=\"goto\" symbol=\"{}\" state=\"{}\"/>\n",
                    xml_esc_str(&sym_tag(tr.sym)),
                    tr.target
                ));
            }
            out.push_str("        </transitions>\n");
        }
        if state.errs.is_empty() {
            out.push_str("        <errors/>\n");
        } else {
            out.push_str("        <errors>\n");
            for &et in &state.errs {
                out.push_str(&format!(
                    "          <error symbol=\"{}\">nonassociative</error>\n",
                    xml_esc_str(&sym_tag(et))
                ));
            }
            out.push_str("        </errors>\n");
        }
        // Reductions XML
        if state.reductions.rules.is_empty() {
            out.push_str("        <reductions/>\n");
        } else {
            let def_r = if auto.yydefact[state.number] != 0 {
                Some((auto.yydefact[state.number] - 1) as usize)
            } else {
                None
            };
            let mut no_red = vec![false; st.ntokens];
            for tr in &state.transitions {
                if !tr.disabled && tr.sym < st.ntokens {
                    no_red[tr.sym] = true;
                }
            }
            for &et in &state.errs {
                no_red[et] = true;
            }
            out.push_str("        <reductions>\n");
            if !state.reductions.lookaheads.is_empty() {
                for tok_num in 0..st.ntokens {
                    let mut defaulted = false;
                    let mut count = no_red[tok_num];
                    for (ri, &r_num) in state.reductions.rules.iter().enumerate() {
                        if bs_test(&state.reductions.lookaheads[ri], tok_num) {
                            let ttag = xml_esc_str(&sym_tag(tok_num));
                            let rstr = if r_num == 0 {
                                "accept".to_string()
                            } else {
                                format!("{r_num}")
                            };
                            if !count {
                                if Some(r_num) != def_r {
                                    out.push_str(&format!(
                                        "          <reduction symbol=\"{ttag}\" rule=\"{rstr}\" enabled=\"true\"/>\n"
                                    ));
                                } else {
                                    defaulted = true;
                                }
                                count = true;
                            } else {
                                if defaulted {
                                    if let Some(dr) = def_r {
                                        let drs = if dr == 0 { "accept".to_string() } else { format!("{dr}") };
                                        out.push_str(&format!(
                                            "          <reduction symbol=\"{ttag}\" rule=\"{drs}\" enabled=\"true\"/>\n"
                                        ));
                                    }
                                    defaulted = false;
                                }
                                out.push_str(&format!(
                                    "          <reduction symbol=\"{ttag}\" rule=\"{rstr}\" enabled=\"false\"/>\n"
                                ));
                            }
                        }
                    }
                }
            }
            if let Some(dr) = def_r {
                let drs = if dr == 0 { "accept".to_string() } else { format!("{dr}") };
                out.push_str(&format!(
                    "          <reduction symbol=\"$default\" rule=\"{drs}\" enabled=\"true\"/>\n"
                ));
            }
            out.push_str("        </reductions>\n");
        }
        out.push_str("      </actions>\n");
        if state.solved_conflicts_xml.is_empty() {
            out.push_str("      <solved-conflicts/>\n");
        } else {
            out.push_str("      <solved-conflicts>\n");
            out.push_str(&state.solved_conflicts_xml);
            out.push_str("      </solved-conflicts>\n");
        }
        out.push_str("    </state>\n");
    }
    out.push_str("  </automaton>\n");
    out.push_str("</bison-xml-report>\n");
    out.into_bytes()
}

// ---------- CLI & Top-Level Entrypoints ----------

fn write_target_file(sys: &mut dyn Sys, path: &[u8], data: &[u8]) -> Result<(), i32> {
    let fd = sys.open_create_mode(path, 0o666, true, false)?;
    let res = sys.write_fd(fd, data);
    let _ = sys.close_fd(fd);
    res
}

fn materialize_print_datadir(sys: &mut dyn Sys) -> Result<(), i32> {
    let _ = sys.mkdir(PRINT_DATADIR, 0o755);
    for sub in [b"m4sugar".as_slice(), b"skeletons".as_slice(), b"xslt".as_slice()] {
        let mut p = PRINT_DATADIR.to_vec();
        p.push(b'/');
        p.extend_from_slice(sub);
        let _ = sys.mkdir(&p, 0o755);
    }
    for &(rel, content) in BISON_DATADIR_FILES {
        let mut p = PRINT_DATADIR.to_vec();
        p.push(b'/');
        p.extend_from_slice(rel);
        write_target_file(sys, &p, content)?;
    }
    Ok(())
}

fn emit_cli_try_help(sys: &mut dyn Sys, prog: &[u8], msg: &[u8]) -> i32 {
    let mut err = Vec::new();
    err.extend_from_slice(prog);
    err.extend_from_slice(b": ");
    err.extend_from_slice(msg);
    err.push(b'\n');
    err.extend_from_slice(b"Try '");
    err.extend_from_slice(prog);
    err.extend_from_slice(b" --help' for more information.\n");
    emit_stderr(sys, &err);
    1
}

fn cli_loc_at(argv_idx: usize) -> Loc {
    let b = Boundary {
        file: b"<command line>".to_vec(),
        line: argv_idx,
        column: 0,
        byte: 0,
    };
    Loc {
        start: b.clone(),
        end: b,
    }
}

fn parse_define_arg(v: &[u8], force: bool, loc: Loc, cfg: &mut Config) {
    if let Some(eqp) = v.iter().position(|&b| b == b'=') {
        let name = v[..eqp].to_vec();
        let raw_val = &v[eqp + 1..];
        let (kind, val) = if raw_val.len() >= 2 && raw_val.starts_with(b"{") && raw_val.ends_with(b"}")
        {
            (DefineKind::Code, raw_val[1..raw_val.len() - 1].to_vec())
        } else if raw_val.len() >= 2 && raw_val.starts_with(b"\"") && raw_val.ends_with(b"\"") {
            (DefineKind::String, raw_val[1..raw_val.len() - 1].to_vec())
        } else {
            (DefineKind::Keyword, raw_val.to_vec())
        };
        cfg.cli_defines.push((name, kind, val, force, loc));
    } else {
        cfg.cli_defines
            .push((v.to_vec(), DefineKind::Keyword, Vec::new(), force, loc));
    }
}

pub fn run_bison(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let env_prog = sys.env_var(b"BISON_PROGRAM_NAME");
    let eff_prog: &[u8] = env_prog
        .as_deref()
        .filter(|v| !v.is_empty())
        .unwrap_or(program_name);

    let mut cfg = Config::new();
    let mut diag = DiagState::new(eff_prog.to_vec(), sys);
    for a in args {
        if *a == b"--" {
            break;
        }
        if *a == b"--color" {
            let _ = diag.apply_color_arg(None);
        } else if let Some(val) = a.strip_prefix(b"--color=") {
            let _ = diag.apply_color_arg(Some(val));
        }
    }
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    let mut end_opts = false;

    const FEATURE_VALID: &[&str] = &["'caret'", "'fixit'", "'syntax-only'", "'all'", "'none'"];
    const REPORT_VALID: &[&str] = &[
        "'states'",
        "'itemsets'",
        "'lookaheads'",
        "'solved'",
        "'counterexamples'",
        "'all'",
        "'none'",
    ];
    const COLOR_VALID: &[&str] = &["'always'", "'never'", "'auto'"];
    const WARN_VALID: &[&str] = &[
        "'none'",
        "'midrule-values'",
        "'yacc'",
        "'conflicts-sr'",
        "'conflicts-rr'",
        "'empty-rule'",
        "'deprecated'",
        "'precedence'",
        "'dangling-alias'",
        "'other'",
        "'counterexamples'",
        "'all'",
        "'everything'",
        "'error'",
    ];
    const TRACE_VALID: &[&str] = &[
        "'none'",
        "'locations'",
        "'scan'",
        "'parse'",
        "'automaton'",
        "'bitsets'",
        "'closure'",
        "'grammar'",
        "'resource'",
        "'sets'",
        "'muscles'",
        "'tools'",
        "'m4-early'",
        "'m4'",
        "'skeleton'",
        "'time'",
        "'ielr'",
        "'cex'",
        "'all'",
    ];

    while i < args.len() {
        let a = args[i];
        if !end_opts && a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with(b"--") {
            let (flag, eq_val) = match a.iter().position(|&b| b == b'=') {
                Some(p) => (&a[..p], Some(&a[p + 1..])),
                None => (a, None),
            };
            match flag {
                b"--help" => {
                    let help = render_bison_help(eff_prog);
                    if sys.write_stdout(&help).is_err() || sys.flush_stdout().is_err() {
                        return 1;
                    }
                    return 0;
                }
                b"--version" => {
                    if sys.write_stdout(BISON_VERSION).is_err() || sys.flush_stdout().is_err() {
                        return 1;
                    }
                    return 0;
                }
                b"--print-localedir" => {
                    if sys.write_stdout(b"/usr/share/locale\n").is_err() || sys.flush_stdout().is_err() {
                        return 1;
                    }
                    return 0;
                }
                b"--print-datadir" => {
                    let _ = materialize_print_datadir(sys);
                    let mut out = PRINT_DATADIR.to_vec();
                    out.push(b'\n');
                    if sys.write_stdout(&out).is_err() || sys.flush_stdout().is_err() {
                        return 1;
                    }
                    return 0;
                }
                b"--yacc" | b"--fixed-output-files" => {
                    cfg.yacc_flag = true;
                    let _ = diag.apply_warnings_arg(Some(b"yacc"));
                }
                b"--no-lines" => cfg.no_lines_flag = true,
                b"--token-table" => cfg.token_table_flag = true,
                b"--no-parser" => cfg.no_parser_flag = true,
                b"--debug" => {
                    cfg.debug_flag = true;
                    cfg.cli_defines.push((
                        b"parse.trace".to_vec(),
                        DefineKind::Keyword,
                        Vec::new(),
                        false,
                        cli_loc_at(i + 1),
                    ));
                }
                b"--locations" => cfg.locations_flag = true,
                b"--verbose" => {
                    cfg.verbose_flag = true;
                    cfg.report_states = true;
                }
                b"--update" => {
                    diag.update_flag = true;
                    diag.features.syntax_only = true;
                }
                b"--header" | b"--defines" => {
                    cfg.header_flag = true;
                    if let Some(v) = eq_val {
                        cfg.spec_header_file = Some(v.to_vec());
                    }
                }
                b"--graph" => {
                    cfg.graph_flag = true;
                    if let Some(v) = eq_val {
                        cfg.spec_graph_file = Some(v.to_vec());
                    }
                }
                b"--xml" => {
                    cfg.xml_flag = true;
                    if let Some(v) = eq_val {
                        cfg.spec_xml_file = Some(v.to_vec());
                    }
                }
                b"--html" => {
                    cfg.html_flag = true;
                    cfg.xml_flag = true;
                    if let Some(v) = eq_val {
                        cfg.spec_html_file = Some(v.to_vec());
                    }
                }
                b"--output" | b"--output-file" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--output' requires an argument",
                            );
                        }
                    };
                    cfg.spec_outfile = Some(v.to_vec());
                }
                b"--file-prefix" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--file-prefix' requires an argument",
                            );
                        }
                    };
                    cfg.spec_file_prefix = Some(v.to_vec());
                }
                b"--name-prefix" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--name-prefix' requires an argument",
                            );
                        }
                    };
                    cfg.spec_name_prefix = Some(v.to_vec());
                }
                b"--language" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--language' requires an argument",
                            );
                        }
                    };
                    cfg.language = v.to_ascii_lowercase();
                }
                b"--skeleton" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--skeleton' requires an argument",
                            );
                        }
                    };
                    cfg.skeleton = Some(v.to_vec());
                    cfg.skeleton_from_grammar = false;
                }
                b"--report" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--report' requires an argument",
                            );
                        }
                    };
                    if let Err(bad) = cfg.apply_report_list(v) {
                        let m = format_invalid_arg_msg(eff_prog, &bad, b"--report", REPORT_VALID);
                        emit_stderr(sys, &m);
                        return 1;
                    }
                }
                b"--report-file" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--report-file' requires an argument",
                            );
                        }
                    };
                    cfg.spec_verbose_file = Some(v.to_vec());
                    cfg.report_states = true;
                }
                b"--define" | b"--force-define" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            let m = format!(
                                "option '{}' requires an argument",
                                String::from_utf8_lossy(flag)
                            );
                            return emit_cli_try_help(sys, eff_prog, m.as_bytes());
                        }
                    };
                    parse_define_arg(v, flag == b"--force-define", cli_loc_at(i + 1), &mut cfg);
                }
                b"--file-prefix-map" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => {
                            return emit_cli_try_help(
                                sys,
                                eff_prog,
                                b"option '--file-prefix-map' requires an argument",
                            );
                        }
                    };
                    if let Some(eqp) = v.iter().position(|&b| b == b'=') {
                        cfg.file_prefix_map
                            .push((v[..eqp].to_vec(), v[eqp + 1..].to_vec()));
                    } else {
                        let msg = format!(
                            "invalid argument for '--file-prefix-map': {}",
                            String::from_utf8_lossy(v)
                        );
                        let cloc = cli_loc_at(i + 1);
                        diag.emit(sys, Some(&cloc), DiagKind::Error, false, false, msg.as_bytes());
                    }
                }
                b"--trace" => {
                    if let Err(bad) = diag.apply_trace_arg(eq_val) {
                        let m = format_invalid_arg_msg(eff_prog, &bad, b"--trace", TRACE_VALID);
                        emit_stderr(sys, &m);
                        return 1;
                    }
                    cfg.trace_muscles = diag.trace.muscles;
                }
                b"--warnings" => {
                    if let Err(bad) = diag.apply_warnings_arg(eq_val) {
                        let m = format_invalid_arg_msg(eff_prog, &bad, b"--warnings", WARN_VALID);
                        emit_stderr(sys, &m);
                        return 1;
                    }
                    cfg.warn_cex = diag.is_warn_enabled(WarnCat::Counterexamples);
                }
                b"--feature" => {
                    let val = eq_val.unwrap_or(b"");
                    if let Err(bad) = diag.apply_feature_arg(val) {
                        let m = format_invalid_arg_msg(eff_prog, &bad, b"--feature", FEATURE_VALID);
                        emit_stderr(sys, &m);
                        return 1;
                    }
                }
                b"--color" => {
                    if let Err(bad) = diag.apply_color_arg(eq_val) {
                        let m = format_invalid_arg_msg(eff_prog, &bad, b"--color", COLOR_VALID);
                        emit_stderr(sys, &m);
                        return 1;
                    }
                }
                b"--style" => {}
                _ => {
                    let mut msg = b"unrecognized option '".to_vec();
                    msg.extend_from_slice(a);
                    msg.push(b'\'');
                    return emit_cli_try_help(sys, eff_prog, &msg);
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with(b"-") && a.len() > 1 {
            let mut j = 1usize;
            while j < a.len() {
                match a[j] {
                    b'h' => {
                        let help = render_bison_help(eff_prog);
                        if sys.write_stdout(&help).is_err() || sys.flush_stdout().is_err() {
                            return 1;
                        }
                        return 0;
                    }
                    b'V' => {
                        if sys.write_stdout(BISON_VERSION).is_err() || sys.flush_stdout().is_err() {
                            return 1;
                        }
                        return 0;
                    }
                    b'y' => {
                        cfg.yacc_flag = true;
                        let _ = diag.apply_warnings_arg(Some(b"yacc"));
                    }
                    b'd' => cfg.header_flag = true,
                    b'H' => {
                        cfg.header_flag = true;
                        if j + 1 < a.len() {
                            cfg.spec_header_file = Some(a[j + 1..].to_vec());
                        }
                        break;
                    }
                    b'v' => {
                        cfg.verbose_flag = true;
                        cfg.report_states = true;
                    }
                    b't' => {
                        cfg.debug_flag = true;
                        cfg.cli_defines.push((
                            b"parse.trace".to_vec(),
                            DefineKind::Keyword,
                            Vec::new(),
                            false,
                            cli_loc_at(i + 1),
                        ));
                    }
                    b'l' => cfg.no_lines_flag = true,
                    b'k' => cfg.token_table_flag = true,
                    b'n' => cfg.no_parser_flag = true,
                    b'u' => {
                        diag.update_flag = true;
                        diag.features.syntax_only = true;
                    }
                    b'g' => {
                        cfg.graph_flag = true;
                        if j + 1 < a.len() {
                            cfg.spec_graph_file = Some(a[j + 1..].to_vec());
                        }
                        break;
                    }
                    b'x' => {
                        cfg.xml_flag = true;
                        if j + 1 < a.len() {
                            cfg.spec_xml_file = Some(a[j + 1..].to_vec());
                        }
                        break;
                    }
                    b'W' => {
                        let v = (j + 1 < a.len()).then(|| &a[j + 1..]);
                        if let Err(bad) = diag.apply_warnings_arg(v) {
                            let m = format_invalid_arg_msg(eff_prog, &bad, b"-W", WARN_VALID);
                            emit_stderr(sys, &m);
                            return 1;
                        }
                        cfg.warn_cex = diag.is_warn_enabled(WarnCat::Counterexamples);
                        break;
                    }
                    b'T' => {
                        let v = (j + 1 < a.len()).then(|| &a[j + 1..]);
                        if let Err(bad) = diag.apply_trace_arg(v) {
                            let m = format_invalid_arg_msg(eff_prog, &bad, b"-T", TRACE_VALID);
                            emit_stderr(sys, &m);
                            return 1;
                        }
                        cfg.trace_muscles = diag.trace.muscles;
                        break;
                    }
                    b'f' => {
                        let val = if j + 1 < a.len() { &a[j + 1..] } else { b"" };
                        if let Err(bad) = diag.apply_feature_arg(val) {
                            let m = format_invalid_arg_msg(eff_prog, &bad, b"-f", FEATURE_VALID);
                            emit_stderr(sys, &m);
                            return 1;
                        }
                        break;
                    }
                    b'o' | b'b' | b'p' | b'L' | b'S' | b'r' | b'D' | b'F' | b'M' => {
                        let ch = a[j];
                        let val = if j + 1 < a.len() {
                            &a[j + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            let msg = format!("option requires an argument -- '{}'", ch as char);
                            return emit_cli_try_help(sys, eff_prog, msg.as_bytes());
                        };
                        match ch {
                            b'o' => cfg.spec_outfile = Some(val.to_vec()),
                            b'b' => cfg.spec_file_prefix = Some(val.to_vec()),
                            b'p' => cfg.spec_name_prefix = Some(val.to_vec()),
                            b'L' => cfg.language = val.to_ascii_lowercase(),
                            b'S' => {
                                cfg.skeleton = Some(val.to_vec());
                                cfg.skeleton_from_grammar = false;
                            }
                            b'r' => {
                                if let Err(bad) = cfg.apply_report_list(val) {
                                    let m = format_invalid_arg_msg(
                                        eff_prog,
                                        &bad,
                                        b"-r",
                                        REPORT_VALID,
                                    );
                                    emit_stderr(sys, &m);
                                    return 1;
                                }
                            }
                            b'D' | b'F' => {
                                parse_define_arg(val, ch == b'F', cli_loc_at(i + 1), &mut cfg);
                            }
                            b'M' => {
                                if let Some(eqp) = val.iter().position(|&b| b == b'=') {
                                    cfg.file_prefix_map
                                        .push((val[..eqp].to_vec(), val[eqp + 1..].to_vec()));
                                } else {
                                    let msg = format!(
                                        "invalid argument for '--file-prefix-map': {}",
                                        String::from_utf8_lossy(val)
                                    );
                                    let cloc = cli_loc_at(i + 1);
                                    diag.emit(
                                        sys,
                                        Some(&cloc),
                                        DiagKind::Error,
                                        false,
                                        false,
                                        msg.as_bytes(),
                                    );
                                }
                            }
                            _ => {}
                        }
                        break;
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        return emit_cli_try_help(sys, eff_prog, msg.as_bytes());
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        operands.push(a.to_vec());
        i += 1;
    }

    if operands.is_empty() {
        return emit_cli_try_help(sys, eff_prog, b"missing operand");
    }
    if operands.len() > 1 {
        let mut msg = b"extra operand '".to_vec();
        msg.extend_from_slice(&operands[1]);
        msg.push(b'\'');
        return emit_cli_try_help(sys, eff_prog, &msg);
    }

    if diag.trace.any() {
        emit_stderr(sys, b"bison (GNU Bison) 3.8.2\n");
    }

    let grammar_file = operands.remove(0);
    let src = if grammar_file == b"-" {
        match read_all_stdin(sys) {
            Ok(d) => d,
            Err(_) => return 1,
        }
    } else {
        match sys.read_file(&grammar_file) {
            Ok(d) => d,
            Err(_) => {
                let mut err = Vec::new();
                err.extend_from_slice(eff_prog);
                err.extend_from_slice(b": ");
                err.extend_from_slice(&grammar_file);
                err.extend_from_slice(b": cannot open\n");
                emit_stderr(sys, &err);
                return 1;
            }
        }
    };

    diag.grammar_file = grammar_file.clone();
    diag.file_prefix_map = cfg.file_prefix_map.clone();
    diag.register_source(&grammar_file, &src);

    let mut st = BisonState::new(cfg, diag, grammar_file.clone());
    let mut scanner = GramScanner::new(&src, &grammar_file);
    let (tokens, epilogue) = scanner.scan_all();
    st.diags.extend(scanner.diags);
    parse_grammar_file(
        &mut st,
        &tokens,
        &mut scanner.tok_diags,
        &scanner.eof_loc,
        epilogue,
    );
    st.diags.extend(scanner.tok_diags.into_iter().map(|(_, d)| d));
    st.flush_diags(sys);
    if st.exit_mismatch {
        st.diag.finalize_fixits(sys);
        return 63;
    }
    if st.diag.has_complaint {
        st.diag.finalize_fixits(sys);
        return 1;
    }

    let Ok(auto) = build_automaton(&mut st, sys) else {
        st.flush_diags(sys);
        return 1;
    };
    st.flush_diags(sys);
    if st.diag.has_complaint {
        st.diag.finalize_fixits(sys);
        return 1;
    }

    // Emit conflict warnings/errors, rule-useless-in-parser, and precedence warnings (`main.c:164-174`)
    for r in 1..auto.nrules {
        let exp_sr = st.rules[r].expected_sr;
        let exp_rr = st.rules[r].expected_rr;
        if exp_sr.is_some() || exp_rr.is_some() {
            let mut sr = 0usize;
            let mut rr = 0usize;
            for state in &auto.states {
                let mut shift_toks = vec![false; st.ntokens];
                let mut has_shift = false;
                for tr in &state.transitions {
                    if !tr.disabled && tr.sym < st.ntokens {
                        shift_toks[tr.sym] = true;
                        has_shift = true;
                    }
                }
                let r_cnt = state.reductions.rules.len();
                let state_has_conflicts = (has_shift && r_cnt > 0) || r_cnt > 1;
                if !state_has_conflicts || state.reductions.lookaheads.is_empty() {
                    continue;
                }
                for (ri, &rr_idx) in state.reductions.rules.iter().enumerate() {
                    if rr_idx != r {
                        continue;
                    }
                    let la = &state.reductions.lookaheads[ri];
                    if has_shift {
                        for t in 0..st.ntokens {
                            if shift_toks[t] && bs_test(la, t) {
                                sr += 1;
                            }
                        }
                    }
                    for (rj, &other_r) in state.reductions.rules.iter().enumerate() {
                        if other_r != r {
                            let other_la = &state.reductions.lookaheads[rj];
                            for t in 0..st.ntokens {
                                if bs_test(la, t) && bs_test(other_la, t) {
                                    rr += 1;
                                }
                            }
                        }
                    }
                }
            }
            let exp_sr_val = exp_sr.map(|v| v as isize).unwrap_or(-1);
            if sr as isize != exp_sr_val && (sr != 0 || exp_sr.is_some()) {
                let loc = st.rules[r].rhs_loc.clone();
                let msg = format!(
                    "shift/reduce conflicts for rule {r}: {sr} found, {exp_sr_val} expected"
                );
                st.diag.emit(
                    sys,
                    (!loc.is_empty()).then_some(&loc),
                    DiagKind::Error,
                    false,
                    true,
                    msg.as_bytes(),
                );
            }
            let exp_rr_val = exp_rr.map(|v| v as isize).unwrap_or(-1);
            if rr as isize != exp_rr_val && (rr != 0 || exp_rr.is_some()) {
                let loc = st.rules[r].rhs_loc.clone();
                let msg = format!(
                    "reduce/reduce conflicts for rule {r}: {rr} found, {exp_rr_val} expected"
                );
                st.diag.emit(
                    sys,
                    (!loc.is_empty()).then_some(&loc),
                    DiagKind::Error,
                    false,
                    true,
                    msg.as_bytes(),
                );
            }
        }
    }

    if st.cfg.expected_rr.is_some() && !st.cfg.glr_parser {
        st.diag.emit(
            sys,
            None,
            DiagKind::Warn(WarnCat::Other),
            false,
            false,
            b"%expect-rr applies only to GLR parsers",
        );
        st.cfg.expected_rr = None;
    }
    let eff_exp_sr = if st.cfg.expected_sr.is_none() && st.cfg.expected_rr.is_some() {
        Some(0)
    } else {
        st.cfg.expected_sr
    };
    let eff_exp_rr = if st.cfg.expected_rr.is_none() && st.cfg.expected_sr.is_some() {
        Some(0)
    } else {
        st.cfg.expected_rr
    };
    let mut unexpected_conflicts_warning: Option<DiagKind> = None;
    let warn_cex_enabled = st.diag.is_warn_enabled(WarnCat::Counterexamples);
    let need_cex = st.cfg.report_cex || warn_cex_enabled;
    let cex_ctx = if need_cex {
        Some(crate::bison_cex::CexContext::new(
            &st,
            sys,
            st.ntokens,
            auto.nrules,
            &auto.ritem,
            &auto.rule_rhs_offsets,
            &auto.derives,
            &auto.nullable,
            &auto.states,
            st.diag.trace.cex,
        ))
    } else {
        None
    };

    {
        if let Some(exp) = eff_exp_sr {
            if auto.n_sr_conflicts != exp {
                let msg = format!(
                    "shift/reduce conflicts: {} found, {} expected",
                    auto.n_sr_conflicts, exp
                );
                st.diag
                    .emit(sys, None, DiagKind::Error, false, false, msg.as_bytes());
                if auto.n_sr_conflicts > 0 {
                    unexpected_conflicts_warning = Some(DiagKind::Error);
                }
            }
        } else if auto.n_sr_conflicts > 0 {
            let plural = if auto.n_sr_conflicts == 1 { "" } else { "s" };
            let msg = format!("{} shift/reduce conflict{plural}", auto.n_sr_conflicts);
            st.diag.emit(
                sys,
                None,
                DiagKind::Warn(WarnCat::ConflictsSr),
                false,
                false,
                msg.as_bytes(),
            );
            if st.diag.is_warn_enabled(WarnCat::ConflictsSr) {
                unexpected_conflicts_warning = Some(DiagKind::Warn(WarnCat::ConflictsSr));
            }
        }
        if let Some(exp) = eff_exp_rr {
            if auto.n_rr_conflicts != exp {
                let msg = format!(
                    "reduce/reduce conflicts: {} found, {} expected",
                    auto.n_rr_conflicts, exp
                );
                st.diag
                    .emit(sys, None, DiagKind::Error, false, false, msg.as_bytes());
                if auto.n_rr_conflicts > 0 {
                    unexpected_conflicts_warning = Some(DiagKind::Error);
                }
            }
        } else if auto.n_rr_conflicts > 0 {
            let plural = if auto.n_rr_conflicts == 1 { "" } else { "s" };
            let msg = format!("{} reduce/reduce conflict{plural}", auto.n_rr_conflicts);
            st.diag.emit(
                sys,
                None,
                DiagKind::Warn(WarnCat::ConflictsRr),
                false,
                false,
                msg.as_bytes(),
            );
            if st.diag.is_warn_enabled(WarnCat::ConflictsRr) {
                unexpected_conflicts_warning = Some(DiagKind::Warn(WarnCat::ConflictsRr));
            }
        }
        if let Some(_prev_kind) = unexpected_conflicts_warning {
            if warn_cex_enabled {
                if let Some(ref cex) = cex_ctx {
                    for (s_idx, state) in auto.states.iter().enumerate() {
                        let has_conf = auto.sr_conflict_states.iter().any(|&(id, _)| id == s_idx)
                            || auto.rr_conflict_states.iter().any(|&(id, _)| id == s_idx);
                        if has_conf {
                            cex.report_state(state, sys, Some(&mut st.diag), "", None);
                        }
                    }
                }
            } else {
                st.diag.emit(
                    sys,
                    None,
                    DiagKind::Note,
                    true,
                    false,
                    b"rerun with option '-Wcounterexamples' to generate conflict counterexamples",
                );
            }
        }
        // Keep cex_ctx around for render_verbose_output (`--report=cex`)
        if warn_cex_enabled && unexpected_conflicts_warning.is_none() {
            if let Some(ref cex) = cex_ctx {
                for (s_idx, state) in auto.states.iter().enumerate() {
                    let has_conf = auto.sr_conflict_states.iter().any(|&(id, _)| id == s_idx)
                        || auto.rr_conflict_states.iter().any(|&(id, _)| id == s_idx);
                    if has_conf {
                        cex.report_state(state, sys, Some(&mut st.diag), "", None);
                    }
                }
            }
        }
    }

    // `main.c:172` grammar_rules_useless_report ("rule useless in parser due to conflicts")
    for r in 1..auto.nrules {
        if !auto.rule_useful_in_parser[r] {
            let loc = st.rules[r].rhs_loc.clone();
            st.diag.emit(
                sys,
                (!loc.is_empty()).then_some(&loc),
                DiagKind::Warn(WarnCat::Other),
                false,
                true,
                b"rule useless in parser due to conflicts",
            );
        }
    }

    // `main.c:174` print_precedence_warnings (`symtab.c:1316`)
    for i in 0..st.nsyms {
        let s = st.packed_syms[i];
        let cid = st.symbols[s].content_id;
        let prec = st.contents[cid].prec;
        let assoc = st.contents[cid].assoc;
        let ploc = st.contents[cid].prec_loc.clone();
        if prec == 0 {
            continue;
        }
        let rel_used = st.prec_rel_used.get(i).copied().unwrap_or(false);
        let a_used = st.assoc_used.get(i).copied().unwrap_or(false);
        let assoc_useless = assoc != Assoc::Undef && assoc != Assoc::Precedence && !a_used;
        let tag = String::from_utf8_lossy(&st.symbols[s].tag);
        if !rel_used {
            if assoc_useless {
                let msg = format!("useless precedence and associativity for {tag}");
                st.diag.emit(
                    sys,
                    (!ploc.is_empty()).then_some(&ploc),
                    DiagKind::Warn(WarnCat::Precedence),
                    false,
                    true,
                    msg.as_bytes(),
                );
            } else if assoc == Assoc::Precedence {
                let msg = format!("useless precedence for {tag}");
                st.diag.emit(
                    sys,
                    (!ploc.is_empty()).then_some(&ploc),
                    DiagKind::Warn(WarnCat::Precedence),
                    false,
                    true,
                    msg.as_bytes(),
                );
            }
        } else if assoc_useless {
            let msg = format!("useless associativity for {tag}, use %precedence");
            st.diag.emit(
                sys,
                (!ploc.is_empty()).then_some(&ploc),
                DiagKind::Warn(WarnCat::Precedence),
                false,
                true,
                msg.as_bytes(),
            );
        }
    }

    if st.diag.features.syntax_only {
        st.diag.finalize_fixits(sys);
        return if st.diag.has_error() { 1 } else { 0 };
    }

    let names = compute_output_names(&st);
    let mut outputs = OutputRegistry::default();
    let allow_graph = names
        .graph_file
        .as_ref()
        .is_some_and(|gf| outputs.check_and_register(gf, &st.grammar_file, &mut st.diag, sys));
    let _allow_html = names
        .html_file
        .as_ref()
        .is_some_and(|hf| outputs.check_and_register(hf, &st.grammar_file, &mut st.diag, sys));
    let allow_xml = names
        .xml_file
        .as_ref()
        .is_some_and(|xf| outputs.check_and_register(xf, &st.grammar_file, &mut st.diag, sys));
    let allow_verbose = names
        .verbose_file
        .as_ref()
        .is_some_and(|vf| outputs.check_and_register(vf, &st.grammar_file, &mut st.diag, sys));

    let env_datadir = sys.env_var(b"BISON_PKGDATADIR");
    let datadir = env_datadir
        .as_deref()
        .filter(|d| !d.is_empty())
        .unwrap_or(DEFAULT_DATADIR);

    let utf8 = is_utf8_locale(sys);
    if !st.diag.has_complaint {
        if allow_verbose {
            if let Some(ref vf) = names.verbose_file {
                let rep = render_verbose_output(&st, &auto, utf8, sys, cex_ctx.as_ref());
                if write_target_file(sys, vf, &rep).is_err() {
                    return 1;
                }
            }
        }
        if allow_graph {
            if let Some(ref gf) = names.graph_file {
                let dot = render_dot_output(&st, &auto);
                if write_target_file(sys, gf, &dot).is_err() {
                    return 1;
                }
            }
        }
        if allow_xml {
            if let Some(ref xf) = names.xml_file {
                let xml = render_xml_output(&st, &auto);
                if write_target_file(sys, xf, &xml).is_err() {
                    return 1;
                }
            }
        }
    }

    if !st.cfg.no_parser_flag && !st.diag.has_complaint {
        prepare_muscles(&mut st, &auto, &names, datadir);
        let muscles_stream = build_muscles_m4_stream(&st, &auto);
        if st.cfg.trace_muscles {
            emit_stderr(sys, &muscles_stream);
        }

        let lookup_datadir = |rel: &[u8]| -> Option<Vec<u8>> {
            let mut disk_path = datadir.to_vec();
            if !disk_path.ends_with(b"/") {
                disk_path.push(b'/');
            }
            disk_path.extend_from_slice(rel);
            if env_datadir.is_some() {
                if let Ok(bytes) = sys.read_file(&disk_path) {
                    return Some(bytes);
                }
            }
            for &(name, data) in BISON_DATADIR_FILES {
                if name == rel {
                    return Some(data.to_vec());
                }
            }
            sys.read_file(&disk_path).ok()
        };

        let Some(m4sugar_bytes) = lookup_datadir(b"m4sugar/m4sugar.m4") else {
            return 1;
        };
        let Some(bison_m4_bytes) = lookup_datadir(b"skeletons/bison.m4") else {
            return 1;
        };
        let skel_bytes = if names.skeleton.contains(&b'/') {
            let resolved = if st.cfg.skeleton_from_grammar && !names.skeleton.starts_with(b"/") {
                let dir_end = st
                    .grammar_file
                    .iter()
                    .rposition(|&b| b == b'/')
                    .map(|p| p + 1)
                    .unwrap_or(0);
                let mut p = st.grammar_file[..dir_end].to_vec();
                p.extend_from_slice(&names.skeleton);
                p
            } else {
                names.skeleton.clone()
            };
            match sys.read_file(&resolved) {
                Ok(b) => b,
                Err(_) => {
                    let msg = format!("{}: cannot open", String::from_utf8_lossy(&resolved));
                    st.diag
                        .emit(sys, None, DiagKind::Fatal, false, false, msg.as_bytes());
                    return 1;
                }
            }
        } else {
            let mut rel = b"skeletons/".to_vec();
            rel.extend_from_slice(&names.skeleton);
            match lookup_datadir(&rel) {
                Some(b) => b,
                None => return 1,
            }
        };

        let mut m4sugar_name = datadir.to_vec();
        m4sugar_name.extend_from_slice(b"/m4sugar/m4sugar.m4");
        let mut bison_m4_name = datadir.to_vec();
        bison_m4_name.extend_from_slice(b"/skeletons/bison.m4");
        let mut skel_name = datadir.to_vec();
        skel_name.extend_from_slice(b"/skeletons/");
        skel_name.extend_from_slice(&names.skeleton);

        let inputs = vec![
            (m4sugar_name, m4sugar_bytes),
            (b"stdin".to_vec(), muscles_stream),
            (bison_m4_name, bison_m4_bytes),
            (skel_name, skel_bytes),
        ];

        let opts = M4Options {
            program_name: b"m4".to_vec(),
            prefix_builtins: false,
            traditional: false,
            fatal_warnings: false,
            synclines: false,
            debug_specs: Vec::new(),
            include_dirs: vec![datadir.to_vec()],
            defines: Vec::new(),
            undefines: Vec::new(),
            traces: Vec::new(),
            virtual_root: datadir.to_vec(),
            virtual_files: BISON_DATADIR_FILES,
            disable_shell_builtins: true,
            ..M4Options::default()
        };

        let Ok((m4_out, m4_code)) = eval_m4_files(sys, &opts, &inputs) else {
            return 1;
        };

        let skel_res = scan_skel(
            sys,
            &st.cfg,
            &st.grammar_file,
            &mut st.diag,
            &mut outputs,
            &m4_out,
        );
        if let Ok(out_files) = skel_res {
            if m4_code == 0 && !st.diag.has_error() {
                for (path, content) in out_files {
                    if write_target_file(sys, &path, &content).is_err() {
                        return 1;
                    }
                }
            }
        } else {
            st.diag.finalize_fixits(sys);
            return 1;
        }
        if m4_code != 0 {
            st.diag.finalize_fixits(sys);
            return 1;
        }
    } else if !st.cfg.no_parser_flag && st.cfg.spec_outfile.as_deref() == Some(&st.grammar_file) {
        let _ = outputs.check_and_register(&names.parser_file, &st.grammar_file, &mut st.diag, sys);
    }

    st.diag.finalize_fixits(sys);
    if st.diag.has_error() { 1 } else { 0 }
}

pub fn run_yacc(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut yacc_args = Vec::with_capacity(args.len() + 1);
    yacc_args.push(b"-y".as_slice());
    yacc_args.extend_from_slice(args);
    run_bison(program_name, &yacc_args, sys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn bison_accepts_deprecated_output_file_alias() {
        let mut sys = MockSys::default();
        sys.files.insert(b"/tmp/g.y".to_vec(), b"%%\ns: 'a';\n%%\n".to_vec());
        assert_eq!(
            run_bison(b"bison", &[b"--output-file", b"/tmp/custom.c", b"/tmp/g.y"], &mut sys),
            0
        );
        assert!(sys.files.contains_key(b"/tmp/custom.c".as_slice()));
    }
}
