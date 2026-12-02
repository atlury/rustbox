// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::lexer_parser_gen::{bison_conflict_range, bison_pack_slot};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, read_all_stdin};
use crate::m4::{M4Options, eval_m4_files};
use crate::wave32_catalog::{BISON_VERSION, render_bison_help};
use crate::wave32_data::BISON_DATADIR_FILES;

const DEFAULT_DATADIR: &[u8] = b"/usr/share/bison";
const PRINT_DATADIR: &[u8] = b"/var/tmp/rustbox-bison-datadir-3.8.2";
const ACTION_NUMBER_MINIMUM: i32 = i32::MIN;
const BASE_MINIMUM: i32 = i32::MIN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Assoc {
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

#[derive(Clone, Debug, Default)]
struct Boundary {
    file: Vec<u8>,
    line: usize,
    column: usize,
    byte: usize,
}

#[derive(Clone, Debug, Default)]
struct Loc {
    start: Boundary,
    end: Boundary,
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
struct SymContent {
    symbol_idx: usize,
    class: SymClass,
    number: Option<usize>,
    code: Option<i32>,
    type_name: Option<Vec<u8>>,
    type_loc: Loc,
    prec: usize,
    assoc: Assoc,
    prec_loc: Loc,
    props: [CodeProp; 2],
}

#[derive(Clone, Debug)]
struct Symbol {
    tag: Vec<u8>,
    loc: Loc,
    first_seq: usize,
    is_alias: bool,
    alias: Option<usize>,
    translatable: bool,
    declared: bool,
    location_of_lhs: bool,
    content_id: usize,
}

#[derive(Clone, Debug)]
struct SemType {
    props: [CodeProp; 2],
}

#[derive(Clone, Debug)]
struct Rule {
    lhs: usize, // content_id (later remapped to packed symbol number)
    lhs_sym: usize,
    rhs: Vec<usize>, // symbol indices while parsing, then packed symbol numbers
    rhs_named_refs: Vec<Option<Vec<u8>>>,
    lhs_named_ref: Option<Vec<u8>>,
    rhs_loc: Loc,
    prec_sym: Option<usize>,
    dprec: i32,
    merger: i32,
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
    prog_name: Vec<u8>,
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
    cli_defines: Vec<(Vec<u8>, DefineKind, Vec<u8>, bool)>, // (key, kind, val, force)
    file_prefix_map: Vec<(Vec<u8>, Vec<u8>)>,
    expected_sr: Option<usize>,
    expected_rr: Option<usize>,
}

impl Config {
    fn new(prog: &[u8]) -> Self {
        Self {
            prog_name: prog.to_vec(),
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

    fn apply_report_list(&mut self, spec: &[u8]) {
        for part in spec.split(|&b| b == b',') {
            match part {
                b"none" => {
                    self.report_states = false;
                    self.report_itemsets = false;
                    self.report_lookaheads = false;
                    self.report_solved = false;
                    self.report_cex = false;
                }
                b"states" | b"state" => {
                    self.report_states = true;
                }
                b"itemsets" | b"itemset" => {
                    self.report_states = true;
                    self.report_itemsets = true;
                }
                b"lookaheads" | b"lookahead" => {
                    self.report_states = true;
                    self.report_lookaheads = true;
                }
                b"solved" => {
                    self.report_states = true;
                    self.report_solved = true;
                }
                b"counterexamples" | b"counterexample" | b"cex" => {
                    self.report_states = true;
                    self.report_cex = true;
                }
                b"all" => {
                    self.report_states = true;
                    self.report_itemsets = true;
                    self.report_lookaheads = true;
                    self.report_solved = true;
                    self.report_cex = true;
                }
                _ => {}
            }
        }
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
                let mut v = 0u8;
                let mut cnt = 0;
                while i < inner.len() && cnt < 2 && inner[i].is_ascii_hexdigit() {
                    let d = match inner[i] {
                        b'0'..=b'9' => inner[i] - b'0',
                        b'a'..=b'f' => inner[i] - b'a' + 10,
                        _ => inner[i] - b'A' + 10,
                    };
                    v = (v << 4) | d;
                    i += 1;
                    cnt += 1;
                }
                out.push(v);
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

struct BisonState {
    cfg: Config,
    grammar_file: Vec<u8>,
    symbols: Vec<Symbol>,
    contents: Vec<SymContent>,
    sym_by_tag: BTreeMap<Vec<u8>, usize>,
    sem_types: Vec<SemType>,
    sem_type_by_tag: BTreeMap<Vec<u8>, usize>,
    rules: Vec<Rule>,
    mergers: Vec<Merger>,
    muscles: Vec<MuscleEntry>,
    muscle_map: BTreeMap<Vec<u8>, usize>,
    eoftoken_sym: Option<usize>,
    errtoken_sym: usize,
    undeftoken_sym: usize,
    accept_sym: usize,
    start_symbols: Vec<usize>, // symbol indices
    union_seen: bool,
    tag_seen: bool,
    default_prec: bool,
    current_prec: usize,
    required_version: i32,
    seq_counter: usize,
    dummy_counter: usize,
    percent_code_quals: Vec<(Vec<u8>, Loc)>,
    parse_params: Vec<(Vec<u8>, Vec<u8>)>,
    lex_params: Vec<(Vec<u8>, Vec<u8>)>,
    initial_action: Option<(Vec<u8>, Loc)>,
    pre_prologue: Vec<(Vec<u8>, Loc)>,
    post_prologue: Vec<(Vec<u8>, Loc)>,
    union_members: Vec<(Vec<u8>, Loc)>,
    epilogue: Option<(Vec<u8>, Loc)>,
    max_left_semantic_context: usize,
    packed_syms: Vec<usize>, // ordered by packed symbol number -> sym_idx
    ntokens: usize,
    nnterms: usize,
    nsyms: usize,
    nuseless_nonterminals: usize,
    nuseless_productions: usize,
    nterm_map: Vec<usize>,
    max_code: i32,
    token_translations: Vec<usize>,
    errors: Vec<Vec<u8>>,
    warnings: Vec<(Loc, Vec<u8>)>,
}

impl BisonState {
    fn new(cfg: Config, grammar_file: Vec<u8>) -> Self {
        let mut st = Self {
            cfg,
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
            union_seen: false,
            tag_seen: false,
            default_prec: true,
            current_prec: 0,
            required_version: 0,
            seq_counter: 0,
            dummy_counter: 0,
            percent_code_quals: Vec::new(),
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
            errors: Vec::new(),
            warnings: Vec::new(),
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
        let mut line = Vec::new();
        if !loc.start.file.is_empty() && loc.start.line > 0 {
            line.extend_from_slice(&loc.start.file);
            line.extend_from_slice(format!(":{}.{}: ", loc.start.line, loc.start.column).as_bytes());
        } else {
            line.extend_from_slice(&self.cfg.prog_name);
            line.extend_from_slice(b": ");
        }
        line.extend_from_slice(b"error: ");
        line.extend_from_slice(msg);
        self.errors.push(line);
    }

    fn alloc_symbol(&mut self, tag: &[u8], loc: Loc, builtin: bool) -> usize {
        if let Some(&idx) = self.sym_by_tag.get(tag) {
            return idx;
        }
        let cid = self.contents.len();
        let sym_idx = self.symbols.len();
        self.contents.push(SymContent {
            symbol_idx: sym_idx,
            class: SymClass::Unknown,
            number: None,
            code: None,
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
            content_id: cid,
        });
        self.sym_by_tag.insert(tag.to_vec(), sym_idx);
        sym_idx
    }

    fn get_symbol(&mut self, tag: &[u8], loc: Loc) -> usize {
        self.alloc_symbol(tag, loc, false)
    }

    fn make_alias(&mut self, sym_idx: usize, str_idx: usize) {
        if self.symbols[str_idx].alias.is_some() || self.symbols[sym_idx].alias.is_some() {
            return;
        }
        let cid = self.symbols[sym_idx].content_id;
        let str_cid = self.symbols[str_idx].content_id;
        if cid != str_cid {
            // Merge properties from str_cid to cid
            if self.contents[cid].type_name.is_none() {
                self.contents[cid].type_name = self.contents[str_cid].type_name.clone();
                self.contents[cid].type_loc = self.contents[str_cid].type_loc.clone();
            }
            if self.contents[cid].prec == 0 && self.contents[str_cid].prec != 0 {
                self.contents[cid].prec = self.contents[str_cid].prec;
                self.contents[cid].assoc = self.contents[str_cid].assoc;
                self.contents[cid].prec_loc = self.contents[str_cid].prec_loc.clone();
            }
            for k in 0..2 {
                if self.contents[cid].props[k].code.is_none()
                    && self.contents[str_cid].props[k].code.is_some()
                {
                    self.contents[cid].props[k] = self.contents[str_cid].props[k].clone();
                }
            }
            self.symbols[str_idx].content_id = cid;
        }
        self.contents[cid].symbol_idx = str_idx;
        self.symbols[str_idx].is_alias = true;
        self.symbols[str_idx].alias = Some(sym_idx);
        self.symbols[sym_idx].alias = Some(str_idx);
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
            props: Default::default(),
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
        if self.contents[cid].class == SymClass::Unknown
            || (self.contents[cid].class == SymClass::PctType && class != SymClass::Unknown)
            || class != SymClass::PctType
        {
            self.contents[cid].class = class;
            if declaring && !self.symbols[sym_idx].declared {
                if let Some(l) = loc {
                    self.symbols[sym_idx].loc = l.clone();
                }
                self.symbols[sym_idx].declared = true;
            }
        }
    }

    fn set_symbol_location_as_lhs(&mut self, sym_idx: usize, loc: Loc) {
        if !self.symbols[sym_idx].location_of_lhs {
            self.symbols[sym_idx].loc = loc;
            self.symbols[sym_idx].location_of_lhs = true;
        }
    }

    fn set_symbol_code(&mut self, sym_idx: usize, code: i32) {
        let cid = self.symbols[sym_idx].content_id;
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
        if self.contents[cid].type_name.is_none() {
            self.tag_seen = true;
            self.contents[cid].type_name = Some(ty.to_vec());
            self.contents[cid].type_loc = loc;
        }
    }

    fn set_symbol_prec(&mut self, sym_idx: usize, prec: usize, assoc: Assoc, loc: Loc) {
        let cid = self.symbols[sym_idx].content_id;
        if self.contents[cid].prec == 0 {
            self.contents[cid].prec = prec;
            self.contents[cid].assoc = assoc;
            self.contents[cid].prec_loc = loc;
        }
    }

    fn symbol_id_get(&self, sym_idx: usize) -> Option<&[u8]> {
        let prim = if self.symbols[sym_idx].is_alias {
            self.symbols[sym_idx].alias?
        } else {
            sym_idx
        };
        let tag = &self.symbols[prim].tag;
        if matches!(tag.first(), Some(&b'\'') | Some(&b'"')) || tag == b"$accept" {
            None
        } else {
            Some(tag.as_slice())
        }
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
            if let Some(&ti) = self.sem_type_by_tag.get(b"*".as_slice()) {
                if self.sem_types[ti].props[k].code.is_some() {
                    return Some(&self.sem_types[ti].props[k]);
                }
            }
        } else if let Some(&ti) = self.sem_type_by_tag.get(b"".as_slice()) {
            if self.sem_types[ti].props[k].code.is_some() {
                return Some(&self.sem_types[ti].props[k]);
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
        let name_k = format!("percent_define({})", String::from_utf8_lossy(var));
        let loc_k = format!("percent_define_loc({})", String::from_utf8_lossy(var));
        let syn_k = format!("percent_define_syncline({})", String::from_utf8_lossy(var));
        let how_k = format!("percent_define_how({})", String::from_utf8_lossy(var));
        let kind_k = format!("percent_define_kind({})", String::from_utf8_lossy(var));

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

        self.muscle_insert(name_k.as_bytes(), &m4_escape_bytes(val));
        if how != 2 || loc.start.file.is_empty() {
            self.muscle_insert(loc_k.as_bytes(), b"");
            self.muscle_insert(syn_k.as_bytes(), b"");
        } else {
            self.muscle_insert(loc_k.as_bytes(), &encode_loc(&self.cfg.file_prefix_map, loc));
            self.muscle_insert(
                syn_k.as_bytes(),
                &format_syncline(loc.start.line, &self.map_file_name(&loc.start.file)),
            );
        }
        self.muscle_insert(how_k.as_bytes(), how_num);
        self.muscle_insert(kind_k.as_bytes(), kind_str);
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

    fn muscle_percent_define_get(&self, var: &[u8]) -> Option<Vec<u8>> {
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
        if translated.is_empty() {
            return;
        }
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

    fn register_merger(&mut self, name: &[u8], sym_idx: usize) -> i32 {
        for (i, m) in self.mergers.iter().enumerate() {
            if m.name == name {
                return (i + 1) as i32;
            }
        }
        self.mergers.push(Merger {
            name: name.to_vec(),
            sym_idx,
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

fn encode_loc(map: &[(Vec<u8>, Vec<u8>)], loc: &Loc) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"[[");
    out.extend_from_slice(&m4_escape_bytes(&map_path_slice(map, &loc.start.file)));
    out.extend_from_slice(
        format!(":{}.{}@@{}", loc.start.line, loc.start.column, loc.start.column).as_bytes(),
    );
    out.extend_from_slice(b"]], [[");
    out.extend_from_slice(&m4_escape_bytes(&map_path_slice(map, &loc.end.file)));
    out.extend_from_slice(
        format!(":{}.{}@@{}", loc.end.line, loc.end.column, loc.end.column).as_bytes(),
    );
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
    InvalidChar(u8),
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
    file: Vec<u8>,
    saw_second_pct_pct: bool,
}

impl<'a> GramScanner<'a> {
    fn new(src: &'a [u8], file: &[u8]) -> Self {
        Self {
            src,
            pos: 0,
            line: 1,
            col: 1,
            file: file.to_vec(),
            saw_second_pct_pct: false,
        }
    }

    fn bound(&self) -> Boundary {
        Boundary {
            file: self.file.clone(),
            line: self.line,
            column: self.col,
            byte: self.pos,
        }
    }

    fn advance(&mut self) -> Option<u8> {
        let &b = self.src.get(self.pos)?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else if b == b'\t' {
            self.col = ((self.col - 1) / 8 + 1) * 8 + 1;
        } else {
            self.col += 1;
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
            if self.src[self.pos..].starts_with(b"//") {
                while let Some(b) = self.advance() {
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.src[self.pos..].starts_with(b"/*") {
                self.advance();
                self.advance();
                while self.pos < self.src.len() {
                    if self.src[self.pos..].starts_with(b"*/") {
                        self.advance();
                        self.advance();
                        break;
                    }
                    self.advance();
                }
                continue;
            }
            break;
        }
    }

    fn scan_c_string_or_char(&mut self, delim: u8) -> Vec<u8> {
        let start = self.pos;
        self.advance(); // opening quote
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.advance();
            if b == b'\\' {
                if self.pos < self.src.len() {
                    self.advance();
                }
            } else if b == delim {
                break;
            }
        }
        self.src[start..self.pos].to_vec()
    }

    fn scan_balanced_braces(&mut self) -> Vec<u8> {
        let start = self.pos;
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
                        break;
                    }
                }
                b'"' | b'\'' => {
                    let _ = self.scan_c_string_or_char(b);
                }
                b'/' if self.src[self.pos..].starts_with(b"//") => {
                    while let Some(c) = self.advance() {
                        if c == b'\n' {
                            break;
                        }
                    }
                }
                b'/' if self.src[self.pos..].starts_with(b"/*") => {
                    self.advance();
                    self.advance();
                    while self.pos < self.src.len() {
                        if self.src[self.pos..].starts_with(b"*/") {
                            self.advance();
                            self.advance();
                            break;
                        }
                        self.advance();
                    }
                }
                _ => {
                    self.advance();
                }
            }
        }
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
                    let text = self.scan_c_string_or_char(b'\'');
                    tokens.push(GramTok {
                        kind: TokKind::CharLit,
                        text,
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                b'"' => {
                    let text = self.scan_c_string_or_char(b'"');
                    tokens.push(GramTok {
                        kind: TokKind::StringLit,
                        text,
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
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
                    while self.pos < self.src.len() && depth > 0 {
                        match self.src[self.pos] {
                            b'<' => {
                                depth += 1;
                                self.advance();
                            }
                            b'>' => {
                                depth -= 1;
                                if depth == 0 {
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
                    if self.pos < self.src.len() && self.src[self.pos] == b'>' {
                        self.advance();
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
                    self.advance();
                    let inner_start = self.pos;
                    while self.pos < self.src.len() && self.src[self.pos] != b']' {
                        self.advance();
                    }
                    let inner = self.src[inner_start..self.pos].to_vec();
                    if self.pos < self.src.len() {
                        self.advance();
                    }
                    tokens.push(GramTok {
                        kind: TokKind::BracketId,
                        text: inner,
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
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
                        while self.pos < self.src.len() {
                            if self.src[self.pos..].starts_with(b"%}") {
                                inner_end = self.pos;
                                inner_end_b = self.bound();
                                self.advance();
                                self.advance();
                                break;
                            }
                            self.advance();
                        }
                        tokens.push(GramTok {
                            kind: TokKind::Prologue,
                            text: self.src[inner_start..inner_end].to_vec(),
                            loc: Loc {
                                start: inner_start_b,
                                end: inner_end_b,
                            },
                        });
                    } else if self.src[self.pos..].starts_with(b"%?{") {
                        self.advance();
                        self.advance();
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
                        let raw_name = &self.src[name_start..self.pos];
                        let kind = classify_percent_directive(raw_name);
                        tokens.push(GramTok {
                            kind,
                            text: raw_name.to_vec(),
                            loc: Loc {
                                start: start_b,
                                end: self.bound(),
                            },
                        });
                    }
                }
                b'0'..=b'9' => {
                    let s = self.pos;
                    while self.pos < self.src.len() && self.src[self.pos].is_ascii_digit() {
                        self.advance();
                    }
                    tokens.push(GramTok {
                        kind: TokKind::IntLit,
                        text: self.src[s..self.pos].to_vec(),
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
                _ if b.is_ascii_alphabetic() || b == b'_' || b == b'.' => {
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
                other => {
                    self.advance();
                    tokens.push(GramTok {
                        kind: TokKind::InvalidChar(other),
                        text: vec![other],
                        loc: Loc {
                            start: start_b,
                            end: self.bound(),
                        },
                    });
                }
            }
        }
        (tokens, None)
    }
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
        b"no-default-prec" | b"no_default_prec" => TokKind::PercentNoDefaultPrec,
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
        b"yacc" | b"fixed-output-files" | b"fixed_output_files" => TokKind::PercentYacc,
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

fn translate_symbol_action(code: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(code.len() + 16);
    let mut i = 0usize;
    while i < code.len() {
        let b = code[i];
        match b {
            b'"' | b'\'' => {
                let delim = b;
                out.push(delim);
                i += 1;
                while i < code.len() {
                    let c = code[i];
                    if c == b'\\' && i + 1 < code.len() {
                        out.extend_from_slice(&m4_escape_bytes(&code[i..i + 2]));
                        i += 2;
                    } else {
                        out.extend_from_slice(&m4_escape_bytes(&[c]));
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
                    i += 1;
                }
            }
            b'/' if code[i..].starts_with(b"/*") => {
                out.extend_from_slice(b"/*");
                i += 2;
                while i < code.len() {
                    if code[i..].starts_with(b"*/") {
                        out.extend_from_slice(b"*/");
                        i += 2;
                        break;
                    }
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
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
                    i = after_tag + 1;
                } else {
                    out.extend_from_slice(b"$][");
                    i += 1;
                }
            }
            b'@' if code.get(i + 1) == Some(&b'$') => {
                out.extend_from_slice(b"]b4_at_dollar[");
                i += 2;
            }
            _ => {
                out.extend_from_slice(&m4_escape_bytes(&[b]));
                i += 1;
            }
        }
    }
    out
}

fn parse_optional_dollar_tag(code: &[u8], start: usize) -> (Option<&[u8]>, usize) {
    if code.get(start) == Some(&b'<') {
        let mut j = start + 1;
        while j < code.len() && code[j] != b'>' && code[j] != b'\n' {
            j += 1;
        }
        if j < code.len() && code[j] == b'>' {
            return (Some(&code[start + 1..j]), j + 1);
        }
    }
    (None, start)
}

fn translate_rule_action(
    st: &mut BisonState,
    rule_idx: usize,
    eff_len: usize,
    eff_rhs: &[usize],
    eff_named_refs: &[Option<Vec<u8>>],
    lhs_orig_num: usize,
    lhs_sym: usize,
    code: &[u8],
) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(code.len() + 32);
    let mut lhs_used = false;
    let mut i = 0usize;
    while i < code.len() {
        let b = code[i];
        match b {
            b'"' | b'\'' => {
                let delim = b;
                out.push(delim);
                i += 1;
                while i < code.len() {
                    let c = code[i];
                    if c == b'\\' && i + 1 < code.len() {
                        out.extend_from_slice(&m4_escape_bytes(&code[i..i + 2]));
                        i += 2;
                    } else {
                        out.extend_from_slice(&m4_escape_bytes(&[c]));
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
                    i += 1;
                }
            }
            b'/' if code[i..].starts_with(b"/*") => {
                out.extend_from_slice(b"/*");
                i += 2;
                while i < code.len() {
                    if code[i..].starts_with(b"*/") {
                        out.extend_from_slice(b"*/");
                        i += 2;
                        break;
                    }
                    out.extend_from_slice(&m4_escape_bytes(&[code[i]]));
                    i += 1;
                }
            }
            b'$' => {
                let (ty, j) = parse_optional_dollar_tag(code, i + 1);
                if code.get(j) == Some(&b'$') {
                    out.extend_from_slice(format!("]b4_lhs_value(orig {lhs_orig_num}, ").as_bytes());
                    if let Some(t) = ty {
                        out.extend_from_slice(&m4_quote_escaped(t));
                    } else {
                        out.extend_from_slice(b"[]");
                    }
                    out.extend_from_slice(b")[");
                    lhs_used = true;
                    i = j + 1;
                    continue;
                }
                if let Some((n, next_i)) = parse_ref_int(code, j) {
                    if n <= 0 {
                        let depth = (-n) as usize + 1;
                        if depth > st.max_left_semantic_context {
                            st.max_left_semantic_context = depth;
                        }
                    }
                    let pos_sym = if n >= 1 && (n as usize) <= eff_len {
                        Some(eff_rhs[n as usize - 1])
                    } else {
                        None
                    };
                    out.extend_from_slice(format!("]b4_rhs_value({eff_len}, {n}, ").as_bytes());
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
                    if let Some(ps) = pos_sym {
                        let _ = (rule_idx, ps);
                    }
                    i = next_i;
                    continue;
                }
                if let Some((ref_name, next_i)) = parse_named_dollar_ref(code, j) {
                    if let Some(pos) = resolve_named_ref(
                        st,
                        eff_len,
                        eff_rhs,
                        eff_named_refs,
                        lhs_sym,
                        st.rules[rule_idx].lhs_named_ref.as_deref(),
                        ref_name,
                    ) {
                        if pos == 0 {
                            out.extend_from_slice(
                                format!("]b4_lhs_value(orig {lhs_orig_num}, ").as_bytes(),
                            );
                            lhs_used = true;
                        } else {
                            let ps = eff_rhs[pos - 1];
                            let pcid = st.symbols[ps].content_id;
                            let pnum = st.contents[pcid].number.unwrap_or(0);
                            out.extend_from_slice(
                                format!("]b4_rhs_value({eff_len}, {pos}, ").as_bytes(),
                            );
                            if st.contents[pcid].class == SymClass::Nterm {
                                out.extend_from_slice(format!("orig {pnum}, ").as_bytes());
                            } else {
                                out.extend_from_slice(format!("{pnum}, ").as_bytes());
                            }
                        }
                        if let Some(t) = ty {
                            out.extend_from_slice(&m4_quote_escaped(t));
                        } else {
                            out.extend_from_slice(b"[]");
                        }
                        out.extend_from_slice(b")[");
                        i = next_i;
                        continue;
                    }
                }
                out.extend_from_slice(b"$][");
                i += 1;
            }
            b'@' => {
                if code.get(i + 1) == Some(&b'$') {
                    st.muscle_percent_define_ensure(b"locations", &Loc::default(), false);
                    out.extend_from_slice(b"]b4_lhs_location[");
                    i += 2;
                    continue;
                }
                if let Some((n, next_i)) = parse_ref_int(code, i + 1) {
                    st.muscle_percent_define_ensure(b"locations", &Loc::default(), false);
                    out.extend_from_slice(format!("]b4_rhs_location({eff_len}, {n})[").as_bytes());
                    i = next_i;
                    continue;
                }
                if let Some((ref_name, next_i)) = parse_named_dollar_ref(code, i + 1) {
                    if let Some(pos) = resolve_named_ref(
                        st,
                        eff_len,
                        eff_rhs,
                        eff_named_refs,
                        lhs_sym,
                        st.rules[rule_idx].lhs_named_ref.as_deref(),
                        ref_name,
                    ) {
                        st.muscle_percent_define_ensure(b"locations", &Loc::default(), false);
                        if pos == 0 {
                            out.extend_from_slice(b"]b4_lhs_location[");
                        } else {
                            out.extend_from_slice(
                                format!("]b4_rhs_location({eff_len}, {pos})[").as_bytes(),
                            );
                        }
                        i = next_i;
                        continue;
                    }
                }
                out.extend_from_slice(b"@@");
                i += 1;
            }
            _ => {
                out.extend_from_slice(&m4_escape_bytes(&[b]));
                i += 1;
            }
        }
    }
    (out, lhs_used)
}

fn parse_ref_int(code: &[u8], start: usize) -> Option<(i32, usize)> {
    let mut j = start;
    let mut neg = false;
    if code.get(j) == Some(&b'-') {
        neg = true;
        j += 1;
    }
    if !code.get(j).is_some_and(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0i32;
    while j < code.len() && code[j].is_ascii_digit() {
        val = val.saturating_mul(10).saturating_add((code[j] - b'0') as i32);
        j += 1;
    }
    Some((if neg { -val } else { val }, j))
}

fn parse_named_dollar_ref(code: &[u8], start: usize) -> Option<(&[u8], usize)> {
    if code.get(start) == Some(&b'[') {
        let mut j = start + 1;
        while j < code.len() && code[j] != b']' && code[j] != b'\n' {
            j += 1;
        }
        if j < code.len() && code[j] == b']' {
            return Some((&code[start + 1..j], j + 1));
        }
    } else if code
        .get(start)
        .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'_')
    {
        let mut j = start + 1;
        while j < code.len() && (code[j].is_ascii_alphanumeric() || matches!(code[j], b'_' | b'.' | b'-')) {
            j += 1;
        }
        return Some((&code[start..j], j));
    }
    None
}

fn resolve_named_ref(
    st: &BisonState,
    eff_len: usize,
    eff_rhs: &[usize],
    eff_named_refs: &[Option<Vec<u8>>],
    lhs_sym: usize,
    lhs_named_ref: Option<&[u8]>,
    target: &[u8],
) -> Option<usize> {
    if lhs_named_ref == Some(target) || st.symbols[lhs_sym].tag == target {
        return Some(0);
    }
    for pos in 0..eff_len {
        if eff_named_refs.get(pos).and_then(|o| o.as_deref()) == Some(target) {
            return Some(pos + 1);
        }
        let s = eff_rhs[pos];
        if st.symbols[s].tag == target {
            return Some(pos + 1);
        }
    }
    None
}

fn parse_uint(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return None;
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

fn parse_grammar_file(st: &mut BisonState, tokens: &[GramTok], epilogue: Option<(Vec<u8>, Loc)>) {
    let mut pos = 0usize;

    // Section 1: Declarations until %%
    while pos < tokens.len() && tokens[pos].kind != TokKind::PercentPercent {
        pos = parse_declaration(st, tokens, pos);
    }
    if pos < tokens.len() && tokens[pos].kind == TokKind::PercentPercent {
        pos += 1;
    } else {
        let eof_loc = tokens.last().map(|t| t.loc.clone()).unwrap_or_default();
        st.complain(&eof_loc, b"syntax error, unexpected end of file");
        return;
    }

    // Section 2: Rules & inline declarations until second %% or EOF
    let mut current_lhs: Option<(usize, Loc, Option<Vec<u8>>)> = None;
    let mut pending_midrules: Vec<(usize, usize, usize, Vec<u8>, Loc, Option<Vec<u8>>)> = Vec::new();
    while pos < tokens.len() && tokens[pos].kind != TokKind::PercentPercent {
        // Inline grammar declaration in rules section?
        if is_grammar_declaration_start(&tokens[pos].kind) {
            pos = parse_declaration(st, tokens, pos);
            continue;
        }
        if tokens[pos].kind == TokKind::Semicolon {
            pos += 1;
            continue;
        }
        if tokens[pos].kind == TokKind::Pipe {
            if let Some((lhs_s, ref lhs_l, ref lhs_nr)) = current_lhs {
                let lhs_s = lhs_s;
                let lhs_l = lhs_l.clone();
                let lhs_nr = lhs_nr.clone();
                pos += 1;
                pos = parse_rhs(st, tokens, pos, lhs_s, lhs_l, lhs_nr, &mut pending_midrules);
                continue;
            }
        }
        // Expect `lhs [bracketed_id] :`
        if matches!(tokens[pos].kind, TokKind::Ident | TokKind::CharLit | TokKind::StringLit) {
            let lhs_tok = &tokens[pos];
            let lhs_s = sym_from_token(st, lhs_tok);
            let lhs_l = lhs_tok.loc.clone();
            pos += 1;
            let lhs_nr = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                let nr = tokens[pos].text.clone();
                pos += 1;
                Some(nr)
            } else {
                None
            };
            if pos < tokens.len() && tokens[pos].kind == TokKind::Colon {
                pos += 1;
                st.set_symbol_class(lhs_s, SymClass::Nterm);
                st.set_symbol_location_as_lhs(lhs_s, lhs_l.clone());
                current_lhs = Some((lhs_s, lhs_l.clone(), lhs_nr.clone()));
                pos = parse_rhs(st, tokens, pos, lhs_s, lhs_l, lhs_nr, &mut pending_midrules);
                continue;
            } else {
                st.complain(&tokens.get(pos).map(|t| t.loc.clone()).unwrap_or(lhs_l), b"syntax error");
                return;
            }
        }
        st.complain(&tokens[pos].loc, b"syntax error");
        return;
    }

    if let Some((ep_bytes, ep_loc)) = epilogue {
        let translated = translate_plain_code(&ep_bytes);
        st.epilogue = Some((translated, ep_loc));
    }

    if !st.errors.is_empty() {
        return;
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

    // Create start rule ($accept: start $end) prepended at index 0
    let start_sym = if st.start_symbols.is_empty() {
        st.rules[0].lhs_sym
    } else {
        st.start_symbols[0]
    };
    let eof_sym = st.eoftoken_sym.unwrap();
    let acc_rule = Rule {
        lhs: st.symbols[st.accept_sym].content_id,
        lhs_sym: st.accept_sym,
        rhs: vec![start_sym, eof_sym],
        rhs_named_refs: vec![None, None],
        lhs_named_ref: None,
        rhs_loc: st.rules[0].rhs_loc.clone(),
        prec_sym: None,
        dprec: 0,
        merger: 0,
        is_predicate: false,
        action: None,
        action_loc: Loc::default(),
        action_is_value_used: false,
        number: 0,
    };
    st.rules.insert(0, acc_rule);
    for (idx, rule) in st.rules.iter_mut().enumerate() {
        rule.number = idx;
    }

    // Check/pack symbols in order of appearance
    symbols_check_defined_and_pack(st);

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

    // Translate %printer / %destructor / initial_action
    for c in 0..st.contents.len() {
        for k in 0..2 {
            if let Some(raw) = st.contents[c].props[k].code.clone() {
                st.contents[c].props[k].translated = translate_symbol_action(&raw);
            }
        }
    }
    for t in 0..st.sem_types.len() {
        for k in 0..2 {
            if let Some(raw) = st.sem_types[t].props[k].code.clone() {
                st.sem_types[t].props[k].translated = translate_symbol_action(&raw);
            }
        }
    }
    if let Some((raw, loc)) = st.initial_action.clone() {
        let tr = translate_symbol_action(&raw);
        st.muscle_code_grow(b"initial_action", &tr, &loc);
    }

    // Prepare front-end %define defaults
    prepare_percent_define_defaults(st);

    // Translate rule actions (BEFORE reduce_grammar so orig numbers match pre-reduction numbers!)
    // First link midrules: `pending_midrules` recorded parent rule's offset (+1 due to accept_rule at 0).
    let mut midrule_parent_map: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for (mid_rule_idx, parent_rule_raw, rhs_pos, _, _, _) in &pending_midrules {
        midrule_parent_map.insert(*mid_rule_idx + 1, (*parent_rule_raw + 1, *rhs_pos));
    }

    // Install default { $$ = $1; } action for typed C++ rules when no explicit action exists
    let is_cxx = is_cxx_skeleton(st);
    for r in 1..st.rules.len() {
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

    let n_rules_total = st.rules.len();
    for r in 0..n_rules_total {
        if let Some(raw_act) = st.rules[r].action.clone() {
            let (eff_rhs, eff_nr, lhs_sym) = if let Some(&(pr, pr_len)) = midrule_parent_map.get(&r) {
                (
                    st.rules[pr].rhs[..pr_len].to_vec(),
                    st.rules[pr].rhs_named_refs[..pr_len].to_vec(),
                    st.rules[pr].lhs_sym,
                )
            } else {
                (
                    st.rules[r].rhs.clone(),
                    st.rules[r].rhs_named_refs.clone(),
                    st.rules[r].lhs_sym,
                )
            };
            let eff_len = eff_rhs.len();
            let act_lhs_sym = st.rules[r].lhs_sym;
            let lhs_orig_num = st.contents[st.symbols[act_lhs_sym].content_id]
                .number
                .unwrap_or(0);
            let inner = if st.rules[r].is_predicate {
                let t = raw_act.as_slice();
                if t.starts_with(b"{") && t.ends_with(b"}") && t.len() >= 2 {
                    &t[1..t.len() - 1]
                } else {
                    t
                }
            } else {
                raw_act.as_slice()
            };
            let _ = lhs_sym;
            let (translated, used) = translate_rule_action(
                st,
                r,
                eff_len,
                &eff_rhs,
                &eff_nr,
                lhs_orig_num,
                act_lhs_sym,
                inner,
            );
            st.rules[r].action = Some(translated);
            st.rules[r].action_is_value_used = used;
        }
    }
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

fn prepare_percent_define_defaults(st: &mut BisonState) {
    if st.cfg.debug_flag {
        st.muscle_percent_define_ensure(b"parse.trace", &Loc::default(), true);
    }
    if st.cfg.locations_flag {
        st.muscle_percent_define_ensure(b"locations", &Loc::default(), true);
    }
    if let Some(pfx) = st.cfg.spec_name_prefix.clone() {
        st.muscle_percent_define_insert(
            b"api.prefix",
            &Loc::default(),
            DefineKind::Code,
            &pfx,
            true,
        );
    }
    let cli_defs = st.cfg.cli_defines.clone();
    for (k, kind, v, force) in cli_defs {
        st.muscle_percent_define_insert_how(&k, &Loc::default(), kind, &v, if force { 1 } else { 0 });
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
        TokKind::CharLit => {
            let decoded = unquote_c_literal(&tok.text);
            let canonical_tag = format_char_tag(decoded.first().copied().unwrap_or(0));
            let idx = st.get_symbol(&canonical_tag, tok.loc.clone());
            st.set_symbol_class(idx, SymClass::Token);
            if let Some(&b) = decoded.first() {
                st.set_symbol_code(idx, b as i32);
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

fn parse_declaration(st: &mut BisonState, tokens: &[GramTok], mut pos: usize) -> usize {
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
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Ident {
                let var = tokens[pos].text.clone();
                let vloc = tokens[pos].loc.clone();
                pos += 1;
                if pos < tokens.len() {
                    match tokens[pos].kind {
                        TokKind::Ident => {
                            let val = tokens[pos].text.clone();
                            let loc = tokens[pos].loc.clone();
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
                            let loc = tokens[pos].loc.clone();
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
                            let loc = tokens[pos].loc.clone();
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
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                let ver = unquote_c_literal(&tokens[pos].text);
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
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                if st.cfg.spec_file_prefix.is_none() {
                    st.cfg.spec_file_prefix = Some(unquote_c_literal(&tokens[pos].text));
                }
                pos += 1;
            }
            pos
        }
        TokKind::PercentNamePrefix => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                if st.cfg.spec_name_prefix.is_none() {
                    st.cfg.spec_name_prefix = Some(unquote_c_literal(&tokens[pos].text));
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
            pos + 1
        }
        TokKind::PercentNoLines => {
            st.cfg.no_lines_flag = true;
            pos + 1
        }
        TokKind::PercentTokenTable => {
            st.cfg.token_table_flag = true;
            pos + 1
        }
        TokKind::PercentPureParser => {
            st.muscle_percent_define_insert(b"api.pure", &tok.loc, DefineKind::Keyword, b"", false);
            pos + 1
        }
        TokKind::PercentErrorVerbose => {
            st.muscle_percent_define_insert(
                b"parse.error",
                &tok.loc,
                DefineKind::Keyword,
                b"verbose",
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
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                st.cfg.expected_rr = parse_uint(&tokens[pos].text);
                pos += 1;
            }
            pos
        }
        TokKind::PercentDefaultPrec => {
            st.default_prec = true;
            pos + 1
        }
        TokKind::PercentNoDefaultPrec => {
            st.default_prec = false;
            pos + 1
        }
        TokKind::PercentInitialAction => {
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let raw = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                st.initial_action = Some((raw, loc));
                pos += 1;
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
                    if !st.percent_code_quals.iter().any(|(q, _)| q == &qual) {
                        st.percent_code_quals.push((qual, qloc));
                    }
                    pos += 1;
                }
            } else if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let (tr, adj_loc) = translate_braceless_code(&tokens[pos].text, &tokens[pos].loc);
                st.muscle_code_grow(b"percent_code()", &tr, &adj_loc);
                pos += 1;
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
            }
            pos
        }
        TokKind::PercentDestructor | TokKind::PercentPrinter => {
            let prop_kind = if tokens[pos].kind == TokKind::PercentDestructor {
                CodePropKind::Destructor
            } else {
                CodePropKind::Printer
            };
            pos += 1;
            if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                pos += 1;
                let prop = CodeProp {
                    code: Some(code),
                    translated: Vec::new(),
                    loc,
                };
                while pos < tokens.len() {
                    match tokens[pos].kind {
                        TokKind::Tag => {
                            let tn = tokens[pos].text.clone();
                            let tidx = st.get_sem_type(&tn);
                            st.sem_types[tidx].props[prop_kind as usize] = prop.clone();
                            pos += 1;
                        }
                        TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                            if is_rule_start(tokens, pos) {
                                break;
                            }
                            let sym_idx = sym_from_token(st, &tokens[pos]);
                            let cid = st.symbols[sym_idx].content_id;
                            st.contents[cid].props[prop_kind as usize] = prop.clone();
                            pos += 1;
                        }
                        _ => break,
                    }
                }
            }
            pos
        }
        TokKind::PercentStart => {
            pos += 1;
            while pos < tokens.len() {
                if matches!(tokens[pos].kind, TokKind::Ident) {
                    if is_rule_start(tokens, pos) {
                        break;
                    }
                    let s = sym_from_token(st, &tokens[pos]);
                    st.start_symbols.push(s);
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
            while pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                let inner = translate_braceless_raw(&tokens[pos].text);
                let escaped = m4_escape_bytes(&inner);
                let _loc = &tokens[pos].loc;
                if matches!(k, TokKind::PercentParam | TokKind::PercentParseParam) {
                    st.parse_params.push((escaped.clone(), tokens[pos].loc.start.file.clone()));
                }
                if matches!(k, TokKind::PercentParam | TokKind::PercentLexParam) {
                    st.lex_params.push((escaped, tokens[pos].loc.start.file.clone()));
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
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident | TokKind::CharLit => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let s = sym_from_token(st, &tokens[pos]);
                        let sloc = tokens[pos].loc.clone();
                        st.set_symbol_class_decl(s, class, Some(&sloc), true);
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        pos += 1;
                        if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            if let Some(n) = parse_uint(&tokens[pos].text) {
                                st.set_symbol_code(s, n as i32);
                            }
                            pos += 1;
                        }
                        if pos < tokens.len() && tokens[pos].kind == TokKind::StringLit {
                            let alias = sym_from_token(st, &tokens[pos]);
                            st.set_symbol_class(alias, SymClass::Token);
                            st.make_alias(s, alias);
                            pos += 1;
                        }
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
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let s = sym_from_token(st, &tokens[pos]);
                        let sloc = tokens[pos].loc.clone();
                        if st.contents[st.symbols[s].content_id].class == SymClass::Unknown {
                            st.contents[st.symbols[s].content_id].class = SymClass::PctType;
                        }
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        pos += 1;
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
                match tokens[pos].kind {
                    TokKind::Tag => {
                        cur_tag = Some(tokens[pos].text.clone());
                        pos += 1;
                    }
                    TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                        if is_rule_start(tokens, pos) {
                            break;
                        }
                        let s = sym_from_token(st, &tokens[pos]);
                        let sloc = tokens[pos].loc.clone();
                        st.set_symbol_prec(s, prec, assoc, dloc.clone());
                        if let Some(ref ty) = cur_tag {
                            st.set_symbol_type(s, ty, sloc);
                        }
                        pos += 1;
                        if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                            if let Some(n) = parse_uint(&tokens[pos].text) {
                                st.set_symbol_code(s, n as i32);
                            }
                            pos += 1;
                        }
                    }
                    _ => break,
                }
            }
            pos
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
    mut pos: usize,
    lhs_sym: usize,
    lhs_loc: Loc,
    lhs_named_ref: Option<Vec<u8>>,
    pending_midrules: &mut Vec<(usize, usize, usize, Vec<u8>, Loc, Option<Vec<u8>>)>,
) -> usize {
    struct RhsItem {
        sym: Option<usize>,
        loc: Loc,
        named_ref: Option<Vec<u8>>,
        action: Option<(Vec<u8>, Loc, Option<Vec<u8>>, bool)>, // (code, loc, tag, is_pred)
    }

    let mut items: Vec<RhsItem> = Vec::new();
    let mut prec_sym = None;
    let mut dprec = 0i32;
    let mut merger = 0i32;
    let rhs_start_loc = tokens.get(pos).map(|t| t.loc.clone()).unwrap_or_else(|| lhs_loc.clone());

    while pos < tokens.len() {
        let k = &tokens[pos].kind;
        if matches!(k, TokKind::Pipe | TokKind::Semicolon | TokKind::PercentPercent) {
            break;
        }
        if is_grammar_declaration_start(k) || is_rule_start(tokens, pos) {
            break;
        }
        match &tokens[pos].kind {
            TokKind::Ident | TokKind::CharLit | TokKind::StringLit => {
                let s = sym_from_token(st, &tokens[pos]);
                let loc = tokens[pos].loc.clone();
                pos += 1;
                let nr = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                    let v = tokens[pos].text.clone();
                    pos += 1;
                    Some(v)
                } else {
                    None
                };
                items.push(RhsItem {
                    sym: Some(s),
                    loc,
                    named_ref: nr,
                    action: None,
                });
            }
            TokKind::PercentEmpty => {
                if st.cfg.yacc_flag {
                    st.warnings.push((
                        tokens[pos].loc.clone(),
                        b"warning: POSIX Yacc does not support %empty [-Wyacc]".to_vec(),
                    ));
                }
                pos += 1;
            }
            TokKind::PercentPrec => {
                pos += 1;
                if pos < tokens.len()
                    && matches!(tokens[pos].kind, TokKind::Ident | TokKind::CharLit | TokKind::StringLit)
                {
                    prec_sym = Some(sym_from_token(st, &tokens[pos]));
                    pos += 1;
                }
            }
            TokKind::PercentDprec => {
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    dprec = parse_uint(&tokens[pos].text).unwrap_or(0) as i32;
                    pos += 1;
                }
            }
            TokKind::PercentMerge => {
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::Tag {
                    let mname = tokens[pos].text.clone();
                    merger = st.register_merger(&mname, lhs_sym);
                    pos += 1;
                }
            }
            TokKind::PercentExpect => {
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    st.cfg.expected_sr = parse_uint(&tokens[pos].text);
                    pos += 1;
                }
            }
            TokKind::PercentExpectRr => {
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::IntLit {
                    st.cfg.expected_rr = parse_uint(&tokens[pos].text);
                    pos += 1;
                }
            }
            TokKind::Tag => {
                let tag_name = tokens[pos].text.clone();
                pos += 1;
                if pos < tokens.len() && tokens[pos].kind == TokKind::Braced {
                    let code = tokens[pos].text.clone();
                    let loc = tokens[pos].loc.clone();
                    pos += 1;
                    let nr = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                        let v = tokens[pos].text.clone();
                        pos += 1;
                        Some(v)
                    } else {
                        None
                    };
                    items.push(RhsItem {
                        sym: None,
                        loc: loc.clone(),
                        named_ref: nr,
                        action: Some((code, loc, Some(tag_name), false)),
                    });
                }
            }
            TokKind::Braced => {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                pos += 1;
                let nr = if pos < tokens.len() && tokens[pos].kind == TokKind::BracketId {
                    let v = tokens[pos].text.clone();
                    pos += 1;
                    Some(v)
                } else {
                    None
                };
                items.push(RhsItem {
                    sym: None,
                    loc: loc.clone(),
                    named_ref: nr,
                    action: Some((code, loc, None, false)),
                });
            }
            TokKind::Predicate => {
                let code = tokens[pos].text.clone();
                let loc = tokens[pos].loc.clone();
                pos += 1;
                items.push(RhsItem {
                    sym: None,
                    loc: loc.clone(),
                    named_ref: None,
                    action: Some((code, loc, None, true)),
                });
            }
            TokKind::InvalidChar(c) => {
                let mut m = b"invalid character: ".to_vec();
                m.push(*c);
                st.complain(&tokens[pos].loc, &m);
                pos += 1;
            }
            _ => {
                pos += 1;
            }
        }
    }

    // Separate final rule action from any preceding midrule actions
    let mut final_action: Option<(Vec<u8>, Loc, Option<Vec<u8>>, bool)> = None;
    if let Some(last) = items.last() {
        if last.action.is_some() {
            final_action = items.pop().and_then(|x| x.action);
        }
    }

    // Emit midrule dummy rules BEFORE the parent rule (matches Bison rule ordering!)
    let parent_rule_raw = st.rules.len() + items.iter().filter(|i| i.action.is_some()).count();
    let mut final_rhs = Vec::new();
    let mut final_named_refs = Vec::new();
    for item in items {
        if let Some((mcode, mloc, mtag, is_pred)) = item.action {
            let dummy_sym = st.dummy_symbol_get(mloc.clone());
            if let Some(ref ty) = mtag {
                st.set_symbol_type(dummy_sym, ty, mloc.clone());
            }
            let mid_idx = st.rules.len();
            let rhs_pos_len = final_rhs.len();
            pending_midrules.push((
                mid_idx,
                parent_rule_raw,
                rhs_pos_len,
                mcode.clone(),
                mloc.clone(),
                mtag.clone(),
            ));
            st.rules.push(Rule {
                lhs: st.symbols[dummy_sym].content_id,
                lhs_sym: dummy_sym,
                rhs: Vec::new(),
                rhs_named_refs: Vec::new(),
                lhs_named_ref: None,
                rhs_loc: mloc.clone(),
                prec_sym: None,
                dprec: 0,
                merger: 0,
                is_predicate: is_pred,
                action: Some(mcode),
                action_loc: mloc.clone(),
                action_is_value_used: false,
                number: mid_idx,
            });
            final_rhs.push(dummy_sym);
            final_named_refs.push(item.named_ref);
        } else if let Some(s) = item.sym {
            let _ = item.loc;
            final_rhs.push(s);
            final_named_refs.push(item.named_ref);
        }
    }

    let rnum = st.rules.len();
    let _ = lhs_loc;
    let (act, aloc, _atag, is_pred) = match final_action {
        Some((c, l, t, p)) => (Some(c), l, t, p),
        None => (None, Loc::default(), None, false),
    };
    st.rules.push(Rule {
        lhs: st.symbols[lhs_sym].content_id,
        lhs_sym,
        rhs: final_rhs,
        rhs_named_refs: final_named_refs,
        lhs_named_ref,
        rhs_loc: rhs_start_loc,
        prec_sym,
        dprec,
        merger,
        is_predicate: is_pred,
        action: act,
        action_loc: aloc,
        action_is_value_used: false,
        number: rnum,
    });
    pos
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

    for &i in &order {
        let cid = st.symbols[i].content_id;
        if st.contents[cid].class == SymClass::Unknown || st.contents[cid].class == SymClass::PctType {
            st.contents[cid].class = SymClass::Nterm;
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
    for num in 0..st.ntokens {
        let s = st.packed_syms[num];
        let cid = st.symbols[s].content_id;
        if let Some(c) = st.contents[cid].code {
            if c >= 0 && (c as usize) <= max_c as usize {
                st.token_translations[c as usize] = num;
            }
        }
    }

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
    rule_rhs_offsets: Vec<usize>,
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
    useless_nterms: Vec<usize>,
    rule_useful_in_parser: Vec<bool>,
}

#[derive(Clone, Debug)]
struct Transition {
    sym: usize,
    target: usize,
    disabled: bool,
}

#[derive(Clone, Debug)]
struct Reductions {
    rules: Vec<usize>,
    lookaheads: Vec<Vec<u64>>, // bitset per reduction rule over 0..ntokens
}

#[derive(Clone, Debug)]
struct LrState {
    number: usize,
    accessing_symbol: usize,
    items: Vec<usize>, // sorted indices into ritem
    transitions: Vec<Transition>,
    reductions: Reductions,
    consistent: bool,
    errs: Vec<usize>, // %nonassoc error token numbers
    solved_conflicts: String,
    solved_conflicts_xml: String,
}

fn bitset_words(bits: usize) -> usize {
    (bits + 63) / 64
}

#[inline]
fn bs_test(bs: &[u64], bit: usize) -> bool {
    (bs[bit / 64] >> (bit % 64)) & 1 != 0
}

#[inline]
fn bs_set(bs: &mut [u64], bit: usize) {
    bs[bit / 64] |= 1u64 << (bit % 64);
}

#[inline]
fn bs_reset(bs: &mut [u64], bit: usize) {
    bs[bit / 64] &= !(1u64 << (bit % 64));
}

#[inline]
fn bs_or(dst: &mut [u64], src: &[u64]) -> bool {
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
fn bs_disjoint(a: &[u64], b: &[u64]) -> bool {
    a.iter().zip(b.iter()).all(|(&x, &y)| (x & y) == 0)
}

fn build_automaton(st: &mut BisonState) -> Automaton {
    // 1. Reduce grammar (remove useless nonterminals & productions while recording original mappings)
    let ntok = st.ntokens;
    let orig_nsyms = st.nsyms;
    let orig_nnterms = st.nnterms;
    let orig_nrules = st.rules.len();

    let mut rule_lhs_num = vec![0usize; orig_nrules];
    let mut rule_rhs_nums: Vec<Vec<usize>> = Vec::with_capacity(orig_nrules);
    for (r, rule) in st.rules.iter().enumerate() {
        rule_lhs_num[r] = st.contents[st.symbols[rule.lhs_sym].content_id].number.unwrap();
        let rhs: Vec<usize> = rule
            .rhs
            .iter()
            .map(|&s| st.contents[st.symbols[s].content_id].number.unwrap())
            .collect();
        rule_rhs_nums.push(rhs);
    }

    // Bottom-up: generating symbols (P)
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

    // Top-down: reachable from $accept (`ntok`) using useful productions
    let mut useful_sym = vec![false; orig_nsyms];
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

    let mut final_useful_prod = vec![false; orig_nrules];
    for r in 0..orig_nrules {
        final_useful_prod[r] =
            useful_prod[r] && useful_sym[rule_lhs_num[r]] && rule_rhs_nums[r].iter().all(|&s| useful_sym[s]);
    }

    let unused_tokens: Vec<usize> = (3..ntok).filter(|&t| !useful_sym[t]).collect();
    let useless_nterms: Vec<usize> = (ntok..orig_nsyms).filter(|&v| !useful_sym[v]).collect();
    let useless_rules: Vec<usize> = (0..orig_nrules).filter(|&r| !final_useful_prod[r]).collect();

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
        for (r, rule) in st.rules.iter().enumerate() {
            if final_useful_prod[r] {
                new_rules.push(rule.clone());
            } else {
                bad_rules.push(rule.clone());
            }
        }
        let useful_rc = new_rules.len();
        st.nuseless_productions = bad_rules.len();
        new_rules.extend(bad_rules);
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
    }

    let nsyms = st.nsyms;
    let nnterms = st.nnterms;
    let nrules = st.rules.len() - st.nuseless_productions;

    // 2. Build ritem and derives for useful rules
    let mut ritem = Vec::new();
    let mut rule_rhs_offsets = Vec::with_capacity(nrules);
    let mut derives: Vec<Vec<usize>> = vec![Vec::new(); nnterms];
    for r in 0..nrules {
        rule_rhs_offsets.push(ritem.len());
        for &rhs_sym in &st.rules[r].rhs {
            let sym_num = st.contents[st.symbols[rhs_sym].content_id].number.unwrap();
            ritem.push(sym_num as i32);
        }
        ritem.push(-(r as i32) - 1);
        let lhs_num = st.contents[st.symbols[st.rules[r].lhs_sym].content_id]
            .number
            .unwrap();
        derives[lhs_num - ntok].push(r);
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

    // 4. closure FIRSTS (first nonterminal derivations for nonterminal `ntok..nsyms`, reflexive + transitive over leftmost symbols of rules)
    let nw_rules = bitset_words(nrules);
    let nw_nterms = bitset_words(nnterms);
    let mut firsts = vec![vec![0u64; nw_nterms]; nnterms];
    for i in 0..nnterms {
        bs_set(&mut firsts[i], i);
        for &r in &derives[i] {
            let item = ritem[rule_rhs_offsets[r]];
            if item >= 0 && (item as usize) >= ntok {
                bs_set(&mut firsts[i], (item as usize) - ntok);
            }
        }
    }
    for j in 0..nnterms {
        for i in 0..nnterms {
            if bs_test(&firsts[i], j) {
                let fj = firsts[j].clone();
                bs_or(&mut firsts[i], &fj);
            }
        }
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

    // Helper: compute closure(core) -> sorted itemset (`ritem` indices)
    let mut itemset_mark = vec![0usize; ritem.len()];
    let mut mark_gen = 0usize;
    let closure = |core: &[usize], mark: &mut [usize], mgen: &mut usize| -> Vec<usize> {
        *mgen += 1;
        let g = *mgen;
        let mut ruleset = vec![0u64; nw_rules];
        for &it in core {
            mark[it] = g;
            let sym = ritem[it];
            if sym >= 0 && (sym as usize) >= ntok {
                bs_or(&mut ruleset, &fderives[(sym as usize) - ntok]);
            }
        }
        for (wi, &word) in ruleset.iter().enumerate() {
            let mut w = word;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let r = wi * 64 + bit;
                if r < nrules {
                    mark[rule_rhs_offsets[r]] = g;
                }
            }
        }
        let mut res = Vec::new();
        for (idx, &m) in mark.iter().enumerate() {
            if m == g {
                res.push(idx);
            }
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
        let core = states[q].items.clone();
        let closed = closure(&core, &mut itemset_mark, &mut mark_gen);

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

    let nstates = states.len();

    // 6. LALR(1) lookahead computation (matches lalr.c)
    let default_red_mode = st
        .muscle_percent_define_get(b"lr.default-reduction")
        .unwrap_or_else(|| b"most".to_vec());
    let default_red_only_accept = default_red_mode == b"accepting";

    let nw_tok = bitset_words(ntok);
    for s in 0..nstates {
        let r_cnt = states[s].reductions.rules.len();
        let has_shift = states[s].transitions.iter().any(|t| t.sym < ntok);
        let consistent = !(r_cnt > 1
            || (r_cnt == 1 && has_shift)
            || (r_cnt == 1 && states[s].reductions.rules[0] != 0 && default_red_only_accept));
        states[s].consistent = consistent;
        if !consistent && r_cnt > 0 {
            states[s].reductions.lookaheads = vec![vec![0u64; nw_tok]; r_cnt];
        }
    }

    // Build goto map: list of all nonterminal transitions (from_state, to_state) ordered by (sym, from_state)
    let mut goto_from = Vec::new();
    let mut goto_to = Vec::new();
    let mut goto_map = vec![0usize; nnterms + 1];
    for v in 0..nnterms {
        goto_map[v] = goto_from.len();
        let sym = ntok + v;
        for s in 0..nstates {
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

    // Direct Read (DR) + reads relation -> Read(p, A)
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

    // includes + lookback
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

    // 7. Resolve conflicts via precedence / associativity (conflicts.c)
    let sym_tags: Vec<String> = (0..nsyms)
        .map(|num| String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned())
        .collect();
    let mut rule_useful_in_parser = vec![false; nrules];
    let mut n_sr_conflicts = 0usize;
    let mut n_rr_conflicts = 0usize;
    let mut sr_conflict_states = Vec::new();
    let mut rr_conflict_states = Vec::new();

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

    Automaton {
        nnterms,
        nrules,
        ritem,
        rule_rhs_offsets,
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
        useless_nterms,
        rule_useful_in_parser,
    }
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

fn relation_digraph(adj: &[Vec<usize>], sets: &mut [Vec<u64>]) {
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
            let (se, he) = if gf_ext == b".y" || gf_ext.is_empty() {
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
    st.muscle_insert(b"skeletonsdir", &skeldir);
    st.muscle_insert(b"pkgdatadir", datadir);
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
        out.extend_from_slice(
            format!(
                "]b4_call_merger([{}], [{}], [{}])[\n",
                idx + 1,
                String::from_utf8_lossy(&m.name),
                sym_num
            )
            .as_bytes(),
        );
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
            if !st.cfg.no_lines_flag {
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
        out.extend_from_slice(&entry.key);
        out.extend_from_slice(b"],\n[[");
        out.extend_from_slice(&entry.value);
        out.extend_from_slice(b"]])\n\n\n");
    }
    out
}

fn scan_skel(
    sys: &mut dyn Sys,
    cfg: &Config,
    m4_out: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>> {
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
        } else if m4_out[i..].starts_with(b"@'") {
            i += 2;
        } else if m4_out[i..].starts_with(b"@\n") {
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
            let (args, next_i) = parse_at_args(m4_out, i + 8);
            if let Some(prev_name) = cur_name.take() {
                files.push((prev_name, core::mem::take(&mut cur_buf)));
            }
            let a0 = args.first().map(Vec::as_slice).unwrap_or(b"");
            let a1 = args.get(1).map(Vec::as_slice).unwrap_or(b"");
            let fname = xpath_join_bytes(a0, a1);
            if !fname.is_empty() {
                cur_name = Some(fname);
                out_lineno = 1;
            }
            i = next_i;
        } else if m4_out[i..].starts_with(b"@basename(") {
            let (args, next_i) = parse_at_args(m4_out, i + 10);
            if cur_name.is_some() {
                if let Some(arg) = args.into_iter().next() {
                    let base = arg.rsplit(|&c| c == b'/').next().unwrap_or(&arg);
                    cur_buf.extend_from_slice(base);
                }
            }
            i = next_i;
        } else if m4_out[i..].starts_with(b"@complain(") {
            let (args, next_i) = parse_at_args(m4_out, i + 10);
            if let Some(kind) = args.first() {
                let fmt = args.get(3).map(Vec::as_slice).unwrap_or_else(|| {
                    args.get(2).map(Vec::as_slice).unwrap_or(b"")
                });
                let msg = if args.len() > 3 {
                    format_complain_args(fmt, &args[4..])
                } else {
                    fmt.to_vec()
                };
                if kind == b"fatal" || kind == b"complaint" {
                    let _ = sys;
                    return Err(msg);
                } else if kind == b"note" {
                    let mut m = cfg.prog_name.clone();
                    m.extend_from_slice(b": note: ");
                    m.extend_from_slice(&msg);
                    m.push(b'\n');
                    emit_stderr(sys, &m);
                } else {
                    let mut m = cfg.prog_name.clone();
                    m.extend_from_slice(b": warning: ");
                    m.extend_from_slice(&msg);
                    m.push(b'\n');
                    emit_stderr(sys, &m);
                }
            }
            i = next_i;
        } else {
            if cur_name.is_some() {
                cur_buf.push(b'@');
            }
            i += 1;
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

fn parse_at_args(src: &[u8], mut i: usize) -> (Vec<Vec<u8>>, usize) {
    let mut args = Vec::new();
    let mut cur = Vec::new();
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
            i += 2;
            while i < src.len() && matches!(src[i], b' ' | b'\t' | b'\r' | b'\n') {
                i += 1;
            }
        } else if src[i..].starts_with(b"@)") {
            args.push(cur);
            i += 2;
            break;
        } else {
            cur.push(src[i]);
            i += 1;
        }
    }
    (args, i)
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

fn render_verbose_output(st: &BisonState, auto: &Automaton, utf8: bool) -> Vec<u8> {
    let mut out = String::new();
    let dot_g = if utf8 { "•" } else { "." };
    let empty_g = if utf8 { "ε" } else { "%empty" };
    let sym_tag = |num: usize| -> String {
        String::from_utf8_lossy(&st.symbols[st.packed_syms[num]].tag).into_owned()
    };

    if !auto.unused_tokens.is_empty() {
        out.push_str("Terminals unused in grammar\n\n");
        for &t in &auto.unused_tokens {
            out.push_str("    ");
            out.push_str(&sym_tag(t));
            out.push('\n');
        }
        out.push_str("\n\n");
    }
    if !auto.useless_nterms.is_empty() {
        out.push_str("Nonterminals useless in grammar\n\n");
        for &v in &auto.useless_nterms {
            out.push_str("    ");
            out.push_str(&sym_tag(v));
            out.push('\n');
        }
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
            for r in 0..auto.nrules {
                if st.rules[r]
                    .rhs
                    .iter()
                    .any(|&rs| st.contents[st.symbols[rs].content_id].number == Some(tnum))
                {
                    out.push_str(&format!(" {r}"));
                }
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
        let on_left: Vec<usize> = (0..auto.nrules).filter(|&r| st.rules[r].lhs == v).collect();
        if !on_left.is_empty() {
            out.push_str("        on left:");
            for r in on_left {
                out.push_str(&format!(" {r}"));
            }
            out.push('\n');
        }
        let on_right: Vec<usize> = (0..auto.nrules)
            .filter(|&r| {
                st.rules[r]
                    .rhs
                    .iter()
                    .any(|&rs| st.contents[st.symbols[rs].content_id].number == Some(v))
            })
            .collect();
        if !on_right.is_empty() {
            out.push_str("        on right:");
            for r in on_right {
                out.push_str(&format!(" {r}"));
            }
            out.push('\n');
        }
    }

    // States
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
        out.push_str("\n\n");
        out.push_str(&format!("State {}\n", state.number));

        let sitems = if st.cfg.report_itemsets {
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
            let mut res = Vec::new();
            for (idx, &m) in item_mark.iter().enumerate() {
                if m == mgen {
                    res.push(idx);
                }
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
                            if !la_tags.is_empty() {
                                out.push_str("  [");
                                out.push_str(&la_tags.join(", "));
                                out.push(']');
                            }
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

fn find_item_rule(auto: &Automaton, mut item_idx: usize) -> usize {
    while auto.ritem[item_idx] >= 0 {
        item_idx += 1;
    }
    (-auto.ritem[item_idx] - 1) as usize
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
                        if !la_tags.is_empty() {
                            label.push_str("  [");
                            label.push_str(&la_tags.join(", "));
                            label.push(']');
                        }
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
    let fd = sys.open_truncate_target(path, false)?;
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

pub fn run_bison(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut cfg = Config::new(program_name);
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    let mut end_opts = false;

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
                    let help = render_bison_help(program_name);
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
                b"--yacc" | b"--fixed-output-files" => cfg.yacc_flag = true,
                b"--no-lines" => cfg.no_lines_flag = true,
                b"--token-table" => cfg.token_table_flag = true,
                b"--no-parser" => cfg.no_parser_flag = true,
                b"--debug" => cfg.debug_flag = true,
                b"--locations" => cfg.locations_flag = true,
                b"--verbose" => {
                    cfg.verbose_flag = true;
                    cfg.report_states = true;
                }
                b"--update" => {}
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
                b"--output" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return emit_cli_try_help(sys, program_name, b"option '--output' requires an argument"),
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
                        None => return emit_cli_try_help(sys, program_name, b"option '--file-prefix' requires an argument"),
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
                        None => return emit_cli_try_help(sys, program_name, b"option '--name-prefix' requires an argument"),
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
                        None => return emit_cli_try_help(sys, program_name, b"option '--language' requires an argument"),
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
                        None => return emit_cli_try_help(sys, program_name, b"option '--skeleton' requires an argument"),
                    };
                    cfg.skeleton = Some(v.to_vec());
                }
                b"--report" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return emit_cli_try_help(sys, program_name, b"option '--report' requires an argument"),
                    };
                    cfg.apply_report_list(v);
                }
                b"--report-file" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return emit_cli_try_help(sys, program_name, b"option '--report-file' requires an argument"),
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
                        None => return emit_cli_try_help(sys, program_name, b"option '--define' requires an argument"),
                    };
                    let force = flag == b"--force-define";
                    if let Some(eqp) = v.iter().position(|&b| b == b'=') {
                        cfg.cli_defines.push((
                            v[..eqp].to_vec(),
                            DefineKind::Keyword,
                            v[eqp + 1..].to_vec(),
                            force,
                        ));
                    } else {
                        cfg.cli_defines
                            .push((v.to_vec(), DefineKind::Keyword, Vec::new(), force));
                    }
                }
                b"--file-prefix-map" => {
                    let v = match eq_val {
                        Some(v) => v,
                        None if i + 1 < args.len() => {
                            i += 1;
                            args[i]
                        }
                        None => return emit_cli_try_help(sys, program_name, b"option '--file-prefix-map' requires an argument"),
                    };
                    if let Some(eqp) = v.iter().position(|&b| b == b'=') {
                        cfg.file_prefix_map
                            .push((v[..eqp].to_vec(), v[eqp + 1..].to_vec()));
                    }
                }
                b"--trace" => {
                    if let Some(v) = eq_val {
                        for p in v.split(|&b| b == b',') {
                            if p == b"muscles" || p == b"all" {
                                cfg.trace_muscles = true;
                            }
                        }
                    }
                }
                b"--warnings" => {
                    if let Some(v) = eq_val {
                        for p in v.split(|&b| b == b',') {
                            if p == b"counterexamples" || p == b"cex" || p == b"all" {
                                cfg.warn_cex = true;
                            }
                        }
                    }
                }
                b"--feature" | b"--color" | b"--style" => {}
                _ => {
                    let mut msg = b"unrecognized option '".to_vec();
                    msg.extend_from_slice(a);
                    msg.push(b'\'');
                    return emit_cli_try_help(sys, program_name, &msg);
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
                        let help = render_bison_help(program_name);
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
                    b'y' => cfg.yacc_flag = true,
                    b'd' => cfg.header_flag = true,
                    b'v' => {
                        cfg.verbose_flag = true;
                        cfg.report_states = true;
                    }
                    b't' => cfg.debug_flag = true,
                    b'l' => cfg.no_lines_flag = true,
                    b'k' => cfg.token_table_flag = true,
                    b'n' => cfg.no_parser_flag = true,
                    b'u' => {}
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
                    b'H' => {
                        cfg.html_flag = true;
                        cfg.xml_flag = true;
                        if j + 1 < a.len() {
                            cfg.spec_html_file = Some(a[j + 1..].to_vec());
                        }
                        break;
                    }
                    b'W' => {
                        if j + 1 < a.len() {
                            for p in a[j + 1..].split(|&b| b == b',') {
                                if p == b"counterexamples" || p == b"cex" || p == b"all" {
                                    cfg.warn_cex = true;
                                }
                            }
                        }
                        break;
                    }
                    b'T' => {
                        if j + 1 < a.len() {
                            for p in a[j + 1..].split(|&b| b == b',') {
                                if p == b"muscles" || p == b"all" {
                                    cfg.trace_muscles = true;
                                }
                            }
                        }
                        break;
                    }
                    b'f' => break,
                    b'o' | b'b' | b'p' | b'L' | b'S' | b'r' | b'D' | b'F' | b'M' => {
                        let ch = a[j];
                        let val = if j + 1 < a.len() {
                            &a[j + 1..]
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i]
                        } else {
                            let msg = format!("option requires an argument -- '{}'", ch as char);
                            return emit_cli_try_help(sys, program_name, msg.as_bytes());
                        };
                        match ch {
                            b'o' => cfg.spec_outfile = Some(val.to_vec()),
                            b'b' => cfg.spec_file_prefix = Some(val.to_vec()),
                            b'p' => cfg.spec_name_prefix = Some(val.to_vec()),
                            b'L' => cfg.language = val.to_ascii_lowercase(),
                            b'S' => cfg.skeleton = Some(val.to_vec()),
                            b'r' => cfg.apply_report_list(val),
                            b'D' | b'F' => {
                                let force = ch == b'F';
                                if let Some(eqp) = val.iter().position(|&b| b == b'=') {
                                    cfg.cli_defines.push((
                                        val[..eqp].to_vec(),
                                        DefineKind::Keyword,
                                        val[eqp + 1..].to_vec(),
                                        force,
                                    ));
                                } else {
                                    cfg.cli_defines.push((
                                        val.to_vec(),
                                        DefineKind::Keyword,
                                        Vec::new(),
                                        force,
                                    ));
                                }
                            }
                            b'M' => {
                                if let Some(eqp) = val.iter().position(|&b| b == b'=') {
                                    cfg.file_prefix_map
                                        .push((val[..eqp].to_vec(), val[eqp + 1..].to_vec()));
                                }
                            }
                            _ => {}
                        }
                        break;
                    }
                    other => {
                        let msg = format!("invalid option -- '{}'", other as char);
                        return emit_cli_try_help(sys, program_name, msg.as_bytes());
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
        return emit_cli_try_help(sys, program_name, b"missing operand");
    }
    if operands.len() > 1 {
        let mut msg = b"extra operand '".to_vec();
        msg.extend_from_slice(&operands[1]);
        msg.push(b'\'');
        return emit_cli_try_help(sys, program_name, &msg);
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
                err.extend_from_slice(program_name);
                err.extend_from_slice(b": ");
                err.extend_from_slice(&grammar_file);
                err.extend_from_slice(b": cannot open\n");
                emit_stderr(sys, &err);
                return 1;
            }
        }
    };

    let mut st = BisonState::new(cfg, grammar_file.clone());
    let mut scanner = GramScanner::new(&src, &grammar_file);
    let (tokens, epilogue) = scanner.scan_all();
    parse_grammar_file(&mut st, &tokens, epilogue);

    if !st.errors.is_empty() {
        for e in &st.errors {
            let mut line = e.clone();
            line.push(b'\n');
            emit_stderr(sys, &line);
        }
        return 1;
    }

    for (wloc, wmsg) in &st.warnings {
        emit_caret_warning(sys, &src, wloc, wmsg);
    }

    let auto = build_automaton(&mut st);

    // Emit conflict warnings/errors
    let sr_diff = match st.cfg.expected_sr {
        Some(exp) => auto.n_sr_conflicts != exp,
        None => auto.n_sr_conflicts > 0,
    };
    let rr_diff = match st.cfg.expected_rr {
        Some(exp) => auto.n_rr_conflicts != exp,
        None => auto.n_rr_conflicts > 0,
    };
    if sr_diff && !st.cfg.nondeterministic_parser {
        let mut msg = Vec::new();
        msg.extend_from_slice(&st.grammar_file);
        if st.cfg.expected_sr.is_some() {
            msg.extend_from_slice(
                format!(
                    ": error: shift/reduce conflicts: {} found, {} expected\n",
                    auto.n_sr_conflicts,
                    st.cfg.expected_sr.unwrap()
                )
                .as_bytes(),
            );
            emit_stderr(sys, &msg);
            return 1;
        } else {
            let plural = if auto.n_sr_conflicts == 1 { "" } else { "s" };
            msg.extend_from_slice(
                format!(
                    ": warning: {} shift/reduce conflict{plural} [-Wconflicts-sr]\n",
                    auto.n_sr_conflicts
                )
                .as_bytes(),
            );
            emit_stderr(sys, &msg);
        }
    }
    if rr_diff {
        let mut msg = Vec::new();
        msg.extend_from_slice(&st.grammar_file);
        if st.cfg.expected_rr.is_some() {
            msg.extend_from_slice(
                format!(
                    ": error: reduce/reduce conflicts: {} found, {} expected\n",
                    auto.n_rr_conflicts,
                    st.cfg.expected_rr.unwrap()
                )
                .as_bytes(),
            );
            emit_stderr(sys, &msg);
            return 1;
        } else {
            let plural = if auto.n_rr_conflicts == 1 { "" } else { "s" };
            msg.extend_from_slice(
                format!(
                    ": warning: {} reduce/reduce conflict{plural} [-Wconflicts-rr]\n",
                    auto.n_rr_conflicts
                )
                .as_bytes(),
            );
            emit_stderr(sys, &msg);
        }
    }
    if (sr_diff || rr_diff) && !st.cfg.warn_cex && !st.cfg.nondeterministic_parser {
        let note = format!(
            "{}: note: rerun with option '-Wcounterexamples' to generate conflict counterexamples\n",
            String::from_utf8_lossy(&st.grammar_file)
        );
        emit_stderr(sys, note.as_bytes());
    }

    let names = compute_output_names(&st);
    let env_datadir = sys.env_var(b"BISON_PKGDATADIR");
    let datadir = env_datadir
        .as_deref()
        .filter(|d| !d.is_empty())
        .unwrap_or(DEFAULT_DATADIR);

    let utf8 = is_utf8_locale(sys);
    // Emit reports before parser skeleton (matching bison order)
    if let Some(ref vf) = names.verbose_file {
        let rep = render_verbose_output(&st, &auto, utf8);
        if write_target_file(sys, vf, &rep).is_err() {
            return 1;
        }
    }
    if let Some(ref gf) = names.graph_file {
        let dot = render_dot_output(&st, &auto);
        if write_target_file(sys, gf, &dot).is_err() {
            return 1;
        }
    }
    if let Some(ref xf) = names.xml_file {
        let xml = render_xml_output(&st, &auto);
        if write_target_file(sys, xf, &xml).is_err() {
            return 1;
        }
    }

    if !st.cfg.no_parser_flag {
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
            match sys.read_file(&names.skeleton) {
                Ok(b) => b,
                Err(_) => return 1,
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
            ..M4Options::default()
        };

        let Ok((m4_out, m4_code)) = eval_m4_files(sys, &opts, &inputs) else {
            return 1;
        };
        if m4_code != 0 {
            return 1;
        }

        match scan_skel(sys, &st.cfg, &m4_out) {
            Ok(out_files) => {
                for (path, content) in out_files {
                    if write_target_file(sys, &path, &content).is_err() {
                        return 1;
                    }
                }
            }
            Err(err_msg) => {
                let mut m = st.cfg.prog_name.clone();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&err_msg);
                m.push(b'\n');
                emit_stderr(sys, &m);
                return 1;
            }
        }
    }

    let _ = &names.html_file;
    0
}

fn emit_caret_warning(sys: &mut dyn Sys, src: &[u8], loc: &Loc, msg: &[u8]) {
    let end_col = loc.end.column.saturating_sub(1).max(loc.start.column);
    let mut out = Vec::new();
    out.extend_from_slice(&loc.start.file);
    out.extend_from_slice(
        format!(":{}.{}-{end_col}: ", loc.start.line, loc.start.column).as_bytes(),
    );
    out.extend_from_slice(msg);
    out.push(b'\n');
    if let Some(line_bytes) = src.split(|&b| b == b'\n').nth(loc.start.line.saturating_sub(1)) {
        out.extend_from_slice(format!("{:5} | ", loc.start.line).as_bytes());
        out.extend_from_slice(line_bytes);
        out.push(b'\n');
        out.extend_from_slice(b"      | ");
        out.resize(out.len() + loc.start.column.saturating_sub(1), b' ');
        out.push(b'^');
        let tildes = end_col.saturating_sub(loc.start.column);
        out.resize(out.len() + tildes, b'~');
        out.push(b'\n');
    }
    emit_stderr(sys, &out);
}

pub fn run_yacc(_program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut yacc_args = Vec::with_capacity(args.len() + 1);
    yacc_args.push(b"-y".as_slice());
    yacc_args.extend_from_slice(args);
    run_bison(b"/usr/bin/bison", &yacc_args, sys)
}
