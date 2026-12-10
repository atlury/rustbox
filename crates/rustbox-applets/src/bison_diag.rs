//! Diagnostic, caret rendering, warning-category, fix-it, and output-collision
//! management for `bison` (`complain.c`, `location.c`, `fixits.c`, `files.c`, `scan-skel.l`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_sys::Sys;

use crate::common::emit_stderr;

fn publish_fixits(sys: &mut dyn Sys, path: &[u8], data: &[u8], original: &[u8], identity: (u64, u64)) -> Result<(), i32> {
    use crate::safe_fs::{create_temp_excl_in_dir, split_parent_and_leaf};
    use rustbox_sys::{DD_O_NOCTTY, DD_O_NOFOLLOW, DD_O_NONBLOCK};
    const RLIMIT_FSIZE: i32 = 1;
    let (max_size, _) = sys.prlimit64_call(0, RLIMIT_FSIZE, None)?;
    if data.len() as u64 > max_size { return Err(27); }
    let (parent, leaf) = split_parent_and_leaf(path)?;
    let dir = crate::net_fetch::open_explicit_parent_dir(sys, parent, false)?;
    let result = (|| {
        let source = sys.fstat_at(dir, leaf, false)?;
        if (source.dev, source.ino) != identity { return Err(116); }
        if source.mode & 0o170000 != 0o100000 { return Err(22); }
        let mut backup = leaf.to_vec();
        backup.push(b'~');
        match sys.fstat_at(dir, &backup, false) {
            Err(2) => {
                // Prepare the complete replacement before moving the input to its backup.
                let (fd, temp) = create_temp_excl_in_dir(sys, dir, b".bison", source.mode & 0o777)?;
                let publish = sys.write_fd(fd, data).and_then(|()| sys.fsync_fd(fd, false))
                    .and(sys.close_fd(fd)).and_then(|()| {
                        sys.rename_noreplace_at(dir, leaf, dir, &backup, true)?;
                        if let Err(errno) = sys.rename_noreplace_at(dir, &temp, dir, leaf, true) {
                            sys.rename_noreplace_at(dir, &backup, dir, leaf, true)?;
                            return Err(errno);
                        }
                        Ok(())
                    });
                if publish.is_err() { let _ = sys.unlink_at(dir, &temp, false); }
                publish
            }
            Ok(st) if st.mode & 0o170000 == 0o100000
                && (st.dev, st.ino) != (source.dev, source.ino) => {
                // A prior backup exists. Retain the live inode, its links and its metadata.
                let fd = sys.openat_flags(dir, leaf, 1, DD_O_NOFOLLOW | DD_O_NONBLOCK | DD_O_NOCTTY,
                    0, true, true)?;
                let result = (|| {
                    let opened = sys.fstat_fd(fd)?;
                    if (opened.dev, opened.ino) != (source.dev, source.ino) { return Err(116); }
                    // Keep the old tail until the full replacement has been written.
                    let write = sys.write_fd(fd, data)
                        .and_then(|()| sys.ftruncate_fd(fd, data.len() as i64));
                    if let Err(errno) = write {
                        let written = usize::try_from(sys.lseek_cur(fd)?).map_err(|_| 5)?;
                        if written != 0 {
                            sys.lseek_set(fd, 0)?;
                            sys.write_fd(fd, &original[..written.min(original.len())])?;
                            if written > original.len() { sys.ftruncate_fd(fd, original.len() as i64)?; }
                        }
                        return Err(errno);
                    }
                    Ok(())
                })();
                result.and(sys.close_fd(fd))
            }
            Ok(_) => Err(17),
            Err(errno) => Err(errno),
        }
    })();
    result.and(sys.close_fd(dir))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Boundary {
    pub file: Vec<u8>,
    pub line: usize,
    pub column: usize,
    pub byte: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Loc {
    pub start: Boundary,
    pub end: Boundary,
}

impl Loc {
    pub fn is_empty(&self) -> bool {
        self.start.file.is_empty()
            && self.start.line == 0
            && self.start.column == 0
            && self.end.file.is_empty()
            && self.end.line == 0
            && self.end.column == 0
    }

    pub fn format_prefix(&self, mapped_file: &[u8]) -> Vec<u8> {
        if self.start.line == 0 {
            return mapped_file.to_vec();
        }
        let mut out = mapped_file.to_vec();
        let sl = self.start.line;
        if self.start.column == 0 {
            out.extend_from_slice(format!(":{sl}").as_bytes());
            return out;
        }
        let sc = self.start.column;
        let el = self.end.line;
        let ec = self.end.column.saturating_sub(1);
        if el == 0 || (el == sl && ec <= sc) {
            out.extend_from_slice(format!(":{sl}.{sc}").as_bytes());
        } else if el == sl {
            out.extend_from_slice(format!(":{sl}.{sc}-{ec}").as_bytes());
        } else {
            out.extend_from_slice(format!(":{sl}.{sc}-{el}.{ec}").as_bytes());
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    Never,
    Always,
    Auto,
    Debug,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureFlags {
    pub caret: bool,
    pub fixit: bool,
    pub syntax_only: bool,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        Self {
            caret: true,
            fixit: false,
            syntax_only: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WarnCat {
    ConflictsSr = 0,
    ConflictsRr = 1,
    Counterexamples = 2,
    DanglingAlias = 3,
    Deprecated = 4,
    EmptyRule = 5,
    MidruleValues = 6,
    Precedence = 7,
    Yacc = 8,
    Other = 9,
}

impl WarnCat {
    pub const COUNT: usize = 10;

    pub fn name(self) -> &'static [u8] {
        match self {
            WarnCat::ConflictsSr => b"conflicts-sr",
            WarnCat::ConflictsRr => b"conflicts-rr",
            WarnCat::Counterexamples => b"counterexamples",
            WarnCat::DanglingAlias => b"dangling-alias",
            WarnCat::Deprecated => b"deprecated",
            WarnCat::EmptyRule => b"empty-rule",
            WarnCat::MidruleValues => b"midrule-values",
            WarnCat::Precedence => b"precedence",
            WarnCat::Yacc => b"yacc",
            WarnCat::Other => b"other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CatSeverity {
    Disabled,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Errority {
    Unset,
    Disabled,
    Enabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagKind {
    Fatal,
    Error,
    Warn(WarnCat),
    Note,
}

#[derive(Clone, Debug)]
pub struct FixitEntry {
    pub loc: Loc,
    pub fix: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct TraceFlags {
    pub muscles: bool,
    pub sets: bool,
    pub states: bool,
    pub ielr: bool,
    pub skeleton: bool,
    pub cex: bool,
    pub grammar: bool,
    pub any_other: bool,
}

impl Default for TraceFlags {
    fn default() -> Self {
        Self {
            muscles: false,
            sets: false,
            states: false,
            ielr: false,
            skeleton: false,
            cex: false,
            grammar: false,
            any_other: false,
        }
    }
}

impl TraceFlags {
    pub fn any(&self) -> bool {
        self.muscles
            || self.sets
            || self.states
            || self.ielr
            || self.skeleton
            || self.cex
            || self.grammar
            || self.any_other
    }
}

#[derive(Clone, Debug)]
pub struct DiagState {
    pub prog_name: Vec<u8>,
    pub grammar_file: Vec<u8>,
    pub color_mode: ColorMode,
    pub features: FeatureFlags,
    pub update_flag: bool,
    pub trace: TraceFlags,
    pub file_prefix_map: Vec<(Vec<u8>, Vec<u8>)>,
    pub sources: BTreeMap<Vec<u8>, Vec<u8>>,
    pub screen_width: usize,
    cat_sev: [CatSeverity; WarnCat::COUNT],
    cat_err: [Errority; WarnCat::COUNT],
    cat_explicit: [bool; WarnCat::COUNT],
    warnings_are_errors: bool,
    pub has_complaint: bool,
    pub has_warning_as_error: bool,
    pub last_diag_emitted: bool,
    pub fixits: Vec<FixitEntry>,
}

impl DiagState {
    pub fn new(prog_name: Vec<u8>, sys: &dyn Sys) -> Self {
        let mut cat_sev = [CatSeverity::Disabled; WarnCat::COUNT];
        cat_sev[WarnCat::ConflictsSr as usize] = CatSeverity::Warning;
        cat_sev[WarnCat::ConflictsRr as usize] = CatSeverity::Warning;
        cat_sev[WarnCat::Deprecated as usize] = CatSeverity::Warning;
        cat_sev[WarnCat::Other as usize] = CatSeverity::Warning;

        let cols = sys
            .env_var(b"COLUMNS")
            .and_then(|v| core::str::from_utf8(&v).ok()?.trim().parse::<isize>().ok())
            .filter(|&n| n >= 0)
            .map(|n| (n as usize).max(40))
            .unwrap_or(80);

        Self {
            prog_name,
            grammar_file: Vec::new(),
            color_mode: ColorMode::Auto,
            features: FeatureFlags::default(),
            update_flag: false,
            trace: TraceFlags::default(),
            file_prefix_map: Vec::new(),
            sources: BTreeMap::new(),
            screen_width: cols,
            cat_sev,
            cat_err: [Errority::Unset; WarnCat::COUNT],
            cat_explicit: [false; WarnCat::COUNT],
            warnings_are_errors: false,
            has_complaint: false,
            has_warning_as_error: false,
            last_diag_emitted: false,
            fixits: Vec::new(),
        }
    }

    pub fn has_error(&self) -> bool {
        self.has_complaint || self.has_warning_as_error
    }

    pub fn apply_feature_arg(&mut self, arg: &[u8]) -> Result<(), ArgMatchErr> {
        const TABLE: &[(&[u8], usize)] = &[
            (b"none", 0),
            (b"caret", 1),
            (b"diagnostics-show-caret", 1),
            (b"fixit", 2),
            (b"diagnostics-parseable-fixits", 2),
            (b"syntax-only", 3),
            (b"all", 4),
        ];
        if arg.is_empty() {
            self.features.caret = true;
            self.features.fixit = true;
            self.features.syntax_only = true;
            return Ok(());
        }
        for tok in arg.split(|&b| b == b',') {
            if tok.is_empty() {
                continue;
            }
            let (neg, name) = if let Some(rest) = tok.strip_prefix(b"no-") {
                (true, rest)
            } else {
                (false, tok)
            };
            let val = match argmatch_resolve(name, TABLE) {
                Ok(v) => v,
                Err(am) => {
                    return Err(ArgMatchErr {
                        arg: tok.to_vec(),
                        ambiguous: am == ArgMatchFail::Ambiguous,
                    });
                }
            };
            let enable = !neg;
            match val {
                0 => {
                    let v = neg;
                    self.features.caret = v;
                    self.features.fixit = v;
                    self.features.syntax_only = v;
                }
                1 => self.features.caret = enable,
                2 => self.features.fixit = enable,
                3 => self.features.syntax_only = enable,
                4 => {
                    self.features.caret = enable;
                    self.features.fixit = enable;
                    self.features.syntax_only = enable;
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn apply_color_arg(&mut self, arg: Option<&[u8]>) -> Result<(), ArgMatchErr> {
        const TABLE: &[(&[u8], usize)] = &[
            (b"debug", 0),
            (b"always", 1),
            (b"yes", 1),
            (b"never", 2),
            (b"no", 2),
            (b"auto", 3),
            (b"tty", 3),
        ];
        let Some(spec) = arg else {
            self.color_mode = ColorMode::Always;
            return Ok(());
        };
        let val = argmatch_resolve(spec, TABLE).map_err(|am| ArgMatchErr {
            arg: spec.to_vec(),
            ambiguous: am == ArgMatchFail::Ambiguous,
        })?;
        self.color_mode = match val {
            0 => ColorMode::Debug,
            1 => ColorMode::Always,
            2 => ColorMode::Never,
            _ => ColorMode::Auto,
        };
        Ok(())
    }

    pub fn apply_warnings_arg(&mut self, arg: Option<&[u8]>) -> Result<(), ArgMatchErr> {
        const TABLE: &[(&[u8], usize)] = &[
            (b"none", 0),
            (b"conflicts-sr", 1),
            (b"conflicts-rr", 2),
            (b"counterexamples", 3),
            (b"cex", 3),
            (b"dangling-alias", 4),
            (b"deprecated", 5),
            (b"empty-rule", 6),
            (b"midrule-values", 7),
            (b"precedence", 8),
            (b"yacc", 9),
            (b"other", 10),
            (b"all", 11),
            (b"everything", 12),
        ];
        let cats_for = |idx: usize| -> &'static [WarnCat] {
            match idx {
                0 => &[],
                1 => &[WarnCat::ConflictsSr],
                2 => &[WarnCat::ConflictsRr],
                3 => &[WarnCat::Counterexamples],
                4 => &[WarnCat::DanglingAlias],
                5 => &[WarnCat::Deprecated],
                6 => &[WarnCat::EmptyRule],
                7 => &[WarnCat::MidruleValues],
                8 => &[WarnCat::Precedence],
                9 => &[WarnCat::Yacc],
                10 => &[WarnCat::Other],
                11 => &[
                    WarnCat::ConflictsSr,
                    WarnCat::ConflictsRr,
                    WarnCat::Deprecated,
                    WarnCat::EmptyRule,
                    WarnCat::MidruleValues,
                    WarnCat::Precedence,
                    WarnCat::Other,
                ],
                _ => &[
                    WarnCat::ConflictsSr,
                    WarnCat::ConflictsRr,
                    WarnCat::Counterexamples,
                    WarnCat::DanglingAlias,
                    WarnCat::Deprecated,
                    WarnCat::EmptyRule,
                    WarnCat::MidruleValues,
                    WarnCat::Precedence,
                    WarnCat::Yacc,
                    WarnCat::Other,
                ],
            }
        };
        let Some(spec) = arg else {
            return self.apply_warnings_arg(Some(b"all"));
        };
        for tok in spec.split(|&b| b == b',') {
            if tok.is_empty() {
                continue;
            }
            if tok == b"error" {
                self.warnings_are_errors = true;
                continue;
            }
            if tok == b"no-error" {
                self.warnings_are_errors = false;
                continue;
            }
            let (mut neg, mut item) = if let Some(rest) = tok.strip_prefix(b"no-") {
                (true, rest)
            } else {
                (false, tok)
            };
            let err_mode = if let Some(sub) = item.strip_prefix(b"error=") {
                item = sub;
                true
            } else {
                false
            };
            let idx = match argmatch_resolve(item, TABLE) {
                Ok(v) => v,
                Err(am) => {
                    return Err(ArgMatchErr {
                        arg: tok.to_vec(),
                        ambiguous: am == ArgMatchFail::Ambiguous,
                    });
                }
            };
            let effective_idx = if idx == 0 {
                neg = !neg;
                12
            } else {
                idx
            };
            let cats = cats_for(effective_idx);
            if err_mode {
                if neg {
                    for &c in cats {
                        self.cat_err[c as usize] = Errority::Disabled;
                    }
                } else {
                    for &c in cats {
                        self.cat_err[c as usize] = Errority::Enabled;
                        self.cat_sev[c as usize] = CatSeverity::Warning;
                    }
                }
            } else if neg {
                for &c in cats {
                    self.cat_sev[c as usize] = CatSeverity::Disabled;
                    self.cat_explicit[c as usize] = true;
                }
            } else {
                for &c in cats {
                    self.cat_sev[c as usize] = CatSeverity::Warning;
                    self.cat_explicit[c as usize] = true;
                }
            }
        }
        Ok(())
    }

    pub fn apply_trace_arg(&mut self, arg: Option<&[u8]>) -> Result<(), ArgMatchErr> {
        const TABLE: &[(&[u8], usize)] = &[
            (b"none", 0),
            (b"all", 1),
            (b"muscles", 2),
            (b"sets", 3),
            (b"states", 4),
            (b"automaton", 4),
            (b"ielr", 5),
            (b"skeleton", 6),
            (b"counterexamples", 7),
            (b"cex", 7),
            (b"locations", 8),
            (b"scan", 9),
            (b"parse", 10),
            (b"bitsets", 11),
            (b"closure", 12),
            (b"grammar", 13),
            (b"resource", 14),
            (b"tools", 15),
            (b"m4-early", 16),
            (b"m4", 17),
            (b"time", 18),
        ];
        let Some(spec) = arg else {
            self.trace.muscles = true;
            self.trace.sets = true;
            self.trace.states = true;
            self.trace.ielr = true;
            self.trace.skeleton = true;
            self.trace.cex = true;
            self.trace.grammar = true;
            self.trace.any_other = true;
            return Ok(());
        };
        for tok in spec.split(|&b| b == b',') {
            if tok.is_empty() {
                continue;
            }
            let (mut neg, item) = if let Some(rest) = tok.strip_prefix(b"no-") {
                (true, rest)
            } else {
                (false, tok)
            };
            let idx = match argmatch_resolve(item, TABLE) {
                Ok(v) => v,
                Err(am) => {
                    return Err(ArgMatchErr {
                        arg: tok.to_vec(),
                        ambiguous: am == ArgMatchFail::Ambiguous,
                    });
                }
            };
            let eff = if idx == 0 {
                neg = !neg;
                1
            } else {
                idx
            };
            let enable = !neg;
            match eff {
                1 => {
                    self.trace.muscles = enable;
                    self.trace.sets = enable;
                    self.trace.states = enable;
                    self.trace.ielr = enable;
                    self.trace.skeleton = enable;
                    self.trace.cex = enable;
                    self.trace.grammar = enable;
                    self.trace.any_other = enable;
                }
                2 => self.trace.muscles = enable,
                3 => self.trace.sets = enable,
                4 => self.trace.states = enable,
                5 => self.trace.ielr = enable,
                6 => self.trace.skeleton = enable,
                7 => self.trace.cex = enable,
                13 => self.trace.grammar = enable,
                8..=18 => self.trace.any_other = enable,
                _ => {}
            }
        }
        Ok(())
    }

    pub fn is_warn_enabled(&self, cat: WarnCat) -> bool {
        self.cat_sev[cat as usize] == CatSeverity::Warning
    }

    pub fn enable_warn_if_unset(&mut self, cat: WarnCat) {
        if !self.cat_explicit[cat as usize] {
            self.cat_sev[cat as usize] = CatSeverity::Warning;
        }
    }

    pub fn is_warn_as_error(&self, cat: WarnCat) -> bool {
        if !self.is_warn_enabled(cat) {
            return false;
        }
        let e = self.cat_err[cat as usize];
        e == Errority::Enabled || (self.warnings_are_errors && e != Errority::Disabled)
    }

    pub fn map_file_name(&self, name: &[u8]) -> Vec<u8> {
        for (old, new_p) in self.file_prefix_map.iter().rev() {
            if let Some(rest) = name.strip_prefix(old.as_slice()) {
                let mut out = new_p.clone();
                out.extend_from_slice(rest);
                return out;
            }
        }
        name.to_vec()
    }

    pub fn register_source(&mut self, file: &[u8], data: &[u8]) {
        self.sources.insert(file.to_vec(), data.to_vec());
    }

    #[allow(dead_code)]
    pub fn register_fixit(&mut self, loc: &Loc, fix: &[u8], sys: &mut dyn Sys) {
        let entry = FixitEntry {
            loc: loc.clone(),
            fix: fix.to_vec(),
        };
        if self.features.fixit {
            let line = format!(
                "fix-it:{}:{{{}:{}-{}:{}}}:{}\n",
                String::from_utf8_lossy(&c_quote(&loc.start.file)),
                loc.start.line,
                loc.start.byte,
                loc.end.line,
                loc.end.byte,
                String::from_utf8_lossy(&c_quote(fix)),
            );
            emit_stderr(sys, line.as_bytes());
        }
        self.fixits.push(entry);
    }

    pub fn format_syntax_expected(&self, expected: &[&[u8]], before: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"expected ");
        for (idx, exp) in expected.iter().enumerate() {
            if idx > 0 {
                out.extend_from_slice(b" or ");
            }
            self.style_tag(true, b"expected", &mut out);
            out.extend_from_slice(exp);
            self.style_tag(false, b"expected", &mut out);
        }
        match before {
            Some(tok) => {
                out.extend_from_slice(b" before ");
                self.style_tag(true, b"unexpected", &mut out);
                out.extend_from_slice(tok);
                self.style_tag(false, b"unexpected", &mut out);
            }
            None => out.extend_from_slice(b" before end of file"),
        }
        out
    }

    fn style_tag(&self, open: bool, class: &[u8], out: &mut Vec<u8>) {
        if self.color_mode == ColorMode::Debug {
            out.push(b'<');
            if !open {
                out.push(b'/');
            }
            push_bytes!(out, class, b'>');
        }
    }

    pub fn emit(
        &mut self,
        sys: &mut dyn Sys,
        loc: Option<&Loc>,
        kind: DiagKind,
        silent: bool,
        show_caret: bool,
        msg: &[u8],
    ) {
        let (effective_style, prefix, wcat_opt): (&[u8], &[u8], Option<WarnCat>) = match kind {
            DiagKind::Fatal => {
                self.has_complaint = true;
                self.last_diag_emitted = true;
                (b"error", b"fatal error", None)
            }
            DiagKind::Error => {
                self.has_complaint = true;
                self.last_diag_emitted = true;
                (b"error", b"error", None)
            }
            DiagKind::Note => {
                if !self.last_diag_emitted {
                    return;
                }
                (b"note", b"note", None)
            }
            DiagKind::Warn(cat) => {
                if !self.is_warn_enabled(cat) {
                    self.last_diag_emitted = false;
                    return;
                }
                self.last_diag_emitted = true;
                if self.is_warn_as_error(cat) {
                    self.has_warning_as_error = true;
                    (b"error", b"error", Some(cat))
                } else {
                    (b"warning", b"warning", Some(cat))
                }
            }
        };

        let mut out = Vec::new();
        if let Some(l) = loc.filter(|l| !l.is_empty()) {
            let mapped = self.map_file_name(&l.start.file);
            out.extend_from_slice(&l.format_prefix(&mapped));
        } else if !self.grammar_file.is_empty() {
            let mapped = self.map_file_name(&self.grammar_file);
            out.extend_from_slice(&mapped);
        } else {
            out.extend_from_slice(&self.prog_name);
        }
        out.extend_from_slice(b": ");

        self.style_tag(true, effective_style, &mut out);
        push_bytes!(out, prefix, b':');
        self.style_tag(false, effective_style, &mut out);
        out.push(b' ');

        out.extend_from_slice(msg);

        if !silent {
            if let Some(cat) = wcat_opt {
                out.extend_from_slice(b" [");
                self.style_tag(true, effective_style, &mut out);
                if self.is_warn_as_error(cat) {
                    out.extend_from_slice(b"-Werror=");
                } else {
                    out.extend_from_slice(b"-W");
                }
                out.extend_from_slice(cat.name());
                self.style_tag(false, effective_style, &mut out);
                out.push(b']');
            }
        }
        out.push(b'\n');

        if show_caret && self.features.caret {
            if let Some(l) = loc.filter(|l| l.start.line > 0) {
                self.render_caret_line(sys, l, effective_style, &mut out);
            }
        }

        emit_stderr(sys, &out);
    }

    pub fn emit_fixit_suggestion(&self, sys: &mut dyn Sys, loc: &Loc, fix: &[u8]) {
        if !self.features.caret || loc.start.line == 0 {
            return;
        }
        let skip = if self.is_regular_quotable_file(sys, &loc.start.file) {
            if let Some(src) = self.sources.get(&loc.start.file) {
                if let Some(line_bytes) = get_line_smashing_crlf(src, loc.start.line) {
                    let line_len = display_line_cols(line_bytes);
                    compute_window(self.screen_width, line_len, loc.start.column).1
                } else {
                    0
                }
            } else {
                0
            }
        } else {
            0
        };
        let indent = loc
            .start
            .column
            .saturating_sub(1)
            .saturating_sub(skip)
            + if skip > 0 { 3 } else { 0 };
        let mut out = Vec::new();
        out.extend_from_slice(b"      | ");
        out.resize(out.len() + indent, b' ');
        self.style_tag(true, b"fixit-insert", &mut out);
        out.extend_from_slice(fix);
        self.style_tag(false, b"fixit-insert", &mut out);
        out.push(b'\n');
        emit_stderr(sys, &out);
    }

    pub fn finalize_fixits(&mut self, sys: &mut dyn Sys, grammar_id: Result<(u64, u64), i32>, max_bytes: usize) {
        if self.fixits.is_empty() {
            return;
        }
        if self.update_flag {
            let mut order: Vec<usize> = (0..self.fixits.len()).collect();
            rustbox_core::sort_indices_by_key(&mut order, |i| {
                let start = &self.fixits[i].loc.start;
                (start.line, start.byte)
            });
            let file = &self.fixits[order[0]].loc.start.file;
            let loaded;
            let input = if file == &self.grammar_file {
                grammar_id.and_then(|id| self.sources.get(file).map(|src| (src, id)).ok_or(2))
            } else {
                loaded = crate::bison_cmd::open_bison_input(sys, file)
                    .and_then(|fd| crate::bison_cmd::read_bison_source(sys, Some(fd), max_bytes));
                match &loaded {
                    Ok((src, identity)) => identity.map(|id| (src, id)),
                    Err(errno) => Err(*errno),
                }
            };
            let (orig, identity) = match input {
                Ok(input) => input,
                Err(errno) => {
                    self.has_complaint = true;
                    crate::bison_cmd::bison_file_error(sys, &self.prog_name, b"cannot read ", file, errno);
                    return;
                }
            };
            let mut out = Vec::with_capacity(orig.len() + 64);
            let mut pos = 0usize;
            let mut line = 1usize;
            let mut byte_col = 1usize;
            for i in order {
                let f = &self.fixits[i];
                if &f.loc.start.file != file || f.loc.start.line == 0 {
                    continue;
                }
                while pos < orig.len() && line < f.loc.start.line {
                    let b = orig[pos];
                    out.push(b);
                    pos += 1;
                    if b == b'\n' {
                        line += 1;
                        byte_col = 1;
                    }
                }
                let mut need_eol = false;
                while byte_col < f.loc.start.byte {
                    if pos >= orig.len() {
                        break;
                    }
                    let b = orig[pos];
                    pos += 1;
                    byte_col += 1;
                    if b == b'\n' {
                        need_eol = true;
                        line += 1;
                        byte_col = 1;
                        out.push(b' ');
                        break;
                    }
                    out.push(b);
                }
                while need_eol && byte_col < f.loc.start.byte {
                    out.push(b' ');
                    byte_col += 1;
                }
                out.extend_from_slice(&f.fix);
                if need_eol {
                    out.push(b'\n');
                }
                // Skip bad span [start..end)
                let end_line = f.loc.end.line.max(f.loc.start.line);
                let end_byte = f.loc.end.byte.max(f.loc.start.byte);
                while pos < orig.len() && (line < end_line || (line == end_line && byte_col < end_byte)) {
                    let b = orig[pos];
                    pos += 1;
                    if b == b'\n' {
                        line += 1;
                        byte_col = 1;
                    } else {
                        byte_col += 1;
                    }
                }
                // If erasing the content of a full line, also remove the end-of-line (`fixits.c:190`).
                if f.fix.is_empty()
                    && f.loc.start.byte == 1
                    && pos < orig.len()
                    && orig[pos] == b'\n'
                {
                    pos += 1;
                    line += 1;
                    byte_col = 1;
                }
            }
            if pos < orig.len() {
                out.extend_from_slice(&orig[pos..]);
            }
            match publish_fixits(sys, file, &out, orig, identity) {
                Ok(()) => {
                    let mut backup = file.clone();
                    backup.push(b'~');
                    let mut msg = self.prog_name.clone();
                    push_bytes!(msg,
                        b": file ", &shell_quote(file), b" was updated (backup: ",
                        &shell_quote(&backup), b")\n"
                    );
                    emit_stderr(sys, &msg);
                }
                Err(errno) => {
                    self.has_complaint = true;
                    crate::bison_cmd::bison_file_error(sys, &self.prog_name, b"cannot update ", file, errno);
                }
            }
        } else {
            self.emit(
                sys,
                None,
                DiagKind::Warn(WarnCat::Other),
                false,
                false,
                b"fix-its can be applied.  Rerun with option '--update'.",
            );
        }
    }

    fn is_regular_quotable_file(&self, sys: &dyn Sys, file: &[u8]) -> bool {
        if file == b"-" || file == b"<command line>" || file == b"<skeleton default value>" {
            return false;
        }
        match sys.stat(file, true) {
            Ok(st) => (st.mode & 0o170000) == 0o100000,
            Err(_) => self.sources.contains_key(file),
        }
    }

    fn render_caret_line(&self, sys: &dyn Sys, loc: &Loc, style: &[u8], out: &mut Vec<u8>) {
        if !self.is_regular_quotable_file(sys, &loc.start.file) {
            return;
        }
        let Some(src) = self.sources.get(&loc.start.file) else {
            return;
        };
        let Some(line_bytes) = get_line_smashing_crlf(src, loc.start.line) else {
            return;
        };
        if line_bytes.is_empty() {
            return;
        }

        let line_len = display_line_cols(line_bytes);
        let (width, skip) = compute_window(self.screen_width, line_len, loc.start.column);
        let col_end = if loc.start.line == loc.end.line {
            loc.end.column
        } else {
            line_len
        };

        out.extend_from_slice(format!("{:5} | ", loc.start.line).as_bytes());
        if skip > 0 {
            out.extend_from_slice(b"...");
        }

        let mut col = 1usize;
        let mut idx = 0usize;
        let mut inside = false;
        let mut closed = false;
        while idx < line_bytes.len() {
            if !inside && !closed && col == loc.start.column {
                self.style_tag(true, style, out);
                inside = true;
            }
            let (ch_len, ch_w) = next_glyph_width(line_bytes, idx, col);
            let next_col = col + ch_w;
            if col > skip {
                out.extend_from_slice(&line_bytes[idx..idx + ch_len]);
            }
            col = next_col;
            idx += ch_len;
            if inside && (col == col_end || col.saturating_sub(skip) > width) {
                self.style_tag(false, style, out);
                inside = false;
                closed = true;
            }
            if col.saturating_sub(skip) > width {
                out.extend_from_slice(b"...");
                break;
            }
        }
        if inside {
            self.style_tag(false, style, out);
        }
        out.push(b'\n');

        let pre_spaces = loc
            .start
            .column
            .saturating_sub(1)
            .saturating_sub(skip)
            + if skip > 0 { 3 } else { 0 };
        out.extend_from_slice(b"      | ");
        out.resize(out.len() + pre_spaces, b' ');
        self.style_tag(true, style, out);
        out.push(b'^');
        let start_rel = loc.start.column.saturating_sub(1).saturating_sub(skip) + 1;
        let end_rel = col_end.saturating_sub(1).saturating_sub(skip).min(width);
        let tildes = end_rel.saturating_sub(start_rel);
        out.resize(out.len() + tildes, b'~');
        self.style_tag(false, style, out);
        out.push(b'\n');
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgMatchFail {
    Invalid,
    Ambiguous,
}

#[derive(Clone, Debug)]
pub struct ArgMatchErr {
    pub arg: Vec<u8>,
    pub ambiguous: bool,
}

pub fn argmatch_resolve(tok: &[u8], table: &[(&[u8], usize)]) -> Result<usize, ArgMatchFail> {
    let mut match_val: Option<usize> = None;
    let mut ambig = false;
    for &(name, val) in table {
        if name == tok {
            return Ok(val);
        }
        if name.starts_with(tok) {
            match match_val {
                None => match_val = Some(val),
                Some(prev) if prev == val => {}
                Some(_) => ambig = true,
            }
        }
    }
    if ambig {
        Err(ArgMatchFail::Ambiguous)
    } else if let Some(v) = match_val {
        Ok(v)
    } else {
        Err(ArgMatchFail::Invalid)
    }
}

pub fn format_invalid_arg_msg(prog: &[u8], err: &ArgMatchErr, opt: &[u8], valid: &[&str]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(prog);
    if err.ambiguous {
        m.extend_from_slice(b": ambiguous argument ");
    } else {
        m.extend_from_slice(b": invalid argument ");
    }
    push_bytes!(m, &shell_quote(&err.arg), b" for ", &shell_quote(opt));
    m.push(b'\n');
    if !valid.is_empty() {
        m.extend_from_slice(b"Valid arguments are:\n");
        for v in valid {
            push_bytes!(m, b"  - ", v.as_bytes(), b'\n');
        }
    }
    push_bytes!(m, b"Try '", prog, b" --help' for more information.\n");
    m
}

pub(super) fn shell_quote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'\'');
    for &b in s {
        if b == b'\'' {
            out.extend_from_slice(b"'\\''");
        } else {
            out.push(b);
        }
    }
    out.push(b'\'');
    out
}

#[allow(dead_code)]
fn c_quote(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'"');
    for &b in s {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 || c >= 0x7f => out.extend_from_slice(format!("\\{c:03o}").as_bytes()),
            c => out.push(c),
        }
    }
    out.push(b'"');
    out
}

fn get_line_smashing_crlf(src: &[u8], target_line: usize) -> Option<&[u8]> {
    if target_line == 0 {
        return None;
    }
    let mut cur_line = 1usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        if cur_line == target_line {
            let mut end = start;
            while end < src.len() && src[end] != b'\n' {
                end += 1;
            }
            if end > start && src[end - 1] == b'\r' {
                end -= 1;
            }
            return Some(&src[start..end]);
        }
        if src[i] == b'\n' {
            cur_line += 1;
            start = i + 1;
        }
        i += 1;
    }
    if cur_line == target_line && start < src.len() {
        let mut end = src.len();
        if end > start && src[end - 1] == b'\r' {
            end -= 1;
        }
        return Some(&src[start..end]);
    }
    None
}

fn compute_window(screen_width: usize, line_len: usize, start_col: usize) -> (usize, usize) {
    let mut width = screen_width.saturating_sub(8);
    let mut skip = 0usize;
    if width < line_len && width < start_col {
        skip = start_col.saturating_sub(10);
    }
    if skip > 0 {
        width = width.saturating_sub(3);
    }
    if width < line_len.saturating_sub(skip) {
        width = width.saturating_sub(3);
    }
    (width, skip)
}

fn display_line_cols(line: &[u8]) -> usize {
    let mut col = 1usize;
    let mut i = 0usize;
    while i < line.len() {
        let (len, w) = next_glyph_width(line, i, col);
        col += w;
        i += len;
    }
    col
}

pub fn escape_quote_mem(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'\'');
    for &b in s {
        match b {
            b'\'' => out.extend_from_slice(b"\\'"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x07 => out.extend_from_slice(b"\\a"),
            0x08 => out.extend_from_slice(b"\\b"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\n' => out.extend_from_slice(b"\\n"),
            0x0b => out.extend_from_slice(b"\\v"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\r' => out.extend_from_slice(b"\\r"),
            0x20..=0x7e => out.push(b),
            0 => out.extend_from_slice(b"\\0"),
            c => out.extend_from_slice(format!("\\{c:03o}").as_bytes()),
        }
    }
    out.push(b'\'');
    out
}

pub fn next_glyph_width(bytes: &[u8], i: usize, cur_col: usize) -> (usize, usize) {
    let b = bytes[i];
    if b == b'\t' {
        let step = 8usize - ((cur_col.saturating_sub(1)) & 7);
        return (1, step);
    }
    if b < 0x80 {
        if b < 0x20 || b == 0x7f {
            return (1, 0);
        }
        return (1, 1);
    }
    let Some((cp, len)) = decode_utf8_at(bytes, i) else {
        return (1, 1);
    };
    (len, unicode_char_width(cp))
}

fn decode_utf8_at(b: &[u8], i: usize) -> Option<(u32, usize)> {
    rustbox_core::mcel::decode_utf8_char(b.get(i..)?).map(|(c, n)| (c as u32, n))
}

fn unicode_char_width(cp: u32) -> usize {
    if cp == 0x00ad {
        return 1;
    }
    rustbox_core::wc_core::unicode_char_width(cp)
}

pub fn parse_boundary_string(raw: &[u8]) -> Option<Boundary> {
    if raw.is_empty() {
        return None;
    }
    let (before_at, byte_val) = match raw.iter().rposition(|&b| b == b'@') {
        Some(at) => {
            let b = core::str::from_utf8(&raw[at + 1..])
                .ok()?
                .parse::<isize>()
                .ok()?;
            (&raw[..at], Some(b.max(0) as usize))
        }
        None => (raw, None),
    };
    let Some(dot) = before_at.iter().rposition(|&b| b == b'.') else {
        return Some(Boundary {
            file: before_at.to_vec(),
            line: 0,
            column: 0,
            byte: 0,
        });
    };
    let col_raw = &before_at[dot + 1..];
    let Some(colon) = before_at[..dot].iter().rposition(|&b| b == b':') else {
        return Some(Boundary {
            file: before_at.to_vec(),
            line: 0,
            column: 0,
            byte: 0,
        });
    };
    let line_raw = &before_at[colon + 1..dot];
    let file = &before_at[..colon];
    let line = core::str::from_utf8(line_raw).ok()?.parse::<isize>().ok()?;
    let col = core::str::from_utf8(col_raw).ok()?.parse::<isize>().ok()?;
    if line < 0 {
        return Some(Boundary {
            file: file.to_vec(),
            line: 0,
            column: 0,
            byte: 0,
        });
    }
    let col_u = col.max(0) as usize;
    let byte_u = byte_val.unwrap_or(col_u);
    Some(Boundary {
        file: file.to_vec(),
        line: line as usize,
        column: col_u,
        byte: byte_u,
    })
}

pub fn parse_loc_strings(start_s: &[u8], end_s: &[u8]) -> Option<Loc> {
    let start = parse_boundary_string(start_s)?;
    let end = parse_boundary_string(end_s).unwrap_or_else(|| start.clone());
    Some(Loc { start, end })
}

#[derive(Default)]
pub struct OutputRegistry {
    files: Vec<Vec<u8>>,
}

impl OutputRegistry {
    pub fn check_and_register(
        &mut self,
        path: &[u8],
        grammar_file: &[u8],
        diag: &mut DiagState,
        sys: &mut dyn Sys,
    ) -> bool {
        if path == grammar_file {
            let msg = format!(
                "refusing to overwrite the input file {}",
                String::from_utf8_lossy(&shell_quote(path))
            );
            diag.emit(sys, None, DiagKind::Error, false, false, msg.as_bytes());
            return false;
        }
        if self.files.iter().any(|p| p.as_slice() == path) {
            let msg = format!(
                "conflicting outputs to file {}",
                String::from_utf8_lossy(&shell_quote(path))
            );
            diag.emit(
                sys,
                None,
                DiagKind::Warn(WarnCat::Other),
                false,
                false,
                msg.as_bytes(),
            );
            return false;
        }
        self.files.push(path.to_vec());
        true
    }
}
