#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustbox_sedes::scanner::{ScannerRegex, build_minimized_dfa};
mod pattern;

struct Rule<'a> {
    active: Vec<usize>,
    bol: bool,
    re: Option<ScannerRegex>,
    back: usize,
    action: &'a str,
}
struct Spec<'a> {
    defs: BTreeMap<String, String>,
    modes: Vec<(&'a str, bool)>,
    rules: Vec<Rule<'a>>,
    prologue: String,
    local: String,
    tail: &'a str,
    nodefault: bool,
    noyywrap: bool,
    noinput: bool,
    nounput: bool,
    lines: bool,
}
fn line(s: &str) -> (&str, &str) {
    s.split_once('\n').unwrap_or((s, ""))
}
fn pattern_end(s: &str) -> usize {
    let mut quote = false;
    let mut class = false;
    let mut class_first = false;
    let mut named_class = None;
    let mut escaped = false;
    let mut previous = '\0';
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            if class {
                class_first = false;
            }
            previous = c;
            continue;
        }
        if c == '\\' {
            escaped = true;
            previous = c;
            continue;
        }
        if c == '"' && !class {
            quote = !quote
        } else if !quote {
            if !class && c == '[' {
                class = true;
                class_first = true;
            } else if class {
                if named_class.is_some() {
                    if c == ']' && Some(previous) == named_class {
                        named_class = None;
                    }
                } else if c == '['
                    && s.as_bytes()
                        .get(i + 1)
                        .is_some_and(|b| matches!(*b, b':' | b'.' | b'='))
                {
                    named_class = s.as_bytes().get(i + 1).map(|b| char::from(*b));
                    class_first = false;
                } else if c == '^' && class_first {
                    // A leading '^' does not consume the class's first literal slot.
                } else if c == ']' && !class_first {
                    class = false;
                } else {
                    class_first = false;
                }
            }
        }
        if c.is_ascii_whitespace() && !class && !quote {
            return i;
        }
        previous = c;
    }
    s.len()
}

fn action_end(s: &str) -> Result<usize, String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut comment = false;
    let mut quote = None;
    let mut escaped = false;
    while i < bytes.len() {
        let c = bytes[i];
        if comment {
            if c == b'*' && bytes.get(i + 1) == Some(&b'/') {
                comment = false;
                i += 2;
                continue;
            }
        } else if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            } else if c == b'\n' {
                return Ok(i);
            }
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            comment = true;
            i += 2;
            continue;
        } else if matches!(c, b'\'' | b'"') {
            quote = Some(c);
        } else if c == b'\n' {
            return Ok(i);
        }
        i += 1;
    }
    if comment {
        Err("unclosed comment in scanner action".into())
    } else {
        Ok(i)
    }
}
impl<'a> Spec<'a> {
    fn parse(mut s: &'a str) -> Result<Self, String> {
        let mut spec = Self {
            defs: BTreeMap::new(),
            modes: vec![("INITIAL", true)],
            rules: Vec::new(),
            prologue: String::new(),
            local: String::new(),
            tail: "",
            nodefault: false,
            noyywrap: false,
            noinput: false,
            nounput: false,
            lines: false,
        };
        loop {
            if s.is_empty() {
                return Err("missing %% before scanner rules".into());
            }
            let input = s;
            let (raw, rest) = line(s);
            let t = raw.trim();
            s = rest;
            if t.is_empty() {
                continue;
            }
            if t == "%%" {
                break;
            }
            if t == "%{" {
                let (c, tail) = s.split_once("%}").ok_or("unclosed scanner prologue")?;
                spec.prologue += c;
                s = tail;
                continue;
            }
            if t.starts_with("/*") {
                let mut comment = input.trim_start();
                loop {
                    let (_, tail) = comment.split_once("*/").ok_or("unclosed comment")?;
                    comment = tail.trim_start_matches([' ', '\t', '\r']);
                    if comment.is_empty() || comment.starts_with('\n') {
                        s = comment.strip_prefix('\n').unwrap_or(comment);
                        break;
                    }
                    if !comment.starts_with("/*") {
                        return Err("unexpected text after scanner declaration comment".into());
                    }
                }
                continue;
            }
            if let Some(opts) = t
                .strip_prefix("%option")
                .filter(|tail| tail.starts_with(char::is_whitespace))
            {
                for o in opts.split_ascii_whitespace() {
                    match o {
                        "noinput" => spec.noinput = true,
                        "nounput" => spec.nounput = true,
                        "noyywrap" => spec.noyywrap = true,
                        "nodefault" => spec.nodefault = true,
                        "yylineno" => spec.lines = true,
                        "8bit" | "nostdinit" | "never-interactive" | "full" | "ecs" => {}
                        _ => return Err(format!("unsupported scanner option {o}")),
                    }
                }
                continue;
            }
            if let Some((kind, names)) = t.split_once(char::is_whitespace) {
                if matches!(kind, "%x" | "%s") {
                    for name in names.split_ascii_whitespace() {
                        if spec.modes.iter().any(|m| m.0 == name) {
                            return Err("duplicate start condition".into());
                        }
                        spec.modes.push((name, kind == "%s"))
                    }
                } else if matches!(kind, "%a" | "%o") {
                    // Traditional lex table capacities. This generator grows
                    // those tables dynamically within its DFA state budget.
                    if !names.trim().parse::<usize>().is_ok_and(|n| n > 0) {
                        return Err(format!("invalid scanner table size for {kind}"));
                    }
                } else if !kind.starts_with('%') {
                    spec.defs.insert(kind.into(), names.trim().into());
                } else {
                    return Err(format!("unsupported scanner declaration {kind}"));
                }
            } else {
                return Err(format!("invalid scanner declaration {t}"));
            }
        }
        let mut scopes: Vec<Vec<usize>> = Vec::new();
        while !s.is_empty() {
            let (raw, next) = line(s);
            let t = raw.trim_start();
            if t.trim_end() == "%%" {
                spec.tail = next;
                break;
            }
            if t.is_empty() {
                s = next;
                continue;
            }
            if scopes.is_empty() && raw.len() != t.len() && spec.rules.is_empty() {
                spec.local += raw;
                spec.local.push('\n');
                s = next;
                continue;
            }
            if t == "}" {
                scopes.pop().ok_or("unexpected scanner scope end")?;
                s = next;
                continue;
            }
            if t.starts_with("/*") {
                let c = s.trim_start();
                let n = generator_source::quoted(c)?.ok_or("expected comment")?;
                s = &c[n..];
                continue;
            }
            let mut rule = t;
            let active = if rule.starts_with('<') && !rule.starts_with("<<") {
                let (prefix, rest) = rule[1..]
                    .split_once('>')
                    .ok_or("unclosed start condition")?;
                rule = rest;
                if prefix == "*" {
                    (0..spec.modes.len()).collect()
                } else {
                    prefix
                        .split(',')
                        .map(|n| {
                            spec.modes
                                .iter()
                                .position(|m| m.0 == n)
                                .ok_or_else(|| format!("unknown start condition {n}"))
                        })
                        .collect::<Result<Vec<_>, _>>()?
                }
            } else if let Some(group) = scopes.last() {
                group.clone()
            } else if rule.starts_with("<<EOF>>") {
                (0..spec.modes.len()).collect()
            } else {
                spec.modes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, m)| m.1.then_some(i))
                    .collect()
            };
            if rule.trim() == "{" {
                scopes.push(active);
                s = next;
                continue;
            }
            let n = pattern_end(rule);
            let pat = &rule[..n];
            let rest = rule[n..].trim_start();
            let action = if rest.starts_with('{') {
                let all = &s[raw.len() - rest.len()..];
                let n = generator_source::block(all)?;
                s = line(&all[n..]).1;
                &all[..n]
            } else {
                let all = &s[raw.len() - rest.len()..];
                let n = action_end(all)?;
                s = all[n..].strip_prefix('\n').unwrap_or(&all[n..]);
                &all[..n]
            };
            let bol = pat.starts_with('^');
            let (re, back) = if pat == "<<EOF>>" {
                (None, 0)
            } else {
                let (r, n) = pattern::parse(pat.strip_prefix('^').unwrap_or(pat), &spec.defs)?;
                (Some(r), n)
            };
            spec.rules.push(Rule {
                active,
                bol,
                re,
                back,
                action,
            });
        }
        if !scopes.is_empty() {
            return Err("unclosed scanner scope".into());
        }
        Ok(spec)
    }
    fn emit(&self) -> Result<String, String> {
        let mut c = String::from(
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <limits.h>\n#include <stdint.h>\n",
        );
        c += include_str!("buffer.c.in");
        c += &self.prologue;
        c += include_str!("input.c.in");
        for (i, (name, _)) in self.modes.iter().enumerate() {
            writeln!(c, "#define {name} {i}").unwrap()
        }
        let mut eof = vec![0; self.modes.len()];
        for (i, r) in self.rules.iter().enumerate() {
            if r.re.is_none() {
                for &m in &r.active {
                    if eof[m] == 0 {
                        eof[m] = i + 1
                    }
                }
            }
        }
        let mut entries = Vec::new();
        let mut rule_ids = Vec::new();
        let mut starts = Vec::new();
        for (mode, _) in self.modes.iter().enumerate() {
            for bol in [false, true] {
                if bol && !self.rules.iter().any(|r| r.bol && r.active.contains(&mode)) {
                    starts.push(*starts.last().unwrap());
                    continue;
                }
                let selected: Vec<_> = self
                    .rules
                    .iter()
                    .enumerate()
                    .filter_map(|(i, r)| {
                        r.re.as_ref()
                            .filter(|_| r.active.contains(&mode) && (bol || !r.bol))
                            .map(|re| (i + 1, re.clone()))
                    })
                    .collect();
                let limit = 65536usize.saturating_sub(entries.len());
                let states = build_minimized_dfa(&selected, limit)
                    .ok_or("scanner exceeds 65536 DFA states")?;
                let base = entries.len();
                starts.push(base);
                for st in &states {
                    rule_ids.push(st.accept);
                    let mut row = [0u32; 256];
                    for (b, k) in row.iter_mut().enumerate() {
                        let t = st.trans[b];
                        if t != 0 {
                            *k = u32::try_from(base + t as usize)
                                .map_err(|_| "scanner table too large")?;
                        }
                    }
                    entries.push(row);
                }
            }
        }
        let mut classes = BTreeMap::new();
        let mut representatives = Vec::new();
        let mut ec = Vec::new();
        for b in 0..256 {
            let col: Vec<_> = entries.iter().map(|r| r[b]).collect();
            let new = classes.len();
            let id = *classes.entry(col).or_insert(new);
            if id == new {
                representatives.push(b)
            }
            ec.push(id)
        }
        fn uint_ty(max_v: usize) -> &'static str {
            if max_v <= 255 {
                "uint8_t"
            } else if max_v <= 65535 {
                "uint16_t"
            } else {
                "unsigned"
            }
        }
        fn array(c: &mut String, name: &str, v: &[usize]) {
            let ty = uint_ty(v.iter().copied().max().unwrap_or(0));
            write!(c, "static const {ty} {name}[]={{").unwrap();
            for &n in v {
                write!(c, "{n},").unwrap()
            }
            c.push_str("};\n")
        }
        c.push_str("static const uint8_t yyclass[]={");
        for n in ec {
            write!(c, "{n},").unwrap();
        }
        c.push_str("};\n");
        let back_vec: Vec<usize> = core::iter::once(0)
            .chain(self.rules.iter().map(|r| r.back))
            .collect();
        array(&mut c, "yystart", &starts);
        array(&mut c, "yyaccept", &rule_ids);
        array(&mut c, "yyeofrule", &eof);
        array(&mut c, "yyback", &back_vec);
        let step_ty = uint_ty(entries.len());
        writeln!(
            c,
            "static const {step_ty} yystep[][{}]={{",
            representatives.len()
        )
        .unwrap();
        for row in entries {
            c += "{";
            for b in &representatives {
                write!(c, "{},", row[*b]).unwrap()
            }
            c += "},\n"
        }
        c += "};\n";
        if self.noyywrap {
            c += "#define yywrap() 1\n"
        } else {
            c += "extern int yywrap(void);\n"
        }
        writeln!(
            c,
            "#define YY_TRACK_LINES {}\n#define YY_NODEFAULT {}",
            u8::from(self.lines),
            u8::from(self.nodefault)
        )
        .unwrap();
        if !self.noinput {
            c += "static inline int input(void){int c=yyget();if(c==EOF)return 0;if(YY_TRACK_LINES && c=='\\n')++yylineno;yy_current->yy_at_bol=c=='\\n';return c;}\n";
        }
        if !self.nounput {
            c += "static inline void unput(int c){yyput((unsigned char)c);if(YY_TRACK_LINES && c=='\\n')--yylineno;}\n";
        }
        c += "#ifndef YY_USER_ACTION\n#define YY_USER_ACTION\n#endif\n";
        c += "static inline void yyless(int keep){if(keep<0 || keep>yyleng)yyfatal(\"invalid yyless length\"); while(yyleng>keep){unsigned char c=yytext[--yyleng]; yyput(c); if(YY_TRACK_LINES && c=='\\n')--yylineno;} yytext[keep]=0; yy_current->yy_at_bol=keep?yytext[keep-1]=='\\n':yy_match_bol;}\n";
        c += "#ifndef YY_DECL\nint yylex(void);\n#define YY_DECL int yylex(void)\n#endif\nYY_DECL {\n";
        c += &self.local;
        c += include_str!("scanner.c.in");
        for (i, r) in self.rules.iter().enumerate() {
            writeln!(c, "case {}:", i + 1).unwrap();
            if r.action != "|" {
                c += r.action;
                c += "\nbreak;\n"
            }
        }
        c += "}\n}}\n";
        c += self.tail;
        Ok(c)
    }
}
pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut it = args.iter().copied();
    let mut out = b"lex.yy.c".as_slice();
    let mut input = None;
    let mut stdout = false;
    while let Some(a) = it.next() {
        match a {
            b"--version" | b"-V" => {
                return rustbox_sys::write_fd(1, b"flex (Rustbox scanner generator) 0.1.0\n");
            }
            b"--help" | b"-h" => {
                return rustbox_sys::write_fd(1, b"Usage: flex [-Lt] [-o FILE] [SCANNER]\n");
            }
            b"-o" => out = it.next().ok_or("missing output filename")?,
            b"-t" | b"--stdout" => stdout = true,
            b"-L" | b"--noline" => {}
            b if b.starts_with(b"--outfile=") => out = &b[10..],
            b if b.starts_with(b"-o") => out = &b[2..],
            b if b.starts_with(b"-") && b != b"-" => {
                return Err(format!(
                    "flex: unknown option {}",
                    String::from_utf8_lossy(b)
                ));
            }
            b => {
                if input.replace(b).is_some() {
                    return Err("flex: expected one scanner source".into());
                }
            }
        }
    }
    let paths = [out];
    let src = rustbox_sys::source(input.unwrap_or(b"-"), if stdout { &[] } else { &paths })?;
    let c = Spec::parse(
        core::str::from_utf8(&src.bytes).map_err(|_| "scanner specification must be UTF-8")?,
    )?
    .emit()?;
    if stdout {
        rustbox_sys::write_fd(1, c.as_bytes())
    } else {
        rustbox_sys::outputs(src, &[c.as_bytes()])
    }
}
