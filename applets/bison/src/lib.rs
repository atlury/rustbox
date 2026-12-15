#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use generator_source::{block, quoted, trim};
use lilytub_lalr::{Action, Assoc, FxMap, Grammar};

#[derive(Default)]
struct Spec {
    prologue: String,
    after_union: String,
    pure: bool,
    parse_params: Vec<(String, String)>,
    lex_params: Vec<String>,
    expect: Option<usize>,
    union: Option<String>,
    locations: bool,
    types: FxMap<String, String>,
    names: Vec<(String, Option<i32>)>,
    precedence: Vec<(Assoc, Vec<String>)>,
    start: Option<String>,
    destruct: FxMap<String, String>,
    rules: Vec<Rule>,
}
struct Rule {
    lhs: String,
    rhs: Vec<String>,
    // A synthetic empty rule sees the preceding symbols of its enclosing rule.
    prefix: Option<Vec<String>>,
    action: Option<String>,
    precedence: Option<String>,
}
fn token<'a>(s: &mut &'a str) -> Result<&'a str, String> {
    *s = trim(s)?;
    let n = if let Some(n) = quoted(s)? {
        n
    } else if s.starts_with('{') {
        block(s)?
    } else if s.starts_with('<') {
        s.find('>').ok_or("unterminated value type")? + 1
    } else if let Some(c) = s.chars().next() {
        if c.is_ascii_alphanumeric() || "_%.@$".contains(c) {
            s.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || b"_%.@$-".contains(b))
                .count()
        } else {
            c.len_utf8()
        }
    } else {
        return Ok("");
    };
    let (word, rest) = s.split_at(n);
    *s = rest;
    Ok(word)
}
fn next_decl<'a>(s: &mut &'a str) -> Result<Option<&'a str>, String> {
    *s = trim(s)?;
    if s.is_empty() || s.starts_with('%') {
        Ok(None)
    } else {
        token(s).map(Some)
    }
}
impl Spec {
    fn read<'a>(&mut self, mut s: &'a str) -> Result<&'a str, String> {
        loop {
            s = trim(s)?;
            if let Some(rest) = s.strip_prefix("%%") {
                s = rest;
                break;
            }
            if let Some(rest) = s.strip_prefix("%{") {
                let (c, tail) = rest.split_once("%}").ok_or("unterminated prologue")?;
                let section = if self.union.is_none() { &mut self.prologue } else { &mut self.after_union };
                section.push_str(c);
                section.push('\n');
                s = tail;
                continue;
            }
            let directive = token(&mut s)?;
            match directive {
                "%define" if token(&mut s)? == "api.pure" => {
                    self.pure = match next_decl(&mut s)? {
                        None | Some("true" | "full") => true,
                        Some("false") => false,
                        _ => return Err("invalid api.pure declaration".into()),
                    };
                }
                "%expect" if self.expect.is_none() => {
                    self.expect = Some(token(&mut s)?.parse().map_err(|_| "invalid %expect count")?);
                }
                "%parse-param" | "%lex-param" | "%param" => {
                    let param = token(&mut s)?;
                    let decl = param.strip_prefix('{').and_then(|v| v.strip_suffix('}'))
                        .ok_or("expected a braced parameter declaration")?.trim();
                    let name = decl.rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next().unwrap_or_default();
                    if !identifier(name) || decl == name || !decl.bytes().all(|b|
                        b.is_ascii_alphanumeric() || b.is_ascii_whitespace() || b == b'_' || b == b'*')
                    {
                        return Err("expected a named scalar or pointer parameter".into());
                    }
                    if directive != "%lex-param" {
                        self.parse_params.push((decl.into(), name.into()));
                    }
                    if directive != "%parse-param" {
                        self.lex_params.push(name.into());
                    }
                }
                "%locations" => self.locations = true,
                "%union" => self.union = Some(token(&mut s)?.into()),
                "%start" => {
                    if self.start.is_some() {
                        return Err("duplicate %start declaration".into());
                    }
                    self.start = Some(nonterminal(token(&mut s)?)?);
                }
                "%destructor" => {
                    let c = token(&mut s)?;
                    let mut targets = 0;
                    while let Some(n) = next_decl(&mut s)? {
                        self.destruct.insert(symbol(n)?, c.into());
                        targets += 1;
                    }
                    if targets == 0 {
                        return Err("%destructor requires at least one symbol".into());
                    }
                }
                "%token" | "%type" | "%nterm" | "%left" | "%right" | "%nonassoc"
                | "%precedence" => {
                    let assoc = match directive {
                        "%left" => Some(Assoc::Left),
                        "%right" => Some(Assoc::Right),
                        "%nonassoc" => Some(Assoc::NonAssoc),
                        "%precedence" => Some(Assoc::Precedence),
                        _ => None,
                    };
                    let mut ty = "";
                    let mut last = None;
                    let mut prec_syms = Vec::new();
                    while let Some(n) = next_decl(&mut s)? {
                        if n.starts_with('<') {
                            ty = &n[1..n.len() - 1];
                            continue;
                        }
                        if let Ok(val) = n.parse::<i32>() {
                            if directive != "%token" {
                                return Err("token numbers are only valid in %token".into());
                            }
                            let i: usize = last.ok_or("unexpected token number")?;
                            self.names[i].1 = Some(val);
                            last = None;
                            continue;
                        }
                        if n.starts_with('"') {
                            return Err("token string aliases are unsupported".into());
                        }
                        let n = symbol(n)?;
                        last = None;
                        if !ty.is_empty() {
                            self.types.insert(n.clone(), ty.into());
                        }
                        if directive == "%token" || assoc.is_some() {
                            if !n.starts_with('\'') && !self.names.iter().any(|(x, _)| x == &n) {
                                last = Some(self.names.len());
                                self.names.push((n.clone(), None));
                            }
                        }
                        if assoc.is_some() {
                            prec_syms.push(n);
                        }
                    }
                    if let Some(a) = assoc {
                        self.precedence.push((a, prec_syms));
                    }
                }
                _ => {
                    return Err(format!(
                        "unsupported or missing grammar declaration {directive:?}"
                    ));
                }
            }
        }
        let mut pending = None;
        loop {
            let lhs = match pending.take() {
                Some(x) => x,
                None => token(&mut s)?,
            };
            if lhs == "%%" || lhs.is_empty() {
                return Ok(s);
            }
            let lhs = nonterminal(lhs)?;
            if token(&mut s)? != ":" {
                return Err(format!("expected ':' after {lhs}"));
            }
            if self.start.is_none() {
                self.start = Some(lhs.clone());
            }
            loop {
                let mut rule = Rule {
                    lhs: lhs.clone(),
                    rhs: Vec::new(),
                    prefix: None,
                    action: None,
                    precedence: None,
                };
                let end = loop {
                    let t = token(&mut s)?;
                    if matches!(t, "|" | ";" | "%%" | "") {
                        break t;
                    }
                    if trim(s)?.starts_with(':') {
                        pending = Some(t);
                        break ":";
                    }
                    if t == "%prec" {
                        rule.precedence = Some(symbol(token(&mut s)?)?);
                        continue;
                    }
                    if t == "%empty" {
                        continue;
                    }
                    if let Some(code) = rule.action.take() {
                        let name = format!("@rustbox.{}", self.rules.len());
                        self.rules.push(Rule {
                            lhs: name.clone(),
                            rhs: Vec::new(),
                            prefix: Some(rule.rhs.clone()),
                            action: Some(code),
                            precedence: None,
                        });
                        rule.rhs.push(name);
                    }
                    if t.starts_with('{') {
                        rule.action = Some(t.into());
                    } else {
                        rule.rhs.push(symbol(t)?)
                    }
                };
                self.rules.push(rule);
                if matches!(end, "%%" | "") {
                    return Ok(s);
                }
                if end == ";" {
                    s = trim(s)?;
                    if let Some(rest) = s.strip_prefix('|') {
                        s = rest;
                        continue;
                    }
                }
                if end != "|" {
                    break;
                }
            }
        }
    }
    fn build_grammar(&self) -> Result<Grammar, String> {
        let tokens: Vec<String> = self.names.iter().map(|(n, _)| n.clone()).collect();
        let rules: Vec<(String, Vec<String>, Option<String>)> = self
            .rules
            .iter()
            .map(|r| (r.lhs.clone(), r.rhs.clone(), r.precedence.clone()))
            .collect();
        Grammar::from_spec(&tokens, &self.precedence, self.start.as_deref(), &rules)
    }
    fn action(&self, mut s: &str, rule: &Rule, destructor: bool) -> Result<String, String> {
        let mut out = String::new();
        let mut required_history = None;
        while !s.is_empty() {
            if let Some(n) = quoted(s)? {
                out += &s[..n];
                s = &s[n..];
                continue;
            }
            let location = self.locations
                && s.starts_with('@')
                && s.as_bytes()
                    .get(1)
                    .is_some_and(|c| *c == b'$' || *c == b'-' || c.is_ascii_digit());
            if !location && !s.starts_with('$') {
                let c = s.chars().next().unwrap();
                out.push(c);
                s = &s[c.len_utf8()..];
                continue;
            }
            s = &s[1..];
            let mut ty = None;
            if s.starts_with('<') {
                let end = s.find('>').ok_or("invalid semantic reference")?;
                ty = Some(&s[1..end]);
                s = &s[end + 1..]
            }
            let sym = if let Some(rest) = s.strip_prefix('$') {
                s = rest;
                out += if location { "yyloc" } else { "yyval" };
                &rule.lhs
            } else {
                if destructor {
                    return Err("destructors can only reference the discarded symbol".into());
                }
                let negative = s.starts_with('-');
                if negative {
                    s = &s[1..];
                }
                let n = s.bytes().take_while(u8::is_ascii_digit).count();
                let pos = s[..n]
                    .parse::<usize>()
                    .map_err(|_| "bad semantic reference")?;
                s = &s[n..];
                let rhs = rule.prefix.as_ref().unwrap_or(&rule.rhs);
                let (distance, sym) = if negative || pos == 0 {
                    if !location && self.union.is_some() && ty.is_none() {
                        return Err("reference before rule requires a value type".into());
                    }
                    let distance = rhs
                        .len()
                        .checked_add(pos)
                        .ok_or("semantic reference too large")?;
                    required_history = Some(required_history.unwrap_or(0).max(distance));
                    (distance, "")
                } else {
                    let symbol = rhs.get(pos - 1).ok_or("semantic reference outside rule")?;
                    (rhs.len() - pos, symbol.as_str())
                };
                write!(
                    out,
                    "stack[top-{}].{}",
                    distance,
                    if location { "loc" } else { "value" }
                )
                .unwrap();
                sym
            };
            if location {
                continue;
            }
            let tag = ty.or_else(|| self.types.get(sym).map(String::as_str));
            if self.union.is_some() && tag.is_none() {
                return Err(format!("semantic value for {sym} has no declared type"));
            }
            if let Some(tag) = tag {
                write!(out, ".{tag}").unwrap()
            }
        }
        if let Some(distance) = required_history.filter(|d| *d != 0) {
            return Ok(format!(
                "if(top<{distance}){{YYREPORT(\"semantic reference before parser stack\");goto cleanup;}} {out}"
            ));
        }
        Ok(out)
    }
}
fn char_code(t: &str) -> Option<u8> {
    let lit = t.strip_prefix('\'')?.strip_suffix('\'')?;
    let value = match lit.as_bytes() {
        [c] if c.is_ascii() => *c,
        [b'\\', c] if b"'\"\\?".contains(c) => *c,
        [b'\\', b'a'] => 7,
        [b'\\', b'b'] => 8,
        [b'\\', b'f'] => 12,
        [b'\\', b'n'] => 10,
        [b'\\', b'r'] => 13,
        [b'\\', b't'] => 9,
        [b'\\', b'v'] => 11,
        [b'\\', b'x', digits @ ..] if digits.iter().all(u8::is_ascii_hexdigit) => {
            u8::from_str_radix(&lit[2..], 16).ok()?
        }
        [b'\\', digits @ ..]
            if digits.len() <= 3 && digits.iter().all(|b| matches!(b, b'0'..=b'7')) =>
        {
            u8::from_str_radix(&lit[1..], 8).ok()?
        }
        _ => return None,
    };
    (value != 0).then_some(value)
}

fn symbol(t: &str) -> Result<String, String> {
    if t.starts_with('\'') {
        let code = char_code(t).ok_or_else(|| format!("invalid or unsupported byte token {t}"))?;
        // Give equivalent RHS, precedence, type and destructor spellings one terminal.
        Ok(format!("'\\x{code:02x}'"))
    } else if t
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && t.as_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
    {
        Ok(t.into())
    } else {
        Err(format!("invalid grammar symbol {t}"))
    }
}

fn nonterminal(t: &str) -> Result<String, String> {
    let name = symbol(t)?;
    if name == "error" || name.starts_with('\'') {
        Err(format!("invalid nonterminal {t}"))
    } else {
        Ok(name)
    }
}
fn identifier(s: &str) -> bool {
    !s.is_empty() && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn emit(src: &str, debug: bool, yacc: bool, prefix: Option<&str>) -> Result<(String, String), String> {
    let mut spec = Spec::default();
    let epilogue = spec.read(src)?;
    let grammar = spec.build_grammar()?;
    let tables = lilytub_lalr::build(&grammar);
    if let Some(expected) = spec.expect {
        if tables.conflicts.len() != expected
            || tables.conflicts.iter().any(|c| c.contains("reduce/reduce conflict"))
        {
            return Err(format!("expected {expected} shift/reduce conflicts, found {} conflicts", tables.conflicts.len()));
        }
    }
    if spec.pure && spec.locations {
        return Err("pure parsers with locations are unsupported".into());
    }
    let mut hdr = String::new();
    if let Some(prefix) = prefix {
        if !identifier(prefix) {
            return Err("invalid parser name prefix".into());
        }
        for suffix in ["parse", "lex", "error", "debug", "char", "nerrs", "lval", "lloc"] {
            writeln!(hdr, "#define yy{suffix} {prefix}{suffix}").unwrap();
        }
    }
    let mut c = hdr.clone();
    hdr.push_str(
        "#ifndef RUSTBOX_YYTOKENTYPE\n#define RUSTBOX_YYTOKENTYPE\nenum yytokentype { YYEMPTY=-2, YYEOF=0, YYerror=256, YYUNDEF=257",
    );
    let mut codes = FxMap::new();
    let mut external = 258;
    for (name, explicit) in &spec.names {
        if let Some(n) = explicit {
            if *n < 258 || codes.values().any(|c| c == n) {
                return Err("invalid or duplicate external token code".into());
            }
            codes.insert(name.clone(), *n);
        }
    }
    for (name, _) in &spec.names {
        if !name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric()) {
            return Err(format!("invalid token name {name}"));
        }
        if !codes.contains_key(name) {
            while codes.values().any(|n| *n == external) {
                external += 1
            }
            codes.insert(name.clone(), external);
            external += 1
        }
        write!(hdr, ", {name}={}", codes.get(name).copied().unwrap_or(0)).unwrap()
    }
    hdr += " };\n";
    if yacc {
        let mut pairs: Vec<_> = codes.iter().collect();
        pairs.sort_unstable_by_key(|&(k, _)| k);
        for (name, value) in pairs {
            writeln!(hdr, "#define {name} {value}").unwrap();
        }
    }
    if let Some(body) = &spec.union {
        writeln!(hdr, "typedef union YYSTYPE {body} YYSTYPE;").unwrap()
    } else {
        hdr += "#ifndef YYSTYPE\ntypedef int YYSTYPE;\n#endif\n"
    }
    if spec.locations {
        hdr += "#if !defined YYLTYPE && !defined YYLTYPE_IS_DECLARED\ntypedef struct YYLTYPE { int first_line, first_column, last_line, last_column; } YYLTYPE;\n#define YYLTYPE_IS_DECLARED 1\n#define YYLTYPE_IS_TRIVIAL 1\n#endif\nextern YYLTYPE yylloc;\n";
    }
    let mut params = String::new();
    let mut errors = String::new();
    for (decl, name) in &spec.parse_params {
        if !params.is_empty() {
            params += ", ";
        }
        params += decl;
        write!(errors, "{name}, ").unwrap();
    }
    if params.is_empty() {
        params += "void";
    }
    if spec.pure {
        spec.lex_params.insert(0, "&yylval".into());
    } else {
        hdr += "extern YYSTYPE yylval;\n";
    }
    writeln!(hdr, "int yyparse({params});\n#endif").unwrap();
    let prefix_len = c.len();
    c += &spec.prologue;
    c += "\n#include <stdlib.h>\n#include <stdint.h>\n";
    c += &hdr[prefix_len..];
    c += &spec.after_union;
    writeln!(c, "#define YYPURE {}\n#define YYPARAMS {params}\n#define YYREAD() yylex({})\n#define YYREPORT(msg) yyerror({errors}msg)",
        u8::from(spec.pure), spec.lex_params.join(", ")).unwrap();
    writeln!(
        c,
        "#ifndef YYDEBUG\n#define YYDEBUG {}\n#endif\nint yydebug;",
        u8::from(debug)
    )
    .unwrap();
    c += "static int yytranslate(int token){switch(token){case 0:return 0; case 256:return 1;";
    for (i, name) in grammar.terminals.iter().enumerate().skip(3) {
        let num = codes
            .get(name)
            .copied()
            .or_else(|| char_code(name).map(i32::from))
            .ok_or_else(|| format!("undefined token {name}"))?;
        writeln!(c, "case {num}:return {i};").unwrap()
    }
    c += "default:return 2;}}\n";
    let ntokens = grammar.terminals.len() as i64;
    let nstates = tables.states.len();
    let mut defaults = Vec::with_capacity(nstates);
    // Collect sparse rows: kind 0 = actions[state] (keys 0..ntokens), kind 1 = gotos[state] (keys ntokens + lhs).
    let mut rows: Vec<(bool, usize, Vec<(i64, i64)>)> = Vec::new();
    for (s, state) in tables.states.iter().enumerate() {
        defaults.push(state.default_reduction.map_or(0, |r| -(r as i64) - 1));
        if !state.actions.is_empty() {
            let entries: Vec<(i64, i64)> = state
                .actions
                .iter()
                .map(|&(t, entry)| {
                    let v = match entry {
                        Action::Shift(n) => n as i64 + 1,
                        Action::Reduce(r) => -(r as i64) - 1,
                        Action::Error => 0,
                    };
                    (i64::from(t), v)
                })
                .collect();
            rows.push((false, s, entries));
        }
        if !state.gotos.is_empty() {
            let entries: Vec<(i64, i64)> = state
                .gotos
                .iter()
                .map(|&(n, to)| (ntokens + i64::from(n), i64::from(to)))
                .collect();
            rows.push((true, s, entries));
        }
    }
    // Sort densest rows first for Tarjan-Yao greedy displacement packing.
    rows.sort_by(|a, b| b.2.len().cmp(&a.2.len()));

    let mut yytable: Vec<i64> = Vec::new();
    let mut yycheck: Vec<i64> = Vec::new();
    let ninf_sentinel = i64::MIN;
    let mut pact = vec![ninf_sentinel; nstates];
    let mut pgoto = vec![ninf_sentinel; nstates];
    let mut row_cache: FxMap<(bool, Vec<(i64, i64)>), i64> = FxMap::new();
    let base_bias = ntokens + (grammar.nonterminals.len() as i64) + 16;
    let mut used_bits: Vec<u64> = Vec::new();
    let mut first_free: usize = 0;

    for (is_goto, state_idx, entries) in rows {
        if let Some(&cached_base) = row_cache.get(&(is_goto, entries.clone())) {
            if is_goto {
                pgoto[state_idx] = cached_base;
            } else {
                pact[state_idx] = cached_base;
            }
            continue;
        }
        while first_free < yycheck.len() && yycheck[first_free] != -1 {
            first_free += 1;
        }
        let min_k = entries[0].0;
        let max_k = entries[entries.len() - 1].0;
        let mut base = (first_free as i64 - min_k).max(-min_k);
        'probe: loop {
            let bidx = (base + base_bias) as usize;
            let bword = bidx >> 6;
            let bmask = 1u64 << (bidx & 63);
            if bword < used_bits.len() && (used_bits[bword] & bmask) != 0 {
                base += 1;
                continue 'probe;
            }
            let end = (base + max_k) as usize;
            for &(k, _v) in &entries {
                let pos = (base + k) as usize;
                if pos < yycheck.len() && yycheck[pos] != -1 {
                    base += 1;
                    continue 'probe;
                }
            }
            if end >= yycheck.len() {
                yycheck.resize(end + 1, -1);
                yytable.resize(end + 1, 0);
            }
            for &(k, v) in &entries {
                let pos = (base + k) as usize;
                yycheck[pos] = k;
                yytable[pos] = v;
            }
            if bword >= used_bits.len() {
                used_bits.resize(bword + 1, 0);
            }
            used_bits[bword] |= bmask;
            row_cache.insert((is_goto, entries), base);
            if is_goto {
                pgoto[state_idx] = base;
            } else {
                pact[state_idx] = base;
            }
            break;
        }
    }
    if yytable.is_empty() {
        yytable.push(0);
        yycheck.push(-1);
    }
    // Choose compact C integer type (int16_t when all values & NINF fit in [-32768, 32767]).
    let min_base = pact.iter().chain(&pgoto).filter(|&&x| x != ninf_sentinel).copied().min().unwrap_or(0);
    let max_base = pact.iter().chain(&pgoto).filter(|&&x| x != ninf_sentinel).copied().max().unwrap_or(0);
    let min_val = yytable.iter().chain(&yycheck).chain(&defaults).copied().min().unwrap_or(0).min(min_base);
    let max_val = yytable.iter().chain(&yycheck).chain(&defaults).copied().max().unwrap_or(0).max(max_base);
    let (tbl_ty, yypact_ninf) = if min_val > -32768 && max_val <= 32767 {
        ("int16_t", -32768i64)
    } else {
        ("int32_t", i32::MIN as i64)
    };
    for x in pact.iter_mut().chain(&mut pgoto) {
        if *x == ninf_sentinel {
            *x = yypact_ninf;
        }
    }
    fn typed_ints<T: core::fmt::Display>(
        out: &mut String,
        ty: &str,
        name: &str,
        values: impl IntoIterator<Item = T>,
    ) {
        write!(out, "static const {ty} {name}[]={{").unwrap();
        for v in values {
            write!(out, "{v},").unwrap()
        }
        out.push_str("};\n")
    }
    writeln!(
        c,
        "#define YYPACT_NINF ({yypact_ninf})\n#define YYLAST {}",
        yytable.len()
    )
    .unwrap();
    typed_ints(&mut c, tbl_ty, "yytable", yytable);
    typed_ints(&mut c, tbl_ty, "yycheck", yycheck);
    typed_ints(&mut c, tbl_ty, "yypact", pact);
    typed_ints(&mut c, tbl_ty, "yypgoto", pgoto);
    typed_ints(&mut c, tbl_ty, "yydef", defaults);
    typed_ints(&mut c, "uint16_t", "yylen", grammar.rules.iter().map(|r| r.rhs.len()));
    typed_ints(&mut c, "uint16_t", "yylhs", grammar.rules.iter().map(|r| r.lhs));
    writeln!(c, "#define YYLOCATIONS {}", u8::from(spec.locations)).unwrap();
    c += "struct yyframe {int state,symbol; YYSTYPE value;\n#if YYLOCATIONS\n YYLTYPE loc;\n#endif\n};\n";
    c += "#if YYLOCATIONS\n#define YYLOC_ARG(x) , x\n#else\n#define YYLOC_ARG(x)\n#endif\n";
    c += "static void yydestroy(int sym, YYSTYPE yyval YYLOC_ARG(YYLTYPE yyloc)) {switch(sym){\n";
    for (name, code) in &spec.destruct {
        let sym = if let Some(i) = grammar.terminals.iter().position(|s| s == name) {
            i
        } else {
            grammar.terminals.len()
                + grammar
                    .nonterminals
                    .iter()
                    .position(|s| s == name)
                    .ok_or("unknown destructor symbol")?
        };
        let rule = Rule {
            lhs: name.clone(),
            rhs: Vec::new(),
            prefix: None,
            precedence: None,
            action: None,
        };
        writeln!(c, "case {sym}: {} break;", spec.action(code, &rule, true)?).unwrap()
    }
    c += "}}\n";
    writeln!(c, "#define YYNTOKENS {}", grammar.terminals.len()).unwrap();
    let (before, after) = include_str!("parser.c.in")
        .split_once("/* YY_RULE_ACTIONS */")
        .expect("parser template requires the actions marker");
    c += before;
    for (i, r) in spec.rules.iter().enumerate() {
        if let Some(act) = &r.action {
            writeln!(c, "case {}: {} break;", i + 1, spec.action(act, r, false)?).unwrap()
        }
    }
    c += after;
    c += epilogue;
    Ok((c, hdr))
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let mut it = args.iter().copied();
    let mut input = None;
    let mut output = None;
    let mut header = None;
    let mut defines = false;
    let mut prefix = None;
    let mut yacc = false;
    let mut debug = false;
    while let Some(arg) = it.next() {
        match arg {
            b"--help" | b"-h" => {
                return rustbox_sys::write_fd(
                    1,
                    b"Usage: bison [-dlty] [-p PREFIX] [-o FILE] [--defines=HEADER] GRAMMAR\n",
                );
            }
            b"--version" | b"-V" => {
                return rustbox_sys::write_fd(1, b"bison (Rustbox LALR generator) 0.1.0\n");
            }
            b"-o" | b"--output" => output = Some(it.next().ok_or("missing output filename")?),
            b"-p" | b"--name-prefix" => prefix = Some(it.next().ok_or("missing name prefix")?),
            a if a.starts_with(b"--name-prefix=") => prefix = Some(&a[14..]),
            a if a.starts_with(b"-p") => prefix = Some(&a[2..]),
            b"-d" | b"--defines" | b"--header" => defines = true,
            b"-l" | b"--no-lines" => {}
            b"-t" | b"--debug" => debug = true,
            b"-y" | b"--yacc" => yacc = true,
            a if a.starts_with(b"--defines=") || a.starts_with(b"--header=") => {
                defines = true;
                header = Some(a.split_at(a.iter().position(|b| *b == b'=').unwrap() + 1).1)
            }
            a if a.starts_with(b"--output=") => output = Some(&a[9..]),
            a if a.starts_with(b"-o") => output = Some(&a[2..]),
            a if a.starts_with(b"-") && a != b"-" => {
                return Err(format!(
                    "bison: unknown option {}",
                    String::from_utf8_lossy(a)
                ));
            }
            a => {
                if input.replace(a).is_some() {
                    return Err("bison: expected one input grammar".into());
                }
            }
        }
    }
    let name = input.ok_or("bison: missing grammar")?;
    let base = name.rsplit(|b| *b == b'/').next().unwrap_or(name);
    let default_out = [base.strip_suffix(b".y").unwrap_or(base), b".tab.c"].concat();
    let out = output.unwrap_or(if yacc { b"y.tab.c" } else { &default_out });
    let default_header = [out.strip_suffix(b".c").unwrap_or(out), b".h"].concat();
    let mut destinations = vec![out];
    if defines {
        destinations.push(header.unwrap_or(&default_header));
    }
    let src = rustbox_sys::source(name, &destinations)?;
    let (c, h) = emit(
        core::str::from_utf8(&src.bytes).map_err(|_| "grammar must be UTF-8")?,
        debug,
        yacc,
        prefix.map(core::str::from_utf8).transpose().map_err(|_| "invalid prefix")?,
    )?;
    let mut files = vec![c.as_bytes()];
    if defines {
        files.push(h.as_bytes())
    }
    rustbox_sys::outputs(src, &files)
}
