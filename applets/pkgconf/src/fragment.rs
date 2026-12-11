// SPDX-License-Identifier: ISC
// Tokenization and typed flag handling adapted from oxidized-pkg-config.
// Copyright (c) 2026 Niclas Overby. See LICENSE-ISC.
use super::{BTreeMap, BTreeSet, Options, String, Vec, normalize_path, rooted};
use alloc::borrow::Cow;

pub(super) fn words(input: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            ch if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            '\\' if quote == Some('"') && !matches!(chars.peek(), Some('"' | '\\' | '$' | '`')) => {
                word.push(ch);
            }
            '\\' if quote != Some('\'') => word.push(chars.next().ok_or("incomplete flag escape")?),
            ch if quote.is_none() && ch.is_ascii_whitespace() => {
                if !word.is_empty() {
                    words.push(core::mem::take(&mut word));
                }
            }
            _ => word.push(ch),
        }
    }
    if quote.is_some() {
        return Err("unterminated flag quote".into());
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

#[derive(Clone, Copy)]
struct Flag<'a> {
    word: &'a str,
    argument: Option<&'a str>,
}

impl<'a> Flag<'a> {
    fn kind(self) -> u8 {
        if self.argument.is_some() && !matches!(self.word, "-I" | "-l" | "-L")
            || [
                "-framework",
                "-isystem",
                "-idirafter",
                "-pthread",
                "-Wa,",
                "-Wl,",
                "-Wp,",
                "-trigraphs",
                "-pedantic",
                "-ansi",
                "-std=",
                "-stdlib=",
                "-include",
                "-nostdinc",
                "-nostdlibinc",
                "-nobuiltininc",
                "-lib:",
            ]
            .iter()
            .any(|s| self.word.starts_with(s))
        {
            return 0;
        }
        self.word
            .strip_prefix('-')
            .and_then(|s| s.bytes().next())
            .filter(u8::is_ascii)
            .unwrap_or(0)
    }
    fn value(self, prefix: &str) -> Option<&'a str> {
        self.word.strip_prefix(prefix).map(|s| {
            if s.is_empty() {
                self.argument.unwrap_or("")
            } else {
                s
            }
        })
    }
}

fn fragments(words: &[String]) -> impl Iterator<Item = Flag<'_>> {
    let mut words = words.iter().map(String::as_str).peekable();
    core::iter::from_fn(move || {
        let word = words.next()?;
        let paired = matches!(
            word,
            "-I" | "-L"
                | "-l"
                | "-framework"
                | "-isystem"
                | "-idirafter"
                | "-include"
                | "-imacros"
                | "-iquote"
                | "-Xlinker"
                | "-Xassembler"
                | "-Xpreprocessor"
        );
        let argument = if paired
            && (word.starts_with("-X") || words.peek().is_some_and(|s| !s.starts_with('-')))
        {
            words.next()
        } else {
            None
        };
        Some(Flag { word, argument })
    })
}

#[derive(Default)]
pub(super) struct Flags<'a> {
    list: Vec<(Flag<'a>, bool)>,
    bytes: usize,
}

impl<'a> Flags<'a> {
    pub fn extend(&mut self, words: &'a [String], private: bool) -> Result<(), String> {
        for f in fragments(words) {
            self.bytes +=
                core::mem::size_of_val(&f) + f.word.len() + f.argument.map_or(0, str::len);
            if self.bytes > 16 << 20 {
                return Err("package flags exceed 16 MiB".into());
            }
            self.list.push((f, private));
        }
        Ok(())
    }

    pub fn render(
        self,
        out: &mut String,
        libs: bool,
        opts: &Options,
        system: &[String],
        root: &str,
    ) -> Result<(), String> {
        let (mask, keep) = if libs {
            (opts.libs, opts.keep_l)
        } else {
            (opts.flags, opts.keep_i)
        };
        // Keep the first public search path. Move a repeated ordinary flag
        // only when its previous neighbour permits it. Track positions so a
        // diamond with many duplicate flags does not require quadratic shifts.
        let mut last = BTreeMap::new();
        let mut ordered = BTreeMap::<usize, (Flag, bool)>::new();
        let mut groups = 0usize;
        let mut scope = 0usize;
        for (pos, (f, private)) in self.list.into_iter().enumerate() {
            let ty = f.kind();
            let control = if f.word == "-Xlinker" {
                f.argument
            } else {
                f.word.strip_prefix("-Wl,")
            };
            if let Some(control) = control {
                scope += 1;
                for opt in control.split(',') {
                    match opt {
                        "--end-group" | "-)" => groups = groups.saturating_sub(1),
                        "--start-group" | "-(" => groups += 1,
                        _ => {}
                    }
                }
            }
            let key = (if ty == b'l' { scope } else { 0 }, f.word, f.argument);
            if let Some(&old) = last.get(&key)
                && !private
            {
                if matches!(ty, b'I' | b'L' | b'F') {
                    continue;
                }
                let movable = ordered
                    .range(..old)
                    .next_back()
                    .is_none_or(|(_, (prev, _))| {
                        ty == 0 || matches!(prev.kind(), b'l' | b'L' | b'I') || prev.kind() == ty
                    });
                if movable && !(ty == b'l' && groups > 0) {
                    ordered.remove(&old);
                }
            }
            ordered.insert(pos, (f, private));
            last.insert(key, pos);
        }
        let mut paths = BTreeSet::new();
        let prefix = if libs { "-L" } else { "-I" };
        for (f, private) in ordered.into_values() {
            let ty = f.kind();
            if opts
                .filter
                .as_ref()
                .is_some_and(|set| ty == 0 || !set.as_bytes().contains(&ty))
            {
                continue;
            }
            let path = f.value(prefix);
            let kind = if path.is_some() {
                1
            } else if libs && !f.word.starts_with("-l") {
                4
            } else {
                2
            };
            if mask & kind == 0 {
                continue;
            }
            if let Some(path) = path {
                let path = rooted(path, root);
                let path = if opts.dont_relocate {
                    path
                } else {
                    normalize_path(path)
                };
                if !keep
                    && system
                        .iter()
                        .any(|s| s.trim_end_matches('/') == path.trim_end_matches('/'))
                {
                    continue;
                }
                if !private && paths.contains(&path) {
                    continue;
                }
                if opts.msvc {
                    render_msvc(out, ty, &path)?;
                } else {
                    render_word(out, prefix, &path)?;
                }
                paths.insert(path);
                continue;
            } else if opts.msvc {
                if matches!(ty, b'D' | b'I' | b'L' | b'l') {
                    render_msvc(out, ty, f.argument.unwrap_or(&f.word[2..]))?;
                }
                continue;
            } else if f.word == "-l"
                && let Some(lib) = f.argument
            {
                render_word(out, "-l", lib)?;
                continue;
            } else {
                render_word(out, "", f.word)?;
            }
            if let Some(arg) = f.argument {
                let arg = if matches!(
                    f.word,
                    "-isystem" | "-idirafter" | "-include" | "-imacros" | "-iquote"
                ) {
                    rooted(arg, root)
                } else {
                    Cow::Borrowed(arg)
                };
                render_word(out, "", &arg)?;
            }
        }
        Ok(())
    }
}

fn render_msvc(out: &mut String, ty: u8, value: &str) -> Result<(), String> {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(match ty {
        b'L' => "/libpath:",
        b'I' => "/I",
        b'D' => "/D",
        _ => "",
    });
    let quoted = value
        .bytes()
        .any(|b| !b.is_ascii_alphanumeric() && !b"_+-=.,/:@$()^~".contains(&b));
    if quoted {
        out.push('"');
    }
    out.push_str(value);
    if ty == b'l' {
        out.push_str(".lib");
    }
    if quoted {
        out.push('"');
    }
    check_length(out)
}

fn render_word(out: &mut String, prefix: &str, word: &str) -> Result<(), String> {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(prefix);
    for ch in word.chars() {
        if !ch.is_ascii_alphanumeric() && !"_+-=.,/:@~".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
    check_length(out)
}

fn check_length(out: &str) -> Result<(), String> {
    if out.len() > 16 << 20 {
        return Err("package flag output exceeds 16 MiB".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operands_and_quoting() {
        assert!(words(r#"-I"bad"#).is_err());
        assert!(words("bad\\").is_err());
        let tokens = words(r#"-I "/two words" -I"/root/two words" -isystem /a -isystem /b -include first.h -include second.h -DVAL="x\qy""#).unwrap();
        let mut flags = Flags::default();
        flags.extend(&tokens, false).unwrap();
        let mut out = String::new();
        flags
            .render(
                &mut out,
                false,
                &Options {
                    flags: 3,
                    ..Options::default()
                },
                &[],
                "/root",
            )
            .unwrap();
        assert_eq!(
            out,
            r#"-I/root/two\ words -isystem /root/a -isystem /root/b -include first.h -include second.h -DVAL=x\\qy"#
        );
    }

    #[test]
    fn shared_and_grouped_link_order() {
        let tokens =
            words("-lfirst -lsecond -lfirst -Wl,--start-group -lx -ly -lx -Wl,--end-group -lfirst")
                .unwrap();
        let mut flags = Flags::default();
        flags.extend(&tokens, false).unwrap();
        let mut out = String::new();
        flags
            .render(
                &mut out,
                true,
                &Options {
                    libs: 7,
                    ..Options::default()
                },
                &[],
                "",
            )
            .unwrap();
        assert_eq!(
            out,
            "-lsecond -lfirst -Wl,--start-group -lx -ly -lx -Wl,--end-group -lfirst"
        );
    }
}
