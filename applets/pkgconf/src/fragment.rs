// SPDX-License-Identifier: ISC
// Tokenization and typed flag handling adapted from oxidized-pkg-config.
// Copyright (c) 2026 Niclas Overby. See LICENSE-ISC.
use super::{BTreeSet, Options, String, Vec, rooted};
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
    let mut words = words.iter().map(String::as_str);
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
        let argument = if paired { words.next() } else { None };
        Some(Flag { word, argument })
    })
}

#[derive(Default)]
pub(super) struct Flags<'a>(Vec<Flag<'a>>);

impl<'a> Flags<'a> {
    pub fn extend(&mut self, words: &'a [String]) {
        self.0.extend(fragments(words));
    }

    pub fn render(
        mut self,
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
        // Keep the last library in an ordinary run. Linker state changes delimit
        // runs, and archive groups and static queries may require literal repeats.
        let mut seen = BTreeSet::new();
        let mut groups = 0usize;
        self.0.reverse();
        self.0.retain(|f| {
            if libs {
                let control = if f.word == "-Xlinker" {
                    f.argument
                } else {
                    f.word.strip_prefix("-Wl,")
                };
                if let Some(control) = control {
                    for opt in control.rsplit(',') {
                        match opt {
                            "--end-group" | "-)" => groups += 1,
                            "--start-group" | "-(" => groups = groups.saturating_sub(1),
                            _ => {}
                        }
                    }
                }
                if let Some(lib) = f.value("-l") {
                    return opts.static_link || groups != 0 || seen.insert(lib);
                }
                if !f.word.starts_with("-L") {
                    seen.clear();
                }
                true
            } else {
                f.word.starts_with("-I") || f.argument.is_some() || seen.insert(f.word)
            }
        });
        drop(seen);
        let mut paths = BTreeSet::new();
        let prefix = if libs { "-L" } else { "-I" };
        for f in self.0.into_iter().rev() {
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
                if !keep
                    && system
                        .iter()
                        .any(|s| s.trim_end_matches('/') == path.trim_end_matches('/'))
                {
                    continue;
                }
                if paths.contains(&path) {
                    continue;
                }
                render_word(out, prefix, &path)?;
                paths.insert(path);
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

fn render_word(out: &mut String, prefix: &str, word: &str) -> Result<(), String> {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(prefix);
    for ch in word.chars() {
        if !ch.is_ascii_alphanumeric() && !"_+-=.,/:@%".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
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
        flags.extend(&tokens);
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
        flags.extend(&tokens);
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
