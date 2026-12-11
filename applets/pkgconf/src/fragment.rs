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
        system: [&[String]; 2],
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
                for opt in control.split(|c| c == ',' && f.word != "-Xlinker") {
                    match opt {
                        "--end-group" | "-)" => groups = groups.saturating_sub(1),
                        "--start-group" | "-(" => groups += 1,
                        _ => {}
                    }
                }
            }
            let search = matches!(ty, b'I' | b'L' | b'F');
            // Forwarded options change linker state at this exact position.
            // Every group member participates in the linker's archive rescan.
            if control.is_some() || (groups != 0 && !search) {
                ordered.insert(pos, (f, private));
                continue;
            }
            let key = (if search { 0 } else { scope }, f.word, f.argument);
            if let Some(&old) = last.get(&key)
                && !private
            {
                if search {
                    continue;
                }
                let movable = ordered
                    .range(..old)
                    .next_back()
                    .is_none_or(|(_, (prev, _))| {
                        ty == 0 || matches!(prev.kind(), b'l' | b'L' | b'I') || prev.kind() == ty
                    });
                if movable {
                    ordered.remove(&old);
                }
            }
            ordered.insert(pos, (f, private));
            last.insert(key, pos);
        }
        let mut paths = BTreeSet::new();
        for (f, private) in ordered.into_values() {
            let ty = f.kind();
            if opts
                .filter
                .as_ref()
                .is_some_and(|set| ty == 0 || !set.as_bytes().contains(&ty))
            {
                continue;
            }
            let kind = match (libs, ty) {
                (true, b'L') | (false, b'I') => 1,
                (true, b'l') | (false, _) => 2,
                (true, _) => 4,
            };
            if mask & kind == 0 {
                continue;
            }
            if matches!(ty, b'I' | b'L') {
                let prefix = if ty == b'I' { "-I" } else { "-L" };
                let path = f.argument.unwrap_or(&f.word[2..]);
                let path = rooted(path, root);
                let path = if opts.dont_relocate {
                    path
                } else {
                    normalize_path(path)
                };
                if !keep
                    && system[usize::from(ty == b'L')]
                        .iter()
                        .any(|s| s.trim_end_matches('/') == path.trim_end_matches('/'))
                {
                    continue;
                }
                let key = (ty, path);
                if !private && paths.contains(&key) {
                    continue;
                }
                if opts.msvc {
                    render_msvc(out, ty, &key.1)?;
                } else {
                    render_word(out, prefix, &key.1)?;
                }
                paths.insert(key);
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
    if value.contains('\0') {
        return Err("NUL in package flag".into());
    }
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
    // Backslashes are literal except immediately before a quote, including
    // the closing delimiter. A literal quote needs one additional backslash.
    let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
        } else {
            let count = if ch == '"' { 2 * slashes + 1 } else { slashes };
            out.extend(core::iter::repeat_n('\\', count));
            out.push(ch);
            slashes = 0;
        }
    }
    let count = if quoted && ty != b'l' {
        2 * slashes
    } else {
        slashes
    };
    out.extend(core::iter::repeat_n('\\', count));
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
    if prefix.is_empty() && word.is_empty() {
        out.push_str("''");
    }
    for (i, ch) in word.char_indices() {
        match ch {
            '\0' => return Err("NUL in package flag".into()),
            '\n' => out.push_str("'\n'"),
            _ => {
                if (!ch.is_ascii_alphanumeric() && !"_+-=.,/:@~".contains(ch))
                    || (i == 0 && prefix.is_empty() && ch == '~')
                {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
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
                [&[], &[]],
                "/root",
            )
            .unwrap();
        assert_eq!(
            out,
            r#"-I/root/two\ words -isystem /root/a -isystem /root/b -include first.h -include second.h -DVAL=x\\qy"#
        );
    }

    #[test]
    fn response_file_and_posix_quoting() {
        for (ty, value, expected) in [
            (b'D', r#"Q="x""#, r#"/D"Q=\"x\"""#),
            (b'I', "two words\\", r#"/I"two words\\""#),
            (b'l', "two words\\", r#""two words\.lib""#),
            (b'D', r#"Q=a\"b"#, r#"/D"Q=a\\\"b""#),
        ] {
            let mut out = String::new();
            render_msvc(&mut out, ty, value).unwrap();
            assert_eq!(out, expected);
        }
        let mut out = String::new();
        render_word(&mut out, "", "").unwrap();
        render_word(&mut out, "-I", "~").unwrap();
        assert_eq!(out, "'' -I~");
        assert!(render_word(&mut out, "", "a\0b").is_err());
        assert!(render_msvc(&mut out, b'I', "a\0b").is_err());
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
                [&[], &[]],
                "",
            )
            .unwrap();
        assert_eq!(
            out,
            "-lsecond -lfirst -Wl,--start-group -lx -ly -lx -Wl,--end-group -lfirst"
        );
    }
}
