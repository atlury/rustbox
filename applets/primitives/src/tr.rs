// SPDX-License-Identifier: GPL-3.0-or-later
use super::{filter_input, options, stream, write_fd};
use alloc::{string::String, vec::Vec};

fn class(name: &[u8], b: u8) -> Result<bool, String> {
    Ok(match name {
        b"alnum" => b.is_ascii_alphanumeric(),
        b"alpha" => b.is_ascii_alphabetic(),
        b"blank" => matches!(b, b' ' | b'\t'),
        b"cntrl" => b.is_ascii_control(),
        b"digit" => b.is_ascii_digit(),
        b"graph" => b.is_ascii_graphic(),
        b"lower" => b.is_ascii_lowercase(),
        b"print" => (32..=126).contains(&b),
        b"punct" => b.is_ascii_punctuation(),
        b"space" => matches!(b, 9..=13 | b' '),
        b"upper" => b.is_ascii_uppercase(),
        b"xdigit" => b.is_ascii_hexdigit(),
        _ => return Err("tr: unknown character class".into()),
    })
}
// Preserve quoting of '-', brackets and '*' until the set syntax is parsed.
fn unquote(raw: &[u8]) -> Result<Vec<(u8, bool)>, String> {
    let mut result = Vec::new();
    let mut it = raw.iter().copied().peekable();
    while let Some(b) = it.next() {
        if b != b'\\' {
            result.push((b, false));
            continue;
        }
        let Some(escape) = it.next() else {
            write_fd(2, b"tr: trailing backslash is not portable\n")?;
            result.push((b, false));
            break;
        };
        let value = match escape {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => 10,
            b'r' => 13,
            b't' => 9,
            b'v' => 11,
            b'0'..=b'7' => {
                let mut n = escape - b'0';
                for _ in 0..2 {
                    let Some(&digit @ b'0'..=b'7') = it.peek() else {
                        break;
                    };
                    let Some(value) = n.checked_mul(8).and_then(|v| v.checked_add(digit - b'0'))
                    else {
                        break;
                    };
                    n = value;
                    it.next();
                }
                n
            }
            other => other,
        };
        result.push((value, true));
    }
    Ok(result)
}
#[derive(Clone, Copy)]
struct Run {
    byte: u8,
    count: u128,
}
#[derive(Default)]
struct Set {
    runs: Vec<Run>,
    wildcard: Option<usize>,
    size: u128,
    classes: Vec<(usize, bool)>,
    equiv: bool,
}
impl Set {
    fn push(&mut self, byte: u8, count: u128) {
        self.runs.push(Run { byte, count });
        self.size += count;
    }
    fn members(&self, complement: bool) -> [bool; 256] {
        let mut set = [complement; 256];
        for r in &self.runs {
            if r.count > 0 {
                set[r.byte as usize] = !complement;
            }
        }
        set
    }
    fn parse(raw: &[u8]) -> Result<Self, String> {
        let data = unquote(raw)?;
        let mut s = data.as_slice();
        let mut set = Self::default();
        while !s.is_empty() {
            if s[0] == (b'[', false) && s.len() >= 4 {
                if let (marker @ (b':' | b'='), false) = s[1]
                    && let Some(end) = s[2..]
                        .windows(2)
                        .position(|w| w == [(marker, false), (b']', false)])
                {
                    let inner = &s[2..2 + end];
                    if marker == b':' {
                        let name: Vec<u8> = inner.iter().map(|p| p.0).collect();
                        set.classes.push((
                            set.runs.len(),
                            matches!(name.as_slice(), b"lower" | b"upper"),
                        ));
                        for b in 0..=255 {
                            if class(&name, b)? {
                                set.push(b, 1);
                            }
                        }
                    } else {
                        if inner.len() != 1 {
                            return Err("tr: invalid equivalence class".into());
                        }
                        set.equiv = true;
                        set.push(inner[0].0, 1);
                    }
                    s = &s[end + 4..];
                    continue;
                }
                if s[2] == (b'*', false)
                    && let Some(end) = s[3..].iter().position(|p| *p == (b']', false))
                {
                    let digits = &s[3..3 + end];
                    let radix = if digits.first() == Some(&(b'0', false)) {
                        8
                    } else {
                        10
                    };
                    let mut count = 0usize;
                    for &(b, escaped) in digits {
                        if escaped || !b.is_ascii_digit() || (b - b'0') as usize >= radix {
                            return Err("tr: invalid repeat count".into());
                        }
                        count = count
                            .checked_mul(radix)
                            .and_then(|v| v.checked_add((b - b'0') as usize))
                            .ok_or("tr: repeat count overflow")?;
                    }
                    if count == 0 && set.wildcard.replace(set.runs.len()).is_some() {
                        return Err("tr: multiple indefinite repeats".into());
                    }
                    set.push(s[1].0, count as u128);
                    s = &s[end + 4..];
                    continue;
                }
            }
            if s.len() >= 3 && s[1] == (b'-', false) {
                if s[0].0 > s[2].0 {
                    return Err("tr: decreasing range".into());
                }
                for b in s[0].0..=s[2].0 {
                    set.push(b, 1);
                }
                s = &s[3..];
            } else {
                set.push(s[0].0, 1);
                s = &s[1..];
            }
        }
        Ok(set)
    }
    fn offsets(&self) -> Vec<(u128, bool)> {
        let mut classes = self.classes.iter().peekable();
        let mut result = Vec::new();
        let mut offset = 0;
        for (i, run) in self.runs.iter().enumerate() {
            if classes.peek().is_some_and(|(j, _)| *j == i) {
                result.push((offset, classes.next().unwrap().1));
            }
            offset += run.count;
        }
        result
    }
}
fn translation(
    from: &Set,
    to: &mut Set,
    complement: bool,
    truncate: bool,
) -> Result<[u8; 256], String> {
    let domain = from.members(complement);
    let inverse: Vec<Run>;
    let (source, size) = if complement {
        inverse = (0..=255)
            .filter(|&b| domain[b as usize])
            .map(|byte| Run { byte, count: 1 })
            .collect();
        (&inverse[..], inverse.len() as u128)
    } else {
        (&from.runs[..], from.size)
    };
    if let Some(i) = to.wildcard {
        let repeat = size.saturating_sub(to.size);
        to.runs[i].count = repeat;
        to.size += repeat;
    }
    if to.equiv || to.classes.iter().any(|(_, case)| !case) {
        return Err("tr: invalid translation target class".into());
    }
    if !complement && !to.classes.is_empty() {
        let first = from.offsets();
        if to.offsets().iter().any(|entry| !first.contains(entry)) {
            return Err("tr: misaligned case classes".into());
        }
    }
    if to.size < size && !truncate {
        if to.size == 0
            || to
                .classes
                .last()
                .is_some_and(|(i, _)| i + 26 == to.runs.len())
        {
            return Err("tr: target set cannot be extended".into());
        }
        let last = to.runs.iter().rfind(|r| r.count > 0).unwrap().byte;
        to.push(last, size - to.size);
    }
    if complement
        && !from.classes.is_empty()
        && (to.size != size || to.members(false).iter().filter(|&&b| b).count() != 1)
    {
        return Err("tr: complemented class needs one target character".into());
    }
    let mut map = core::array::from_fn(|i| i as u8);
    let mut dest = to.runs.iter().copied();
    let mut right = Run { byte: 0, count: 0 };
    for &Run { byte, mut count } in source {
        while count > 0 {
            while right.count == 0 {
                let Some(next) = dest.next() else {
                    return Ok(map);
                };
                right = next;
            }
            let used = count.min(right.count);
            map[byte as usize] = right.byte;
            count -= used;
            right.count -= used;
        }
    }
    Ok(map)
}
pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(
        args,
        &[
            (b'c', b"complement"),
            (b'C', b""),
            (b'd', b"delete"),
            (b's', b"squeeze-repeats"),
            (b't', b"truncate-set1"),
        ],
        true,
        b"",
    )?;
    if opt.info(b"tr [-cdstC] SET1 [SET2]\n")? {
        return Ok(());
    }
    let complement = opt.flags.contains(&b'c') || opt.flags.contains(&b'C');
    let delete = opt.flags.contains(&b'd');
    let squeeze = opt.flags.contains(&b's');
    let operands = &opt.operands;
    if !match operands.len() {
        1 => delete != squeeze,
        2 => !delete || squeeze,
        _ => false,
    } {
        return Err("tr: incorrect number of sets".into());
    }
    let pin = stream::confine(&[b"-"])?;
    let from = Set::parse(operands[0])?;
    if from.wildcard.is_some() {
        return Err("tr: indefinite repeat in first set".into());
    }
    let mut to = operands.get(1).map(|s| Set::parse(s)).transpose()?;
    if delete && to.as_ref().is_some_and(|s| s.wildcard.is_some()) {
        return Err("tr: indefinite repeat requires translation".into());
    }
    let map = if !delete && let Some(to) = &mut to {
        translation(&from, to, complement, opt.flags.contains(&b't'))?
    } else {
        core::array::from_fn(|i| i as u8)
    };
    let deleted = if delete {
        from.members(complement)
    } else {
        [false; 256]
    };
    let squeezed = if squeeze {
        to.as_ref()
            .map_or_else(|| from.members(complement), |s| s.members(false))
    } else {
        [false; 256]
    };
    let input = filter_input(&pin[0])?;
    let mut buf = alloc::boxed::Box::new([0u8; 65536]);
    if !delete && !squeeze {
        loop {
            let n = input.read(&mut buf[..])?;
            if n == 0 {
                break;
            }
            for b in &mut buf[..n] {
                *b = map[*b as usize];
            }
            write_fd(1, &buf[..n])?;
        }
        return Ok(());
    }
    if delete && !squeeze {
        loop {
            let n = input.read(&mut buf[..])?;
            if n == 0 {
                break;
            }
            let mut used = 0;
            for i in 0..n {
                let b = buf[i];
                if !deleted[b as usize] {
                    buf[used] = b;
                    used += 1;
                }
            }
            write_fd(1, &buf[..used])?;
        }
        return Ok(());
    }
    let mut prev = None;
    loop {
        let n = input.read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        let mut used = 0;
        for i in 0..n {
            let b = buf[i];
            if deleted[b as usize] {
                continue;
            }
            let out = map[b as usize];
            if prev == Some(out) && squeezed[out as usize] {
                continue;
            }
            buf[used] = out;
            used += 1;
            prev = Some(out);
        }
        write_fd(1, &buf[..used])?;
    }
    Ok(())
}
