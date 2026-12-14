// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use core::net::{Ipv4Addr, Ipv6Addr};
use rustbox_core::{
    posixtm::{civil_from_days, days_from_civil},
    utmp::unix_to_ymd_hms_utc,
};
use rustbox_sys::primitives::Terminal;

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = ["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"];

// Use the traditional cal switch from the Julian to Gregorian calendar.
// September 1752 has 19 represented days. Ordinals count elapsed days.
fn first(index: usize) -> i64 {
    let year = (index / 12) as i64;
    let month = (index % 12 + 1) as i64;
    let day = days_from_civil(year, month, 1);
    if (year, month) > (1752, 9) {
        day
    } else {
        let y = year - i64::from(month < 3);
        day + y / 100 - y / 400 - 2
    }
}

fn calendar(vertical: bool, args: &[&[u8]]) -> Result {
    let p = options(
        args,
        &[
            (b'1', b"one"),
            (b'3', b"three"),
            (b'y', b"year"),
            (b'm', b"monday"),
            (b's', b"sunday"),
            (b'M', b""),
            (b'S', b""),
            (b'j', b"julian"),
            (b'h', b"no-highlight"),
        ],
        false,
        b"",
    )?;
    if p.info(b"cal|ncal [-1|-3|-y] [-j] [-m|-s] [[MONTH] YEAR]\n")? {
        return Ok(());
    }
    let flag = |b| p.flags.contains(&b);
    let monday = flag(b'm') || flag(b'M');
    let sunday = flag(b's') || flag(b'S');
    if monday && sunday || p.flags.iter().filter(|b| b"13y".contains(b)).count() > 1 {
        return Err("conflicting calendar options".into());
    }
    let offset = usize::from(monday || vertical && !sunday);
    let julian = flag(b'j');
    let sys = Sys::confine(Access::NamedInputs)?;
    let (now, _) = Sys::wall_time().map_err(|_| "clock unavailable")?;
    let (year, month, _) = civil_from_days(crate::ports::local_clock(&sys, now).div_euclid(86400));
    stream::confine(&[])?;
    let (y, m) = match p.operands.as_slice() {
        [] => (year as usize, month as usize),
        [y] => (count(y)?, month as usize),
        [m, y] => {
            let name = MONTHS.iter().position(|s| {
                m.eq_ignore_ascii_case(s.as_bytes()) || m.eq_ignore_ascii_case(&s.as_bytes()[..3])
            });
            (
                count(y)?,
                if let Some(i) = name { i + 1 } else { count(m)? },
            )
        }
        _ => return Err("expected [[month] year]".into()),
    };
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
        return Err("bad year or month".into());
    }
    let yearly = flag(b'y') || p.operands.len() == 1 && !flag(b'3') && !flag(b'1');
    let center = y * 12 + m - 1;
    let (begin, total) = if yearly {
        (y * 12, 12)
    } else if flag(b'3') {
        (center - 1, 3)
    } else {
        (center, 1)
    };
    if begin < 12 || begin + total > 120000 {
        return Err("years must be 1 to 9999".into());
    }
    let cell = if julian { 4 } else { 3 };
    let width = if vertical { 2 + cell * 6 } else { cell * 7 - 1 };
    let cols = if yearly && julian { 2 } else { total.min(3) };
    if yearly {
        let w = cols * (width + 2) - 2;
        write_fd(1, format!("{y:^w$}\n\n").as_bytes())?
    }
    for i in (begin..begin + total).step_by(cols) {
        let mut lines: [String; 8] = core::array::from_fn(|_| String::new());
        for col in 0..cols {
            let index = i + col;
            let month = MONTHS[index % 12];
            let heading = if yearly {
                format!("{month}")
            } else {
                format!("{month} {}", index / 12)
            };
            let start = first(index);
            let skip = (start + 4 - offset as i64).rem_euclid(7) as usize;
            let len = (first(index + 1) - start) as usize;
            let ordinal = (start - first(index / 12 * 12)) as usize;
            for (r, line) in lines.iter_mut().enumerate() {
                if col > 0 {
                    line.push_str("  ")
                }
                if r == 0 {
                    if vertical {
                        line.push_str(&format!("    {heading:<w$}", w = width - 4))
                    } else {
                        line.push_str(&format!("{heading:^width$}"))
                    }
                    continue;
                }
                if vertical {
                    line.push_str(DAYS[(r - 1 + offset) % 7])
                }
                for c in 0..if vertical { 6 } else { 7 } {
                    let w = cell - usize::from(!vertical && c == 0);
                    if !vertical && r == 1 {
                        line.push_str(&format!("{:>w$}", DAYS[(c + offset) % 7]));
                        continue;
                    }
                    let pos = if vertical {
                        c * 7 + r - 1
                    } else {
                        (r - 2) * 7 + c
                    };
                    if !(skip..skip + len).contains(&pos) {
                        line.push_str(&"    "[..w]);
                    } else {
                        let d = pos - skip + 1;
                        let n = if julian {
                            ordinal + d
                        } else if len == 19 && d > 2 {
                            d + 11
                        } else {
                            d
                        };
                        line.push_str(&format!("{n:>w$}"));
                    }
                }
            }
        }
        for line in lines {
            write_fd(1, line.trim_end().as_bytes())?;
            write_fd(1, b"\n")?
        }
    }
    Ok(())
}

fn dump(args: &[&[u8]]) -> Result {
    let p = options(args, &[], false, b"")?;
    if p.info(
        b"utmpdump [FILE]\nPrint native Linux utmp records in UTC. Default input is stdin.\n",
    )? {
        return Ok(());
    }
    let file = match p.operands.as_slice() {
        [] => b"-".as_slice(),
        [f] => *f,
        _ => return Err("expected one utmp file".into()),
    };
    let f = stream::confine(&[file])?;
    crate::login::records(filter_input(&f[0])?, true, |r| {
        let addr = if r.address[4..] == [0; 12] {
            format!(
                "{}",
                Ipv4Addr::new(r.address[0], r.address[1], r.address[2], r.address[3])
            )
        } else {
            format!("{}", Ipv6Addr::from(r.address))
        };
        let mut line = format!("[{}] [{:05}] ", r.kind, r.pid).into_bytes();
        for (field, width) in [(r.id, 4usize), (r.user, 8), (r.line, 12), (r.host, 20)] {
            line.push(b'[');
            line.extend(
                field
                    .iter()
                    .map(|&c| if (32..=126).contains(&c) { c } else { b'?' }),
            );
            line.resize(line.len() + width.saturating_sub(field.len()), 32);
            line.extend(b"] ");
        }
        let mut sec = r.time;
        if cfg!(target_arch = "x86_64") {
            sec = i64::from(sec as i32)
        }
        let (y, m, d, h, min, s) = unix_to_ymd_hms_utc(sec);
        line.extend(
            format!(
                "[{addr:<15}] [{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02},{:06}+00:00]\n",
                r.usec
            )
            .as_bytes(),
        );
        write_fd(1, &line)
    })
}

fn script(args: &[&[u8]]) -> Result {
    let p = options(
        args,
        &[
            (b'c', b"command"),
            (b'q', b"quiet"),
            (b'e', b"return"),
            (b'O', b"log-out"),
        ],
        false,
        b"cO",
    )?;
    if p.info(b"script [-qe] [-c COMMAND] [-O] NEW-OUTPUT-FILE\nRecord only child PTY output. Programs may themselves echo input.\n")?{return Ok(())}
    let output = match (p.operands.as_slice(), value(&p, b'O')) {
        ([], Some(file)) => file,
        ([file], None) => *file,
        _ => return Err("specify one new output file".into()),
    };
    if p.values.len() != usize::from(p.flags.contains(&b'c')) + usize::from(p.flags.contains(&b'O'))
    {
        return Err("duplicate option".into());
    }
    let status = Terminal::script(value(&p, b'c'), output, p.flags.contains(&b'q'))?;
    if p.flags.contains(&b'e') {
        stream::exit(status)
    }
    Ok(())
}

pub(super) fn run(name: &[u8], args: &[&[u8]]) -> Result {
    match name {
        b"utmpdump" => dump(args),
        b"script" => script(args),
        _ => calendar(name == b"ncal", args),
    }
}
