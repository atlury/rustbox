// SPDX-License-Identifier: GPL-3.0-or-later
//! Login reports share the Linux utmp reader, terminal metadata and host lookup.
use super::{
    hostid,
    login::{Record, visit},
    options,
    ports::local_zone,
    stream, write_fd,
};
use alloc::{format, string::String, vec::Vec};
use rustbox_core::fxhash::FxMap;
use rustbox_core::{
    dns,
    passwd::{lookup_group_by_name, lookup_passwd_by_name},
    utmp,
};
use rustbox_sys::primitives::{Access, LoginDevices, LoginHome, Sys};
const UTMP: &[u8] = b"/var/run/utmp";

fn col(out: &mut Vec<u8>, v: &[u8], width: usize) {
    out.extend(v);
    out.resize(out.len() + width.saturating_sub(v.len()), b' ');
}
fn fullname(login: &[u8], gecos: &[u8]) -> Vec<u8> {
    let mut caps = login.to_vec();
    if let Some(c) = caps.first_mut() {
        c.make_ascii_uppercase();
    }
    let mut out = Vec::new();
    for &b in gecos.iter().take_while(|&&c| c != b',') {
        if b == b'&' {
            out.extend(&caps);
        } else {
            out.push(b);
        }
    }
    out
}
fn timestamp(time: i64, zone: &rustbox_core::tz_datetime::TzRule) -> Vec<u8> {
    let (_, m, d, h, min, _) =
        utmp::unix_to_ymd_hms_utc(time.saturating_add(i64::from(zone.resolve_utc(time).0)));
    let mut v = utmp::MONTH_ABBR[m as usize - 1].to_vec();
    v.extend(format!(" {d:2} {h:02}:{min:02}").bytes());
    v
}

struct Row {
    line: Vec<u8>,
    host: Vec<u8>,
    suffix: Vec<u8>,
}
fn report(rows: Vec<Row>, lookup: bool, sys: &Sys) -> Result<(), String> {
    let mut names = FxMap::new();
    if lookup {
        let mut table = None;
        for row in &rows {
            let name = row.host.split(|&c| c == b':').next().unwrap_or_default();
            if name.is_empty() || dns::parse_ip_literal(name).is_some() {
                continue;
            }
            let hosts = match &table {
                Some(hosts) => hosts,
                None => table.insert(hostid::optional_regular("/etc/hosts")?),
            };
            names.get_or_insert_with(name.to_vec(), || {
                hosts.split(|&b| b == b'\n').find_map(|line| {
                    let mut fields = line
                        .split(|&b| b == b'#')
                        .next()?
                        .split(|b| b.is_ascii_whitespace())
                        .filter(|s| !s.is_empty());
                    dns::parse_ip_literal(fields.next()?)?;
                    let canonical = fields.next()?;
                    (canonical.eq_ignore_ascii_case(name)
                        || fields.any(|f| f.eq_ignore_ascii_case(name)))
                    .then(|| canonical.to_vec())
                })
            });
        }
    }
    if names.values().any(Option::is_none) {
        let conf = hostid::configuration()?;
        let mut queries = Vec::new();
        for (name, res) in &names {
            if res.is_none() {
                queries.push((
                    name.clone(),
                    hostid::query_ids(sys)?,
                    hostid::query_ids(sys)?,
                ));
            }
        }
        let mut peers = hostid::peers(&conf)?;
        for (name, v4, v6) in queries {
            if let Some((queried, answers)) =
                hostid::resolve(&name, &conf, &v4, &mut peers, dns::QTYPE_A)
                    .or_else(|| hostid::resolve(&name, &conf, &v6, &mut peers, dns::QTYPE_AAAA))
            {
                let canonical = answers
                    .into_iter()
                    .rev()
                    .find_map(|a| match a {
                        dns::DnsAnswer::Cname(n) => Some(n),
                        _ => None,
                    })
                    .unwrap_or(queried);
                names.insert(name, Some(canonical));
            }
        }
    } else {
        stream::confine(&[])?;
    }
    for row in rows {
        write_fd(1, &row.line)?;
        let i = row
            .host
            .iter()
            .position(|&c| c == b':')
            .unwrap_or(row.host.len());
        write_fd(
            1,
            names
                .get(&row.host[..i])
                .and_then(Option::as_deref)
                .unwrap_or(&row.host[..i]),
        )?;
        write_fd(1, &row.host[i..])?;
        write_fd(1, &row.suffix)?;
        write_fd(1, b"\n")?;
    }
    Ok(())
}
fn pinky_long(names: &[&[u8]], passwd: &[u8], flags: &[u8]) -> Result<(), String> {
    if names.is_empty() {
        return Err("pinky: long format requires a user name".into());
    }
    let mut entries = Vec::new();
    for &name in names {
        let mut row = b"Login name: ".to_vec();
        col(&mut row, name, 28);
        row.extend(b"In real life:  ");
        let pw = lookup_passwd_by_name(passwd, name);
        let (mut project, mut plan) = (None, None);
        if let Some(ref pw) = pw {
            row.extend(fullname(pw.name, pw.gecos));
            row.push(b'\n');
            if !flags.contains(&b'b') {
                row.extend(b"Directory: ");
                col(&mut row, pw.dir, 29);
                row.extend(b"Shell:  ");
                row.extend(pw.shell);
                row.push(b'\n');
            }
            if !(flags.contains(&b'h') && flags.contains(&b'p'))
                && let Some(home) = LoginHome::pin(pw.dir)
            {
                if !flags.contains(&b'h') {
                    project = home.profile(false);
                }
                if !flags.contains(&b'p') {
                    plan = home.profile(true);
                }
            }
        } else {
            row.extend(b"???\n");
        }
        entries.push((row, project, plan, pw.is_some()));
    }
    stream::confine(&[])?;
    let mut buf = [0; 8192];
    for (row, project, plan, known) in entries {
        write_fd(1, &row)?;
        for (label, file) in [(b"Project: ".as_slice(), project), (b"Plan:\n", plan)] {
            if let Some(file) = file {
                write_fd(1, label)?;
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    write_fd(1, &buf[..n])?;
                }
            }
        }
        if known {
            write_fd(1, b"\n")?;
        }
    }
    Ok(())
}
pub fn pinky(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(
        args,
        &[
            (b'l', b""),
            (b's', b""),
            (b'f', b""),
            (b'w', b""),
            (b'i', b""),
            (b'q', b""),
            (b'b', b""),
            (b'h', b""),
            (b'p', b""),
            (1, b"lookup"),
        ],
        false,
        &[],
    )?;
    if opt.info(b"pinky [-sfwiq] [USER]... | pinky -l [-bhp] USER...\n")? {
        return Ok(());
    }
    let f = |c| opt.flags.contains(&c);
    let full = !(f(b'i') || f(b'q') || f(b'w'));
    let remote = !f(b'i') && !f(b'q');
    let idle = !f(b'q');
    let long = opt.flags.iter().rev().find(|&&c| c == b'l' || c == b's') == Some(&b'l');
    let passwd = if full || long {
        Sys::config_bytes(b"/etc/passwd").unwrap_or_default()
    } else {
        Vec::new()
    };
    if long {
        return pinky_long(&opt.operands, &passwd, &opt.flags);
    }
    let sys = Sys::confine(Access::NamedInputs)?;
    let zone = local_zone(&sys);
    let now = if idle {
        Some(Sys::wall_time().map_err(|_| "cannot read clock")?.0)
    } else {
        None
    };
    let devices = LoginDevices::pin();
    let mut rows = Vec::new();
    if !f(b'f') {
        let mut line = Vec::new();
        col(&mut line, b"Login", 8);
        if full {
            col(&mut line, b" Name", 20);
        }
        col(&mut line, b"  TTY", 10);
        if idle {
            col(&mut line, b" Idle", 7);
        }
        col(&mut line, b" When", 13);
        if remote {
            line.extend(b" Where");
        }
        rows.push(Row {
            line,
            host: Vec::new(),
            suffix: Vec::new(),
        });
    }
    if let Some(db) = stream::session_input(UTMP, true)? {
        visit(&db, false, |r| {
            if !r.user_session() || !opt.operands.is_empty() && !opt.operands.contains(&r.user) {
                return;
            }
            let mut line = Vec::new();
            col(&mut line, r.user, 8);
            if full {
                line.push(b' ');
                if let Some(p) = lookup_passwd_by_name(&passwd, r.user) {
                    let n = fullname(p.name, p.gecos);
                    col(&mut line, &n[..n.len().min(19)], 19);
                } else {
                    line.extend(b"                ???");
                }
            }
            let meta = devices.as_ref().and_then(|dev| dev.metadata(r.line));
            line.push(b' ');
            line.push(meta.map_or(b'?', |(m, _, _)| if m & 0o020 != 0 { b' ' } else { b'*' }));
            col(&mut line, r.line, 8);
            if let Some(now) = now {
                line.push(b' ');
                let t = match meta {
                    Some((_, _, t)) if t != 0 => {
                        let d = now.saturating_sub(t);
                        if d < 60 {
                            "     ".into()
                        } else if d < 86400 {
                            format!("{:02}:{:02}", d / 3600, d % 3600 / 60)
                        } else {
                            format!("{}d", d / 86400)
                        }
                    }
                    _ => "?????".into(),
                };
                col(&mut line, t.as_bytes(), 6);
            }
            line.push(b' ');
            line.extend(timestamp(r.time, &zone));
            let host = if remote && !r.host.is_empty() {
                line.push(b' ');
                r.host.to_vec()
            } else {
                Vec::new()
            };
            rows.push(Row {
                line,
                host,
                suffix: Vec::new(),
            });
        })?;
    }
    report(rows, f(1), &sys)
}
struct Who {
    state: bool,
    idle: bool,
    short: bool,
    exit: bool,
}
impl Who {
    fn row(
        &self,
        user: &[u8],
        state: u8,
        line: &[u8],
        when: &[u8],
        idle: &[u8],
        pid: &[u8],
        comment: &[u8],
        exit: &[u8],
        host: &[u8],
    ) -> Row {
        let mut out = Vec::new();
        col(&mut out, user, 8);
        if self.state {
            out.extend([b' ', state]);
        }
        out.push(b' ');
        col(&mut out, line, 12);
        out.push(b' ');
        col(&mut out, when, 12);
        if self.idle && !self.short {
            out.push(b' ');
            col(&mut out, idle, 6);
        }
        if !self.short {
            out.push(b' ');
            out.resize(out.len() + 10usize.saturating_sub(pid.len()), b' ');
            out.extend(pid);
        }
        out.push(b' ');
        if !host.is_empty() {
            out.push(b'(');
            return Row {
                line: out,
                host: host.to_vec(),
                suffix: b")".to_vec(),
            };
        }
        col(&mut out, comment, 8);
        if self.exit {
            out.push(b' ');
            out.extend(exit);
        }
        while out.last() == Some(&b' ') {
            out.pop();
        }
        Row {
            line: out,
            host: Vec::new(),
            suffix: Vec::new(),
        }
    }
}
pub fn who(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(
        args,
        &[
            (b'a', b"all"),
            (b'b', b"boot"),
            (b'd', b"dead"),
            (b'H', b"heading"),
            (b'l', b"login"),
            (1, b"lookup"),
            (b'T', b"message"),
            (b'T', b"mesg"),
            (b'm', b""),
            (b'p', b"process"),
            (b'q', b"count"),
            (b'r', b"runlevel"),
            (b's', b"short"),
            (b't', b"time"),
            (b'u', b"users"),
            (b'w', b"writable"),
        ],
        false,
        &[],
    )?;
    if opt.info(b"who [OPTION]... [FILE | am i]\nDisplay login and system records.\n")? {
        return Ok(());
    }
    let (name, live, mine) = match opt.operands.as_slice() {
        [] => (UTMP, true, false),
        [p] => (*p, false, false),
        [b"am", b"i"] => (UTMP, true, true),
        _ => return Err("who: extra operand".into()),
    };
    let f = |k| opt.flags.contains(&k);
    let all = f(b'a');
    let defaults = !opt.flags.iter().any(|x| b"abd lprtu".contains(x));
    let settings = Who {
        state: all || f(b'T') || f(b'w'),
        idle: all || opt.flags.iter().any(|k| b"dlru".contains(k)),
        short: !all && !f(b'd') && (defaults || f(b's')),
        exit: all || f(b'd'),
    };
    let mine = mine || f(b'm');
    let tty = if mine { Sys::input_terminal().ok() } else { None };
    let line = tty.as_deref().and_then(|t| t.strip_prefix(b"/dev/"));
    if f(b'q') {
        let mut count = 0usize;
        let mut names = Vec::new();
        if let Some(db) = stream::login_records(name, live)? {
            visit(&db, live, |r| {
                if (!mine || line == Some(r.line)) && r.user_session() {
                    if count != 0 {
                        names.push(b' ');
                    }
                    names.extend(r.user.trim_ascii_end());
                    count += 1;
                }
            })?;
        }
        write_fd(1, &names)?;
        return write_fd(1, format!("\n# users={count}\n").as_bytes());
    }
    let sys = Sys::confine(Access::NamedInputs)?;
    let zone = local_zone(&sys);
    let now = if settings.idle && !settings.short && (all || f(b'u')) {
        Some(Sys::wall_time().map_err(|_| "cannot read clock")?.0)
    } else {
        None
    };
    let inferred_boot = if live {
        Sys::config_bytes(b"/proc/stat").ok().and_then(|data| {
            data.split(|&c| c == b'\n').find_map(|l| {
                core::str::from_utf8(l.strip_prefix(b"btime ")?)
                    .ok()?
                    .parse::<i64>()
                    .ok()
            })
        })
    } else {
        None
    };
    let devices = LoginDevices::pin();
    let tty_gid = Sys::config_bytes(b"/etc/group")
        .ok()
        .and_then(|data| lookup_group_by_name(&data, b"tty"));
    let mut boot = None;
    let mut rows = Vec::new();
    if f(b'H') {
        rows.push(settings.row(
            b"NAME", b' ', b"LINE", b"TIME", b"IDLE", b"PID", b"COMMENT", b"EXIT", b"",
        ));
    }
    let mut render = |r: Record| {
        if mine && line != Some(r.line) {
            return;
        }
        let when = timestamp(r.time, &zone);
        let pid = format!("{}", r.pid);
        let row = match r.kind {
            7 if r.user_session() && (all || defaults || f(b'u')) => {
                let meta = devices.as_ref().and_then(|d| d.metadata(r.line));
                let state = meta.map_or(b'?', |(m, g, _)| {
                    if m & 0o020 != 0 && tty_gid == Some(g) {
                        b'+'
                    } else {
                        b'-'
                    }
                });
                let idle = match (now, meta) {
                    (Some(now), Some((_, _, t))) if t != 0 => {
                        let d = now.saturating_sub(t);
                        if matches!(boot, Some(start) if t <= start) || d < 0 || d >= 86400 {
                            " old ".into()
                        } else if d < 60 {
                            "  .  ".into()
                        } else {
                            format!("{:02}:{:02}", d / 3600, d % 3600 / 60)
                        }
                    }
                    _ => "  ?".into(),
                };
                settings.row(
                    r.user,
                    state,
                    r.line,
                    &when,
                    idle.as_bytes(),
                    pid.as_bytes(),
                    b"",
                    b"",
                    r.host,
                )
            }
            2 => {
                boot = Some(r.time);
                if !all && !f(b'b') {
                    return;
                }
                settings.row(b"", b' ', b"system boot", &when, b"", b"", b"", b"", b"")
            }
            3 if all || f(b't') => {
                settings.row(b"", b' ', b"clock change", &when, b"", b"", b"", b"", b"")
            }
            1 if all || f(b'r') => {
                let curr = r.pid as u8;
                let last = (r.pid / 256) as u8;
                let mut line = b"run-level ".to_vec();
                if curr != 0 {
                    line.push(curr);
                }
                let mut comment = Vec::new();
                if (32..127).contains(&last) {
                    comment.extend(b"last=");
                    comment.push(if last == b'N' { b'S' } else { last });
                }
                settings.row(b"", b' ', &line, &when, b"", b"", &comment, b"", b"")
            }
            5 | 6 | 8
                if all
                    || f(match r.kind {
                        5 => b'p',
                        6 => b'l',
                        _ => b'd',
                    }) =>
            {
                let mut comment = b"id=".to_vec();
                comment.extend(r.id);
                let exit = if r.kind == 8 {
                    format!("term={} exit={}", r.termination, r.exit)
                } else {
                    String::new()
                };
                settings.row(
                    if r.kind == 6 { b"LOGIN" } else { b"" },
                    b' ',
                    r.line,
                    &when,
                    b"",
                    pid.as_bytes(),
                    &comment,
                    exit.as_bytes(),
                    b"",
                )
            }
            _ => return,
        };
        rows.push(row);
    };
    if let Some(db) = stream::session_input(name, live)? {
        visit(&db, live, &mut render)?;
    }
    if boot.is_none()
        && (all || f(b'b'))
        && !mine
        && let Some(t) = inferred_boot
    {
        rows.insert(
            usize::from(f(b'H')),
            settings.row(
                b"",
                b' ',
                b"system boot",
                &timestamp(t, &zone),
                b"",
                b"",
                b"",
                b"",
                b"",
            ),
        );
    }
    report(rows, f(1), &sys)
}
