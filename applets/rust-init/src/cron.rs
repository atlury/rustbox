//! Root-only five-field UTC schedules. The supervisor owns child reaping.
use crate::prelude::*;
use linux::fs::{self, File, OpenOptions};
use rustbox_init_core::cron::CronMask;
use rustbox_sys::{
    primitives::{clocks, read_limited},
    stream::Reader,
};
const TABLE: &str = "/etc/rustbox.crontab";
const LIMIT: usize = 65536;
type Jobs = Vec<(CronMask, String)>;

fn parse(text: &str) -> Result<Jobs, String> {
    if text.len() > LIMIT || text.contains('\0') {
        return Err("invalid crontab".into());
    }
    let mut jobs = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut tail = line.trim_start();
        if tail.is_empty() || tail.starts_with('#') {
            continue;
        }
        let invalid = || format!("invalid crontab line {}", i + 1);
        let mut fields = [""; 5];
        for slot in &mut fields {
            let (field, rest) = tail.split_once(char::is_whitespace).ok_or_else(invalid)?;
            if field.len() > 128
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b"*/,-".contains(&b))
            {
                return Err(invalid());
            }
            *slot = field;
            tail = rest.trim_start();
        }
        if tail.is_empty() || tail.contains('%') || jobs.len() >= 128 {
            return Err(invalid());
        }
        let cron = CronMask::parse_five_fields(fields).map_err(|_| invalid())?;
        jobs.push((cron, tail.into()));
    }
    Ok(jobs)
}
fn read() -> Result<Option<String>, String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(linux::O_NOFOLLOW | linux::O_NONBLOCK)
        .open(TABLE)
    {
        Err(e) if e.kind() == linux::io::ErrorKind::NotFound => return Ok(None),
        other => other.map_err(|e| e.to_string())?,
    };
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err("expected a private root-owned crontab".into());
    }
    file.read_text(LIMIT + 1)
        .map(Some)
        .map_err(|e| e.to_string())
}
pub fn command(args: &[String]) -> Result<(), String> {
    rustbox_sys::init()?;
    let [arg] = args else {
        return Err("usage: crontab -l|-r|FILE|-".into());
    };
    if arg == "--help" {
        return rustbox_sys::write_fd(1, b"crontab -l|-r|FILE|- (root, UTC)\n");
    }
    if rustbox_sys::primitives::Sys::confine(rustbox_sys::primitives::Access::Env)?.getuid() != 0 {
        return Err("requires real root".into());
    }
    if arg == "-l" {
        return rustbox_sys::write_fd(1, read()?.ok_or("no crontab")?.as_bytes());
    }
    let table = match arg.as_str() {
        "-r" => None,
        "-" => Some(
            String::from_utf8(
                read_limited(Reader::stdin(), LIMIT).map_err(|_| "cannot read crontab")?,
            )
            .map_err(|_| "invalid UTF-8")?,
        ),
        s if s.starts_with('-') => return Err("unsupported option".into()),
        s => Some(
            File::open(s)
                .and_then(|f| f.read_text(LIMIT + 1))
                .map_err(|e| e.to_string())?,
        ),
    };
    let commit = || -> linux::io::Result<()> {
        let dir = File::open("/etc")?;
        linux::flock_exclusive_nonblock(dir.as_raw_fd())?;
        read().map_err(linux::io::Error::other)?;
        if let Some(text) = table {
            parse(&text).map_err(linux::io::Error::other)?;
            let tmp = format!("{TABLE}.{}", linux::process::id());
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            if let Err(e) = file
                .write_all(text.as_bytes())
                .and_then(|_| file.sync_all())
                .and_then(|_| fs::rename(&tmp, TABLE))
            {
                let _ = fs::remove_file(tmp);
                return Err(e);
            }
        } else {
            fs::remove_file(TABLE)?
        }
        dir.sync_all()
    };
    commit().map_err(|e| e.to_string())?;
    if fs::Path::new("/run/rust-init").is_dir() {
        crate::cmd_reload()?
    }
    Ok(())
}

#[derive(Default)]
pub struct Schedule {
    jobs: Jobs,
    last: u64,
}
impl Schedule {
    pub fn reload(&mut self) {
        match read().and_then(|t| parse(&t.unwrap_or_default())) {
            Ok(jobs) => self.jobs = jobs,
            Err(e) => crate::logging::log(&format!("crontab: {e}")),
        }
    }
    pub fn delay(&self) -> Option<u64> {
        if self.jobs.is_empty() {
            return None;
        }
        let (s, n) = clocks::realtime().ok()?;
        if s < 0 {
            return Some(((60 - s.rem_euclid(60)) * 1000 - n / 1_000_000).max(0) as u64);
        }
        let now = s as u64;
        let next = self.jobs.iter().filter_map(|(j, _)| j.next_after(now)).min()?;
        let ms = (i128::from(next) - i128::from(s)) * 1000 - i128::from(n) / 1_000_000;
        Some(ms.max(0) as u64)
    }
    pub fn tick(&mut self) {
        if self.jobs.is_empty() {
            return;
        }
        let Ok(t) = rustbox_sys::unix_time() else {
            return;
        };
        if self.last >= t / 60 {
            return;
        }
        self.last = t / 60;
        let Ok([y, m, d, h, i, _]) = clocks::utc(t as i64) else {
            return;
        };
        let dow = ((t / 86400 + 4) % 7) as u8;
        for (job, cmd) in &self.jobs {
            if job.matches(y, m as u8, d as u8, h as u8, i as u8, dow) {
                let mut child = linux::process::Command::new("/bin/sh");
                child.args(["-c", cmd.as_str()]);
                crate::syscall::ChildSetup::default().apply(&mut child);
                if let Err(e) = child.spawn() {
                    crate::logging::log(&format!("cron spawn: {e}"))
                }
            }
        }
    }
}
