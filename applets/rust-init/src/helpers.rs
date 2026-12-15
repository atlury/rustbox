//! Foreground services. The supervisor handles restarting and reaping.
use crate::prelude::*;
use linux::{
    fs::{self, OpenOptions},
    io::{Error, Result},
    net::UnixDatagram,
};
use rustbox_sys::{Startup, write_fd};

fn getty(args: &[String]) -> Result<()> {
    let (login, args) = match args {
        [l, file, rest @ ..] if l == "-l" && file.starts_with('/') => (file.as_str(), rest),
        _ => ("/bin/login", args),
    };
    let (line, baud) = match args {
        [port] => (port, 38400),
        [rate, port] if rate.parse::<u32>().is_ok() => (port, rate.parse().unwrap()),
        [port, rate] => (
            port,
            rate.parse().map_err(|_| Error::other("invalid rate"))?,
        ),
        _ => return Err(Error::other("getty [-l LOGIN] [BAUD] TTY")),
    };
    let port = line.strip_prefix("/dev/").unwrap_or(line);
    if port.is_empty() || !port.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err(Error::other("invalid tty"));
    }
    let dev = if port == "-" {
        line.clone()
    } else {
        format!("/dev/{port}")
    };
    if !fs::Path::new(login).is_file() {
        return Err(Error::other("missing login program"));
    }
    linux::login_terminal(&dev, baud)?;
    write_fd(1, b"login: ").map_err(Error::other)?;
    let mut name = String::new();
    linux::io::read_line(&mut name)?;
    let name = name.trim();
    if !rustbox_init_core::accounts::valid_name(name) {
        return Err(Error::other("invalid login name"));
    }
    linux::exec_login(login, name)
}

fn priority(s: &str) -> Option<u8> {
    if let Ok(n @ 0..=191) = s.parse() {
        return Some(n);
    }
    let (facility, level) = s.split_once('.').unwrap_or(("user", s));
    let f = match facility {
        "user" => 1,
        "mail" => 2,
        "daemon" => 3,
        "auth" => 4,
        "syslog" => 5,
        "cron" => 9,
        name => {
            16 + name
                .strip_prefix("local")?
                .parse::<u8>()
                .ok()
                .filter(|&n| n < 8)?
        }
    };
    Some(
        8 * f
            + [
                "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
            ]
            .iter()
            .position(|s| *s == level)? as u8,
    )
}
fn logger(mut args: &[String]) -> Result<()> {
    let (mut tag, mut pri, mut socket) = ("rustbox", 13, "/dev/log");
    while let [op, tail @ ..] = args {
        if op == "--" {
            args = tail;
            break;
        }
        if !op.starts_with('-') {
            break;
        }
        let (value, tail) = tail.split_first().ok_or(Error::other("missing argument"))?;
        match op.as_str() {
            "-t" => tag = value,
            "-p" => pri = priority(value).ok_or(Error::other("invalid priority"))?,
            "-u" => socket = value,
            _ => return Err(Error::other("unsupported logger option")),
        }
        args = tail
    }
    let peer = UnixDatagram::connect(socket)?;
    let emit = |line: &str| {
        let msg = format!("<{pri}>{tag}: {line}");
        if msg.len() > 8192 {
            return Err(Error::other("log message too long"));
        }
        peer.send(msg.as_bytes())
    };
    if !args.is_empty() {
        return emit(&args.join(" "));
    }
    loop {
        let mut line = String::new();
        linux::io::read_line(&mut line)?;
        if line.is_empty() {
            return Ok(());
        }
        emit(line.trim_end_matches('\n'))?;
    }
}
fn logs(cmd: &str, args: &[String]) -> Result<()> {
    let mut buf = [0u8; 8193];
    if cmd == "klogd" {
        if args != ["-n"] {
            return Err(Error::other("klogd -n"));
        }
        let file = fs::File::open("/dev/kmsg")?;
        let mut peer = Some(UnixDatagram::connect("/dev/log")?);
        let mut pkt = [0u8; 8224];
        loop {
            let n = match file.read(&mut buf) {
                Err(e) if e.raw_os_error() == Some(32) => continue, // reader overrun
                r => r?,
            };
            if n == 0 {
                return Ok(());
            }
            let row = &buf[..n];
            let Some(i) = row.iter().position(|c| *c == b';') else {
                continue;
            };
            let pri = row.split(|c| *c == b',').next().unwrap_or(b"6");
            let msg = row[i + 1..].trim_ascii_end();
            let pri_len = pri.len().min(8);
            let hdr_len = 1 + pri_len + 9;
            let body_len = msg.len().min(pkt.len() - hdr_len);
            pkt[0] = b'<';
            pkt[1..1 + pri_len].copy_from_slice(&pri[..pri_len]);
            pkt[1 + pri_len..hdr_len].copy_from_slice(b">kernel: ");
            pkt[hdr_len..hdr_len + body_len].copy_from_slice(&msg[..body_len]);
            let frame = &pkt[..hdr_len + body_len];
            let sent = peer.as_ref().is_some_and(|s| s.send(frame).is_ok());
            if !sent {
                peer = UnixDatagram::connect("/dev/log").ok();
                if let Some(ref s) = peer {
                    let _ = s.send(frame);
                }
            }
        }
    }
    let output = match args {
        [n] if n == "-n" => {
            fs::create_dir_all("/var/log")?;
            "/var/log/messages"
        }
        [n, o, path] if n == "-n" && o == "-O" => path.as_str(),
        _ => return Err(Error::other("syslogd -n [-O FILE]")),
    };
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .custom_flags(linux::O_NOFOLLOW | linux::O_NONBLOCK)
        .open(output)?;
    let metadata = out.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(Error::other("expected regular log file"));
    }
    let socket = UnixDatagram::log_listener("/dev/log")?;
    fs::set_permissions("/dev/log", fs::Permissions::from_mode(0o666))?;
    loop {
        let n = socket.recv(&mut buf)?;
        if n == 0 || n == buf.len() {
            continue;
        }
        for b in &mut buf[..n] {
            if b.is_ascii_control() {
                *b = b' '
            }
        }
        buf[n] = 10;
        out.write_all(&buf[..=n])?;
    }
}
pub fn run(cmd: &str, args: &[String]) -> Result<()> {
    let startup = match cmd {
        "getty" | "agetty" => Startup::Execute,
        "klogd" => Startup::KernelLog,
        "syslogd" => Startup::InheritCpu,
        _ => Startup::Ordinary,
    };
    rustbox_sys::init_for(startup).map_err(Error::other)?;
    if args == ["--help"] {
        return write_fd(1, b"agetty [-l LOGIN] [BAUD] TTY\nlogger [-t TAG] [-p PRIORITY] [-u SOCKET] [MESSAGE...]\nsyslogd -n [-O FILE]\nklogd -n\n").map_err(Error::other);
    }
    match cmd {
        "getty" | "agetty" => getty(args),
        "logger" => logger(args),
        _ => logs(cmd, args),
    }
}
