//! Local administration by an existing root caller. Never install setuid.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use rustbox_init_abi::{self as linux, fs::Path, io::Error};
use rustbox_init_core::accounts::Accounts;
use rustbox_primitive_core::passwd::{lookup_passwd_by_name, user_groups_from_etc_group};
use rustbox_sys::{
    Startup,
    primitives::{Access, Sys},
    write_fd,
};

#[path = "../../rust-init/src/database.rs"]
mod database;
linux::init_entry!(run);

fn run(argv: Vec<String>) {
    let mut args = argv.iter().map(String::as_str);
    let mut cmd = args.next().unwrap_or("").rsplit('/').next().unwrap();
    if cmd == "rustbox-accounts" {
        cmd = args.next().unwrap_or("");
    }
    let args = args.collect::<Vec<_>>();
    if let Err(e) = dispatch(cmd, &args) {
        let _ = write_fd(2, format!("{cmd}: {e}\n").as_bytes());
        linux::process::exit(1)
    }
}

fn dispatch(cmd: &str, args: &[&str]) -> Result<(), String> {
    let launch = matches!(cmd, "su" | "sudo");
    rustbox_sys::init_for(if launch {
        Startup::SwitchUser
    } else {
        Startup::Ownership
    })?;
    if args == ["--help"] {
        return write_fd(1,b"useradd [-r] [-u UID] [-d HOME] [-s SHELL] NAME\npasswd [-l|-u|-S|-e|--stdin] NAME\nsu [-] [-s SHELL] [-c COMMAND] NAME\nsudo [-n] -u NAME [--] COMMAND [ARG...]\nRequires real root. No setuid or policy escalation.\n");
    }
    let sys = Sys::confine(Access::Env)?;
    if sys.getuid() != 0 {
        return Err("requires real root".into());
    }
    if args.iter().any(|a| a.contains('\u{fffd}')) {
        return Err("invalid argument encoding".into());
    }
    if launch {
        return switch(&sys, cmd, args);
    }
    database::update(Path::new("/etc"), |db| {
        let plan = match cmd {
            "useradd" => add(db, args),
            "passwd" => password(&sys, db, args),
            _ => Err("expected useradd, passwd, su or sudo".into()),
        }
        .map_err(Error::other)?;
        Ok((plan, Vec::new()))
    })
    .map_err(|e| e.to_string())
}

fn add(db: Accounts, mut args: &[&str]) -> Result<Accounts, String> {
    let (mut id, mut home, mut shell, mut system) = (None, None, None, false);
    loop {
        match args {
            ["-u" | "--uid", n, tail @ ..] if id.is_none() => {
                id = Some(n.parse::<u32>().map_err(|_| "invalid uid")?);
                args = tail;
            }
            ["-d" | "--home-dir", h, tail @ ..] if home.is_none() => {
                home = Some(*h);
                args = tail;
            }
            ["-s" | "--shell", s, tail @ ..] if shell.is_none() => {
                shell = Some(*s);
                args = tail;
            }
            ["-r" | "--system", tail @ ..] => {
                system = true;
                args = tail;
            }
            ["-M" | "--no-create-home", tail @ ..] => args = tail,
            _ => break,
        }
    }
    let [user] = args else {
        return Err("expected one login name".into());
    };
    if !rustbox_init_core::accounts::valid_name(user) {
        return Err("invalid login name".into());
    }
    for db in [&db.passwd, &db.group, &db.shadow, &db.gshadow] {
        if db.lines().any(|l| l.split(':').next() == Some(user)) {
            return Err("name already in use".into());
        }
    }
    let default_home = format!("/home/{user}");
    let home = home.unwrap_or(if system { "/" } else { &default_home });
    let shell = shell.unwrap_or(if system { "/sbin/nologin" } else { "/bin/sh" });
    if [home, shell].iter().any(|s| {
        !s.starts_with('/')
            || s.bytes()
                .any(|b| !b.is_ascii_graphic() || b":'\"\\$%".contains(&b))
    }) {
        return Err("invalid home or shell".into());
    }
    let n = match id {
        Some(n) => n.to_string(),
        None if system => "-".into(),
        None => db.free_login_id()?.to_string(),
    };
    db.plan(&format!("u {user} {n} - {home} {shell}"))
}

fn password(sys: &Sys, mut db: Accounts, args: &[&str]) -> Result<Accounts, String> {
    let (op, user) = match args {
        [name] => ("", *name),
        [op, name] => (*op, *name),
        _ => return Err("expected an operation and login name".into()),
    };
    db = db.plan("")?;
    if !rustbox_init_core::accounts::valid_name(user)
        || lookup_passwd_by_name(db.passwd.as_bytes(), user.as_bytes()).is_none()
    {
        return Err("unknown account".into());
    }
    let row = db
        .shadow
        .lines()
        .find(|l| l.split(':').next() == Some(user))
        .ok_or("no shadow record")?;
    let start = row.as_ptr() as usize - db.shadow.as_ptr() as usize;
    let mut fields = row.split(':').collect::<Vec<_>>();
    let old = fields[1];
    let (new, days);
    match op {
        "-S" | "--status" => {
            let status = if old.is_empty() {
                "NP"
            } else if old.starts_with(['!', '*']) {
                "L"
            } else {
                "P"
            };
            write_fd(
                1,
                format!(
                    "{user} {status} {} {} {} {} {}\n",
                    fields[2], fields[3], fields[4], fields[5], fields[6]
                )
                .as_bytes(),
            )?;
            return Ok(db);
        }
        "-l" | "--lock" => {
            if old.starts_with('!') {
                return Ok(db);
            }
            new = format!("!{old}");
            fields[1] = &new;
        }
        "-u" | "--unlock" => {
            fields[1] = old
                .strip_prefix('!')
                .filter(|v| !v.is_empty() && !v.starts_with(['!', '*']))
                .ok_or("no locked password to restore")?
        }
        "-e" | "--expire" => fields[2] = "0",
        "" | "--stdin" => {
            new = sys.new_password(op == "--stdin")?;
            days = (rustbox_sys::unix_time()? / 86400).to_string();
            fields[1] = &new;
            fields[2] = &days;
        }
        _ => return Err("unsupported password operation".into()),
    }
    let end = start + row.len();
    let updated = fields.join(":");
    db.shadow.replace_range(start..end, &updated);
    Ok(db)
}

fn switch(sys: &Sys, cmd: &str, mut args: &[&str]) -> Result<(), String> {
    let sudo = cmd == "sudo";
    let (mut target, mut shell, mut command, mut login) = (None, None, None, false);
    while let Some((&a, tail)) = args.split_first() {
        match a {
            "--" => {
                args = tail;
                break;
            }
            "-n" if sudo => (),
            "-" | "-l" | "--login" if !sudo => login = true,
            "-s" | "-c" | "-u" if !tail.is_empty() => {
                let value = tail[0];
                match a {
                    "-u" if sudo && target.is_none() => target = Some(value),
                    "-s" if !sudo && shell.is_none() => shell = Some(value),
                    "-c" if !sudo && command.is_none() => command = Some(value),
                    _ => return Err("invalid option".into()),
                }
                args = &tail[1..];
                continue;
            }
            _ if a.starts_with('-') => return Err("unsupported option".into()),
            _ if !sudo && target.is_none() => target = Some(a),
            _ => break,
        }
        args = tail;
    }
    let name = target.ok_or("explicit target user required")?;
    if !sudo && !args.is_empty() {
        return Err("unexpected argument".into());
    }
    let load = |path: &str| {
        database::read(Path::new(path))
            .map(|t| t.0)
            .map_err(|e| e.to_string())
    };
    let users = load("/etc/passwd")?;
    let groups = load("/etc/group")?;
    let account =
        lookup_passwd_by_name(users.as_bytes(), name.as_bytes()).ok_or("unknown account")?;
    let shell = shell.map(str::as_bytes).unwrap_or(account.shell);
    if !shell.starts_with(b"/")
        || !account.dir.starts_with(b"/")
        || account.uid == 0
        || account.uid == u32::MAX
        || account.gid == u32::MAX
    {
        return Err("expected a non-root local account".into());
    }
    let gids = user_groups_from_etc_group(groups.as_bytes(), account.name, account.gid);
    let mut argv: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let login_name;
    let file = if sudo {
        *argv.first().ok_or("missing command")?
    } else {
        login_name = [
            b"-".as_slice(),
            shell.rsplit(|b| *b == b'/').next().unwrap(),
        ]
        .concat();
        argv.push(if login { &login_name } else { shell });
        if let Some(s) = command {
            argv.extend([b"-c".as_slice(), s.as_bytes()])
        }
        shell
    };
    let vars = [
        [b"HOME=".as_slice(), account.dir].concat(),
        [b"SHELL=".as_slice(), shell].concat(),
        [b"USER=".as_slice(), account.name].concat(),
        [b"LOGNAME=".as_slice(), account.name].concat(),
    ];
    let mut env = vec![b"PATH=/usr/bin:/bin".as_slice()];
    env.extend(vars.iter().map(Vec::as_slice));
    sys.setgroups(&gids)
        .and_then(|_| sys.setgid(account.gid))
        .and_then(|_| sys.setuid(account.uid))
        .map_err(|_| "cannot switch identity")?;
    sys.drop_exec_caps()?;
    if login {
        sys.chdir(account.dir).map_err(|_| "cannot enter home")?;
    }
    Err(format!(
        "exec: Linux errno {}",
        sys.execvp_raw_env(file, &argv, &env)
    ))
}
