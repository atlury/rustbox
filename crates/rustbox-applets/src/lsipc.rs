// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_s32_or_err, ul_size_to_human};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 24] = [
    OptSpec { long: "shmems", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
    OptSpec { long: "posix-shmems", short: Some(b'M'), arg_kind: OptArgKind::None, val: b'M' as i32 },
    OptSpec { long: "queues", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
    OptSpec { long: "posix-mqueues", short: Some(b'Q'), arg_kind: OptArgKind::None, val: b'Q' as i32 },
    OptSpec { long: "semaphores", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "posix-semaphores", short: Some(b'S'), arg_kind: OptArgKind::None, val: b'S' as i32 },
    OptSpec { long: "global", short: Some(b'g'), arg_kind: OptArgKind::None, val: b'g' as i32 },
    OptSpec { long: "id", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
    OptSpec { long: "name", short: Some(b'N'), arg_kind: OptArgKind::Required, val: b'N' as i32 },
    OptSpec { long: "noheadings", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "notruncate", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "time-format", short: None, arg_kind: OptArgKind::Required, val: 258 },
    OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
    OptSpec { long: "creator", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
    OptSpec { long: "export", short: Some(b'e'), arg_kind: OptArgKind::None, val: b'e' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "newline", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "list", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "numeric-perms", short: Some(b'P'), arg_kind: OptArgKind::None, val: b'P' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
    OptSpec { long: "shell", short: Some(b'y'), arg_kind: OptArgKind::None, val: b'y' as i32 },
    OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
];

const VER_SPEC: [OptSpec<'static>; 1] = [OptSpec {
    long: "version",
    short: Some(b'V'),
    arg_kind: OptArgKind::None,
    val: b'V' as i32,
}];

const VALID_COLS: [&str; 37] = [
    "KEY", "ID", "OWNER", "PERMS", "CUID", "CUSER", "CGID", "CGROUP", "UID", "USER", "GID",
    "GROUP", "CTIME", "NAME", "MTIME", "SIZE", "NATTCH", "STATUS", "ATTACH", "DETACH", "COMMAND",
    "CPID", "LPID", "USEDBYTES", "MSGS", "SEND", "RECV", "LSPID", "LRPID", "NSEMS", "OTIME",
    "SVAL", "RESOURCE", "DESCRIPTION", "LIMIT", "USED", "USE%",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResourceKind {
    Global,
    Shm,
    PosixShm,
    Msg,
    PosixMqueue,
    Sem,
    PosixSem,
}

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("lsipc");
    format!(
        "\nUsage:\n {prog} [options]\n\n\
         Show information on IPC facilities.\n\n\
         Resource options:\n \
         -m, --shmems             shared memory segments\n \
         -M, --posix-shmems       POSIX shared memory segments\n \
         -q, --queues             message queues\n \
         -Q, --posix-mqueues      POSIX message queues\n \
         -s, --semaphores         semaphores\n \
         -S, --posix-semaphores   POSIX semaphores\n \
         -g, --global             info about system-wide usage\n                            \
                                  (may be used with -m, -q and -s)\n \
         -i, --id <id>            System V resource identified by <id>\n \
         -N, --name <name>        POSIX resource identified by <name>\n\n\
         Options:\n     \
             --noheadings         don't print headings\n     \
             --notruncate         don't truncate output\n     \
             --time-format=<type> display dates in short, full or iso format\n \
         -b, --bytes              print SIZE in bytes rather than in human-readable form\n \
         -c, --creator            show creator and owner\n \
         -e, --export             display in an export-able output format\n \
         -J, --json               use the JSON output format\n \
         -n, --newline            display each piece of information on a new line\n \
         -l, --list               force list output format (for example with --id)\n \
         -o, --output[=<list>]    define the columns to output\n \
         -P, --numeric-perms      print numeric permissions (PERMS column)\n \
         -r, --raw                display in raw mode\n \
         -t, --time               show attach, detach and change times\n \
         -y, --shell              use column names to be usable as shell variables\n\n \
         -h, --help               display this help\n \
         -V, --version            display version\n\n\
         Generic System V columns:\n            \
         KEY  Resource key\n             \
          ID  Resource ID\n          \
         OWNER  Owner's username or UID\n          \
         PERMS  Permissions\n           \
         CUID  Creator UID\n          \
         CUSER  Creator user\n           \
         CGID  Creator GID\n         \
         CGROUP  Creator group\n            \
         UID  User ID\n           \
         USER  User name\n            \
         GID  Group ID\n          \
         GROUP  Group name\n          \
         CTIME  Time of the last change\n\n\
         Generic POSIX columns:\n           \
         NAME  POSIX resource name\n          \
         OWNER  Owner's username or UID\n          \
         PERMS  Permissions\n           \
         CUID  Creator UID\n          \
         CUSER  Creator user\n           \
         CGID  Creator GID\n         \
         CGROUP  Creator group\n          \
         MTIME  Time of last action\n\n\
         System V Shared-memory columns (--shmems):\n           \
         SIZE  Segment size\n         \
         NATTCH  Number of attached processes\n         \
         STATUS  Status\n         \
         ATTACH  Attach time\n         \
         DETACH  Detach time\n        \
         COMMAND  Creator command line\n           \
         CPID  PID of the creator\n           \
         LPID  PID of last user\n\n\
         System V Message-queue columns (--queues):\n      \
         USEDBYTES  Bytes used\n           \
         MSGS  Number of messages\n           \
         SEND  Time of last msg sent\n           \
         RECV  Time of last msg received\n          \
         LSPID  PID of the last msg sender\n          \
         LRPID  PID of the last msg receiver\n\n\
         System V Semaphore columns (--semaphores):\n          \
         NSEMS  Number of semaphores\n          \
         OTIME  Time of the last operation\n\n\
         POSIX Semaphore columns (--posix-semaphores):\n           \
         SVAL  Semaphore value\n\n\
         Summary columns (--global):\n       \
         RESOURCE  Resource name\n    \
         DESCRIPTION  Resource description\n          \
         LIMIT  System-wide limit\n           \
         USED  Currently used\n           \
         USE%  Currently use percentage\n\n\
         For more details see lsipc(1).\n",
        prog = prog
    )
    .into_bytes()
}

struct SysvRow {
    key: u32,
    id: i32,
    perms: u32,
    uid: u32,
    size_or_nsems: u64,
    nattch_or_msgs: u64,
    cpid: i32,
    lpid: i32,
}

fn read_proc_sysv(sys: &dyn Sys, path: &[u8]) -> Vec<SysvRow> {
    let Ok(raw) = sys.read_file(path) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for line in raw.split(|&b| b == b'\n').skip(1) {
        let s = core::str::from_utf8(line).unwrap_or("").trim();
        if s.is_empty() {
            continue;
        }
        let cols: Vec<&str> = s.split_ascii_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let key = cols[0].parse::<u32>().unwrap_or(0);
        let id = cols[1].parse::<i32>().unwrap_or(-1);
        let perms = u32::from_str_radix(cols[2], 8).unwrap_or(0);
        let size_or_nsems = cols[3].parse::<u64>().unwrap_or(0);
        let nattch_or_msgs = if path.ends_with(b"sem") {
            0
        } else {
            cols[4].parse::<u64>().unwrap_or(0)
        };
        let (cpid, lpid, uid) = if path.ends_with(b"shm") && cols.len() >= 9 {
            (
                cols[5].parse::<i32>().unwrap_or(0),
                cols[6].parse::<i32>().unwrap_or(0),
                cols[7].parse::<u32>().unwrap_or(0),
            )
        } else if path.ends_with(b"msg") && cols.len() >= 9 {
            (
                cols[6].parse::<i32>().unwrap_or(0),
                cols[7].parse::<i32>().unwrap_or(0),
                cols[8].parse::<u32>().unwrap_or(0),
            )
        } else if cols.len() >= 6 {
            (0, 0, cols[4].parse::<u32>().unwrap_or(0))
        } else {
            (0, 0, 0)
        };
        rows.push(SysvRow {
            key,
            id,
            perms,
            uid,
            size_or_nsems,
            nattch_or_msgs,
            cpid,
            lpid,
        });
    }
    rows
}

fn read_sysctl_u64(sys: &dyn Sys, path: &[u8]) -> u64 {
    sys.read_file(path)
        .ok()
        .and_then(|b| core::str::from_utf8(&b).ok()?.trim().split_ascii_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut all_specs = Vec::with_capacity(SPECS.len() + VER_SPEC.len());
    all_specs.extend_from_slice(&SPECS);
    all_specs.extend_from_slice(&VER_SPEC);

    let locale = current_locale(sys);
    let parsed = match parse_getopt_long(
        program_name,
        args,
        &all_specs,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        locale,
    ) {
        Ok(p) => p,
        Err(err) => {
            emit_stderr(sys, &err.stderr);
            return 1;
        }
    };

    let prog = core::str::from_utf8(short_program_name(program_name)).unwrap_or("lsipc");
    let mut kind: Option<ResourceKind> = None;
    let mut id_filter: Option<i32> = None;
    let mut noheadings = false;
    let mut bytes = false;

    for ev in &parsed.events {
        match *ev {
            OptEvent::Help | OptEvent::Option { val: 104, .. } => {
                let h = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &h, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Version | OptEvent::Option { val: 86, .. } => {
                let v = format_ul_version(program_name);
                return match write_stdout_checked(sys, program_name, &v, 1) {
                    Ok(()) => 0,
                    Err(c) => c,
                };
            }
            OptEvent::Option { val: 105, arg: Some(a) } => {
                match parse_ul_s32_or_err(program_name, a, b"failed to parse IPC identifier") {
                    Ok(v) => id_filter = Some(v),
                    Err(e) => {
                        emit_stderr(sys, &e);
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 111, arg: Some(a) } => {
                let raw = core::str::from_utf8(a).unwrap_or("");
                let list = raw.strip_prefix('+').unwrap_or(raw);
                for tok in list.split(',') {
                    if !VALID_COLS.contains(&tok.to_ascii_uppercase().as_str()) {
                        emit_stderr(
                            sys,
                            format!("{prog}: unknown column: {tok}\n").as_bytes(),
                        );
                        return 1;
                    }
                }
            }
            OptEvent::Option { val: 109, .. } => kind = Some(ResourceKind::Shm),
            OptEvent::Option { val: 77, .. } => kind = Some(ResourceKind::PosixShm),
            OptEvent::Option { val: 113, .. } => kind = Some(ResourceKind::Msg),
            OptEvent::Option { val: 81, .. } => kind = Some(ResourceKind::PosixMqueue),
            OptEvent::Option { val: 115, .. } => kind = Some(ResourceKind::Sem),
            OptEvent::Option { val: 83, .. } => kind = Some(ResourceKind::PosixSem),
            OptEvent::Option { val: 103, .. } => kind = Some(ResourceKind::Global),
            OptEvent::Option { val: 256, .. } => noheadings = true,
            OptEvent::Option { val: 98, .. } => bytes = true,
            _ => {}
        }
    }

    let kind = kind.unwrap_or(ResourceKind::Global);
    if id_filter.is_some() && kind == ResourceKind::Global {
        emit_stderr(
            sys,
            format!("{prog}: --global is mutually exclusive with --creator, --id and --time\n")
                .as_bytes(),
        );
        return 1;
    }

    let mut out = String::new();
    match kind {
        ResourceKind::Shm | ResourceKind::Msg | ResourceKind::Sem => {
            let proc_path = match kind {
                ResourceKind::Shm => b"/proc/sysvipc/shm".as_slice(),
                ResourceKind::Msg => b"/proc/sysvipc/msg".as_slice(),
                _ => b"/proc/sysvipc/sem".as_slice(),
            };
            let rows = read_proc_sysv(sys, proc_path);
            if let Some(target_id) = id_filter {
                let Some(r) = rows.into_iter().find(|r| r.id == target_id) else {
                    emit_stderr(sys, format!("{prog}: id {target_id} not found\n").as_bytes());
                    return 0;
                };
                out.push_str(&format!("Key: 0x{:08x}\nID: {}\nUID: {}\n", r.key, r.id, r.uid));
            } else {
                if !noheadings {
                    out.push_str("       KEY         ID      PERMS     OWNER       SIZE\n");
                }
                for r in rows {
                    let sz = if bytes {
                        format!("{}", r.size_or_nsems)
                    } else {
                        String::from_utf8_lossy(&ul_size_to_human(r.size_or_nsems, true, true, true))
                            .into_owned()
                    };
                    out.push_str(&format!(
                        "0x{:08x} {:10} {:10o} {:>9} {:>10}\n",
                        r.key, r.id, r.perms, r.uid, sz
                    ));
                    let _ = (r.nattch_or_msgs, r.cpid, r.lpid);
                }
            }
        }
        ResourceKind::PosixShm => {
            if !noheadings {
                out.push_str("NAME\n");
            }
            if let Ok(ents) = sys.read_dir(b"/dev/shm") {
                for (nm, _) in ents {
                    if nm != b"." && nm != b".." {
                        out.push_str(&String::from_utf8_lossy(&nm));
                        out.push('\n');
                    }
                }
            }
        }
        ResourceKind::PosixMqueue | ResourceKind::PosixSem => {
            if !noheadings {
                out.push_str("NAME\n");
            }
        }
        ResourceKind::Global => {
            let msgmni = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmni");
            let msgmax = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmax");
            let msgmnb = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmnb");
            let shmmni = read_sysctl_u64(sys, b"/proc/sys/kernel/shmmni");
            let shmmax = read_sysctl_u64(sys, b"/proc/sys/kernel/shmmax");
            let shmall = read_sysctl_u64(sys, b"/proc/sys/kernel/shmall");
            let shm_cnt = read_proc_sysv(sys, b"/proc/sysvipc/shm").len() as u64;
            let msg_cnt = read_proc_sysv(sys, b"/proc/sysvipc/msg").len() as u64;
            if !noheadings {
                out.push_str("RESOURCE DESCRIPTION                                              LIMIT USED USE%\n");
            }
            out.push_str(&format!(
                "MSGMNI   Number of message queues                                  {:>4} {:>4}\n\
                 MSGMAX   Max size of message (bytes)                               {:>4}\n\
                 MSGMNB   Default max size of queue (bytes)                         {:>4}\n\
                 SHMMNI   Shared memory segments                                    {:>4} {:>4}\n\
                 SHMALL   Shared memory pages                                       {:>4}\n\
                 SHMMAX   Max size of shared memory segment (bytes)                 {:>4}\n",
                msgmni, msg_cnt, msgmax, msgmnb, shmmni, shm_cnt, shmall, shmmax
            ));
        }
    }

    match write_stdout_checked(sys, program_name, out.as_bytes(), 1) {
        Ok(()) => 0,
        Err(c) => c,
    }
}
