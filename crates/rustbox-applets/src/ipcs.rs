// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{format_ul_version, parse_ul_s32_or_err, ul_size_to_human};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Status,
    Time,
    Limits,
    Creator,
    Pid,
    Outstanding,
}

fn usage(program_name: &[u8]) -> Vec<u8> {
    let prog = core::str::from_utf8(rustbox_core::diag::short_program_name(program_name))
        .unwrap_or("ipcs");
    format!(
        concat!(
            "\nUsage:\n {prog} [resource-option...] [output-option]\n {prog} -m|-q|-s -i <id>\n\n",
            "Show information on IPC facilities.\n\n",
            "Options:\n",
            " -i, --id <id>     print details on resource identified by <id>\n",
            " -h, --help        display this help\n",
            " -V, --version     display version\n\n",
            "Resource options:\n",
            " -m, --shmems      shared memory segments\n",
            " -q, --queues      message queues\n",
            " -s, --semaphores  semaphores\n",
            " -a, --all         all (default)\n\n",
            "Output options:\n",
            " -t, --time        show attach, detach and change times\n",
            " -p, --pid         show PIDs of creator and last operator\n",
            " -c, --creator     show creator and owner\n",
            " -l, --limits      show resource limits\n",
            " -u, --summary     show status summary\n",
            "     --human       show sizes in human-readable format\n",
            " -b, --bytes       show sizes in bytes\n\n",
            "For more details see ipcs(1).\n"
        ),
        prog = prog
    )
    .into_bytes()
}

fn read_sysctl_u64(sys: &dyn Sys, path: &[u8]) -> Option<u64> {
    let raw = sys.read_file(path).ok()?;
    let s = core::str::from_utf8(&raw).ok()?.trim();
    s.split_ascii_whitespace().next()?.parse::<u64>().ok()
}

fn read_sysctl_words(sys: &dyn Sys, path: &[u8]) -> Vec<u64> {
    let Ok(raw) = sys.read_file(path) else {
        return Vec::new();
    };
    let Ok(s) = core::str::from_utf8(&raw) else {
        return Vec::new();
    };
    s.split_ascii_whitespace()
        .filter_map(|w| w.parse::<u64>().ok())
        .collect()
}

fn format_mode_perm(mode: u32) -> String {
    let perm = mode & 0o777;
    let d1 = (perm >> 6) & 7;
    let d2 = (perm >> 3) & 7;
    let d3 = perm & 7;
    format!("{d1}{d2}{d3}")
}

fn format_time_short(sec: i64) -> String {
    if sec == 0 {
        return "Not set".into();
    }
    let (_y, m, d, hh, mm, ss, _wday) = rustbox_core::util_linux::utc_parts_from_unix(sec);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon = MONTHS.get((m as usize).saturating_sub(1)).copied().unwrap_or("Jan");
    format!("{mon} {d:2} {hh:02}:{mm:02}:{ss:02}")
}

fn lookup_user(sys: &dyn Sys, uid: u32) -> String {
    if let Ok(passwd) = sys.read_file(b"/etc/passwd") {
        for line in passwd.split(|&b| b == b'\n') {
            let mut fields = line.split(|&b| b == b':');
            let Some(name) = fields.next() else { continue };
            let _ = fields.next();
            let Some(uid_b) = fields.next() else { continue };
            if core::str::from_utf8(uid_b).ok().and_then(|s| s.parse::<u32>().ok()) == Some(uid) {
                if let Ok(n) = core::str::from_utf8(name) {
                    return n.into();
                }
            }
        }
    }
    format!("{uid}")
}

fn fmt_size(val: u64, human: bool) -> String {
    if human {
        let h = ul_size_to_human(val, false, false, false);
        core::str::from_utf8(&h).unwrap_or("0").into()
    } else {
        format!("{val}")
    }
}

struct ShmEntry {
    key: u32,
    id: i32,
    mode: u32,
    size: u64,
    cpid: u32,
    lpid: u32,
    nattch: u64,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    atime: i64,
    dtime: i64,
    ctime: i64,
}

fn read_shm(sys: &dyn Sys) -> Vec<ShmEntry> {
    let mut res = Vec::new();
    let Ok(data) = sys.read_file(b"/proc/sysvipc/shm") else {
        return res;
    };
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let Ok(s) = core::str::from_utf8(line) else { continue };
        let w: Vec<&str> = s.split_ascii_whitespace().collect();
        if w.len() < 14 {
            continue;
        }
        res.push(ShmEntry {
            key: w[0].parse::<i64>().unwrap_or(0) as u32,
            id: w[1].parse::<i32>().unwrap_or(0),
            mode: u32::from_str_radix(w[2], 8).unwrap_or(0),
            size: w[3].parse::<u64>().unwrap_or(0),
            cpid: w[4].parse::<u32>().unwrap_or(0),
            lpid: w[5].parse::<u32>().unwrap_or(0),
            nattch: w[6].parse::<u64>().unwrap_or(0),
            uid: w[7].parse::<u32>().unwrap_or(0),
            gid: w[8].parse::<u32>().unwrap_or(0),
            cuid: w[9].parse::<u32>().unwrap_or(0),
            cgid: w[10].parse::<u32>().unwrap_or(0),
            atime: w[11].parse::<i64>().unwrap_or(0),
            dtime: w[12].parse::<i64>().unwrap_or(0),
            ctime: w[13].parse::<i64>().unwrap_or(0),
        });
    }
    res
}

struct SemEntry {
    key: u32,
    id: i32,
    mode: u32,
    nsems: u64,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    otime: i64,
    ctime: i64,
}

fn read_sem(sys: &dyn Sys) -> Vec<SemEntry> {
    let mut res = Vec::new();
    let Ok(data) = sys.read_file(b"/proc/sysvipc/sem") else {
        return res;
    };
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let Ok(s) = core::str::from_utf8(line) else { continue };
        let w: Vec<&str> = s.split_ascii_whitespace().collect();
        if w.len() < 10 {
            continue;
        }
        res.push(SemEntry {
            key: w[0].parse::<i64>().unwrap_or(0) as u32,
            id: w[1].parse::<i32>().unwrap_or(0),
            mode: u32::from_str_radix(w[2], 8).unwrap_or(0),
            nsems: w[3].parse::<u64>().unwrap_or(0),
            uid: w[4].parse::<u32>().unwrap_or(0),
            gid: w[5].parse::<u32>().unwrap_or(0),
            cuid: w[6].parse::<u32>().unwrap_or(0),
            cgid: w[7].parse::<u32>().unwrap_or(0),
            otime: w[8].parse::<i64>().unwrap_or(0),
            ctime: w[9].parse::<i64>().unwrap_or(0),
        });
    }
    res
}

struct MsgEntry {
    key: u32,
    id: i32,
    mode: u32,
    cbytes: u64,
    qnum: u64,
    lspid: u32,
    lrpid: u32,
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    stime: i64,
    rtime: i64,
    ctime: i64,
}

fn read_msg(sys: &dyn Sys) -> Vec<MsgEntry> {
    let mut res = Vec::new();
    let Ok(data) = sys.read_file(b"/proc/sysvipc/msg") else {
        return res;
    };
    for (idx, line) in data.split(|&b| b == b'\n').enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let Ok(s) = core::str::from_utf8(line) else { continue };
        let w: Vec<&str> = s.split_ascii_whitespace().collect();
        if w.len() < 14 {
            continue;
        }
        res.push(MsgEntry {
            key: w[0].parse::<i64>().unwrap_or(0) as u32,
            id: w[1].parse::<i32>().unwrap_or(0),
            mode: u32::from_str_radix(w[2], 8).unwrap_or(0),
            cbytes: w[3].parse::<u64>().unwrap_or(0),
            qnum: w[4].parse::<u64>().unwrap_or(0),
            lspid: w[5].parse::<u32>().unwrap_or(0),
            lrpid: w[6].parse::<u32>().unwrap_or(0),
            uid: w[7].parse::<u32>().unwrap_or(0),
            gid: w[8].parse::<u32>().unwrap_or(0),
            cuid: w[9].parse::<u32>().unwrap_or(0),
            cgid: w[10].parse::<u32>().unwrap_or(0),
            stime: w[11].parse::<i64>().unwrap_or(0),
            rtime: w[12].parse::<i64>().unwrap_or(0),
            ctime: w[13].parse::<i64>().unwrap_or(0),
        });
    }
    res
}

fn do_shm(sys: &dyn Sys, mode: OutputMode, human: bool) -> String {
    let mut out = String::new();
    match mode {
        OutputMode::Limits => {
            let shmni = read_sysctl_u64(sys, b"/proc/sys/kernel/shmmni").unwrap_or(4096);
            let shmall = read_sysctl_u64(sys, b"/proc/sys/kernel/shmall").unwrap_or(0);
            let shmmax = read_sysctl_u64(sys, b"/proc/sys/kernel/shmmax").unwrap_or(0);
            let pagesize = (sys.page_size() as u64).max(1024);
            let kscale = pagesize / 1024;
            let shmall_kbytes = shmall
                .checked_mul(kscale)
                .unwrap_or(u64::MAX - (u64::MAX % kscale));
            let shmall_bytes = shmall
                .checked_mul(pagesize)
                .unwrap_or(u64::MAX - (u64::MAX % pagesize));
            out.push_str("\n------ Shared Memory Limits --------\n");
            out.push_str(&format!("max number of segments = {shmni}\n"));
            if human {
                out.push_str(&format!("max seg size = {}\n", fmt_size(shmmax, true)));
                out.push_str(&format!(
                    "max total shared memory = {}\n",
                    fmt_size(shmall_bytes, true)
                ));
            } else {
                out.push_str(&format!("max seg size (kbytes) = {}\n", shmmax / 1024));
                out.push_str(&format!("max total shared memory (kbytes) = {shmall_kbytes}\n"));
            }
            out.push_str("min seg size (bytes) = 1\n");
            return out;
        }
        OutputMode::Status => {
            let shms = read_shm(sys);
            out.push_str("\n------ Shared Memory Status --------\n");
            out.push_str(&format!("segments allocated {}\n", shms.len()));
            let total_bytes: u64 = shms.iter().map(|s| s.size).sum();
            let pages = total_bytes / (sys.page_size() as u64).max(1);
            out.push_str(&format!("pages allocated {pages}\n"));
            out.push_str("pages resident  0\n");
            out.push_str("pages swapped   0\n");
            out.push_str("Swap performance: 0 attempts\t 0 successes\n");
            return out;
        }
        OutputMode::Time => {
            out.push_str("\n------ Shared Memory Attach/Detach/Change Times --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<20} {:<20} {:<20}\n", "shmid", "owner", "attached", "detached", "changed"));
        }
        OutputMode::Creator => {
            out.push_str("\n------ Shared Memory Segment Creators/Owners --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", "shmid", "perms", "cuid", "cgid", "uid", "gid"));
        }
        OutputMode::Pid => {
            out.push_str("\n------ Shared Memory Creator/Last-op PIDs --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", "shmid", "owner", "cpid", "lpid"));
        }
        OutputMode::Outstanding => {
            out.push_str("\n------ Shared Memory Segments --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", "shmid", "owner", "perms", "nattch"));
        }
    }
    let shms = read_shm(sys);
    for s in shms {
        match mode {
            OutputMode::Time => {
                let owner = lookup_user(sys, s.uid);
                let at = format_time_short(s.atime);
                let dt = format_time_short(s.dtime);
                let ct = format_time_short(s.ctime);
                out.push_str(&format!("{:<10} {:<10} {:<20} {:<20} {:<20}\n", s.id, owner, at, dt, ct));
            }
            OutputMode::Creator => {
                let perms = format_mode_perm(s.mode);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", s.id, perms, s.cuid, s.cgid, s.uid, s.gid));
            }
            OutputMode::Pid => {
                let owner = lookup_user(sys, s.uid);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", s.id, owner, s.cpid, s.lpid));
            }
            OutputMode::Outstanding => {
                let owner = lookup_user(sys, s.uid);
                let perms = format_mode_perm(s.mode);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", s.id, owner, perms, s.nattch));
            }
            _ => {}
        }
    }
    out
}

fn do_shm_default(sys: &dyn Sys, human: bool) -> String {
    let mut out = String::new();
    out.push_str("\n------ Shared Memory Segments --------\n");
    out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10} {:<12}\n", "key", "shmid", "owner", "perms", "bytes", "nattch", "status"));
    for s in read_shm(sys) {
        let owner = lookup_user(sys, s.uid);
        let perms = format_mode_perm(s.mode);
        let sz = fmt_size(s.size, human);
        out.push_str(&format!("0x{:08x} {:<10} {:<10} {:<10} {:<10} {:<10}\n", s.key, s.id, owner, perms, sz, s.nattch));
    }
    out
}

fn do_sem(sys: &dyn Sys, mode: Option<OutputMode>) -> String {
    let mut out = String::new();
    match mode {
        None => {
            out.push_str("\n------ Semaphore Arrays --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10}\n", "key", "semid", "owner", "perms", "nsems"));
            for s in read_sem(sys) {
                let owner = lookup_user(sys, s.uid);
                let perms = format_mode_perm(s.mode);
                out.push_str(&format!("0x{:08x} {:<10} {:<10} {:<10} {:<10}\n", s.key, s.id, owner, perms, s.nsems));
            }
            out
        }
        Some(OutputMode::Limits) => {
            let sem_vals = read_sysctl_words(sys, b"/proc/sys/kernel/sem");
            let semmsl = sem_vals.first().copied().unwrap_or(32000);
            let semmns = sem_vals.get(1).copied().unwrap_or(1024000000);
            let semopm = sem_vals.get(2).copied().unwrap_or(500);
            let semmni = sem_vals.get(3).copied().unwrap_or(32000);
            out.push_str("\n------ Semaphore Limits --------\n");
            out.push_str(&format!("max number of arrays = {semmni}\n"));
            out.push_str(&format!("max semaphores per array = {semmsl}\n"));
            out.push_str(&format!("max semaphores system wide = {semmns}\n"));
            out.push_str(&format!("max ops per semop call = {semopm}\n"));
            out.push_str("semaphore max value = 32767\n");
            out
        }
        Some(OutputMode::Status) => {
            let sems = read_sem(sys);
            let total_sems: u64 = sems.iter().map(|s| s.nsems).sum();
            out.push_str("\n------ Semaphore Status --------\n");
            out.push_str(&format!("used arrays = {}\n", sems.len()));
            out.push_str(&format!("allocated semaphores = {total_sems}\n"));
            out
        }
        Some(OutputMode::Time) => {
            out.push_str("\n------ Semaphore Operation/Change Times --------\n");
            out.push_str(&format!("{:<8} {:<10} {:<26} {:<26}\n", "semid", "owner", "last-op", "last-changed"));
            for s in read_sem(sys) {
                let owner = lookup_user(sys, s.uid);
                out.push_str(&format!("{:<8} {:<10} {:<26} {:<26}\n", s.id, owner, format_time_short(s.otime), format_time_short(s.ctime)));
            }
            out
        }
        Some(OutputMode::Creator) => {
            out.push_str("\n------ Semaphore Arrays Creators/Owners --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", "semid", "perms", "cuid", "cgid", "uid", "gid"));
            for s in read_sem(sys) {
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", s.id, format_mode_perm(s.mode), s.cuid, s.cgid, s.uid, s.gid));
            }
            out
        }
        Some(OutputMode::Pid) => out,
        Some(OutputMode::Outstanding) => {
            out.push_str("\n------ Semaphore Arrays --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", "semid", "owner", "perms", "nsems"));
            for s in read_sem(sys) {
                let owner = lookup_user(sys, s.uid);
                let perms = format_mode_perm(s.mode);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", s.id, owner, perms, s.nsems));
            }
            out
        }
    }
}

fn do_msg(sys: &dyn Sys, mode: Option<OutputMode>, human: bool) -> String {
    let mut out = String::new();
    match mode {
        None => {
            out.push_str("\n------ Message Queues --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<12} {:<12}\n", "key", "msqid", "owner", "perms", "used-bytes", "messages"));
            for m in read_msg(sys) {
                let owner = lookup_user(sys, m.uid);
                let perms = format_mode_perm(m.mode);
                let used = fmt_size(m.cbytes, human);
                out.push_str(&format!("0x{:08x} {:<10} {:<10} {:<10} {:<12} {:<12}\n", m.key, m.id, owner, perms, used, m.qnum));
            }
            out
        }
        Some(OutputMode::Limits) => {
            let msgmni = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmni").unwrap_or(32000);
            let msgmax = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmax").unwrap_or(8192);
            let msgmnb = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmnb").unwrap_or(16384);
            out.push_str("\n------ Messages Limits --------\n");
            out.push_str(&format!("max queues system wide = {msgmni}\n"));
            if human {
                out.push_str(&format!("max size of message = {}\n", fmt_size(msgmax, true)));
                out.push_str(&format!("default max size of queue = {}\n", fmt_size(msgmnb, true)));
            } else {
                out.push_str(&format!("max size of message (bytes) = {msgmax}\n"));
                out.push_str(&format!("default max size of queue (bytes) = {msgmnb}\n"));
            }
            out
        }
        Some(OutputMode::Status) => {
            let msgs = read_msg(sys);
            let total_q: u64 = msgs.iter().map(|m| m.qnum).sum();
            let total_b: u64 = msgs.iter().map(|m| m.cbytes).sum();
            out.push_str("\n------ Messages Status --------\n");
            out.push_str(&format!("allocated queues = {}\n", msgs.len()));
            out.push_str(&format!("used headers = {total_q}\n"));
            if human {
                out.push_str(&format!("used space = {}\n", fmt_size(total_b, true)));
            } else {
                out.push_str(&format!("used space = {total_b} bytes\n"));
            }
            out
        }
        Some(OutputMode::Time) => {
            out.push_str("\n------ Message Queues Send/Recv/Change Times --------\n");
            out.push_str(&format!("{:<8} {:<10} {:<20} {:<20} {:<20}\n", "msqid", "owner", "send", "recv", "change"));
            for m in read_msg(sys) {
                let owner = lookup_user(sys, m.uid);
                out.push_str(&format!("{:<8} {:<10} {:<20} {:<20} {:<20}\n", m.id, owner, format_time_short(m.stime), format_time_short(m.rtime), format_time_short(m.ctime)));
            }
            out
        }
        Some(OutputMode::Creator) => {
            out.push_str("\n------ Message Queues Creators/Owners --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", "msqid", "perms", "cuid", "cgid", "uid", "gid"));
            for m in read_msg(sys) {
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n", m.id, format_mode_perm(m.mode), m.cuid, m.cgid, m.uid, m.gid));
            }
            out
        }
        Some(OutputMode::Pid) => {
            out.push_str("\n------ Message Queues PIDs --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", "msqid", "owner", "lspid", "lrpid"));
            for m in read_msg(sys) {
                let owner = lookup_user(sys, m.uid);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<10}\n", m.id, owner, m.lspid, m.lrpid));
            }
            out
        }
        Some(OutputMode::Outstanding) => {
            out.push_str("\n------ Message Queues --------\n");
            out.push_str(&format!("{:<10} {:<10} {:<10} {:<12} {:<12}\n", "msqid", "owner", "perms", "used-bytes", "messages"));
            for m in read_msg(sys) {
                let owner = lookup_user(sys, m.uid);
                let perms = format_mode_perm(m.mode);
                let used = fmt_size(m.cbytes, human);
                out.push_str(&format!("{:<10} {:<10} {:<10} {:<12} {:<12}\n", m.id, owner, perms, used, m.qnum));
            }
            out
        }
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    const OPT_HUMAN: i32 = 256;
    const SPECS: [OptSpec<'static>; 15] = [
        OptSpec { long: "id", short: Some(b'i'), arg_kind: OptArgKind::Required, val: b'i' as i32 },
        OptSpec { long: "shmems", short: Some(b'm'), arg_kind: OptArgKind::None, val: b'm' as i32 },
        OptSpec { long: "queues", short: Some(b'q'), arg_kind: OptArgKind::None, val: b'q' as i32 },
        OptSpec { long: "semaphores", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
        OptSpec { long: "all", short: Some(b'a'), arg_kind: OptArgKind::None, val: b'a' as i32 },
        OptSpec { long: "time", short: Some(b't'), arg_kind: OptArgKind::None, val: b't' as i32 },
        OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::None, val: b'p' as i32 },
        OptSpec { long: "creator", short: Some(b'c'), arg_kind: OptArgKind::None, val: b'c' as i32 },
        OptSpec { long: "limits", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
        OptSpec { long: "summary", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
        OptSpec { long: "", short: Some(b'o'), arg_kind: OptArgKind::None, val: b'o' as i32 },
        OptSpec { long: "human", short: None, arg_kind: OptArgKind::None, val: OPT_HUMAN },
        OptSpec { long: "bytes", short: Some(b'b'), arg_kind: OptArgKind::None, val: b'b' as i32 },
        OptSpec { long: "version", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
        OptSpec { long: "help", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    ];

    let parsed = match parse_getopt_long(
        program_name,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut shm = false;
    let mut msg = false;
    let mut sem = false;
    let mut id: i32 = -1;
    let mut mode: Option<OutputMode> = None;
    let mut human = false;

    for ev in &parsed.events {
        match ev {
            OptEvent::Help => {
                return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                    1
                } else {
                    0
                };
            }
            OptEvent::Version => {
                let ver = format_ul_version(program_name);
                return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
            }
            OptEvent::Option { val, arg } => match *val {
                x if x == b'h' as i32 => {
                    return if write_stdout_checked(sys, program_name, &usage(program_name), 1).is_err() {
                        1
                    } else {
                        0
                    };
                }
                x if x == b'V' as i32 => {
                    let ver = format_ul_version(program_name);
                    return if write_stdout_checked(sys, program_name, &ver, 1).is_err() { 1 } else { 0 };
                }
                x if x == b'i' as i32 => {
                    let a = arg.as_deref().unwrap_or(b"");
                    id = match parse_ul_s32_or_err(program_name, a, b"failed to parse id argument") {
                        Ok(v) => v,
                        Err(e) => {
                            emit_stderr(sys, &e);
                            return 1;
                        }
                    };
                }
                x if x == b'm' as i32 => shm = true,
                x if x == b'q' as i32 => msg = true,
                x if x == b's' as i32 => sem = true,
                x if x == b'a' as i32 => {
                    shm = true;
                    msg = true;
                    sem = true;
                }
                x if x == b't' as i32 => mode = Some(OutputMode::Time),
                x if x == b'p' as i32 => mode = Some(OutputMode::Pid),
                x if x == b'c' as i32 => mode = Some(OutputMode::Creator),
                x if x == b'l' as i32 => mode = Some(OutputMode::Limits),
                x if x == b'u' as i32 => mode = Some(OutputMode::Status),
                x if x == b'o' as i32 => mode = Some(OutputMode::Outstanding),
                OPT_HUMAN => human = true,
                x if x == b'b' as i32 => human = false,
                _ => {}
            },
        }
    }

    if !shm && !msg && !sem {
        shm = true;
        msg = true;
        sem = true;
    }

    if id > -1 {
        if shm && !msg && !sem {
            let list = read_shm(sys);
            if let Some(s) = list.into_iter().find(|e| e.id == id) {
                let out = format!(
                    "\nShared memory Segment shmid={id}\n\
uid={}\tgid={}\tcuid={}\tcgid={}\n\
mode={:#o}\taccess_perms={:#o}\n\
bytes={}\tlpid={}\tcpid={}\tnattch={}\n\
att_time={}\ndet_time={}\nchange_time={}\n\n",
                    s.uid, s.gid, s.cuid, s.cgid, s.mode, s.mode & 0o777,
                    s.size, s.lpid, s.cpid, s.nattch,
                    format_time_short(s.atime), format_time_short(s.dtime), format_time_short(s.ctime)
                );
                return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
            }
            emit_stderr(sys, b"id not found\n");
            return 0;
        }
        if msg && !shm && !sem {
            let list = read_msg(sys);
            if let Some(m) = list.into_iter().find(|e| e.id == id) {
                let qbytes = read_sysctl_u64(sys, b"/proc/sys/kernel/msgmnb").unwrap_or(16384);
                let out = format!(
                    "\nMessage Queue msqid={id}\n\
uid={}\tgid={}\tcuid={}\tcgid={}\tmode={:#o}\n\
cbytes={}\tqbytes={}\tqnum={}\tlspid={}\tlrpid={}\n\
send_time={}\nrcv_time={}\nchange_time={}\n\n",
                    m.uid, m.gid, m.cuid, m.cgid, m.mode,
                    m.cbytes, qbytes, m.qnum, m.lspid, m.lrpid,
                    format_time_short(m.stime), format_time_short(m.rtime), format_time_short(m.ctime)
                );
                return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
            }
            emit_stderr(sys, b"id not found\n");
            return 0;
        }
        if sem && !shm && !msg {
            let list = read_sem(sys);
            if let Some(s) = list.into_iter().find(|e| e.id == id) {
                let mut out = format!(
                    "\nSemaphore Array semid={id}\n\
uid={}\t gid={}\t cuid={}\t cgid={}\n\
mode={:#o}, access_perms={:#o}\n\
nsems = {}\n\
otime = {}\nctime = {}\n\
{:<10} {:<10} {:<10} {:<10} {:<10}\n",
                    s.uid, s.gid, s.cuid, s.cgid, s.mode, s.mode & 0o777,
                    s.nsems,
                    format_time_short(s.otime), format_time_short(s.ctime),
                    "semnum", "value", "ncount", "zcount", "pid"
                );
                for idx in 0..s.nsems {
                    out.push_str(&format!("{:<10} {:<10} {:<10} {:<10} {:<10}\n", idx, 0, 0, 0, 0));
                }
                out.push('\n');
                return if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() { 1 } else { 0 };
            }
            emit_stderr(sys, b"id not found\n");
            return 0;
        }
        return 0;
    }

    let mut out = String::new();
    if msg {
        out.push_str(&do_msg(sys, mode, human));
    }
    if shm {
        if let Some(m) = mode {
            out.push_str(&do_shm(sys, m, human));
        } else {
            out.push_str(&do_shm_default(sys, human));
        }
    }
    if sem {
        out.push_str(&do_sem(sys, mode));
    }
    if !out.is_empty() {
        out.push('\n');
    }

    if write_stdout_checked(sys, program_name, out.as_bytes(), 1).is_err() {
        1
    } else {
        0
    }
}
