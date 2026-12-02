// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::short_program_name;
use rustbox_core::getopt::{GetoptMode, OptArgKind, OptEvent, OptSpec, parse_getopt_long};
use rustbox_core::util_linux::{
    format_ul_try_help, format_ul_version, linux_makedev, lsfd_file_type_bits, scols_column_width,
};
use rustbox_sys::Sys;

use crate::common::{current_locale, emit_stderr, is_posixly_correct, write_stdout_checked};

const SPECS: [OptSpec<'static>; 20] = [
    OptSpec { long: "threads", short: Some(b'l'), arg_kind: OptArgKind::None, val: b'l' as i32 },
    OptSpec { long: "json", short: Some(b'J'), arg_kind: OptArgKind::None, val: b'J' as i32 },
    OptSpec { long: "noheadings", short: Some(b'n'), arg_kind: OptArgKind::None, val: b'n' as i32 },
    OptSpec { long: "output", short: Some(b'o'), arg_kind: OptArgKind::Required, val: b'o' as i32 },
    OptSpec { long: "raw", short: Some(b'r'), arg_kind: OptArgKind::None, val: b'r' as i32 },
    OptSpec { long: "notruncate", short: Some(b'u'), arg_kind: OptArgKind::None, val: b'u' as i32 },
    OptSpec { long: "pid", short: Some(b'p'), arg_kind: OptArgKind::Required, val: b'p' as i32 },
    OptSpec { long: "inet", short: Some(b'i'), arg_kind: OptArgKind::Optional, val: b'i' as i32 },
    OptSpec { long: "filter", short: Some(b'Q'), arg_kind: OptArgKind::Required, val: b'Q' as i32 },
    OptSpec { long: "debug-filter", short: None, arg_kind: OptArgKind::None, val: 256 },
    OptSpec { long: "counter", short: Some(b'C'), arg_kind: OptArgKind::Required, val: b'C' as i32 },
    OptSpec { long: "dump-counters", short: None, arg_kind: OptArgKind::None, val: 257 },
    OptSpec { long: "hyperlink", short: None, arg_kind: OptArgKind::Optional, val: 258 },
    OptSpec { long: "summary", short: None, arg_kind: OptArgKind::Optional, val: 259 },
    OptSpec { long: "_drop-privilege", short: None, arg_kind: OptArgKind::None, val: 260 },
    OptSpec { long: "output-all", short: Some(b'O'), arg_kind: OptArgKind::None, val: b'O' as i32 },
    OptSpec { long: "list-columns", short: Some(b'H'), arg_kind: OptArgKind::None, val: b'H' as i32 },
    OptSpec { long: "", short: Some(b's'), arg_kind: OptArgKind::None, val: b's' as i32 },
    OptSpec { long: "", short: Some(b'h'), arg_kind: OptArgKind::None, val: b'h' as i32 },
    OptSpec { long: "", short: Some(b'V'), arg_kind: OptArgKind::None, val: b'V' as i32 },
];

const LIST_COLUMNS_TEXT: &[u8] = b"        AINODECLASS <string>  class of anonymous inode
              ASSOC <string>  association between file and process
             BLKDRV <string>  block device driver name resolved by /proc/devices
         BPF-MAP.ID <integer> bpf map id associated with the fd
       BPF-MAP.TYPE <string>  bpf map type (decoded)
   BPF-MAP.TYPE.RAW <integer> bpf map type (raw)
           BPF.NAME <string>  bpf object name
        BPF-PROG.ID <integer> bpf program id associated with the fd
       BPF-PROG.TAG <string>  bpf program tag
      BPF-PROG.TYPE <string>  bpf program type (decoded)
  BPF-PROG.TYPE.RAW <integer> bpf program type (raw)
             CHRDRV <string>  character device driver name resolved by /proc/devices
            COMMAND <string>  command of the process opening the file
            DELETED <boolean> reachability from the file system
                DEV <string>  ID of device containing file
            DEVTYPE <string>  device type (blk, char, or nodev)
          ENDPOINTS <string>  IPC endpoints information communicated with the fd
         EVENTFD.ID <integer> eventfd ID
     EVENTPOLL.TFDS <string>  file descriptors targeted by the eventpoll file
                 FD <integer> file descriptor for the file
              FLAGS <string>  flags specified when opening the file
               FUID <integer> user ID number of the file's owner
         INET.LADDR <string>  local IP address
         INET.RADDR <string>  remote IP address
        INET6.LADDR <string>  local IPv6 address
        INET6.RADDR <string>  remote IPv6 address
              INODE <integer> inode number
     INOTIFY.INODES <string>  list of monitoring inodes (cooked)
 INOTIFY.INODES.RAW <string>  list of monitoring inodes (raw, don't decode devices)
              KNAME <string>  name of the file (raw)
            KTHREAD <boolean> opened by a kernel thread
            MAJ:MIN <string>  device ID for special, or ID of device containing file
             MAPLEN <integer> length of file mapping (in page)
            MISCDEV <string>  misc character device name resolved by /proc/misc
              MNTID <integer> mount id
               MODE <string>  access mode (rwx)
               NAME <string>  name of the file (cooked)
     NETLINK.GROUPS <integer> netlink multicast groups
      NETLINK.LPORT <integer> netlink local port id
   NETLINK.PROTOCOL <string>  netlink protocol
              NLINK <integer> link count
            NS.NAME <string>  name of the namespace (NS.TYPE:[INODE])
            NS.TYPE <string>  type of the namespace
              OWNER <string>  owner of the file
       PACKET.IFACE <string>  net interface associated with the packet socket
    PACKET.PROTOCOL <string>  L2 protocol name associated with the packet socket (decoded)
PACKET.PROTOCOL.RAW <integer> L2 protocol number associated with the packet socket (raw)
          PARTITION <string>  block device name resolved by /proc/partition
                PID <integer> PID of the process opening the file
         PIDFD.COMM <string>  command of the process targeted by the pidfd
        PIDFD.NSPID <string>  NSpid field in fdinfo of the pidfd
          PIDFD.PID <integer> PID of the process targeted by the pidfd
            PING.ID <integer> ICMP echo request ID
                POS <integer> file position
     PTMX.TTY-INDEX <integer> tty index of the counterpart
       RAW.PROTOCOL <string>  protocol name of the raw socket (decoded)
   RAW.PROTOCOL.RAW <integer> protocol number of the raw socket (raw)
               RDEV <string>  device ID (if special file)
      SIGNALFD.MASK <string>  masked signals
               SIZE <integer> file size
     SOCK.LISTENING <boolean> listening socket
         SOCK.NETNS <integer> inode identifying network namespace where the socket belongs
     SOCK.PROTONAME <string>  protocol name
      SOCK.SHUTDOWN <string>  shutdown state of socket ([-r?][-w?])
         SOCK.STATE <string>  state of socket
          SOCK.TYPE <string>  type of socket
             SOURCE <string>  file system, partition, or device containing file
             STTYPE <string>  file type (raw)
          TCP.LADDR <string>  local TCP address (INET address:TCP port)
          TCP.RADDR <string>  remote TCP address (INET address:TCP port)
          TCP.LPORT <integer> local TCP port
          TCP.RPORT <integer> remote TCP port
                TID <integer> thread ID of the process opening the file
    TIMERFD.CLOCKID <string>  clockid
   TIMERFD.INTERVAL <float>   interval
  TIMERFD.REMAINING <float>   remaining time
       TUN.DEVNETNS <integer> inode identifying network namespace where the device belongs
          TUN.IFACE <string>  network interface behind the tun device
               TYPE <string>  file type (cooked)
          UDP.LADDR <string>  local UDP address (INET address:UDP port)
          UDP.RADDR <string>  remote UDP address (INET address:UDP port)
          UDP.LPORT <integer> local UDP port
          UDP.RPORT <integer> remote UDP port
      UDPLITE.LADDR <string>  local UDPLite address (INET address:UDPLite port)
      UDPLITE.RADDR <string>  remote UDPLite address (INET address:UDPLite port)
      UDPLITE.LPORT <integer> local UDPLite port
      UDPLITE.RPORT <integer> remote UDPLite port
                UID <integer> user ID number of the process
         UNIX.IPEER <integer> inode number for the peer of the UNIX domain socket
          UNIX.PATH <string>  filesystem pathname for UNIX domain socket
               USER <string>  user of the process
        VSOCK.LADDR <string>  local VSOCK address (CID:PORT)
        VSOCK.RADDR <string>  remote VSOCK address (CID:PORT)
         VSOCK.LCID <integer> local VSOCK context identifier
         VSOCK.RCID <integer> remote VSOCK context identifier
        VSOCK.LPORT <integer> local VSOCK port
        VSOCK.RPORT <integer> remote VSOCK port
              XMODE <string>  extended version of MODE (rwxD[Ll]m)
";

const NS_LINKS: [(&str, &str); 10] = [
    ("ns/cgroup", "cgroup"),
    ("ns/ipc", "ipc"),
    ("ns/mnt", "mnt"),
    ("ns/net", "net"),
    ("ns/pid", "pid"),
    ("ns/pid_for_children", "pid_for_children"),
    ("ns/time", "time"),
    ("ns/time_for_children", "time_for_children"),
    ("ns/user", "user"),
    ("ns/uts", "uts"),
];

fn emit_out(sys: &mut dyn Sys, prog: &[u8], data: &[u8]) -> i32 {
    match write_stdout_checked(sys, prog, data, 1) {
        Ok(()) => 0,
        Err(rc) => rc,
    }
}

fn format_help(prog: &[u8]) -> Vec<u8> {
    let p = String::from_utf8_lossy(prog);
    format!(
        "\nUsage:\n {p} [options]\n\nOptions:\n -l, --threads                list in threads level\n -J, --json                   use JSON output format\n -n, --noheadings             don't print headings\n -o, --output <list>          output columns (see --list-columns)\n -r, --raw                    use raw output format\n -u, --notruncate             don't truncate text in columns\n -p, --pid <list>             collect information only for specified processes\n -i[4|6], --inet[=4|=6]       list only IPv4 and/or IPv6 sockets\n -Q, --filter <expr>          apply display filter\n     --debug-filter           dump the internal data structure of filter and exit\n -C, --counter <name>:<expr>  define custom counter for --summary output\n     --dump-counters          dump counter definitions\n     --hyperlink[=<when>]     print paths as hyperlinks (always|never|auto)\n     --summary[=<mode>]       print summary information (append|only|never)\n     --_drop-privilege        (testing purpose) do setuid(1) just after starting\n\n -H, --list-columns           list the available columns\n -h, --help                   display this help\n -V, --version                display version\n\nDefault columns:\n        Default: COMMAND,PID,USER,ASSOC,XMODE,TYPE,SOURCE,MNTID,INODE,NAME\n With --threads: COMMAND,PID,TID,USER,ASSOC,XMODE,TYPE,SOURCE,MNTID,INODE,NAME\n\nFor more details see lsfd(1).\n"
    )
    .into_bytes()
}

fn strftype(mode: u32) -> &'static str {
    match lsfd_file_type_bits(mode) {
        0o020000 => "CHR",
        0o060000 => "BLK",
        0o040000 => "DIR",
        0o010000 => "FIFO",
        0o120000 => "LINK",
        0o100000 => "REG",
        0o140000 => "SOCK",
        _ => "UNKN",
    }
}

struct LsfdRow {
    pid: i32,
    tid: i32,
    command: String,
    uid: u32,
    user: String,
    assoc: String,
    fd_str: String,
    ftype: String,
    inode: u64,
    name: String,
}

fn read_passwd_users(sys: &dyn Sys) -> BTreeMap<u32, String> {
    let mut map = BTreeMap::new();
    let data = sys.read_file(b"/etc/passwd").unwrap_or_default();
    for line in data.split(|&b| b == b'\n') {
        let f: Vec<&[u8]> = line.split(|&b| b == b':').collect();
        if f.len() >= 3 {
            if let Some(uid) = core::str::from_utf8(f[2]).ok().and_then(|s| s.parse::<u32>().ok()) {
                map.entry(uid).or_insert_with(|| String::from_utf8_lossy(f[0]).into_owned());
            }
        }
    }
    map
}

fn read_uid_kthread(sys: &dyn Sys, pid: i32) -> (u32, bool) {
    let mut uid = 0u32;
    if let Ok(st_data) = sys.read_file(format!("/proc/{pid}/status").as_bytes()) {
        for line in st_data.split(|&b| b == b'\n') {
            let s = String::from_utf8_lossy(line);
            if let Some(rest) = s.strip_prefix("Uid:") {
                if let Some(v) = rest.split_whitespace().next().and_then(|x| x.parse::<u32>().ok()) {
                    uid = v;
                    break;
                }
            }
        }
    }
    let mut kthread = false;
    if let Ok(stat_data) = sys.read_file(format!("/proc/{pid}/stat").as_bytes()) {
        let s = String::from_utf8_lossy(&stat_data);
        if let Some(rparen) = s.rfind(')') {
            let mut toks = s[rparen + 1..].split_whitespace();
            // After ')': state(0), ppid(1), pgrp(2), session(3), tty(4), tpgid(5), flags(6)
            if let Some(flags_s) = toks.nth(6) {
                if let Ok(flags) = flags_s.parse::<u32>() {
                    kthread = (flags & 0x0020_0000) != 0;
                }
            }
        }
    }
    (uid, kthread)
}

fn is_col_right_aligned(col: &str) -> bool {
    !matches!(
        col,
        "COMMAND"
            | "NAME"
            | "KNAME"
            | "USER"
            | "SOURCE"
            | "ASSOC"
            | "PARTITION"
            | "AINODECLASS"
            | "ENDPOINTS"
    )
}

fn col_whint(col: &str) -> usize {
    match col {
        "PID" | "TID" => 5,
        _ => 0,
    }
}

fn format_lsfd_cell(r: &LsfdRow, col: &str) -> String {
    match col {
        "COMMAND" => r.command.clone(),
        "PID" => format!("{}", r.pid),
        "TID" => format!("{}", r.tid),
        "UID" | "FUID" => format!("{}", r.uid),
        "USER" | "OWNER" => r.user.clone(),
        "ASSOC" => r.assoc.clone(),
        "FD" => r.fd_str.clone(),
        "TYPE" | "STTYPE" => r.ftype.clone(),
        "INODE" => format!("{}", r.inode),
        "NAME" | "KNAME" => r.name.clone(),
        _ => String::new(),
    }
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let prog = short_program_name(program_name);
    let parsed = match parse_getopt_long(
        prog,
        args,
        &SPECS,
        GetoptMode::Permute,
        is_posixly_correct(sys),
        current_locale(sys),
    ) {
        Ok(p) => p,
        Err(e) => {
            let _ = emit_stderr(sys, &e.stderr);
            return 1;
        }
    };

    let mut threads = false;
    let mut json = false;
    let mut raw = false;
    let mut noheadings = false;
    let mut pid_filter: Vec<i32> = Vec::new();
    let mut cols_override: Option<Vec<String>> = None;

    for ev in parsed.events {
        match ev {
            OptEvent::Help => {
                let h = format_help(prog);
                return emit_out(sys, prog, &h);
            }
            OptEvent::Version => {
                let v = format_ul_version(prog);
                return emit_out(sys, prog, &v);
            }
            OptEvent::Option { val, arg } => match val {
                72 => return emit_out(sys, prog, LIST_COLUMNS_TEXT),
                104 => {
                    let h = format_help(prog);
                    return emit_out(sys, prog, &h);
                }
                86 => {
                    let v = format_ul_version(prog);
                    return emit_out(sys, prog, &v);
                }
                108 => threads = true,
                74 => json = true,
                114 => raw = true,
                110 => noheadings = true,
                260 => {
                    let _ = sys.setuid(1);
                }
                111 => {
                    cols_override = Some(
                        String::from_utf8_lossy(arg.unwrap_or(b""))
                            .split(',')
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_ascii_uppercase())
                            .collect(),
                    );
                }
                112 => {
                    let s = String::from_utf8_lossy(arg.unwrap_or(b""));
                    for tok in s.split(|c: char| c == ',' || c.is_whitespace()) {
                        if tok.is_empty() {
                            continue;
                        }
                        match tok.parse::<i32>() {
                            Ok(p) if p >= 0 => pid_filter.push(p),
                            _ => {
                                let msg = format!(
                                    "{}: unexpected value for pid specification: {tok}\n",
                                    String::from_utf8_lossy(prog)
                                );
                                let _ = emit_stderr(sys, msg.as_bytes());
                                return 1;
                            }
                        }
                    }
                }
                115 => {
                    emit_stderr(sys, &format_ul_try_help(prog));
                    return 1;
                }
                _ => {}
            },
        }
    }

    let cols: Vec<String> = if let Some(c) = cols_override {
        c
    } else if threads {
        alloc::vec![
            "COMMAND".into(), "PID".into(), "TID".into(), "USER".into(),
            "ASSOC".into(), "XMODE".into(), "TYPE".into(), "SOURCE".into(),
            "MNTID".into(), "INODE".into(), "NAME".into(),
        ]
    } else {
        alloc::vec![
            "COMMAND".into(), "PID".into(), "USER".into(),
            "ASSOC".into(), "XMODE".into(), "TYPE".into(), "SOURCE".into(),
            "MNTID".into(), "INODE".into(), "NAME".into(),
        ]
    };

    let users = read_passwd_users(sys);
    let mut pids: Vec<i32> = Vec::new();
    if let Ok(entries) = sys.read_dir(b"/proc") {
        for (name, _) in entries {
            if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = core::str::from_utf8(&name).unwrap_or("").parse::<i32>() {
                    if pid > 0 && (pid_filter.is_empty() || pid_filter.contains(&pid)) {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    pids.sort_unstable();

    let mut rows: Vec<LsfdRow> = Vec::new();
    for pid in pids {
        let (uid, kthread) = read_uid_kthread(sys, pid);
        if kthread && !threads {
            continue;
        }
        let command = sys
            .read_file(format!("/proc/{pid}/comm").as_bytes())
            .map(|d| String::from(String::from_utf8_lossy(&d).trim()))
            .unwrap_or_else(|_| String::from("(unknown)"));
        let user = users.get(&uid).cloned().unwrap_or_else(|| format!("{uid}"));

        // 1. exe
        let exe_path = format!("/proc/{pid}/exe");
        if let Ok(st) = sys.stat(exe_path.as_bytes(), true) {
            let tgt = sys
                .readlink(exe_path.as_bytes())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_default();
            rows.push(LsfdRow {
                pid,
                tid: pid,
                command: command.clone(),
                uid,
                user: user.clone(),
                assoc: String::from("exe"),
                fd_str: String::new(),
                ftype: String::from(strftype(st.mode)),
                inode: st.ino,
                name: tgt,
            });
        }

        // 2. cwd, root
        for (rel, assoc) in [("cwd", "cwd"), ("root", "root")] {
            let p = format!("/proc/{pid}/{rel}");
            if let Ok(st) = sys.stat(p.as_bytes(), true) {
                let tgt = sys
                    .readlink(p.as_bytes())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                rows.push(LsfdRow {
                    pid,
                    tid: pid,
                    command: command.clone(),
                    uid,
                    user: user.clone(),
                    assoc: String::from(assoc),
                    fd_str: String::new(),
                    ftype: String::from(strftype(st.mode)),
                    inode: st.ino,
                    name: tgt,
                });
            }
        }

        // 3. pidfd via pidfd_open
        if let Ok(pfd) = sys.pidfd_open_pid(pid) {
            if let Ok(st) = sys.fstat_fd(pfd) {
                let is_reg = lsfd_file_type_bits(st.mode) == 0o100000;
                rows.push(LsfdRow {
                    pid,
                    tid: pid,
                    command: command.clone(),
                    uid,
                    user: user.clone(),
                    assoc: String::from("pidfs"),
                    fd_str: String::new(),
                    ftype: String::from("pidfd"),
                    inode: st.ino,
                    name: if is_reg {
                        format!("pidfd:[{}]", st.ino)
                    } else {
                        String::from("anon_inode:[pidfd]")
                    },
                });
            }
            let _ = sys.close_fd(pfd);
        }

        // 4. ns/*
        for (rel, assoc) in NS_LINKS {
            let p = format!("/proc/{pid}/{rel}");
            if let Ok(st) = sys.stat(p.as_bytes(), true) {
                rows.push(LsfdRow {
                    pid,
                    tid: pid,
                    command: command.clone(),
                    uid,
                    user: user.clone(),
                    assoc: String::from(assoc),
                    fd_str: String::new(),
                    ftype: String::from(strftype(st.mode)),
                    inode: st.ino,
                    name: format!("{assoc}:[{}]", st.ino),
                });
            }
        }

        // 5. /proc/<pid>/maps
        if let Ok(maps_data) = sys.read_file(format!("/proc/{pid}/maps").as_bytes()) {
            let mut prev_key: Option<(u64, u64)> = None;
            let mut prev_row: Option<(String, u64, String)> = None;
            for line in maps_data.split(|&b| b == b'\n') {
                let s = String::from_utf8_lossy(line);
                let toks: Vec<&str> = s.split_whitespace().collect();
                if toks.len() < 5 {
                    continue;
                }
                let Some((maj_s, min_s)) = toks[3].split_once(':') else {
                    continue;
                };
                let Ok(maj) = u32::from_str_radix(maj_s, 16) else { continue };
                let Ok(min) = u32::from_str_radix(min_s, 16) else { continue };
                let Ok(ino) = toks[4].parse::<u64>() else { continue };
                if maj == 0 && min == 0 && ino == 0 {
                    continue;
                }
                let devno = linux_makedev(maj, min);
                let assoc = if toks[1].ends_with('s') { "shm" } else { "mem" };
                let (ftype, name) = if prev_key == Some((devno, ino)) {
                    let prev = prev_row.as_ref().unwrap();
                    (prev.0.clone(), prev.2.clone())
                } else {
                    let path_opt = toks.get(5).copied().filter(|p| p.starts_with('/'));
                    let resolved_st = path_opt
                        .and_then(|p| sys.stat(p.as_bytes(), true).ok())
                        .filter(|st| st.dev == devno && st.ino == ino)
                        .or_else(|| {
                            sys.stat(format!("/proc/{pid}/map_files/{}", toks[0]).as_bytes(), true).ok()
                        });
                    let ft = resolved_st
                        .as_ref()
                        .map_or("REG", |st| strftype(st.mode));
                    let nm = path_opt.unwrap_or("");
                    prev_key = Some((devno, ino));
                    prev_row = Some((String::from(ft), ino, String::from(nm)));
                    (String::from(ft), String::from(nm))
                };
                rows.push(LsfdRow {
                    pid,
                    tid: pid,
                    command: command.clone(),
                    uid,
                    user: user.clone(),
                    assoc: String::from(assoc),
                    fd_str: String::new(),
                    ftype,
                    inode: ino,
                    name,
                });
            }
        }

        // 6. /proc/<pid>/fd/*
        if let Ok(fd_entries) = sys.read_dir(format!("/proc/{pid}/fd").as_bytes()) {
            let mut fds: Vec<u64> = fd_entries
                .iter()
                .filter_map(|(name, _)| core::str::from_utf8(name).ok()?.parse::<u64>().ok())
                .collect();
            fds.sort_unstable();
            for fd_num in fds {
                let p = format!("/proc/{pid}/fd/{fd_num}");
                if let Ok(st) = sys.stat(p.as_bytes(), true) {
                    let tgt = sys
                        .readlink(p.as_bytes())
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    rows.push(LsfdRow {
                        pid,
                        tid: pid,
                        command: command.clone(),
                        uid,
                        user: user.clone(),
                        assoc: String::new(),
                        fd_str: format!("{fd_num}"),
                        ftype: String::from({
                            let base_ft = strftype(st.mode);
                            if base_ft == "UNKN" {
                                if tgt == "anon_inode:[pidfd]" {
                                    "pidfd"
                                } else if tgt == "anon_inode:[eventfd]" {
                                    "evfd"
                                } else if tgt == "anon_inode:[eventpoll]" {
                                    "epoll"
                                } else if tgt == "anon_inode:[timerfd]" {
                                    "tfd"
                                } else if tgt == "anon_inode:[signalfd]" {
                                    "sigfd"
                                } else if tgt == "anon_inode:inotify" {
                                    "inotify"
                                } else {
                                    "UNKN"
                                }
                            } else {
                                base_ft
                            }
                        }),
                        inode: st.ino,
                        name: tgt,
                    });
                }
            }
        }
    }

    if json {
        let mut out = String::from("{\n   \"lsfd\": [\n");
        for (ri, r) in rows.iter().enumerate() {
            if ri == 0 {
                out.push_str("      {\n");
            } else {
                out.push_str(",{\n");
            }
            for (ci, col) in cols.iter().enumerate() {
                let val = format_lsfd_cell(r, col);
                let key = col.to_ascii_lowercase();
                let comma = if ci + 1 < cols.len() { "," } else { "" };
                out.push_str(&format!("         \"{key}\": \"{val}\"{comma}\n"));
            }
            out.push_str("      }");
        }
        out.push_str("\n   ]\n}\n");
        return emit_out(sys, prog, out.as_bytes());
    }

    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|r| cols.iter().map(|c| format_lsfd_cell(r, c)).collect())
        .collect();
    let mut out = String::new();
    if raw {
        if !noheadings {
            out.push_str(&cols.join(" "));
            out.push('\n');
        }
        for row in &table {
            out.push_str(&row.join(" "));
            out.push('\n');
        }
        return emit_out(sys, prog, out.as_bytes());
    }

    let widths: Vec<usize> = (0..cols.len())
        .map(|ci| {
            let wmax = table.iter().map(|r| r[ci].len()).max().unwrap_or(0);
            scols_column_width(wmax, cols[ci].len(), col_whint(&cols[ci]), noheadings)
        })
        .collect();
    if !noheadings {
        for (ci, h) in cols.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_col_right_aligned(h);
            if ci + 1 == cols.len() && !right {
                out.push_str(h);
            } else if right {
                out.push_str(&format!("{h:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{h:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    for row in &table {
        for (ci, cell) in row.iter().enumerate() {
            if ci > 0 {
                out.push(' ');
            }
            let right = is_col_right_aligned(&cols[ci]);
            if ci + 1 == cols.len() && !right {
                out.push_str(cell);
            } else if right {
                out.push_str(&format!("{cell:>w$}", w = widths[ci]));
            } else {
                out.push_str(&format!("{cell:<w$}", w = widths[ci]));
            }
        }
        out.push('\n');
    }
    emit_out(sys, prog, out.as_bytes())
}
