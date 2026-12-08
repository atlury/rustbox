// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `screen` and `tmux` client/server PTY session multiplexers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::format_error;
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const POLLIN: i16 = 0x0001;
const POLLHUP: i16 = 0x0010;
const POLLERR: i16 = 0x0008;
const SCROLLBACK_CAP: usize = 65536;

const REQ_LIST_WINDOWS: u8 = 1;
const REQ_NEW_WINDOW: u8 = 2;
const REQ_SELECT_WIN: u8 = 3;
const REQ_KILL_WIN: u8 = 4;
const REQ_SEND_KEYS: u8 = 5;
const REQ_CAPTURE: u8 = 6;
const REQ_KILL_SERVER: u8 = 7;
const REQ_ATTACH: u8 = 8;
const REQ_DETACH: u8 = 9;
const REQ_INFO: u8 = 10;

const CLIENT_DATA: u8 = 1;
const CLIENT_DETACH: u8 = 2;
const CLIENT_NEW_WIN: u8 = 3;
const CLIENT_SELECT_WIN: u8 = 4;
const CLIENT_KILL_WIN: u8 = 5;

const SCREEN_HELP: &[u8] = b"Use: screen [-opts] [cmd [args]]\n\
Options:\n\
  -d -m [cmd]       Start screen in \"detached\" mode\n\
  -D -m [cmd]       Start detached (do not fork before session exists)\n\
  -S sockname       Name this session <pid>.sockname\n\
  -ls, -list        Do nothing, just list our SockDir\n\
  -r [session]      Reattach to a detached screen process\n\
  -x [session]      Attach to a not detached screen (multi-display)\n\
  -X cmd            Execute <cmd> as a screen command in the specified session\n\
  -d [session]      Detach the elsewhere running screen\n\
  -wipe             Do nothing, just clean up SockDir\n\
  -v, --version     Print version information\n\
  -h, --help        Display this help and exit\n";

const SCREEN_VERSION: &[u8] = b"Screen version 4.09.01 (rustbox)\n";

const TMUX_HELP: &[u8] = b"usage: tmux [-L socket-name] [-S socket-path] [-f file] [-V] [command [flags]]\n\
Commands:\n\
  new-session (new) [-d] [-s session-name] [-n window-name] [-c start-dir] [shell-command]\n\
  list-sessions (ls)\n\
  attach-session (attach, a) [-t target-session] [-d]\n\
  detach-client (detach)\n\
  has-session (has) [-t target-session]\n\
  send-keys (send) [-t target-pane] [-l] key ...\n\
  capture-pane (capturep) [-t target-pane] [-p]\n\
  new-window (neww) [-t target-session] [-n window-name] [shell-command]\n\
  list-windows (lsw) [-t target-session]\n\
  select-window (selectw) [-t target-window]\n\
  kill-window (killw) [-t target-window]\n\
  kill-session [-t target-session]\n\
  kill-server\n";

const TMUX_VERSION: &[u8] = b"tmux 3.4 (rustbox)\n";

fn read_exact_fd(sys: &mut dyn Sys, fd: i32, dst: &mut [u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < dst.len() {
        match sys.read_fd(fd, &mut dst[off..]) {
            Ok(0) => return Err(104), // ECONNRESET
            Ok(n) => off += n,
            Err(4) | Err(11) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_all_fd(sys: &mut dyn Sys, fd: i32, data: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < data.len() {
        match sys.write_fd_partial(fd, &data[off..]) {
            Ok(0) => return Err(32),
            Ok(n) => off += n,
            Err(4) | Err(11) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn send_frame(sys: &mut dyn Sys, fd: i32, kind: u8, payload: &[u8]) -> Result<(), i32> {
    let mut hdr = [0u8; 5];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    write_all_fd(sys, fd, &hdr)?;
    if !payload.is_empty() {
        write_all_fd(sys, fd, payload)?;
    }
    Ok(())
}

fn recv_frame(sys: &mut dyn Sys, fd: i32) -> Result<(u8, Vec<u8>), i32> {
    let mut hdr = [0u8; 5];
    read_exact_fd(sys, fd, &mut hdr)?;
    let kind = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(22);
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        read_exact_fd(sys, fd, &mut buf)?;
    }
    Ok((kind, buf))
}

fn is_valid_mux_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&0)
}

fn ensure_secure_dir(sys: &mut dyn Sys, dir: &[u8]) -> Result<(), i32> {
    if dir.is_empty() || dir.contains(&0) {
        return Err(22);
    }
    if let Err(e) = sys.mkdir(dir, 0o700) {
        if e != 17 {
            // Try creating parent components once if missing, then final leaf 0700.
            let mut cur = Vec::new();
            for (idx, comp) in dir.split(|&b| b == b'/').enumerate() {
                if comp.is_empty() {
                    if idx == 0 {
                        cur.push(b'/');
                    }
                    continue;
                }
                if !cur.is_empty() && !cur.ends_with(b"/") {
                    cur.push(b'/');
                }
                cur.extend_from_slice(comp);
                if sys.lstat_kind(&cur).is_err() {
                    let _ = sys.mkdir(&cur, 0o700);
                }
            }
        }
    }
    // Fail closed if the socket directory is a symlink, not a directory, wrong owner, or group/world accessible.
    let st = sys.stat(dir, false)?;
    if (st.mode & 0o170000) != 0o040000 {
        return Err(20);
    }
    if st.uid != sys.geteuid() {
        return Err(1);
    }
    if (st.mode & 0o077) != 0 {
        let _ = sys.chmod_path(dir, 0o700);
        let st2 = sys.stat(dir, false)?;
        if (st2.mode & 0o170000) != 0o040000 || st2.uid != sys.geteuid() || (st2.mode & 0o077) != 0 {
            return Err(1);
        }
    }
    Ok(())
}

fn default_shell(sys: &dyn Sys) -> Vec<u8> {
    sys.env_var(b"SHELL")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| b"/bin/sh".to_vec())
}

fn render_clean_capture(raw: &[u8]) -> Vec<u8> {
    // Strip ANSI CSI/OSC sequences and normalize CRLF so capture-pane / hardcopy yields clean text.
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == 0x1b {
            if i + 1 < raw.len() && raw[i + 1] == b'[' {
                i += 2;
                while i < raw.len() && !(0x40..=0x7e).contains(&raw[i]) {
                    i += 1;
                }
                if i < raw.len() {
                    i += 1;
                }
                continue;
            } else if i + 1 < raw.len() && raw[i + 1] == b']' {
                i += 2;
                while i < raw.len() {
                    if raw[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if raw[i] == 0x1b && i + 1 < raw.len() && raw[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        if raw[i] != b'\r' {
            out.push(raw[i]);
        }
        i += 1;
    }
    out
}

struct PtyWindow {
    id: usize,
    name: Vec<u8>,
    master_fd: i32,
    child_pid: i32,
    scrollback: Vec<u8>,
}

impl PtyWindow {
    fn append_output(&mut self, bytes: &[u8]) {
        self.scrollback.extend_from_slice(bytes);
        if self.scrollback.len() > SCROLLBACK_CAP {
            let excess = self.scrollback.len() - SCROLLBACK_CAP;
            self.scrollback.drain(..excess);
        }
    }
}

fn spawn_window(
    sys: &mut dyn Sys,
    id: usize,
    name: Vec<u8>,
    cmd_argv: &[Vec<u8>],
    start_dir: Option<&[u8]>,
    rows: u16,
    cols: u16,
) -> Result<PtyWindow, i32> {
    if let Some(dir) = start_dir {
        let _ = sys.chdir(dir);
    }
    let sh = default_shell(sys);
    let owned_argv: Vec<Vec<u8>> = if cmd_argv.is_empty() {
        vec![sh.clone()]
    } else {
        cmd_argv.to_vec()
    };
    let prog = &owned_argv[0];
    let refs: Vec<&[u8]> = owned_argv.iter().map(|v| v.as_slice()).collect();
    let envs: [(&[u8], &[u8]); 1] = [(b"TERM", b"screen-256color")];
    let (mfd, pid) = sys.spawn_pty_session(prog, &refs, &envs, rows, cols)?;
    Ok(PtyWindow {
        id,
        name,
        master_fd: mfd,
        child_pid: pid,
        scrollback: Vec::new(),
    })
}

fn run_mux_server(
    sys: &mut dyn Sys,
    sock_path: &[u8],
    session_name: &[u8],
    init_win_name: &[u8],
    init_cmd: &[Vec<u8>],
    start_dir: Option<&[u8]>,
    rows: u16,
    cols: u16,
) -> i32 {
    let _ = sys.daemonize_detach();
    if let Ok(st) = sys.stat(sock_path, false) {
        if (st.mode & 0o170000) != 0o140000 {
            return 1;
        }
        let _ = sys.unlink(sock_path);
    }

    let Ok(lsock) = sys.net_socket(AF_UNIX, SOCK_STREAM, 0) else {
        return 1;
    };
    if sys.net_bind_unix(lsock, sock_path).is_err() || sys.net_listen(lsock, 16).is_err() {
        let _ = sys.close_fd(lsock);
        if sys.stat(sock_path, false).map(|s| (s.mode & 0o170000) == 0o140000).unwrap_or(false) {
            let _ = sys.unlink(sock_path);
        }
        return 1;
    }
    let _ = sys.lchmod(sock_path, 0o600);
    let _ = sys.set_fd_nonblock(lsock, true);

    let mut next_win_id = 0usize;
    let first_win = match spawn_window(
        sys,
        next_win_id,
        init_win_name.to_vec(),
        init_cmd,
        start_dir,
        rows,
        cols,
    ) {
        Ok(w) => {
            next_win_id += 1;
            w
        }
        Err(_) => {
            let _ = sys.close_fd(lsock);
            let _ = sys.unlink(sock_path);
            return 1;
        }
    };

    let mut windows: Vec<PtyWindow> = vec![first_win];
    let mut active_idx: usize = 0;
    let mut attached_client: Option<i32> = None;
    let mut tmp = [0u8; 8192];

    while !windows.is_empty() {
        let mut poll_list: Vec<(i32, i16, i16)> = Vec::new();
        poll_list.push((lsock, POLLIN, 0));
        for w in &windows {
            poll_list.push((w.master_fd, POLLIN, 0));
        }
        if let Some(cfd) = attached_client {
            poll_list.push((cfd, POLLIN, 0));
        }

        let _ = sys.net_poll_fds(&mut poll_list, 50);

        // Drain output from every window PTY
        let mut dead_indices: Vec<usize> = Vec::new();
        for (wi, w) in windows.iter_mut().enumerate() {
            loop {
                match sys.read_fd(w.master_fd, &mut tmp) {
                    Ok(0) => {
                        dead_indices.push(wi);
                        break;
                    }
                    Ok(n) => {
                        w.append_output(&tmp[..n]);
                        if wi == active_idx {
                            if let Some(cfd) = attached_client {
                                if send_frame(sys, cfd, CLIENT_DATA, &tmp[..n]).is_err() {
                                    let _ = sys.close_fd(cfd);
                                    attached_client = None;
                                }
                            }
                        }
                    }
                    Err(11) | Err(4) => break,
                    Err(_) => {
                        if let Ok(Some(_)) = sys.wait_pid_status(w.child_pid, true) {
                            dead_indices.push(wi);
                        }
                        break;
                    }
                }
            }
            if !dead_indices.contains(&wi) {
                if let Ok(Some(_)) = sys.wait_pid_status(w.child_pid, true) {
                    // Drain any remaining buffered bytes before closing window
                    while let Ok(n) = sys.read_fd(w.master_fd, &mut tmp) {
                        if n == 0 {
                            break;
                        }
                        w.append_output(&tmp[..n]);
                        if wi == active_idx {
                            if let Some(cfd) = attached_client {
                                let _ = send_frame(sys, cfd, CLIENT_DATA, &tmp[..n]);
                            }
                        }
                    }
                    dead_indices.push(wi);
                }
            }
        }
        for &wi in dead_indices.iter().rev() {
            let w = windows.remove(wi);
            let _ = sys.close_fd(w.master_fd);
        }
        if active_idx >= windows.len() && !windows.is_empty() {
            active_idx = windows.len() - 1;
        }
        if windows.is_empty() {
            break;
        }

        // Handle interactive attached client messages
        if let Some(cfd) = attached_client {
            if let Some(entry) = poll_list.last() {
                if (entry.2 & (POLLIN | POLLHUP | POLLERR)) != 0 {
                    match recv_frame(sys, cfd) {
                        Ok((CLIENT_DATA, data)) => {
                            if let Some(aw) = windows.get(active_idx) {
                                let _ = write_all_fd(sys, aw.master_fd, &data);
                            }
                        }
                        Ok((CLIENT_NEW_WIN, _)) => {
                            let wname = format!("win-{}", next_win_id).into_bytes();
                            if let Ok(nw) = spawn_window(sys, next_win_id, wname, &[], None, rows, cols) {
                                next_win_id += 1;
                                windows.push(nw);
                                active_idx = windows.len() - 1;
                            }
                        }
                        Ok((CLIENT_SELECT_WIN, payload)) => {
                            if payload == b"next" {
                                active_idx = (active_idx + 1) % windows.len();
                            } else if payload == b"prev" {
                                active_idx = if active_idx == 0 { windows.len() - 1 } else { active_idx - 1 };
                            } else if let Some(&d) = payload.first() {
                                if let Some(pos) = windows.iter().position(|w| w.id == (d - b'0') as usize) {
                                    active_idx = pos;
                                }
                            }
                            if let Some(aw) = windows.get(active_idx) {
                                let _ = send_frame(sys, cfd, CLIENT_DATA, &aw.scrollback);
                            }
                        }
                        Ok((CLIENT_KILL_WIN, _)) => {
                            let w = windows.remove(active_idx);
                            let _ = sys.kill_signal(w.child_pid, 15);
                            let _ = sys.close_fd(w.master_fd);
                            if active_idx >= windows.len() && !windows.is_empty() {
                                active_idx = windows.len() - 1;
                            }
                        }
                        Ok((CLIENT_DETACH, _)) | Err(_) => {
                            let _ = send_frame(sys, cfd, CLIENT_DETACH, b"");
                            let _ = sys.close_fd(cfd);
                            attached_client = None;
                        }
                        Ok(_) => {}
                    }
                }
            }
        }

        // Accept control connections (enforce SO_PEERCRED UID == geteuid())
        let expected_uid = sys.geteuid();
        while let Ok((conn, _, _)) = sys.net_accept(lsock, 0) {
            match sys.unix_peer_uid(conn) {
                Ok(peer_uid) if peer_uid == expected_uid => {}
                Err(38) => {} // Mock / non-Linux fallback where SO_PEERCRED is unavailable
                _ => {
                    let _ = sys.close_fd(conn);
                    continue;
                }
            }
            let Ok((req_kind, payload)) = recv_frame(sys, conn) else {
                let _ = sys.close_fd(conn);
                continue;
            };
            match req_kind {
                REQ_INFO => {
                    let info = format!(
                        "{}: {} windows\n",
                        String::from_utf8_lossy(session_name),
                        windows.len()
                    );
                    let _ = send_frame(sys, conn, 0, info.as_bytes());
                    let _ = sys.close_fd(conn);
                }
                REQ_LIST_WINDOWS => {
                    let mut list = String::new();
                    for (idx, w) in windows.iter().enumerate() {
                        let mark = if idx == active_idx { "*" } else { "-" };
                        list.push_str(&format!("{}: {}{} (pid {})\n", w.id, String::from_utf8_lossy(&w.name), mark, w.child_pid));
                    }
                    let _ = send_frame(sys, conn, 0, list.as_bytes());
                    let _ = sys.close_fd(conn);
                }
                REQ_NEW_WINDOW => {
                    // payload: [name_len u16][name][argc u16][arg0_len u16][arg0]...
                    let mut p = 0usize;
                    let nlen = payload.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).unwrap_or(0);
                    p += 2;
                    let wname = payload.get(p..p + nlen).unwrap_or(b"sh").to_vec();
                    p += nlen;
                    let argc = payload.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).unwrap_or(0);
                    p += 2;
                    let mut cmd = Vec::new();
                    for _ in 0..argc {
                        let alen = payload.get(p..p + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).unwrap_or(0);
                        p += 2;
                        if let Some(a) = payload.get(p..p + alen) {
                            cmd.push(a.to_vec());
                            p += alen;
                        }
                    }
                    match spawn_window(sys, next_win_id, wname, &cmd, None, rows, cols) {
                        Ok(nw) => {
                            next_win_id += 1;
                            windows.push(nw);
                            active_idx = windows.len() - 1;
                            let _ = send_frame(sys, conn, 0, b"");
                        }
                        Err(_) => {
                            let _ = send_frame(sys, conn, 1, b"spawn failed");
                        }
                    }
                    let _ = sys.close_fd(conn);
                }
                REQ_SELECT_WIN => {
                    if payload == b"next" {
                        active_idx = (active_idx + 1) % windows.len();
                        let _ = send_frame(sys, conn, 0, b"");
                    } else if payload == b"prev" {
                        active_idx = if active_idx == 0 { windows.len() - 1 } else { active_idx - 1 };
                        let _ = send_frame(sys, conn, 0, b"");
                    } else if let Ok(n) = core::str::from_utf8(&payload).unwrap_or("").parse::<usize>() {
                        if let Some(pos) = windows.iter().position(|w| w.id == n) {
                            active_idx = pos;
                            let _ = send_frame(sys, conn, 0, b"");
                        } else {
                            let _ = send_frame(sys, conn, 1, b"window not found");
                        }
                    } else if let Some(pos) = windows.iter().position(|w| w.name == payload) {
                        active_idx = pos;
                        let _ = send_frame(sys, conn, 0, b"");
                    } else {
                        let _ = send_frame(sys, conn, 1, b"window not found");
                    }
                    let _ = sys.close_fd(conn);
                }
                REQ_KILL_WIN => {
                    let target_pos = if payload.is_empty() {
                        Some(active_idx)
                    } else if let Ok(n) = core::str::from_utf8(&payload).unwrap_or("").parse::<usize>() {
                        windows.iter().position(|w| w.id == n)
                    } else {
                        windows.iter().position(|w| w.name == payload)
                    };
                    if let Some(pos) = target_pos {
                        let w = windows.remove(pos);
                        let _ = sys.kill_signal(w.child_pid, 15);
                        let _ = sys.close_fd(w.master_fd);
                        if active_idx >= windows.len() && !windows.is_empty() {
                            active_idx = windows.len() - 1;
                        }
                        let _ = send_frame(sys, conn, 0, b"");
                    } else {
                        let _ = send_frame(sys, conn, 1, b"window not found");
                    }
                    let _ = sys.close_fd(conn);
                }
                REQ_SEND_KEYS => {
                    if let Some(aw) = windows.get(active_idx) {
                        let _ = write_all_fd(sys, aw.master_fd, &payload);
                        let _ = send_frame(sys, conn, 0, b"");
                    } else {
                        let _ = send_frame(sys, conn, 1, b"no active window");
                    }
                    let _ = sys.close_fd(conn);
                }
                REQ_CAPTURE => {
                    if let Some(aw) = windows.get(active_idx) {
                        let clean = render_clean_capture(&aw.scrollback);
                        let _ = send_frame(sys, conn, 0, &clean);
                    } else {
                        let _ = send_frame(sys, conn, 1, b"no active window");
                    }
                    let _ = sys.close_fd(conn);
                }
                REQ_DETACH => {
                    if let Some(old_c) = attached_client.take() {
                        let _ = send_frame(sys, old_c, CLIENT_DETACH, b"");
                        let _ = sys.close_fd(old_c);
                    }
                    let _ = send_frame(sys, conn, 0, b"");
                    let _ = sys.close_fd(conn);
                }
                REQ_ATTACH => {
                    if let Some(old_c) = attached_client.take() {
                        let _ = send_frame(sys, old_c, CLIENT_DETACH, b"");
                        let _ = sys.close_fd(old_c);
                    }
                    let _ = sys.set_fd_nonblock(conn, false);
                    if let Some(aw) = windows.get(active_idx) {
                        let _ = send_frame(sys, conn, CLIENT_DATA, &aw.scrollback);
                    }
                    attached_client = Some(conn);
                }
                REQ_KILL_SERVER => {
                    for w in windows.drain(..) {
                        let _ = sys.kill_signal(w.child_pid, 15);
                        let _ = sys.close_fd(w.master_fd);
                    }
                    let _ = send_frame(sys, conn, 0, b"");
                    let _ = sys.close_fd(conn);
                    break;
                }
                _ => {
                    let _ = sys.close_fd(conn);
                }
            }
        }
    }

    if let Some(cfd) = attached_client {
        let _ = send_frame(sys, cfd, CLIENT_DETACH, b"");
        let _ = sys.close_fd(cfd);
    }
    let _ = sys.close_fd(lsock);
    let _ = sys.unlink(sock_path);
    0
}

fn wait_for_socket(sys: &mut dyn Sys, sock_path: &[u8]) -> Result<(), i32> {
    for _ in 0..100 {
        if let Ok(fd) = sys.unix_socket_connect(sock_path, 2) {
            let _ = sys.close_fd(fd);
            return Ok(());
        }
        let _ = sys.nanosleep(0, 10_000_000);
    }
    Err(110)
}

fn rpc_call(sys: &mut dyn Sys, sock_path: &[u8], kind: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), i32> {
    let fd = sys.unix_socket_connect(sock_path, 2)?;
    if let Err(e) = send_frame(sys, fd, kind, payload) {
        let _ = sys.close_fd(fd);
        return Err(e);
    }
    let res = recv_frame(sys, fd);
    let _ = sys.close_fd(fd);
    res
}

fn run_interactive_attach(sys: &mut dyn Sys, sock_path: &[u8], prefix_byte: u8) -> i32 {
    if !sys.is_tty(0) {
        emit_stderr(sys, b"Must be connected to a terminal.\n");
        return 1;
    }
    let Ok(fd) = sys.unix_socket_connect(sock_path, 2) else {
        emit_stderr(sys, b"Cannot connect to session socket.\n");
        return 1;
    };
    if send_frame(sys, fd, REQ_ATTACH, b"").is_err() {
        let _ = sys.close_fd(fd);
        return 1;
    }

    let saved_tio = sys.tcgetattr_fd(0).ok();
    if let Some(mut raw) = saved_tio {
        raw.c_iflag &= !(0x0400 | 0x0100 | 0x0080 | 0x0020);
        raw.c_oflag &= !0x0001;
        raw.c_lflag &= !(0x0008 | 0x0002 | 0x0001 | 0x8000);
        raw.c_cc[6] = 1; // VMIN
        raw.c_cc[5] = 0; // VTIME
        let _ = sys.tcsetattr_fd(0, false, &raw);
    }

    let mut prefix_armed = false;
    let mut in_buf = [0u8; 512];
    'attach_loop: loop {
        let mut fds = [(0i32, POLLIN, 0i16), (fd, POLLIN, 0i16)];
        let Ok(_) = sys.net_poll_fds(&mut fds, -1) else {
            break;
        };
        if (fds[1].2 & (POLLIN | POLLHUP | POLLERR)) != 0 {
            match recv_frame(sys, fd) {
                Ok((CLIENT_DATA, bytes)) => {
                    let _ = sys.write_stdout(&bytes);
                    let _ = sys.flush_stdout();
                }
                Ok((CLIENT_DETACH, _)) | Err(_) => break,
                _ => {}
            }
        }
        if (fds[0].2 & POLLIN) != 0 {
            match sys.read_stdin(&mut in_buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut forward = Vec::new();
                    for &b in &in_buf[..n] {
                        if prefix_armed {
                            prefix_armed = false;
                            if b == b'd' {
                                let _ = send_frame(sys, fd, CLIENT_DETACH, b"");
                                break 'attach_loop;
                            } else if b == b'c' {
                                let _ = send_frame(sys, fd, CLIENT_NEW_WIN, b"");
                            } else if b == b'n' {
                                let _ = send_frame(sys, fd, CLIENT_SELECT_WIN, b"next");
                            } else if b == b'p' {
                                let _ = send_frame(sys, fd, CLIENT_SELECT_WIN, b"prev");
                            } else if b.is_ascii_digit() {
                                let _ = send_frame(sys, fd, CLIENT_SELECT_WIN, &[b]);
                            } else if b == b'k' || b == b'&' {
                                let _ = send_frame(sys, fd, CLIENT_KILL_WIN, b"");
                            } else if b == prefix_byte {
                                forward.push(prefix_byte);
                            }
                        } else if b == prefix_byte {
                            prefix_armed = true;
                        } else {
                            forward.push(b);
                        }
                    }
                    if !forward.is_empty() && send_frame(sys, fd, CLIENT_DATA, &forward).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    if let Some(tio) = saved_tio {
        let _ = sys.tcsetattr_fd(0, true, &tio);
    }
    let _ = sys.close_fd(fd);
    0
}

fn mux_socket_dir(sys: &dyn Sys, base_var: Option<&[u8]>, suffix: &str) -> Vec<u8> {
    if let Some(v) = base_var.and_then(|k| sys.env_var(k)).filter(|v| !v.is_empty()) {
        return v;
    }
    format!("/tmp/rustbox-{suffix}-{}", sys.getuid()).into_bytes()
}

fn find_live_sessions(sys: &mut dyn Sys, dir: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut live = Vec::new();
    let mut dead = Vec::new();
    let Ok(mut ents) = sys.read_dir(dir) else {
        return (live, dead);
    };
    ents.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, _) in ents {
        if name == b"." || name == b".." {
            continue;
        }
        let mut p = dir.to_vec();
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(&name);
        if let Ok(fd) = sys.unix_socket_connect(&p, 2) {
            let _ = sys.close_fd(fd);
            live.push(name);
        } else {
            dead.push(name);
        }
    }
    (live, dead)
}

fn resolve_target_socket(sys: &mut dyn Sys, dir: &[u8], target: Option<&[u8]>) -> Option<Vec<u8>> {
    let (live, _) = find_live_sessions(sys, dir);
    let chosen = match target {
        None => live.into_iter().next()?,
        Some(t) => live
            .into_iter()
            .find(|n| n.as_slice() == t || n.ends_with(t) || n.split(|&b| b == b'.').nth(1) == Some(t))?,
    };
    let mut p = dir.to_vec();
    if !p.ends_with(b"/") {
        p.push(b'/');
    }
    p.extend_from_slice(&chosen);
    Some(p)
}

// ============================================================================
// screen
// ============================================================================

pub fn run_screen(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut detached_bg = false;
    let mut detached_fg = false;
    let mut list_only = false;
    let mut wipe_only = false;
    let mut reattach = false;
    let mut detach_remote = false;
    let mut session_name: Option<Vec<u8>> = None;
    let mut exec_x: Option<Vec<Vec<u8>>> = None;
    let mut cmd_args: Vec<Vec<u8>> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !cmd_args.is_empty() {
            cmd_args.push(a.to_vec());
            i += 1;
            continue;
        }
        match a {
            b"-h" | b"--help" => return write_stdout_checked(sys, program_name, SCREEN_HELP, 1).err().unwrap_or(0),
            b"-v" | b"--version" => return write_stdout_checked(sys, program_name, SCREEN_VERSION, 1).err().unwrap_or(0),
            b"-ls" | b"-list" => list_only = true,
            b"-wipe" => wipe_only = true,
            b"-r" | b"-R" | b"-x" => reattach = true,
            b"-d" => detach_remote = true,
            b"-D" => {
                detach_remote = true;
                detached_fg = true;
            }
            b"-m" => detached_bg = true,
            b"-S" => {
                if i + 1 >= args.len() {
                    return 1;
                }
                i += 1;
                session_name = Some(args[i].to_vec());
            }
            b"-X" => {
                exec_x = Some(args[i + 1..].iter().map(|v| v.to_vec()).collect());
                break;
            }
            _ if a.starts_with(b"-") && a.len() > 1 && !a.starts_with(b"--") => {
                for &ch in &a[1..] {
                    match ch {
                        b'd' => detach_remote = true,
                        b'D' => {
                            detach_remote = true;
                            detached_fg = true;
                        }
                        b'm' => detached_bg = true,
                        b'r' | b'R' | b'x' => reattach = true,
                        b'S' => {
                            if i + 1 < args.len() {
                                i += 1;
                                session_name = Some(args[i].to_vec());
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => cmd_args.push(a.to_vec()),
        }
        i += 1;
    }

    let sock_dir = mux_socket_dir(sys, Some(b"SCREENDIR"), "screen");
    if let Err(e) = ensure_secure_dir(sys, &sock_dir) {
        emit_stderr(sys, &format_error(program_name, Some(e), &sock_dir));
        return 1;
    }

    if list_only || wipe_only {
        let (live, dead) = find_live_sessions(sys, &sock_dir);
        if wipe_only {
            for d in &dead {
                let mut p = sock_dir.clone();
                if !p.ends_with(b"/") {
                    p.push(b'/');
                }
                p.extend_from_slice(d);
                if sys.stat(&p, false).map(|s| (s.mode & 0o170000) == 0o140000).unwrap_or(false) {
                    let _ = sys.unlink(&p);
                }
            }
        }
        if live.is_empty() && dead.is_empty() {
            let msg = format!("No Sockets found in {}.\n", String::from_utf8_lossy(&sock_dir));
            let _ = write_stdout_checked(sys, program_name, msg.as_bytes(), 1);
            return 1;
        }
        let mut out = String::from("There are screens on:\n");
        for s in &live {
            out.push_str(&format!("\t{}\t(Detached)\n", String::from_utf8_lossy(s)));
        }
        if !wipe_only {
            for d in &dead {
                out.push_str(&format!("\t{}\t(Dead ???)\n", String::from_utf8_lossy(d)));
            }
        }
        out.push_str(&format!("{} Sockets in {}.\n", live.len() + if wipe_only { 0 } else { dead.len() }, String::from_utf8_lossy(&sock_dir)));
        return write_stdout_checked(sys, program_name, out.as_bytes(), 1).err().unwrap_or(0);
    }

    if let Some(xcmd) = exec_x {
        let target = session_name.as_deref();
        let Some(sock) = resolve_target_socket(sys, &sock_dir, target) else {
            emit_stderr(sys, b"No screen session found.\n");
            return 1;
        };
        let Some(verb) = xcmd.first() else {
            return 1;
        };
        let res = match verb.as_slice() {
            b"stuff" => {
                let text = xcmd.get(1).map(|v| v.as_slice()).unwrap_or(b"");
                rpc_call(sys, &sock, REQ_SEND_KEYS, text)
            }
            b"hardcopy" => {
                let out_path = xcmd.get(1).map(|v| v.as_slice()).unwrap_or(b"hardcopy.0");
                let r = rpc_call(sys, &sock, REQ_CAPTURE, b"");
                if let Ok((0, ref data)) = r {
                    if let Ok(fd) = sys.open_create_mode(out_path, 0o644, true, false) {
                        let _ = write_all_fd(sys, fd, data);
                        let _ = sys.close_fd(fd);
                    }
                }
                r
            }
            b"quit" => rpc_call(sys, &sock, REQ_KILL_SERVER, b""),
            b"next" => rpc_call(sys, &sock, REQ_SELECT_WIN, b"next"),
            b"prev" => rpc_call(sys, &sock, REQ_SELECT_WIN, b"prev"),
            b"select" => rpc_call(sys, &sock, REQ_SELECT_WIN, xcmd.get(1).map(|v| v.as_slice()).unwrap_or(b"0")),
            b"screen" => {
                let mut pay = Vec::new();
                pay.extend_from_slice(&2u16.to_le_bytes());
                pay.extend_from_slice(b"sh");
                let rem = &xcmd[1..];
                pay.extend_from_slice(&(rem.len() as u16).to_le_bytes());
                for r in rem {
                    pay.extend_from_slice(&(r.len() as u16).to_le_bytes());
                    pay.extend_from_slice(r);
                }
                rpc_call(sys, &sock, REQ_NEW_WINDOW, &pay)
            }
            _ => {
                emit_stderr(sys, b"Unsupported screen -X command\n");
                return 1;
            }
        };
        return if matches!(res, Ok((0, _))) { 0 } else { 1 };
    }

    if reattach || (detach_remote && !detached_bg && !detached_fg) {
        let target = cmd_args.first().map(|v| v.as_slice()).or(session_name.as_deref());
        let Some(sock) = resolve_target_socket(sys, &sock_dir, target) else {
            emit_stderr(sys, b"There is no screen to be resumed.\n");
            return 1;
        };
        if detach_remote && !reattach {
            return if matches!(rpc_call(sys, &sock, REQ_DETACH, b""), Ok((0, _))) { 0 } else { 1 };
        }
        return run_interactive_attach(sys, &sock, 0x01);
    }

    if !(detached_bg || detached_fg) && !sys.is_tty(0) {
        emit_stderr(sys, b"Must be connected to a terminal.\n");
        return 1;
    }

    let sname = session_name.unwrap_or_else(|| format!("pts-{}", sys.getpid()).into_bytes());
    if !is_valid_mux_name(&sname) {
        emit_stderr(sys, b"screen: invalid session name\n");
        return 1;
    }
    let mut sock_path = sock_dir;
    if !sock_path.ends_with(b"/") {
        sock_path.push(b'/');
    }
    let full_sname = format!("{}.{}", sys.getpid(), String::from_utf8_lossy(&sname));
    sock_path.extend_from_slice(full_sname.as_bytes());
    let (rows, cols) = sys.tiocgwinsz_fd(0).unwrap_or((24, 80));

    match sys.fork_process() {
        Ok(0) => run_mux_server(sys, &sock_path, full_sname.as_bytes(), b"screen", &cmd_args, None, rows, cols),
        Ok(_) => {
            if wait_for_socket(sys, &sock_path).is_err() {
                return 1;
            }
            if detached_bg || detached_fg {
                0
            } else {
                run_interactive_attach(sys, &sock_path, 0x01)
            }
        }
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), b"fork"));
            1
        }
    }
}

// ============================================================================
// tmux
// ============================================================================

fn map_tmux_key(tok: &[u8]) -> Vec<u8> {
    match tok {
        b"Enter" | b"C-m" => vec![b'\r'],
        b"Tab" | b"C-i" => vec![b'\t'],
        b"Space" => vec![b' '],
        b"Escape" | b"C-[" => vec![0x1b],
        b"BSpace" => vec![0x7f],
        b"C-c" => vec![0x03],
        b"C-d" => vec![0x04],
        b"C-a" => vec![0x01],
        b"C-b" => vec![0x02],
        b"C-l" => vec![0x0c],
        b"C-z" => vec![0x1a],
        b"Up" => b"\x1b[A".to_vec(),
        b"Down" => b"\x1b[B".to_vec(),
        b"Right" => b"\x1b[C".to_vec(),
        b"Left" => b"\x1b[D".to_vec(),
        _ => tok.to_vec(),
    }
}

pub fn run_tmux(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut sock_label: &[u8] = b"default";
    let mut sock_path_override: Option<Vec<u8>> = None;
    let mut i = 0usize;

    while i < args.len() {
        let a = args[i];
        match a {
            b"-h" | b"--help" => return write_stdout_checked(sys, program_name, TMUX_HELP, 1).err().unwrap_or(0),
            b"-V" | b"--version" => return write_stdout_checked(sys, program_name, TMUX_VERSION, 1).err().unwrap_or(0),
            b"-L" => {
                if i + 1 >= args.len() {
                    return 1;
                }
                sock_label = args[i + 1];
                i += 2;
            }
            b"-S" => {
                if i + 1 >= args.len() {
                    return 1;
                }
                sock_path_override = Some(args[i + 1].to_vec());
                i += 2;
            }
            b"-f" => {
                if i + 1 >= args.len() {
                    return 1;
                }
                i += 2;
            }
            _ if !a.starts_with(b"-") => break,
            _ => {
                emit_stderr(sys, &format_error(program_name, None, a));
                return 1;
            }
        }
    }

    let sock_dir = format!("/tmp/rustbox-tmux-{}", sys.getuid()).into_bytes();
    let sock_path = if let Some(ov) = sock_path_override {
        if ov.is_empty() || ov.contains(&0) {
            emit_stderr(sys, b"tmux: invalid socket path\n");
            return 1;
        }
        ov
    } else {
        if !is_valid_mux_name(sock_label) {
            emit_stderr(sys, b"tmux: invalid socket name\n");
            return 1;
        }
        if let Err(e) = ensure_secure_dir(sys, &sock_dir) {
            emit_stderr(sys, &format_error(program_name, Some(e), &sock_dir));
            return 1;
        }
        let mut p = sock_dir;
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(sock_label);
        p
    };

    let subcmd = args.get(i).copied().unwrap_or(b"new-session");
    let rest = if i < args.len() { &args[i + 1..] } else { &[] };

    match subcmd {
        b"new-session" | b"new" => {
            let mut detach = false;
            let mut sname: &[u8] = b"0";
            let mut wname: &[u8] = b"sh";
            let mut start_dir: Option<&[u8]> = None;
            let mut rows = 24u16;
            let mut cols = 80u16;
            let mut j = 0usize;
            while j < rest.len() {
                match rest[j] {
                    b"-d" => detach = true,
                    b"-A" | b"-P" => {}
                    b"-s" if j + 1 < rest.len() => {
                        sname = rest[j + 1];
                        j += 1;
                    }
                    b"-n" if j + 1 < rest.len() => {
                        wname = rest[j + 1];
                        j += 1;
                    }
                    b"-c" if j + 1 < rest.len() => {
                        start_dir = Some(rest[j + 1]);
                        j += 1;
                    }
                    b"-x" if j + 1 < rest.len() => {
                        cols = core::str::from_utf8(rest[j + 1]).ok().and_then(|s| s.parse().ok()).unwrap_or(80);
                        j += 1;
                    }
                    b"-y" if j + 1 < rest.len() => {
                        rows = core::str::from_utf8(rest[j + 1]).ok().and_then(|s| s.parse().ok()).unwrap_or(24);
                        j += 1;
                    }
                    _ => break,
                }
                j += 1;
            }
            if !detach && !sys.is_tty(0) {
                emit_stderr(sys, b"open terminal failed: not a terminal\n");
                return 1;
            }
            let cmd_vec: Vec<Vec<u8>> = rest[j..].iter().map(|v| v.to_vec()).collect();
            match sys.fork_process() {
                Ok(0) => run_mux_server(sys, &sock_path, sname, wname, &cmd_vec, start_dir, rows, cols),
                Ok(_) => {
                    if wait_for_socket(sys, &sock_path).is_err() {
                        return 1;
                    }
                    if detach {
                        0
                    } else {
                        run_interactive_attach(sys, &sock_path, 0x02)
                    }
                }
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), b"fork"));
                    1
                }
            }
        }
        b"list-sessions" | b"ls" => match rpc_call(sys, &sock_path, REQ_INFO, b"") {
            Ok((0, data)) => write_stdout_checked(sys, program_name, &data, 1).err().unwrap_or(0),
            _ => {
                emit_stderr(sys, b"no server running\n");
                1
            }
        },
        b"has-session" | b"has" => match rpc_call(sys, &sock_path, REQ_INFO, b"") {
            Ok((0, _)) => 0,
            _ => 1,
        },
        b"attach-session" | b"attach" | b"a" => run_interactive_attach(sys, &sock_path, 0x02),
        b"detach-client" | b"detach" => {
            if matches!(rpc_call(sys, &sock_path, REQ_DETACH, b""), Ok((0, _))) { 0 } else { 1 }
        }
        b"send-keys" | b"send" => {
            let mut literal = false;
            let mut j = 0usize;
            while j < rest.len() {
                match rest[j] {
                    b"-l" => literal = true,
                    b"-t" if j + 1 < rest.len() => j += 1,
                    _ if rest[j].starts_with(b"-") => {}
                    _ => break,
                }
                j += 1;
            }
            let mut payload = Vec::new();
            for tok in &rest[j..] {
                if literal {
                    payload.extend_from_slice(tok);
                } else {
                    payload.extend_from_slice(&map_tmux_key(tok));
                }
            }
            if matches!(rpc_call(sys, &sock_path, REQ_SEND_KEYS, &payload), Ok((0, _))) {
                0
            } else {
                emit_stderr(sys, b"no server running\n");
                1
            }
        }
        b"capture-pane" | b"capturep" => match rpc_call(sys, &sock_path, REQ_CAPTURE, b"") {
            Ok((0, data)) => write_stdout_checked(sys, program_name, &data, 1).err().unwrap_or(0),
            _ => {
                emit_stderr(sys, b"no server running\n");
                1
            }
        },
        b"new-window" | b"neww" => {
            let mut wname: &[u8] = b"sh";
            let mut j = 0usize;
            while j < rest.len() {
                match rest[j] {
                    b"-n" if j + 1 < rest.len() => {
                        wname = rest[j + 1];
                        j += 1;
                    }
                    b"-t" if j + 1 < rest.len() => j += 1,
                    b"-d" => {}
                    _ => break,
                }
                j += 1;
            }
            let mut pay = Vec::new();
            pay.extend_from_slice(&(wname.len() as u16).to_le_bytes());
            pay.extend_from_slice(wname);
            let rem = &rest[j..];
            pay.extend_from_slice(&(rem.len() as u16).to_le_bytes());
            for r in rem {
                pay.extend_from_slice(&(r.len() as u16).to_le_bytes());
                pay.extend_from_slice(r);
            }
            if matches!(rpc_call(sys, &sock_path, REQ_NEW_WINDOW, &pay), Ok((0, _))) { 0 } else { 1 }
        }
        b"list-windows" | b"lsw" => match rpc_call(sys, &sock_path, REQ_LIST_WINDOWS, b"") {
            Ok((0, data)) => write_stdout_checked(sys, program_name, &data, 1).err().unwrap_or(0),
            _ => 1,
        },
        b"select-window" | b"selectw" => {
            let mut tgt: &[u8] = b"0";
            let mut j = 0usize;
            while j < rest.len() {
                if rest[j] == b"-t" && j + 1 < rest.len() {
                    tgt = rest[j + 1];
                    j += 2;
                } else {
                    tgt = rest[j];
                    break;
                }
            }
            let stripped = tgt.rsplit(|&b| b == b':').next().unwrap_or(tgt);
            if matches!(rpc_call(sys, &sock_path, REQ_SELECT_WIN, stripped), Ok((0, _))) { 0 } else { 1 }
        }
        b"kill-window" | b"killw" => {
            let mut tgt: &[u8] = b"";
            let mut j = 0usize;
            while j < rest.len() {
                if rest[j] == b"-t" && j + 1 < rest.len() {
                    tgt = rest[j + 1];
                    j += 2;
                } else {
                    j += 1;
                }
            }
            let stripped = tgt.rsplit(|&b| b == b':').next().unwrap_or(tgt);
            if matches!(rpc_call(sys, &sock_path, REQ_KILL_WIN, stripped), Ok((0, _))) { 0 } else { 1 }
        }
        b"kill-session" | b"kill-server" => {
            if matches!(rpc_call(sys, &sock_path, REQ_KILL_SERVER, b""), Ok((0, _))) { 0 } else { 1 }
        }
        _ => {
            emit_stderr(sys, &format_error(program_name, None, subcmd));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn screen_and_tmux_help_version_and_non_tty_guards() {
        let mut sys = MockSys::default();
        assert_eq!(run_screen(b"screen", &[b"--help"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("Use: screen"));

        sys.stdout.clear();
        assert_eq!(run_tmux(b"tmux", &[b"-V"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("tmux 3.4"));

        // Non-TTY attach must fail cleanly without blocking
        assert_eq!(run_screen(b"screen", &[], &mut sys), 1);
        assert_eq!(run_tmux(b"tmux", &[], &mut sys), 1);

        // Capture sanitization strips ANSI SGR/CSI and CR
        assert_eq!(render_clean_capture(b"\x1b[32mhello\x1b[0m\r\n"), b"hello\n");
    }
}
