use crate::prelude::*;
/// Graceful shutdown — stop services, reap children, sync, bounded umount, remount RO, reboot(2).
/// [C-02] Uses raw kill syscall targeting specific PIDs, never kills PID 1.
/// PID 1 shutdown path returns `!` so init can NEVER exit main() and panic the kernel.

use linux::time::{Duration, Instant};

pub fn do_shutdown(reboot: bool) -> Result<(), String> {
    let pid = linux::process::id();

    if pid == 1 {
        perform_pid1_shutdown(reboot);
    } else {
        if reboot {
            crate::signal::trigger_reboot()?;
            eprintln!("Reboot requested.");
        } else {
            crate::signal::trigger_shutdown()?;
            eprintln!("Shutdown requested.");
        }
        Ok(())
    }
}

fn kallsyms_has_symbol(target: &[u8]) -> Result<bool, String> {
    let file = linux::fs::File::open("/proc/kallsyms").map_err(|e| e.to_string())?;
    let mut carry = Vec::with_capacity(256);
    let mut buf = [0u8; 8192];
    let matches_line = |line: &[u8]| -> bool {
        let mut cols = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|s| !s.is_empty());
        cols.nth(2) == Some(target)
    };
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == linux::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        let mut chunk = &buf[..n];
        if !carry.is_empty() {
            if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
                carry.extend_from_slice(&chunk[..nl]);
                if matches_line(&carry) {
                    return Ok(true);
                }
                carry.clear();
                chunk = &chunk[nl + 1..];
            } else {
                if carry.len() < 4096 {
                    carry.extend_from_slice(chunk);
                }
                continue;
            }
        }
        while let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            if matches_line(&chunk[..nl]) {
                return Ok(true);
            }
            chunk = &chunk[nl + 1..];
        }
        if !chunk.is_empty() && carry.len() < 4096 {
            carry.extend_from_slice(chunk);
        }
    }
    Ok(!carry.is_empty() && matches_line(&carry))
}

pub fn request_tryboot() -> Result<(), String> {
    if !linux::fs::read("/proc/device-tree/model")
        .is_ok_and(|model| model.starts_with(b"Raspberry Pi "))
    {
        return Err("tryboot requires Raspberry Pi firmware".into());
    }
    if !kallsyms_has_symbol(b"rpi_firmware_notify_reboot")? {
        return Err("running kernel lacks the Pi firmware tryboot callback".into());
    }
    let dir = linux::fs::Path::new("/run/rust-init");
    // Root owns /run/rust-init; unprivileged users receive EACCES here.
    linux::fs::write(dir.join("tryboot"), b"0 tryboot").map_err(|e| e.to_string())?;
    match crate::signal::send_control_request("reboot") {
        Ok(_) => {}
        Err(crate::signal::ControlError::Rejected(msg)) => {
            let _ = linux::fs::remove_file(dir.join("tryboot"));
            return Err(msg);
        }
        Err(crate::signal::ControlError::Unavailable(_)) => {
            linux::fs::write(dir.join("reboot"), b"").map_err(|e| e.to_string())?;
            linux::fs::write(dir.join("shutdown"), b"").map_err(|e| e.to_string())?;
        }
    }
    eprintln!("Pi trial reboot requested.");
    Ok(())
}

/// Complete PID 1 shutdown sequence. Never returns — invokes `reboot(2)` directly
/// after `sync()`, bounded `umount`, and root read-only remount, falling back to
/// `HALT` and `pause()`.
pub fn perform_pid1_shutdown(reboot: bool) -> ! {
    crate::watchdog::tick();
    let trial = reboot
        && linux::fs::read_to_string("/run/rust-init/tryboot")
            .ok()
            .as_deref()
            == Some("0 tryboot");
    let _ = linux::fs::remove_file("/run/rust-init/tryboot");

    crate::logging::log("Shutdown sequence starting...");

    // Phase 1: Send SIGTERM + SIGCONT to all remaining user processes except PID 1.
    crate::logging::log("  Sending SIGTERM to remaining processes...");
    signal_all_except_self(crate::syscall::SIGTERM);
    signal_all_except_self(crate::syscall::SIGCONT);
    reap_remaining_until(Duration::from_secs(5), None);
    crate::watchdog::tick();

    // Phase 2: Send SIGKILL via a forked helper so D-state tasks cannot block PID 1,
    // and wait for/reap the helper before spawning umount so it cannot race umount.
    crate::logging::log("  Sending SIGKILL to remaining processes...");
    let helper_pid = crate::syscall::fork_sigkill_all();
    reap_remaining_until(Duration::from_secs(1), helper_pid);
    if let Some(pid) = helper_pid {
        let _ = crate::syscall::kill_process(pid, crate::syscall::SIGKILL);
        reap_remaining_until(Duration::from_millis(200), None);
    }
    crate::watchdog::tick();

    // Phase 3: Pet hardware watchdog before blocking sync, bounded umount (5s max),
    // direct MS_REMOUNT|MS_RDONLY on '/', final sync.
    crate::logging::log("  Syncing filesystems...");
    crate::watchdog::force_pet();
    crate::syscall::sync_filesystems();

    crate::logging::log("  Unmounting filesystems...");
    crate::logging::release_for_shutdown();
    run_bounded_umount(Duration::from_secs(5));
    let _ = crate::syscall::remount_root_ro();
    crate::watchdog::force_pet();
    crate::syscall::sync_filesystems();

    // Phase 4: Invoke kernel reboot(2) directly — never exec binaries after umount.
    if reboot {
        crate::logging::log("Rebooting...");
        if trial {
            if let Err(e) = crate::syscall::reboot_tryboot() {
                crate::logging::log(&format!(
                    "WARNING: tryboot failed ({e}), falling back to restart"
                ));
            }
        }
        if let Err(e) = crate::syscall::reboot_system(crate::syscall::RebootMode::Restart) {
            crate::logging::log(&format!("ERROR: reboot(RESTART) failed: {e}"));
        }
    } else {
        crate::logging::log("Powering off...");
        if let Err(e) = crate::syscall::reboot_system(crate::syscall::RebootMode::PowerOff) {
            crate::logging::log(&format!("ERROR: reboot(POWER_OFF) failed: {e}"));
        }
    }

    // Safety net: if reboot(2) failed or returned (e.g., container without CAP_SYS_BOOT),
    // try HALT and then park forever so PID 1 never exits main() and panics the kernel.
    let _ = crate::syscall::reboot_system(crate::syscall::RebootMode::Halt);
    crate::logging::log("System halted; parking PID 1.");
    crate::syscall::park_forever();
}

fn run_bounded_umount(timeout: Duration) {
    let Some(tool) = ["/usr/bin/umount", "/bin/umount"].into_iter()
        .find(|path| linux::fs::Path::new(path).is_file()) else { return };
    let Ok(child) = linux::process::Command::new(tool).args(["-a", "-r"]).spawn() else {
        crate::logging::log("  WARNING: umount could not start");
        return;
    };
    let pid = child.id() as i32;
    let deadline = Instant::now() + timeout;
    loop {
        crate::watchdog::tick();
        let mut exited = false;
        loop {
            let mut status: i32 = 0;
            match crate::syscall::wait_for_pid(-1, &mut status, crate::syscall::WNOHANG) {
                Ok(reaped) if reaped > 0 => {
                    if reaped == pid {
                        if status != 0 {
                            crate::logging::log("  WARNING: umount -a -r failed");
                        } else {
                            crate::logging::log("  Unmount helper completed");
                        }
                        exited = true;
                    }
                }
                Ok(_) => break,
                Err(ref e) if e.raw_os_error() == Some(10 /* ECHILD */) => {
                    exited = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if exited {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            crate::logging::log("  WARNING: umount -a -r timed out; force-killing and continuing");
            let _ = crate::syscall::kill_process(pid, crate::syscall::SIGKILL);
            reap_remaining_until(Duration::from_millis(200), None);
            return;
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, 200) as i32;
        wait_poll(rem_ms);
    }
}

/// Actively reap children via `waitpid(-1, WNOHANG)` + self-pipe `poll` until either
/// no user children remain (`ECHILD`) or `timeout` elapses.
fn reap_remaining_until(timeout: Duration, wait_helper: Option<i32>) {
    let deadline = Instant::now() + timeout;
    let mut helper_exited = wait_helper.is_none();
    loop {
        crate::watchdog::tick();
        let mut saw_echild = false;
        loop {
            let mut status: i32 = 0;
            match crate::syscall::wait_for_pid(-1, &mut status, crate::syscall::WNOHANG) {
                Ok(pid) if pid > 0 => {
                    if Some(pid) == wait_helper {
                        helper_exited = true;
                    }
                }
                Ok(_) => break,
                Err(ref e) if e.raw_os_error() == Some(10 /* ECHILD */) => {
                    saw_echild = true;
                    helper_exited = true;
                    break;
                }
                Err(_) => break,
            }
        }

        if saw_echild && helper_exited {
            break;
        }

        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, 200) as i32;
        wait_poll(rem_ms);
    }
}

fn wait_poll(timeout_ms: i32) {
    if let Some(rd_fd) = crate::signal::selfpipe_read_fd() {
        let mut pfd = [crate::syscall::PollFd {
            fd: rd_fd,
            events: crate::syscall::POLLIN,
            revents: 0,
        }];
        let _ = crate::syscall::poll_fds(&mut pfd, timeout_ms);
        crate::signal::drain_selfpipe();
    } else {
        linux::time::sleep(Duration::from_millis(timeout_ms.max(10) as u64));
    }
}

/// [C-02] Send signal to all processes except PID 1 and kernel threads.
/// As PID 1, `kill(-1, sig)` atomically signals every user process in the namespace
/// while Linux guarantees PID 1 and kernel threads (`PF_KTHREAD`) are never signaled,
/// closing any fork-during-`/proc`-scan race. Non-PID-1 test invocations fall back to `/proc`.
fn signal_all_except_self(sig: i32) {
    let my_pid = linux::process::id();
    if my_pid == 1 {
        let _ = crate::syscall::kill_process(-1, sig);
        return;
    }

    let Ok(entries) = linux::fs::read_dir("/proc") else {
        return;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else { continue };

        // Skip PID 1, PID 0 (kernel), kernel threads (PID 2 = kthreadd), and ourselves.
        if pid <= 2 || pid == my_pid || pid > i32::MAX as u32 {
            continue;
        }

        crate::supervisor::sys_kill(pid as i32, sig);
    }
}
