use crate::prelude::*;
/// Boot mode detection, overlay restore, and system setup.

use crate::config::Config;
static KERNEL_CMDLINE: linux::sync::Mutex<Option<&'static str>> = linux::sync::Mutex::new(None);

/// Cache one successful read for the lifetime of PID 1. Retry after procfs mounts.
pub fn kernel_cmdline() -> &'static str {
    let mut cached = KERNEL_CMDLINE.lock();
    if let Some(line) = *cached {return line;}
    let Ok(line) = linux::fs::read_to_string("/proc/cmdline") else {return ""};
    cached.insert(line.leak())
}

#[derive(Debug, Clone, PartialEq)]
pub enum BootMode {
    Diskless,   // RAM-based, apkovl commit
    System,     // Traditional disk install
    Erofs,      // EROFS + overlay appliance
}

/// [D6] Check for single-user / rescue mode from kernel cmdline.
/// If "single", "s", or "1" is present, drop to an interactive shell on a real
/// controlling TTY (`setsid` + `TIOCSCTTY`) while actively reaping ALL orphaned
/// grandchildren via `waitpid(-1, WNOHANG)` until the shell exits.
pub fn check_rescue_mode() -> bool {
    let cmdline = kernel_cmdline();

    let single = cmdline.split_whitespace().any(|p| matches!(p, "single" | "s" | "1"));

    if !single {
        return false;
    }

    crate::logging::log("Single-user mode requested. Dropping to rescue shell.");
    crate::logging::log("Type 'exit' to continue boot sequence.");

    let tty = crate::console::detect_interactive_tty();
    let tty_cstr = alloc::ffi::CString::new(tty.as_str()).ok();

    for shell in &[
        "/bin/brush",
        "/usr/bin/brush",
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
    ] {
        if !linux::fs::Path::new(shell).exists() {
            continue;
        }

        let child = spawn_rescue_shell(shell, tty_cstr.as_ref());
        match child {
            Ok(child) => {
                let shell_pid = child.id();
                crate::logging::log(&format!(
                    "Rescue shell '{shell}' started on {tty} (PID {shell_pid})"
                ));
                reap_until_pid_exits(shell_pid);
                crate::logging::log("Rescue shell exited. Resuming boot...");
                return true;
            }
            Err(e) => {
                crate::logging::log(&format!("WARNING: rescue shell '{shell}' failed: {e}"));
            }
        }
    }

    crate::logging::log("WARNING: no shell found for rescue mode");
    false
}

fn spawn_rescue_shell(
    shell: &str,
    tty_cstr: Option<&alloc::ffi::CString>,
) -> linux::io::Result<linux::process::Child> {
    if let Some(tty) = tty_cstr {
        let mut cmd = linux::process::Command::new(shell);
        cmd.arg("-l");
        crate::syscall::ChildSetup { tty: Some(tty.clone()), ..Default::default() }.apply(&mut cmd);
        if let Ok(child) = cmd.spawn() {
            return Ok(child);
        }
    }

    // Fallback if opening the TTY device fails: keep inherited stdio so admin isn't locked out.
    let mut cmd = linux::process::Command::new(shell);
    cmd.arg("-l");
    crate::syscall::ChildSetup::default().apply(&mut cmd);
    cmd.spawn()
}

/// Wait for `target_pid` while reaping ALL exited children and orphaned grandchildren,
/// and honoring SIGINT (Ctrl-Alt-Del) / SIGTERM immediately during rescue mode.
fn reap_until_pid_exits(target_pid: u32) {
    loop {
        if crate::signal::shutdown_requested() {
            let reboot = crate::signal::reboot_requested();
            crate::logging::log("Shutdown/reboot requested during rescue mode.");
            let _ = crate::syscall::kill_process(-(target_pid as i32), crate::syscall::SIGTERM);
            let _ = crate::syscall::kill_process(target_pid as i32, crate::syscall::SIGTERM);
            crate::shutdown::perform_pid1_shutdown(reboot);
        }

        let mut exited = false;
        loop {
            let mut status: i32 = 0;
            match crate::syscall::wait_for_pid(-1, &mut status, crate::syscall::WNOHANG) {
                Ok(pid) if pid > 0 => {
                    if pid as u32 == target_pid {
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
            break;
        }

        if let Some(rd_fd) = crate::signal::selfpipe_read_fd() {
            let mut fds = [crate::syscall::PollFd {
                fd: rd_fd,
                events: crate::syscall::POLLIN,
                revents: 0,
            }];
            let _ = crate::syscall::poll_fds(&mut fds, 1000);
            crate::signal::drain_selfpipe();
        } else {
            linux::time::sleep(linux::time::Duration::from_millis(50));
        }
    }
}

/// [D6] Check if verbose/debug output is requested via kernel cmdline
pub fn is_verbose() -> bool {
    let s = kernel_cmdline();
    s.contains("noquiet") || s.contains("debug_init")
}

/// Detect boot mode from kernel cmdline and /etc/init.toml
/// [L-05] Uses the same config parser as load_config for consistency
pub fn detect_boot_mode() -> BootMode {
    // Check config override first — use the full parser for consistency
    if let Ok(cfg) = crate::config::load_config("/etc/init.toml") {
        match cfg.boot_mode.as_str() {
            "diskless" => return BootMode::Diskless,
            "sys" => return BootMode::System,
            "erofs" => return BootMode::Erofs,
            _ => {} // "auto" falls through
        }
    }

    // Auto-detect from kernel cmdline
    let cmdline = kernel_cmdline();

    if cmdline.contains("overlayroot=erofs") || cmdline.contains("root=erofs") {
        return BootMode::Erofs;
    }

    // Check if root is tmpfs (diskless indicator)
    if let Ok(mounts) = linux::fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "/" {
                match parts[2] {
                    "tmpfs" | "ramfs" => return BootMode::Diskless,
                    "overlay" => {
                        // Check if lower is erofs
                        if line.contains("erofs") {
                            return BootMode::Erofs;
                        }
                        return BootMode::Diskless;
                    }
                    _ => return BootMode::System,
                }
            }
        }
    }

    BootMode::System
}

/// Restore overlay state from apkovl (diskless) or state tarball (erofs)
pub fn restore_overlay(mode: &BootMode) -> Result<(), String> {
    match mode {
        BootMode::Diskless => restore_apkovl(),
        BootMode::Erofs => restore_erofs_state(),
        BootMode::System => Ok(()),
    }
}

/// [D2] Mount boot media — scan block devices and mount to /media/<dev>.
/// All settings read from /etc/initramfs.conf — nothing hardcoded.
fn mount_boot_media() {
    // Trigger device discovery — mdev scans /sys and creates /dev nodes
    let _ = linux::process::Command::new("/sbin/mdev").arg("-s").status();

    // Read boot config from /etc/initramfs.conf
    let conf = load_initramfs_conf();

    let dev_patterns = conf.get("boot_devices");
    let fstypes = conf.get("boot_fstypes");
    let media_prefix = conf.get("media_prefix");

    // Log available block devices
    if let Ok(entries) = linux::fs::read_dir("/dev") {
        let devs: Vec<String> = entries.flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("sd") || n.starts_with("vd") || n.starts_with("mmcblk")
                    || n.starts_with("nvme") || n.starts_with("sr") || n.starts_with("loop")
                {
                    Some(n)
                } else {
                    None
                }
            })
            .collect();
        if !devs.is_empty() {
            crate::logging::log(&format!("  Block devices: {}", devs.join(", ")));
        } else {
            crate::logging::log("  No block devices found in /dev");
        }
    }

    for dev in dev_patterns.split_whitespace() {
        if !linux::fs::Path::new(dev).exists() {
            continue;
        }

        let name = dev.strip_prefix("/dev/").unwrap_or(dev);
        if name.contains("..") || name.contains('/') {
            continue;
        }
        let mount_point = format!("{media_prefix}/{name}");

        // Skip if already mounted
        if let Ok(mounts) = linux::fs::read_to_string("/proc/mounts") {
            if mounts.lines().any(|l| l.split_whitespace().nth(1) == Some(mount_point.as_str())) {
                continue;
            }
        }

        let _ = linux::fs::create_dir_all(&mount_point);

        // Try each filesystem type with its configured options
        for fstype in fstypes.split_whitespace() {
            let opts_key = format!("{fstype}_opts");
            let opts = conf.get(&opts_key);

            let output = linux::process::Command::new("/bin/mount")
                .args(["-t", fstype, "-o", &opts, dev, &mount_point])
                .capture(true);

            match output {
                Ok(o) if o.status.success() => {
                    crate::logging::log(&format!("  Mounted {dev} on {mount_point} ({fstype})"));
                    break;
                }
                Ok(o) => {
                    let err = String::from_utf8_lossy(&o.bytes);
                    crate::logging::log(&format!("  mount {dev} ({fstype}): {}", err.trim()));
                }
                Err(e) => {
                    crate::logging::log(&format!("  mount {dev}: {e}"));
                }
            }
        }
    }
}

/// Read /etc/initramfs.conf into a key-value map.
/// Returns defaults for any missing keys.
struct InitramfsConf {
    entries: alloc::collections::BTreeMap<String, String>,
}

impl InitramfsConf {
    fn get(&self, key: &str) -> String {
        if let Some(v) = self.entries.get(key) {
            return v.clone();
        }
        // Defaults — fallback if config is missing or incomplete
        match key {
            "boot_devices" => "/dev/mmcblk0p1 /dev/mmcblk1p1 /dev/sda1 /dev/sdb1 /dev/sda /dev/sdb /dev/nvme0n1p1 /dev/vda1 /dev/vda /dev/sr0".into(),
            "boot_fstypes" => "vfat ext4 ext2".into(),
            "media_prefix" => "/media".into(),
            "vfat_opts" => "ro,noatime,codepage=437,iocharset=iso8859-1".into(),
            "ext4_opts" => "ro,noatime".into(),
            "ext2_opts" => "ro,noatime".into(),
            "modloop_fstype" => "squashfs".into(),
            "modloop_opts" => "ro,loop".into(),
            "modloop_mount" => "/.modloop".into(),
            "modloop_prefix" => "modloop-".into(),
            "base_images" => "base.erofs base.sqfs base.squashfs".into(),
            "base_search" => "/media /boot".into(),
            "erofs_opts" => "ro,loop".into(),
            "overlay_tmpfs_opts" => "nosuid,nodev".into(),
            _ => "ro,noatime".into(),
        }
    }
}

fn load_initramfs_conf() -> InitramfsConf {
    let mut entries = alloc::collections::BTreeMap::new();

    for path in &["/etc/initramfs.conf", "/etc/mkinitfs/mkinitfs.conf"] {
        if let Ok(text) = linux::fs::read_to_string(path) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') { continue; }
                if let Some((k, v)) = line.split_once('=') {
                    let k = k.trim();
                    let v = v.trim().trim_matches('"');
                    if !k.is_empty() && !v.is_empty() {
                        entries.insert(k.to_string(), v.to_string());
                    }
                }
            }
            break; // Use first config found
        }
    }

    InitramfsConf { entries }
}

/// Find and extract hostname.apkovl.tar.gz from boot media
/// [D3] Scans all mounted media under /media/ dynamically, plus /boot
fn restore_apkovl() -> Result<(), String> {
    // First, mount any unmounted boot media
    mount_boot_media();

    let hostname = linux::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "localhost".into())
        .trim().to_string();

    // [D3] Dynamically scan all mounted media under /media/*
    let mut search_paths: Vec<String> = Vec::new();
    if let Ok(entries) = linux::fs::read_dir("/media") {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                search_paths.push(entry.path().to_string_lossy().to_string());
            }
        }
    }
    search_paths.push("/boot".into());

    // Also check apkovl= kernel parameter (Alpine-compatible)
    let cmdline = kernel_cmdline();
    let cmdline_apkovl = cmdline.split_whitespace()
        .find_map(|p| p.strip_prefix("apkovl="))
        .map(|s| s.to_string());

    // If apkovl= is an explicit path, try it first
    if let Some(ref explicit) = cmdline_apkovl {
        if !explicit.starts_with("http") && linux::fs::Path::new(explicit).exists() {
            crate::logging::log(&format!("  Restoring apkovl from {explicit} (cmdline)"));
            return extract_apkovl(explicit, None);
        }
    }

    // Scan media for *.apkovl.tar.gz matching hostname
    for base in &search_paths {
        // Try exact hostname match first
        let apkovl = format!("{}/{}.apkovl.tar.gz", base, hostname);
        if linux::fs::Path::new(&apkovl).exists() {
            crate::logging::log(&format!("  Restoring apkovl from {apkovl}"));
            return extract_apkovl(&apkovl, Some(base));
        }

        // Scan for any *.apkovl.tar.gz (fallback)
        if let Ok(entries) = linux::fs::read_dir(base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".apkovl.tar.gz") {
                    let path = entry.path().to_string_lossy().to_string();
                    crate::logging::log(&format!("  Restoring apkovl from {path}"));
                    return extract_apkovl(&path, Some(base));
                }
            }
        }
    }

    crate::logging::log("  No apkovl found (fresh boot)");
    Ok(())
}

/// Extract an apkovl tarball and optionally restore apk cache from the same media
fn extract_apkovl(apkovl: &str, media_base: Option<&str>) -> Result<(), String> {
    let status = linux::process::Command::new("tar")
        .args(["xzf", apkovl, "-C", "/"])
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !status.success() {
        return Err(format!("tar extraction failed for {apkovl}"));
    }

    // Check for .boot_repository marker — load apk cache
    if let Some(base) = media_base {
        let boot_repo = format!("{base}/.boot_repository");
        if linux::fs::Path::new(&boot_repo).exists() {
            restore_apk_cache(base)?;
        }
    }

    Ok(())
}

/// [D4] Mount modloop squashfs — provides kernel modules + firmware
/// Alpine stores modules in a squashfs image on the boot media.
pub fn mount_modloop() {
    // Get kernel release for module path matching
    let uname_r = linux::fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim().to_string();

    if uname_r.is_empty() {
        crate::logging::log("  WARNING: cannot determine kernel release for modloop");
        return;
    }

    let conf = load_initramfs_conf();
    let modloop_fstype = conf.get("modloop_fstype");
    let modloop_opts = conf.get("modloop_opts");
    let mount_point = conf.get("modloop_mount");
    let modloop_prefix = conf.get("modloop_prefix");

    // Search for modloop file on mounted media
    let mut modloop_path: Option<String> = None;

    // Check cmdline for explicit modloop= parameter
    let cmdline = kernel_cmdline();
    for param in cmdline.split_whitespace() {
        if let Some(path) = param.strip_prefix("modloop=") {
            if linux::fs::Path::new(path).exists() {
                modloop_path = Some(path.to_string());
            }
        }
    }

    // Scan media for modloop-* files
    if modloop_path.is_none() {
        let search_dirs = ["/media", "/boot"];
        for base in &search_dirs {
            if let Ok(entries) = linux::fs::read_dir(base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    // Check /media/<dev>/boot/ and /media/<dev>/ and /boot/
                    for candidate_dir in &[p.join("boot"), p.clone()] {
                        if candidate_dir.is_dir() {
                            if let Ok(files) = linux::fs::read_dir(candidate_dir) {
                                for f in files.flatten() {
                                    let name = f.file_name().to_string_lossy().to_string();
                                    if name.starts_with(&modloop_prefix) {
                                        modloop_path = Some(f.path().to_string_lossy().to_string());
                                        break;
                                    }
                                }
                            }
                        }
                        if modloop_path.is_some() { break; }
                    }
                    if modloop_path.is_some() { break; }
                }
            }
            if modloop_path.is_some() { break; }
        }
    }

    let Some(modloop) = modloop_path else {
        crate::logging::log("  No modloop found (modules in initramfs or on rootfs)");
        return;
    };

    crate::logging::log(&format!("  Mounting modloop: {modloop}"));

    let _ = linux::fs::create_dir_all(&mount_point);

    let status = linux::process::Command::new("/bin/mount")
        .args(["-t", &modloop_fstype, "-o", &modloop_opts, &modloop, &mount_point])
        .status();

    match status {
        Ok(s) if s.success() => {
            // Set up symlinks: /lib/modules → /.modloop/modules
            let modloop_modules = format!("{mount_point}/modules");
            if linux::fs::Path::new(&modloop_modules).is_dir() {
                // Remove existing /lib/modules if it's a symlink or empty dir
                let _ = linux::fs::remove_file("/lib/modules");
                let _ = linux::fs::remove_dir("/lib/modules");
                let _ = linux::fs::symlink(&modloop_modules, "/lib/modules");
                crate::logging::log("  Symlinked /lib/modules → /.modloop/modules");
            }

            // Firmware symlink: /lib/firmware → /.modloop/modules/firmware (if exists)
            let modloop_fw = format!("{modloop_modules}/firmware");
            if linux::fs::Path::new(&modloop_fw).is_dir() {
                let _ = linux::fs::remove_file("/lib/firmware");
                let _ = linux::fs::remove_dir("/lib/firmware");
                let _ = linux::fs::symlink(&modloop_fw, "/lib/firmware");
                crate::logging::log("  Symlinked /lib/firmware → /.modloop/modules/firmware");
            }

            crate::modules::ensure_index(&uname_r);
        }
        _ => {
            crate::logging::log(&format!("  WARNING: failed to mount modloop {modloop}"));
        }
    }
}

/// Restore packages from local apk cache (diskless mode)
fn restore_apk_cache(media: &str) -> Result<(), String> {
    let cache_dir = format!("{}/apks", media);
    if !linux::fs::Path::new(&cache_dir).is_dir() {
        return Ok(());
    }

    crate::logging::log(&format!("  Restoring packages from {cache_dir}"));

    // Symlink cache so zpk can find it
    let _ = linux::fs::create_dir_all("/etc/apk");
    let _ = linux::fs::symlink(&cache_dir, "/etc/apk/cache");

    // Run zpk to fix/install packages from cache
    let _ = linux::process::Command::new("/usr/bin/zpk")
        .args(["fix", "--force"])
        .status();

    Ok(())
}

/// [E1+E2] Set up EROFS/SquashFS base + overlayfs root.
/// Called early in boot when we detect EROFS mode and the overlay isn't already set up.
/// The kernel may have set up the overlay already (via root= cmdline), or we do it here.
pub fn setup_erofs_overlay() -> Result<(), String> {
    // Check if overlay is already mounted (kernel or initramfs did it)
    if let Ok(mounts) = linux::fs::read_to_string("/proc/mounts") {
        if mounts.lines().any(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            parts.len() >= 3 && parts[1] == "/" && parts[2] == "overlay"
        }) {
            crate::logging::log("  Overlay root already mounted");
            return Ok(());
        }
    }

    // Read config for base image names and search paths
    let conf = load_initramfs_conf();
    let base_images_str = conf.get("base_images");
    let base_search_str = conf.get("base_search");
    let erofs_opts = conf.get("erofs_opts");
    let overlay_tmpfs_opts = conf.get("overlay_tmpfs_opts");

    // Find the base image — check cmdline and known locations
    let cmdline = kernel_cmdline();
    let mut base_image: Option<String> = None;
    let mut base_fstype = "erofs";

    // Parse rootimage= or root_image= from cmdline
    for param in cmdline.split_whitespace() {
        if let Some(path) = param.strip_prefix("rootimage=")
            .or_else(|| param.strip_prefix("root_image="))
        {
            if linux::fs::Path::new(path).exists() {
                base_image = Some(path.to_string());
                if path.ends_with(".sqfs") || path.ends_with(".squashfs") {
                    base_fstype = "squashfs";
                }
            }
        }
    }

    // Scan media for base images using configured names and search paths
    if base_image.is_none() {
        mount_boot_media();
        // Build candidates from config: base_search × base_images
        let search_dirs: Vec<&str> = base_search_str.split_whitespace().collect();
        let image_names: Vec<&str> = base_images_str.split_whitespace().collect();
        let mut candidates: Vec<(String, String, &str)> = Vec::new();
        for dir in &search_dirs {
            for name in &image_names {
                let fstype = if name.contains("erofs") { "erofs" } else { "squashfs" };
                candidates.push((dir.to_string(), name.to_string(), fstype));
            }
        }

        for (search_base, filename, fstype) in &candidates {
            // Check direct path and subdirectories
            let direct = format!("{search_base}/{filename}");
            if linux::fs::Path::new(&direct).exists() {
                base_image = Some(direct);
                base_fstype = fstype;
                break;
            }
            // Check /media/<dev>/filename
            if let Ok(entries) = linux::fs::read_dir(search_base) {
                for entry in entries.flatten() {
                    let candidate = entry.path().join(filename);
                    if candidate.exists() {
                        base_image = Some(candidate.to_string_lossy().to_string());
                        base_fstype = fstype;
                        break;
                    }
                }
            }
            if base_image.is_some() { break; }
        }
    }

    let Some(image) = base_image else {
        return Err("EROFS mode: no base image found (base.erofs/base.sqfs)".into());
    };

    crate::logging::log(&format!("  Mounting base image: {image} ({base_fstype})"));

    // Mount base image
    let _ = linux::fs::create_dir_all("/base");
    let status = linux::process::Command::new("/bin/mount")
        .args(["-t", base_fstype, "-o", &erofs_opts, &image, "/base"])
        .status()
        .map_err(|e| format!("mount base: {e}"))?;
    if !status.success() {
        return Err(format!("failed to mount base image {image}"));
    }

    // Create tmpfs for overlay upper + work
    let _ = linux::fs::create_dir_all("/overlay");
    let _ = linux::process::Command::new("/bin/mount")
        .args(["-t", "tmpfs", "-o", &overlay_tmpfs_opts, "tmpfs", "/overlay"])
        .status();
    let _ = linux::fs::create_dir_all("/overlay/upper");
    let _ = linux::fs::create_dir_all("/overlay/work");

    // Mount overlayfs on /sysroot
    let _ = linux::fs::create_dir_all("/sysroot");
    let overlay_opts = "lowerdir=/base,upperdir=/overlay/upper,workdir=/overlay/work";
    let status = linux::process::Command::new("/bin/mount")
        .args(["-t", "overlay", "-o", overlay_opts, "overlay", "/sysroot"])
        .status()
        .map_err(|e| format!("mount overlay: {e}"))?;
    if !status.success() {
        return Err("failed to mount overlayfs".into());
    }

    crate::logging::log("  Overlay root mounted: /base (ro) + /overlay/upper (rw) → /sysroot");

    // [E3] pivot_root into /sysroot
    // Move current mounts into the new root so they remain accessible
    for dir in &["proc", "sys", "dev", "run", "tmp"] {
        let src = format!("/{dir}");
        let dst = format!("/sysroot/{dir}");
        let _ = linux::fs::create_dir_all(&dst);
        let _ = linux::process::Command::new("/bin/mount")
            .args(["--move", &src, &dst])
            .status();
    }
    // Move /overlay and /base into new root so overlay upper remains accessible
    let _ = linux::fs::create_dir_all("/sysroot/overlay");
    let _ = linux::process::Command::new("/bin/mount")
        .args(["--move", "/overlay", "/sysroot/overlay"])
        .status();
    let _ = linux::fs::create_dir_all("/sysroot/base");
    let _ = linux::process::Command::new("/bin/mount")
        .args(["--move", "/base", "/sysroot/base"])
        .status();

    // pivot_root: make /sysroot the new /, old root goes to /sysroot/oldroot
    let _ = linux::fs::create_dir_all("/sysroot/oldroot");
    let status = linux::process::Command::new("pivot_root")
        .args(["/sysroot", "/sysroot/oldroot"])
        .status();

    match status {
        Ok(s) if s.success() => {
            crate::logging::log("  pivot_root to /sysroot successful");
            // Clean up old root
            let _ = linux::process::Command::new("/bin/umount")
                .args(["-l", "/oldroot"])
                .status();
            let _ = linux::fs::remove_dir("/oldroot");
        }
        _ => {
            // pivot_root may not be available in minimal systems — fall back to chroot
            crate::logging::log("  WARNING: pivot_root failed, continuing in /sysroot");
        }
    }

    Ok(())
}

/// Restore state tarball for EROFS overlay mode
fn restore_erofs_state() -> Result<(), String> {
    // Find the overlay upper directory
    let upper = find_overlay_upper()?;
    let state_paths = [
        "/media/usb/state/current.tar.gz",
        "/boot/state/current.tar.gz",
        "/data/state/current.tar.gz",
    ];

    for path in &state_paths {
        if linux::fs::Path::new(path).exists() {
            crate::logging::log(&format!("  Restoring EROFS state from {path}"));
            let status = linux::process::Command::new("tar")
                .args(["xzf", path, "-C", &upper])
                .status()
                .map_err(|e| format!("tar: {e}"))?;
            if !status.success() {
                return Err(format!("state restore failed from {path}"));
            }
            return Ok(());
        }
    }

    crate::logging::log("  No EROFS state found (clean boot)");
    Ok(())
}

/// Find the overlay upper directory from /proc/mounts
pub fn find_overlay_upper() -> Result<String, String> {
    let mounts = linux::fs::read_to_string("/proc/mounts")
        .map_err(|e| format!("read /proc/mounts: {e}"))?;

    for line in mounts.lines() {
        if line.starts_with("overlay") || line.contains("overlay") {
            // Parse options: lowerdir=X,upperdir=Y,workdir=Z
            if let Some(opts) = line.split_whitespace().nth(3) {
                for opt in opts.split(',') {
                    if let Some(upper) = opt.strip_prefix("upperdir=") {
                        return Ok(upper.to_string());
                    }
                }
            }
        }
    }

    Err("no overlay mount found".into())
}

/// [D5] Generate default services when no init.toml or apkovl provides one.
/// This mirrors Alpine's default_boot_services injection in initramfs init.
pub fn inject_default_services(cfg: &mut crate::config::Config) {
    if !cfg.services.is_empty() {
        return; // Config already has services
    }

    crate::logging::log("  No services configured — injecting defaults");

    use crate::config::ServiceConfig;

    let defaults = [
        // sysinit — device setup
        ("mdev", "sysinit", "/sbin/mdev -s", true),
        ("mdev-hotplug", "sysinit", "/bin/sh -c 'echo /sbin/mdev > /proc/sys/kernel/hotplug'", true),
        ("hwclock", "sysinit", "/sbin/hwclock -s", true),
        // boot — logging + networking
        ("loopback", "boot", "/sbin/ip link set lo up", true),
        ("syslogd", "boot", "/sbin/syslogd -n", false),
        ("klogd", "boot", "/sbin/klogd -n", false),
        ("network", "boot", "/sbin/udhcpc -i eth0 -s /usr/share/udhcpc/default.script -q -b", true),
        // default — getty
        ("getty-tty1", "default", "/sbin/getty 38400 tty1", false),
    ];

    for (name, runlevel, exec, oneshot) in defaults {
        // Only add if the executable exists
        let cmd = exec.split_whitespace().next().unwrap_or("");
        if !cmd.is_empty() && !linux::fs::Path::new(cmd).exists() {
            continue;
        }

        let mut svc = ServiceConfig {
            name: name.into(),
            runlevel: runlevel.into(),
            exec: exec.into(),
            oneshot,
            restart: if oneshot { "never".into() } else { "always".into() },
            restart_delay: 1,
            restart_max_delay: 60,
            ..Default::default()
        };

        // klogd depends on syslogd
        if name == "klogd" {
            svc.depends = vec!["syslogd".into()];
        }
        if name == "network" {
            svc.depends = vec!["loopback".into()];
        }

        cfg.services.push(svc);
    }

    // If no getty exists (e.g., minimal rust-init + rustbox + brush/bash build rootfs),
    // supervise an interactive login shell directly on the detected controlling TTY.
    let has_console_login = cfg.services.iter().any(|s| s.name == "getty-tty1" || s.tty.is_some());
    if !has_console_login {
        for shell in &[
            "/bin/brush",
            "/usr/bin/brush",
            "/bin/bash",
            "/usr/bin/bash",
            "/bin/sh",
        ] {
            if linux::fs::Path::new(shell).exists() {
                cfg.services.push(ServiceConfig {
                    name: "shell-tty".into(),
                    runlevel: "default".into(),
                    exec: format!("{shell} -l"),
                    oneshot: false,
                    restart: "always".into(),
                    restart_delay: 1,
                    restart_max_delay: 5,
                    tty: Some("auto".into()),
                    ..Default::default()
                });
                break;
            }
        }
    }
}

/// System setup: hostname, sysctl, clock
pub fn system_setup(cfg: &Config) -> Result<(), String> {
    // Set hostname
    let hostname = if cfg.hostname.is_empty() {
        linux::fs::read_to_string("/etc/hostname")
            .unwrap_or_else(|_| "localhost".into())
            .trim().to_string()
    } else {
        cfg.hostname.clone()
    };

    crate::syscall::set_hostname(&hostname)
        .map_err(|e| format!("sethostname failed: {e}"))?;
    crate::logging::log(&format!("  Hostname: {hostname}"));

    // Apply files using the portable -p interface (BusyBox/Toybox/procps).
    // Vendor defaults are overridden by the same filename under /etc.
    for path in sysctl_files(linux::fs::Path::new("/")) {
        match linux::process::Command::new("/sbin/sysctl").arg("-p").arg(&path).status() {
            Ok(status) if status.success() => {},
            result => crate::logging::log(&format!("WARNING: sysctl {}: {result:?}", path.display())),
        }
    }

    // Set hardware clock
    if linux::fs::Path::new("/sbin/hwclock").exists() {
        let _ = linux::process::Command::new("/sbin/hwclock")
            .args(["-s"])
            .status();
    }

    Ok(())
}

fn sysctl_files(root: &linux::fs::Path) -> Vec<linux::fs::PathBuf> {
    let mut files = alloc::collections::BTreeMap::new();
    for dir in ["usr/lib/sysctl.d", "usr/local/lib/sysctl.d", "run/sysctl.d", "etc/sysctl.d"] {
        if let Ok(entries) = linux::fs::read_dir(root.join(dir)) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|ext| ext == "conf") {
                    files.insert(entry.file_name(), entry.path());
                }
            }
        }
    }
    let mut files: Vec<_> = files.into_values().filter(|p| p.is_file()).collect();
    let legacy = root.join("etc/sysctl.conf");
    if legacy.is_file() { files.push(legacy); }
    files
}

#[cfg(test)]
mod sysctl_tests {
    use crate::prelude::*;
    #[test]
    fn configuration_precedence_and_order() {
        let root = linux::fs::Path::new(std::env::temp_dir().as_os_str().as_encoded_bytes()).join(format!("rust-init-sysctl-{}", linux::process::id()));
        linux::fs::create_dir_all(root.join("usr/lib/sysctl.d")).unwrap();
        linux::fs::create_dir_all(root.join("etc/sysctl.d")).unwrap();
        for name in ["usr/lib/sysctl.d/10-first.conf", "usr/lib/sysctl.d/20-overridden.conf", "etc/sysctl.d/20-overridden.conf", "etc/sysctl.d/ignored.txt", "etc/sysctl.conf"] {
            linux::fs::write(root.join(name), b"# fixture").unwrap();
        }
        let paths = super::sysctl_files(&root);
        assert_eq!(paths, ["usr/lib/sysctl.d/10-first.conf", "etc/sysctl.d/20-overridden.conf", "etc/sysctl.conf"].map(|p| root.join(p)));
        linux::fs::remove_dir_all(root).unwrap();
    }
}
