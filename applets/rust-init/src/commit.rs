use crate::prelude::*;
/// Overlay commit/snapshot/rollback — the lbu equivalent.

use linux::fs::Path;

/// [L-09] Validate a name contains only safe characters
fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("name cannot be empty".into());
    }
    if name.contains('/') || name.contains("..") || name.contains('\0') || name.contains('\\') {
        return Err(format!("invalid name '{}': contains path separators", name));
    }
    Ok(())
}

/// [H-03] Validate overlay upper path is sane
fn validate_upper_path(path: &str) -> Result<(), String> {
    if path.is_empty() { return Err("empty overlay path".into()); }
    if !path.starts_with('/') { return Err(format!("overlay path not absolute: {path}")); }
    if path.contains("..") { return Err(format!("overlay path contains ..: {path}")); }
    // Check it's not a symlink
    if let Ok(meta) = linux::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("overlay path is a symlink: {path}"));
        }
    }
    Ok(())
}

/// Commit overlay upper to boot media as hostname.apkovl.tar.gz
pub fn cmd_commit(delete_old: bool, verbose: bool) -> Result<(), String> {
    // [L-08] Explicit handling: if no overlay, commit specified paths from /
    // [R6-04] Acquire exclusive lock via flock() — no TOCTOU race
    let lock_path = "/run/rust-init/commit.lock";
    let lock_file = linux::fs::OpenOptions::new()
        .create(true).write(true).open(lock_path)
        .map_err(|e| format!("open lock: {e}"))?;
    // flock(fd, LOCK_EX | LOCK_NB) — non-blocking exclusive lock
    let lock_fd = {
        lock_file.as_raw_fd()
    };
    if crate::syscall::flock_exclusive_nonblock(lock_fd).is_err() {
        return Err("another commit is in progress".into());
    }
    // Lock is held by the fd until lock_file is dropped (function exit)

    let upper = match crate::boot::find_overlay_upper() {
        Ok(u) => {
            validate_upper_path(&u)?;
            u
        }
        Err(_) => "/".into(), // sys mode: commit from root
    };

    let cfg = crate::config::load_config("/etc/init.toml").unwrap_or_default();
    let media = find_commit_media(&cfg.commit_media)?;

    let hostname = linux::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "localhost".into())
        .trim().to_string();

    let dest = format!("{}/{}.apkovl.tar.gz", media, hostname);

    // Backup existing
    if Path::new(&dest).exists() && cfg.commit_backup_limit > 0 {
        let ts = chrono_timestamp();
        let backup = format!("{}/{}.apkovl.{}.tar.gz", media, hostname, ts);
        let _ = linux::fs::rename(&dest, &backup);
        if verbose {
            eprintln!("  Backed up previous: {backup}");
        }

        // Enforce backup limit
        if delete_old {
            cleanup_old_backups(&media, &hostname, cfg.commit_backup_limit);
        }
    }

    // Build include/exclude args
    let include = if cfg.commit_include.is_empty() {
        vec!["/etc".to_string()]
    } else {
        cfg.commit_include.clone()
    };

    // Create the tarball
    // If overlay upper exists, tar from there (only changed files)
    // Otherwise tar from root (sys mode — commit specified paths)
    let source_dir = if upper != "/" && Path::new(&upper).is_dir() {
        upper.clone()
    } else {
        "/".into()
    };

    let mut args = vec!["czf".to_string(), dest.clone(), "-C".to_string(), source_dir];

    for path in &include {
        let clean = path.trim_start_matches('/');
        if !clean.is_empty() {
            args.push(clean.to_string());
        }
    }

    for path in &cfg.commit_exclude {
        let clean = path.trim_start_matches('/');
        if !clean.is_empty() {
            args.push("--exclude".into());
            args.push(clean.to_string());
        }
    }

    // [I-05] Sync filesystem before commit to ensure data is on disk
    let _ = linux::process::Command::new("/bin/sync").status();

    // [H-01] Run pre-commit hooks — only root-owned executables
    run_hooks("/etc/init.d/pre-commit.d");

    if verbose {
        eprintln!("  tar {}", args.join(" "));
    }

    let status = linux::process::Command::new("tar")
        .args(&args)
        .status()
        .map_err(|e| format!("tar: {e}"))?;

    if !status.success() {
        return Err("commit failed: tar returned non-zero".into());
    }

    // Run post-commit hooks
    run_hooks("/etc/init.d/post-commit.d");

    let size = linux::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    eprintln!("Committed to {} ({})", dest, human_bytes(size));

    Ok(())
}

/// Create a named snapshot
pub fn cmd_snapshot(name: &str) -> Result<(), String> {
    // [H-02] Validate snapshot name — no path traversal
    validate_name(name)?;
    let cfg = crate::config::load_config("/etc/init.toml").unwrap_or_default();
    let media = find_commit_media(&cfg.commit_media)?;
    let snapshot_dir = format!("{}/snapshots", media);
    let _ = linux::fs::create_dir_all(&snapshot_dir);

    let dest = format!("{}/{}.tar.gz", snapshot_dir, name);

    let upper = crate::boot::find_overlay_upper().unwrap_or_else(|_| "/".into());

    let status = linux::process::Command::new("tar")
        .args(["czf", &dest, "-C", &upper, "."])
        .status()
        .map_err(|e| format!("tar: {e}"))?;

    if !status.success() {
        return Err("snapshot failed".into());
    }

    let size = linux::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
    eprintln!("Snapshot '{}' saved ({})", name, human_bytes(size));
    Ok(())
}

/// Rollback — wipe overlay upper, optionally restore a snapshot
pub fn cmd_rollback(name: Option<&str>) -> Result<(), String> {
    // [H-02] Validate snapshot name if provided
    if let Some(n) = name { validate_name(n)?; }
    let upper = crate::boot::find_overlay_upper()?;
    validate_upper_path(&upper)?;

    if let Some(name) = name {
        let cfg = crate::config::load_config("/etc/init.toml").unwrap_or_default();
        let media = find_commit_media(&cfg.commit_media)?;
        let snapshot = format!("{}/snapshots/{}.tar.gz", media, name);

        if !Path::new(&snapshot).exists() {
            return Err(format!("snapshot '{}' not found", name));
        }

        // Wipe upper
        eprintln!("Wiping overlay...");
        wipe_dir(&upper)?;

        // Restore snapshot
        eprintln!("Restoring snapshot '{}'...", name);
        let status = linux::process::Command::new("tar")
            .args(["xzf", &snapshot, "-C", &upper])
            .status()
            .map_err(|e| format!("tar: {e}"))?;

        if !status.success() {
            return Err("rollback restore failed".into());
        }

        eprintln!("Rollback complete. Reboot to apply.");
    } else {
        // Just wipe — fresh state on reboot
        eprintln!("Wiping overlay (will boot clean)...");
        wipe_dir(&upper)?;
        eprintln!("Rollback complete. Reboot for clean state.");
    }

    Ok(())
}

/// Show files changed in overlay (diff from base)
pub fn cmd_diff() -> Result<(), String> {
    let upper = crate::boot::find_overlay_upper()?;

    fn walk(dir: &str, prefix: &str) {
        let Ok(entries) = linux::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = format!("{}/{}", prefix, name);
            let full = entry.path();

            if full.is_dir() && !full.is_symlink() {
                walk(&full.to_string_lossy(), &path);
            } else {
                println!("{path}");
            }
        }
    }

    walk(&upper, "");
    Ok(())
}

/// Find the commit media mount point
fn find_commit_media(configured: &str) -> Result<String, String> {
    if !configured.is_empty() && Path::new(configured).is_dir() {
        return Ok(configured.into());
    }

    // Search common locations
    for path in &["/media/usb", "/media/mmcblk0p1", "/media/sda1", "/boot"] {
        if Path::new(path).is_dir() {
            return Ok(path.to_string());
        }
    }

    Err("no commit media found. Configure commit.media in /etc/init.toml".into())
}

/// Wipe all contents of a directory without removing the directory itself
fn wipe_dir(dir: &str) -> Result<(), String> {
    let entries = linux::fs::read_dir(dir).map_err(|e| format!("{e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            linux::fs::remove_dir_all(&path).map_err(|e| format!("{e}"))?;
        } else {
            linux::fs::remove_file(&path).map_err(|e| format!("{e}"))?;
        }
    }
    Ok(())
}

/// Remove old backup apkovls beyond the limit
fn cleanup_old_backups(media: &str, hostname: &str, limit: usize) {
    let prefix = format!("{}.apkovl.", hostname);
    let Ok(entries) = linux::fs::read_dir(media) else { return };

    let current_ovl = format!("{hostname}.apkovl.tar.gz");
    let mut backups: Vec<(Option<linux::time::SystemTime>, String)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(&prefix) && name.ends_with(".tar.gz") && name != current_ovl {
                let path = e.path().to_string_lossy().to_string();
                let mtime = linux::fs::metadata(&path).and_then(|m| m.modified()).ok();
                Some((mtime, path))
            } else {
                None
            }
        })
        .collect();

    // [M-05] Sort by modification time (cached once per file), not filename.
    if backups.len() > limit {
        backups.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, old) in &backups[..backups.len() - limit] {
            let _ = linux::fs::remove_file(old);
        }
    }
}

/// [R2-03] Run hooks — only root-owned executable files
fn run_hooks(dir: &str) {
    let Ok(entries) = linux::fs::read_dir(dir) else { return };
    let mut scripts: Vec<String> = entries.flatten()
        .filter(|e| {
            // Only run files owned by root (uid 0)
            #[cfg(unix)]
            {
                if let Ok(meta) = e.metadata() {
                    return meta.uid() == 0 && meta.is_file();
                }
            }
            false
        })
        .map(|e| e.path().to_string_lossy().to_string())
        .collect();
    scripts.sort();
    for script in scripts {
        let _ = linux::process::Command::new("/bin/sh")
            .arg(&script)
            .status();
    }
}

fn chrono_timestamp() -> String {
    // Simple timestamp without chrono crate
    let secs = linux::time::SystemTime::now()
        .duration_since(linux::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

fn human_bytes(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        let tenths = ((bytes as u128 * 10 + 524_288) / 1_048_576) as u64;
        format!("{}.{} MB", tenths / 10, tenths % 10)
    } else if bytes >= 1024 {
        let tenths = (bytes * 10 + 512) / 1024;
        format!("{}.{} KB", tenths / 10, tenths % 10)
    } else {
        format!("{bytes} B")
    }
}
