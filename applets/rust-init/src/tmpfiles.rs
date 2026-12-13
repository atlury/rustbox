/// tmpfiles.d equivalent — create/clean temporary files and directories at boot.
///
/// Reads /etc/tmpfiles.d/*.conf
/// Format (simplified subset of systemd-tmpfiles):
///   d /run/myapp 0755 root root -        # create directory
///   f /run/myapp/pid 0644 root root -     # create empty file
///   D /tmp/cache 0755 root root 7d        # create dir, clean files older than 7d
///   r /tmp/old-*                           # remove matching paths
///   L /var/run - - - - /run               # create symlink

pub fn process_tmpfiles() {
    let dirs = ["/etc/tmpfiles.d", "/usr/lib/tmpfiles.d"];

    for dir in &dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        let mut files: Vec<String> = entries.flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "conf"))
            .map(|e| e.path().to_string_lossy().to_string())
            .collect();
        files.sort();

        for file in files {
            if let Ok(text) = std::fs::read_to_string(&file) {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Err(e) = process_tmpfile_line(line) {
                        crate::logging::log(&format!("  WARNING: tmpfiles {file}: {e}"));
                    }
                }
            }
        }
    }
}

fn process_tmpfile_line(line: &str) -> Result<(), String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err("too few fields".into());
    }

    let action = parts[0];
    let path = parts[1];
    let mode = parts.get(2).unwrap_or(&"0755");
    let user = parts.get(3).unwrap_or(&"root");
    let group = parts.get(4).unwrap_or(&"root");
    let age = parts.get(5).unwrap_or(&"-");
    let arg = parts.get(6).unwrap_or(&"");

    // [R2-19] Helper to apply chown via raw syscall
    let apply_chown = |path: &str, user: &str, group: &str| {
        let uid = lookup_name_id("/etc/passwd", user).unwrap_or(0);
        let gid = lookup_name_id("/etc/group", group).unwrap_or(0);
        if uid != 0 || gid != 0 {
            // [R6-10] Skip chown if path contains null bytes (would chown wrong path)
            let Ok(c_path) = std::ffi::CString::new(path) else { return };
            let _ = crate::syscall::chown_path(&c_path, uid, gid);
        }
    };

    match action {
        "d" | "D" => {
            std::fs::create_dir_all(path).map_err(|e| format!("mkdir {path}: {e}"))?;
            if let Ok(m) = u32::from_str_radix(mode, 8) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(m));
                }
            }
            apply_chown(path, user, group);
            // D = also clean old files
            if action == "D" && *age != "-" {
                if let Some(max_age) = crate::timer::parse_duration(age) {
                    clean_old_files(path, max_age);
                }
            }
        }
        "f" | "F" => {
            // Create empty file (or truncate if F)
            if let Some(parent) = std::path::Path::new(path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if action == "F" || !std::path::Path::new(path).exists() {
                std::fs::write(path, arg.as_bytes())
                    .map_err(|e| format!("create {path}: {e}"))?;
            }
            if let Ok(m) = u32::from_str_radix(mode, 8) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(m));
                }
            }
        }
        "L" | "L+" => {
            // Create symlink: path → arg
            if !arg.is_empty() {
                let _ = std::fs::remove_file(path);
                std::os::unix::fs::symlink(arg, path)
                    .map_err(|e| format!("symlink {path}: {e}"))?;
            }
        }
        "r" | "R" => {
            // Remove path (r = file only, R = recursive)
            if action == "R" {
                let _ = std::fs::remove_dir_all(path);
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
        _ => {
            // Unknown action — skip silently
        }
    }

    Ok(())
}

/// [R2-19] Look up uid/gid by name from passwd/group
fn lookup_name_id(db_path: &str, name: &str) -> Option<u32> {
    if name == "-" || name == "root" { return Some(0); }
    let text = std::fs::read_to_string(db_path).ok()?;
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 3 && fields[0] == name {
            return fields[2].parse().ok();
        }
    }
    // Try parsing as numeric
    name.parse().ok()
}

/// Remove files in directory older than max_age
fn clean_old_files(dir: &str, max_age: std::time::Duration) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let now = std::time::SystemTime::now();

    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age > max_age {
                        if meta.is_dir() {
                            let _ = std::fs::remove_dir_all(entry.path());
                        } else {
                            let _ = std::fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
    }
}
