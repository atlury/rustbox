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

    match action {
        "d" | "D" | "f" | "F" => {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
            let uid = lookup_name_id("/etc/passwd", user)?;
            let gid = lookup_name_id("/etc/group", group)?;
            let dir = matches!(action, "d" | "D");
            let mut opts = std::fs::OpenOptions::new();
            opts.custom_flags(crate::syscall::O_NOFOLLOW | crate::syscall::O_NONBLOCK);
            if dir {
                std::fs::create_dir_all(path).map_err(|e| format!("mkdir {path}: {e}"))?;
                opts.read(true);
            } else {
                if let Some(parent) = std::path::Path::new(path).parent() {
                    std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {path}: {e}"))?;
                }
                opts.write(true).create_new(true).mode(0o600);
            }
            let (mut file, fresh) = match opts.open(path) {
                Ok(file) => (file, !dir),
                Err(e) if !dir && e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let file = opts.create_new(false).open(path).map_err(|e| format!("open {path}: {e}"))?;
                    (file, false)
                }
                Err(e) => return Err(format!("open {path}: {e}")),
            };
            let meta = file.metadata().map_err(|e| e.to_string())?;
            if !(if dir { meta.is_dir() } else { meta.is_file() }) {
                return Err(format!("wrong tmpfile type: {path}"));
            }
            if fresh || action == "F" {
                use std::io::Write;
                file.set_len(0).and_then(|_| file.write_all(arg.as_bytes()))
                    .map_err(|e| format!("write {path}: {e}"))?;
            }
            fchown(&file, uid, gid).map_err(|e| format!("chown {path}: {e}"))?;
            if let Ok(m) = u32::from_str_radix(mode, 8) {
                file.set_permissions(std::fs::Permissions::from_mode(m))
                    .map_err(|e| format!("chmod {path}: {e}"))?;
            }
            // D = also clean old files
            if action == "D" && *age != "-" {
                if let Some(max_age) = crate::timer::parse_duration(age) {
                    clean_old_files(path, max_age);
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
fn lookup_name_id(db_path: &str, name: &str) -> Result<Option<u32>, String> {
    if name == "-" { return Ok(None); }
    if name == "root" { return Ok(Some(0)); }
    let id = name.parse().ok().or_else(|| {
        std::fs::read_to_string(db_path).ok()?.lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name { return None; }
            fields.nth(1)?.parse().ok()
        })
    });
    id.filter(|n| *n != u32::MAX).map(Some).ok_or_else(|| format!("unknown owner or group: {name}"))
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

#[cfg(test)]
#[test]
fn tmpfiles_ownership_and_contents() {
    use std::os::unix::fs::MetadataExt;
    let path = std::env::temp_dir().join(format!("tmpfiles-{}", std::process::id()));
    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    let owner = if root { "410 411" } else { "- -" };
    for (action, data, want) in [("f", "first", "first"), ("f", "second", "first"), ("F", "new", "new")] {
        process_tmpfile_line(&format!("{action} {} 0640 {owner} - {data}", path.display())).unwrap();
        let meta = path.metadata().unwrap();
        if root { assert_eq!((meta.uid(), meta.gid()), (410, 411)); }
        assert_eq!(meta.mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), want);
    }
    std::fs::remove_file(path).unwrap();
}
