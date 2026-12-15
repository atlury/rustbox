use crate::prelude::*;
/// tmpfiles.d equivalent — create/clean temporary files and directories at boot.
///
/// Reads /etc/tmpfiles.d/*.conf
/// Format (simplified subset of systemd-tmpfiles):
///   d /run/myapp 0755 root root -        # create directory
///   f /run/myapp/pid 0644 root root -     # create empty file
///   D /tmp/cache 0755 root root 7d        # create dir, clean files older than 7d
///   r /tmp/old-*                           # remove matching paths
///   L /var/run - - - - /run               # create symlink

use linux::fs::{Path, PathBuf};

/// Collect `*.conf` files across `dirs` in priority order (earlier directories mask
/// duplicate basenames from later directories) and return them sorted lexicographically
/// by basename (`00-base.conf` before `10-app.conf`).
fn collect_tmpfile_confs(dirs: &[&Path]) -> Vec<PathBuf> {
    let mut selected: Vec<(String, PathBuf)> = Vec::new();
    for dir in dirs {
        let Ok(entries) = linux::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.extension().is_some_and(|x| x == "conf") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Err(i) = selected.binary_search_by(|(k, _)| k.as_str().cmp(name)) {
                selected.insert(i, (name.to_string(), path));
            }
        }
    }
    selected.into_iter().map(|(_, p)| p).collect()
}

#[derive(Default)]
struct IdDbCache {
    passwd: Option<Option<String>>,
    group: Option<Option<String>>,
}

impl IdDbCache {
    fn db_text(&mut self, db_path: &str) -> Option<&str> {
        let slot = match db_path {
            "/etc/passwd" => &mut self.passwd,
            "/etc/group" => &mut self.group,
            _ => return None,
        };
        slot.get_or_insert_with(|| linux::fs::read_to_string(db_path).ok())
            .as_deref()
    }
}

pub fn process_tmpfiles() {
    let dirs = [
        Path::new("/etc/tmpfiles.d"),
        Path::new("/run/tmpfiles.d"),
        Path::new("/usr/lib/tmpfiles.d"),
    ];
    let mut cache = IdDbCache::default();

    for file in collect_tmpfile_confs(&dirs) {
        if let Ok(text) = linux::fs::read_to_string(&file) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Err(e) = process_tmpfile_line_with_cache(line, &mut cache) {
                    crate::logging::log(&format!(
                        "  WARNING: tmpfiles {}: {e}",
                        file.display()
                    ));
                }
            }
        }
    }
}

fn process_tmpfile_line_with_cache(line: &str, cache: &mut IdDbCache) -> Result<(), String> {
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
            use linux::fs::fchown;
            let uid = lookup_name_id("/etc/passwd", user, cache)?;
            let gid = lookup_name_id("/etc/group", group, cache)?;
            let dir = matches!(action, "d" | "D");
            let mut opts = linux::fs::OpenOptions::new();
            opts.custom_flags(crate::syscall::O_NOFOLLOW | crate::syscall::O_NONBLOCK);
            if dir {
                linux::fs::create_dir_all(path).map_err(|e| format!("mkdir {path}: {e}"))?;
                opts.read(true);
            } else {
                if let Some(parent) = linux::fs::Path::new(path).parent() {
                    linux::fs::create_dir_all(parent).map_err(|e| format!("mkdir {path}: {e}"))?;
                }
                opts.write(true).create_new(true).mode(0o600);
            }
            let (file, fresh) = match opts.open(path) {
                Ok(file) => (file, !dir),
                Err(e) if !dir && e.kind() == linux::io::ErrorKind::AlreadyExists => {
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
                file.set_len(0).and_then(|_| file.write_all(arg.as_bytes()))
                    .map_err(|e| format!("write {path}: {e}"))?;
            }
            fchown(&file, uid, gid).map_err(|e| format!("chown {path}: {e}"))?;
            if let Ok(m) = u32::from_str_radix(mode, 8) {
                file.set_permissions(linux::fs::Permissions::from_mode(m))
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
            // Create symlink pinned to parent dirfd: path → arg (`L+` replaces existing)
            if !arg.is_empty() {
                if let Some(parent) = linux::fs::Path::new(path).parent() {
                    let _ = linux::fs::create_dir_all(parent);
                }
                linux::fs::symlink_pinned(arg, path, action == "L+")
                    .map_err(|e| format!("symlink {path}: {e}"))?;
            }
        }
        "r" | "R" => {
            // Remove path (r = file only, R = recursive)
            if action == "R" {
                let _ = linux::fs::remove_dir_all(path);
            } else {
                let _ = linux::fs::remove_file(path);
            }
        }
        _ => {
            // Unknown action — skip silently
        }
    }

    Ok(())
}

/// [R2-19] Look up uid/gid by name from cached passwd/group
fn lookup_name_id(
    db_path: &str,
    name: &str,
    cache: &mut IdDbCache,
) -> Result<Option<u32>, String> {
    if name == "-" { return Ok(None); }
    if name == "root" { return Ok(Some(0)); }
    let id = name.parse().ok().or_else(|| {
        let text = match cache.db_text(db_path) {
            Some(s) => alloc::borrow::Cow::Borrowed(s),
            None => alloc::borrow::Cow::Owned(linux::fs::read_to_string(db_path).ok()?),
        };
        text.lines().find_map(|line| {
            let mut fields = line.split(':');
            if fields.next()? != name { return None; }
            fields.nth(1)?.parse().ok()
        })
    });
    id.filter(|n| *n != u32::MAX).map(Some).ok_or_else(|| format!("unknown owner or group: {name}"))
}

/// Remove files in directory older than max_age
fn clean_old_files(dir: &str, max_age: linux::time::Duration) {
    let Ok(entries) = linux::fs::read_dir(dir) else { return };
    let now = linux::time::SystemTime::now();

    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    if age > max_age {
                        if meta.is_dir() {
                            let _ = linux::fs::remove_dir_all(entry.path());
                        } else {
                            let _ = linux::fs::remove_file(entry.path());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
fn process_tmpfile_line(line: &str) -> Result<(), String> {
    let mut cache = IdDbCache::default();
    process_tmpfile_line_with_cache(line, &mut cache)
}

#[cfg(test)]
#[test]
fn tmpfiles_ownership_and_contents() {
    let path = linux::fs::Path::new(std::env::temp_dir().as_os_str().as_encoded_bytes()).join(format!("tmpfiles-{}", linux::process::id()));
    let root = linux::fs::metadata("/proc/self").unwrap().uid() == 0;
    let owner = if root { "410 411" } else { "- -" };
    for (action, data, want) in [("f", "first", "first"), ("f", "second", "first"), ("F", "new", "new")] {
        process_tmpfile_line(&format!("{action} {} 0640 {owner} - {data}", path.display())).unwrap();
        let meta = linux::fs::metadata(&path).unwrap();
        if root { assert_eq!((meta.uid(), meta.gid()), (410, 411)); }
        assert_eq!(meta.mode() & 0o777, 0o640);
        assert_eq!(linux::fs::read_to_string(&path).unwrap(), want);
    }
    linux::fs::remove_file(path).unwrap();
}

#[cfg(test)]
#[test]
fn tmpfiles_precedence_masks_duplicate_basenames_and_sorts_globally() {
    let root = linux::fs::Path::new(std::env::temp_dir().as_os_str().as_encoded_bytes()).join(format!("tmpfiles-prec-{}", linux::process::id()));
    let etc = root.join("etc");
    let run = root.join("run");
    let usr = root.join("usr");
    for d in [&etc, &run, &usr] {
        linux::fs::create_dir_all(d).unwrap();
    }
    linux::fs::write(usr.join("00-base.conf"), "# usr base\n").unwrap();
    linux::fs::write(usr.join("10-app.conf"), "# usr app\n").unwrap();
    linux::fs::write(run.join("10-app.conf"), "# run app\n").unwrap();
    linux::fs::write(run.join("20-runtime.conf"), "# run runtime\n").unwrap();
    linux::fs::write(etc.join("10-app.conf"), "# etc app\n").unwrap();
    linux::fs::write(etc.join("ignore.txt"), "# non-conf\n").unwrap();

    let got = collect_tmpfile_confs(&[etc.as_path(), run.as_path(), usr.as_path()]);
    assert_eq!(
        got,
        vec![
            usr.join("00-base.conf"),
            etc.join("10-app.conf"),
            run.join("20-runtime.conf"),
        ]
    );
    let _ = linux::fs::remove_dir_all(root);
}
