//! Local system identities are prepared before services start. The boot root is trusted.
use crate::syscall;
use rustbox_init_core::accounts::Accounts;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

pub fn process_sysusers() {
    if let Err(e) = provision(Path::new("/")) {
        crate::logging::log(&format!("  WARNING: sysusers: {e}"));
    }
}

fn read(path: &Path) -> io::Result<(String, Option<fs::Metadata>)> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(syscall::O_NOFOLLOW | syscall::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((String::new(), None)),
        result => result?,
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other(
            "expected a single-link regular account file",
        ));
    }
    let mut text = String::new();
    file.take((1 << 20) + 1).read_to_string(&mut text)?;
    if text.len() > 1 << 20 {
        return Err(io::Error::other("account file exceeds 1 MiB"));
    }
    Ok((text, Some(meta)))
}

struct Pending(PathBuf);
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

fn provision(root: &Path) -> io::Result<()> {
    // Local files mask same-named vendor files. Apply in filename order.
    let mut files = BTreeMap::new();
    for dir in ["usr/lib/sysusers.d", "etc/sysusers.d"] {
        let entries = match fs::read_dir(root.join(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            if entry.path().extension().is_some_and(|x| x == "conf") {
                files.insert(entry.file_name(), entry.path());
            }
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    let mut declarations = String::new();
    for file in files.values() {
        declarations.push_str(&read(file)?.0);
        declarations.push('\n');
        if declarations.len() > 1 << 20 {
            return Err(io::Error::other("sysusers rules exceed 1 MiB"));
        }
    }
    let etc = root.join("etc");
    let lock = File::open(&etc)?;
    syscall::flock_exclusive_nonblock(lock.as_raw_fd())?;
    let mut db = Accounts::default();
    let mut originals = Vec::new();
    // Publish locked records and primary groups before making new users visible.
    for (name, field, mode) in [
        ("gshadow", &mut db.gshadow, 0o600),
        ("group", &mut db.group, 0o644),
        ("shadow", &mut db.shadow, 0o600),
        ("passwd", &mut db.passwd, 0o644),
    ] {
        let path = etc.join(name);
        let (text, meta) = read(&path)?;
        originals.push((path, meta, mode, text.len()));
        *field = text;
    }
    let start = db.passwd.len();
    let plan = db.plan(&declarations).map_err(io::Error::other)?;
    let homes: Vec<_> = plan.passwd[start..]
        .lines()
        .filter_map(|s| s.split(':').nth(5))
        .filter(|home| *home != "/")
        .map(|home| root.join(home.trim_start_matches('/')))
        .collect();
    let mut pending = Vec::new();
    for ((path, old, default, len), text) in
        originals
            .into_iter()
            .zip([plan.gshadow, plan.group, plan.shadow, plan.passwd])
    {
        // Every change in the planner inserts bytes. Preserve unchanged inode identities.
        if text.len() == len {
            continue;
        }
        if text.len() > 1 << 20 {
            return Err(io::Error::other("account file exceeds 1 MiB"));
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = path.with_extension(format!("rust-init-{unique}"));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        let temp = Pending(temp);
        file.write_all(text.as_bytes())?;
        let mode = if let Some(meta) = old {
            fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
            meta.mode() & 0o777
        } else {
            default
        };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        pending.push((temp, path));
    }
    for home in homes {
        fs::create_dir_all(home)?;
    }
    for (temp, path) in pending {
        let mut temp = temp;
        fs::rename(&temp.0, path)?;
        temp.0.clear();
        lock.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn precedence_modes_and_unchanged_inodes() {
        let root = crate::tests::temp_root("accounts");
        let etc = root.join("etc");
        let src = etc.join("sysusers.d/worker.conf");
        fs::create_dir_all(root.join("usr/lib/sysusers.d")).unwrap();
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(root.join("usr/lib/sysusers.d/worker.conf"), "u vendor 333").unwrap();
        fs::write(&src, "u service 123").unwrap();
        provision(&root).unwrap();
        let snapshot = || {
            ["passwd", "group", "shadow", "gshadow"].map(|n| {
                let f = etc.join(n);
                let st = f.metadata().unwrap();
                (st.ino(), st.mode() & 0o777, fs::read_to_string(f).unwrap())
            })
        };
        let original = snapshot();
        assert_eq!(original[0].2, "service:x:123:123::/:/sbin/nologin\n");
        assert_eq!([original[2].1, original[3].1], [0o600; 2]);
        provision(&root).unwrap();
        assert_eq!(snapshot(), original);
        fs::write(&src, "u another 456\nu collision 123").unwrap();
        assert!(provision(&root).is_err());
        assert_eq!(snapshot(), original);
        let lock = File::open(&etc).unwrap();
        syscall::flock_exclusive_nonblock(lock.as_raw_fd()).unwrap();
        fs::write(&src, "u another 456").unwrap();
        assert!(provision(&root).is_err());
        assert_eq!(snapshot(), original);
        drop(lock);
        fs::rename(etc.join("group"), etc.join("old")).unwrap();
        symlink("old", etc.join("group")).unwrap();
        assert!(provision(&root).is_err());
        assert_eq!(snapshot(), original);
        fs::remove_dir_all(root).unwrap();
    }
}
