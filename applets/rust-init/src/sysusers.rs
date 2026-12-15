//! Local system identities are prepared before services start. The boot root is trusted.
use crate::prelude::*;
#[path = "database.rs"]
mod database;
use database::read;
use linux::{
    fs::{self, Path, PathBuf},
    io,
};

pub fn process_sysusers() {
    if let Err(e) = provision(Path::new("/")) {
        crate::logging::log(&format!("  WARNING: sysusers: {e}"));
    }
}

fn provision(root: &Path) -> io::Result<()> {
    // Local files mask same-named vendor files. Apply in filename order.
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    for dir in ["usr/lib/sysusers.d", "etc/sysusers.d"] {
        let entries = match fs::read_dir(root.join(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|x| x == "conf") {
                let name = entry.file_name();
                match files.binary_search_by(|(k, _)| k.cmp(&name)) {
                    Ok(i) => files[i].1 = path,
                    Err(i) => files.insert(i, (name, path)),
                }
            }
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    let mut declarations = String::new();
    for (_, file) in &files {
        declarations.push_str(&read(file)?.0);
        declarations.push('\n');
        if declarations.len() > 1 << 20 {
            return Err(io::Error::other("sysusers rules exceed 1 MiB"));
        }
    }
    let etc = root.join("etc");
    database::update(&etc, |db| {
        let start = db.passwd.len();
        let plan = db.plan(&declarations).map_err(io::Error::other)?;
        let homes: Vec<_> = plan.passwd[start..]
            .lines()
            .filter_map(|s| s.split(':').nth(5))
            .filter(|home| *home != "/")
            .map(|home| root.join(home.trim_start_matches('/')))
            .collect();
        Ok((plan, homes))
    })
}

#[cfg(test)]
use crate::syscall;

#[cfg(test)]
use linux::fs::File;

#[cfg(test)]
mod tests {
    use super::*;
    use linux::fs::symlink;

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
                let st = fs::metadata(&f).unwrap();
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
