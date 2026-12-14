//! Serialize local account changes with PID 1. Publish users last.
use alloc::{format, string::String, vec::Vec};
use linux::{
    fs::{self, File, OpenOptions, Path, PathBuf, fchown},
    io,
};
use rustbox_init_abi as linux;
use rustbox_init_core::accounts::Accounts;

pub fn read(path: &Path) -> io::Result<(String, Option<fs::Metadata>)> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(linux::O_NOFOLLOW | linux::O_NONBLOCK)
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
    let text = file.read_text((1 << 20) + 1)?;
    if text.len() > 1 << 20 {
        return Err(io::Error::other("account file exceeds 1 MiB"));
    }
    Ok((text, Some(meta)))
}

struct Pending(PathBuf);
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

pub fn update(
    etc: &Path,
    edit: impl FnOnce(Accounts) -> io::Result<(Accounts, Vec<PathBuf>)>,
) -> io::Result<()> {
    let lock = File::open(&etc)?;
    linux::flock_exclusive_nonblock(lock.as_raw_fd())?;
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
        originals.push((path, meta, mode, text.clone()));
        *field = text;
    }
    let (plan, homes) = edit(db)?;
    let mut pending = Vec::new();
    for ((path, old, default, original), text) in
        originals
            .into_iter()
            .zip([plan.gshadow, plan.group, plan.shadow, plan.passwd])
    {
        if text == original {
            continue;
        }
        if text.len() > 1 << 20 {
            return Err(io::Error::other("account file exceeds 1 MiB"));
        }
        let unique = linux::time::SystemTime::now()
            .duration_since(linux::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = path.with_extension(format!("rust-init-{unique}"));
        let file = OpenOptions::new()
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
