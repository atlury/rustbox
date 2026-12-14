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
