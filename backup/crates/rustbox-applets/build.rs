// SPDX-License-Identifier: GPL-3.0-or-later
use rustbox_core::bzip2::{bzip2_compress, bzip2_decompress};
use std::{env, fs, io, path::Path};

fn pack(src: &Path, out: &Path) -> io::Result<()> {
    fs::create_dir_all(out)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = out.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            pack(&entry.path(), &target)?;
        } else {
            let plain = fs::read(entry.path())?;
            let compressed = bzip2_compress(&plain, 1);
            if bzip2_decompress(&compressed).as_deref() != Ok(plain.as_slice()) {
                return Err(io::Error::other(format!("invalid template encoding: {}", entry.path().display())));
            }
            fs::write(target.with_added_extension("bz2"), compressed)?;
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=assets");
    if env::var_os("CARGO_FEATURE_FAM_KERNEL_BUILD").is_some() {
        pack(Path::new("assets"), Path::new(&env::var_os("OUT_DIR").unwrap()))?;
    }
    Ok(())
}
