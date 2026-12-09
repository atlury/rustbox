// SPDX-License-Identifier: GPL-3.0-or-later
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![forbid(unsafe_code)]

use rustbox_sys::{AT_FDCWD, DD_O_APPEND, DD_O_CREAT, DD_O_EXCL, DD_O_NOFOLLOW, OsSys, Sys};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;

#[test]
fn opens_and_stats_relative_to_the_original_directory() {
    let root = std::env::temp_dir().join(format!("rustbox-openat-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let original = root.join("dir");
    let moved = root.join("moved");
    let raw = b"entry\xff";
    let name = OsStr::from_bytes(raw);
    fs::create_dir(&original).unwrap();
    fs::write(original.join(name), b"original").unwrap();
    symlink(name, original.join("link")).unwrap();

    let mut sys = OsSys::new();
    let dir = sys
        .open_dir_at(AT_FDCWD, original.as_os_str().as_bytes(), true)
        .unwrap();
    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    fs::write(original.join(name), b"replacement").unwrap();

    let mut names: Vec<_> = sys
        .read_dir_fd(dir)
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    names.sort();
    assert_eq!(names, [raw.to_vec(), b"link".to_vec()]);
    assert!(sys.read_dir_fd(dir).unwrap().is_empty());
    assert_eq!(sys.euidaccess_at(dir, raw, 4), Ok(()));
    assert_eq!(sys.euidaccess_at(dir, b"absent", 4), Err(2));
    let st = sys.fstat_at(dir, raw, true).unwrap();
    assert_eq!(st.size, 8);
    assert_eq!(
        sys.fstat_at(dir, b"link", false).unwrap().mode & 0o170000,
        0o120000
    );
    assert_eq!(sys.fstat_at(dir, b"link", true).unwrap().ino, st.ino);
    assert_eq!(sys.open_at_nofollow(dir, b"link", false), Err(40));
    assert_eq!(sys.open_dir_at(dir, raw, true), Err(20));
    assert_eq!(
        sys.openat_flags(dir, raw, 1, DD_O_CREAT | DD_O_EXCL, 0o600, true, true),
        Err(17)
    );
    let fd = sys
        .openat_flags(dir, raw, 1, DD_O_APPEND | DD_O_NOFOLLOW, 0, true, true)
        .unwrap();
    assert!(fd >= 3);
    sys.write_fd(fd, b"!").unwrap();
    sys.close_fd(fd).unwrap();
    sys.fchmod_at(dir, raw, 0o600).unwrap();
    assert_eq!(sys.fstat_at(dir, raw, true).unwrap().mode & 0o7777, 0o600);
    sys.unlink_at(dir, b"link", false).unwrap();
    assert!(!moved.join("link").is_symlink());
    assert_eq!(sys.unlink_at(dir, raw, true), Err(20));
    sys.close_fd(dir).unwrap();
    assert_eq!(fs::read(moved.join(name)).unwrap(), b"original!");
    assert_eq!(fs::read(original.join(name)).unwrap(), b"replacement");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn inherited_descriptors_report_linux_metadata() {
    use std::os::unix::fs::MetadataExt;
    let sys = OsSys::new();
    for fd in 0..=2 {
        let metadata = fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
        let st = sys.fstat_fd(fd).unwrap();
        assert_eq!(
            (st.dev, st.ino, st.nlink),
            (metadata.dev(), metadata.ino(), metadata.nlink())
        );
        assert_eq!(
            (st.mode, st.uid, st.gid),
            (metadata.mode(), metadata.uid(), metadata.gid())
        );
        assert_eq!(
            (st.rdev, st.blksize),
            (metadata.rdev(), metadata.blksize() as i64)
        );
    }
}
