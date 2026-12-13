//! Rust host driver linked with the same Linux ABI as the installed commands.
#![forbid(unsafe_code)]
use rustbox_sys::{
    paths::Paths,
    stream::{self, ScratchSide},
};
use std::{
    env, fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
};

fn probe(mode: &str) -> Result<(), String> {
    rustbox_sys::init()?;
    if mode == "metadata" {
        let paths = Paths::confine()?;
        let name = paths.pin(b"link", false).unwrap();
        assert_eq!(name.target().unwrap(), b"input");
        assert_eq!(
            paths
                .pin(b"link", true)
                .unwrap()
                .metadata()
                .unwrap()
                .st_size,
            4
        );
        assert!(fs::File::open("input").is_err());
        assert!(fs::File::open("other").is_err());
    } else if mode == "listing" {
        let list = rustbox_sys::primitives::Listing::prepare(&[b"scratch"], true, false, true)?;
        assert_eq!(list.read_dir(b"scratch", false).unwrap().len(), 0);
        assert!(list.read_dir(b"scratch/..", false).is_err());
        assert!(list.stat(b"other", true).is_err());
        assert!(fs::File::open("input").is_err());
    } else if mode == "resize-race" {
        use rustbox_sys::primitives::{Access, Resize, Sys};
        let sys = Sys::confine(Access::NamedInputs)?;
        let mut batch = Resize::prepare(&[b"input", b"absent"], true)?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(b"R").unwrap();
        stdout.flush().unwrap();
        let mut reply = [0];
        std::io::stdin().read_exact(&mut reply).unwrap();
        sys.ftruncate_fd(batch.descriptor(0).unwrap(), 1).unwrap();
        assert!(batch.descriptor(1).is_err());
        batch.finish().unwrap();
    } else if mode == "resize" {
        let mut batch = rustbox_sys::primitives::Resize::prepare(&[b"input"], false)?;
        assert!(batch.descriptor(0).is_ok());
        assert!(batch.descriptor(1).is_err());
        assert!(fs::File::open("input").is_err());
        batch.finish().unwrap();
    } else {
        let (files, scratch) = stream::sort_inputs(&[b"input"], b"scratch")?;
        let mut buf = [0; 4];
        assert_eq!(files[0].open()?.read(&mut buf)?, 4);
        assert_eq!(&buf, b"data");
        let scratch = scratch?;
        for (side, msg) in [
            (ScratchSide::First, b"AAAA"),
            (ScratchSide::Second, b"BBBB"),
        ] {
            let mut end = 0;
            scratch.write_at(side, &mut end, msg)?;
            assert_eq!(end, 4);
        }
        for (side, msg) in [
            (ScratchSide::First, b"AAAA"),
            (ScratchSide::Second, b"BBBB"),
        ] {
            assert_eq!(scratch.read_at(side, 0, &mut buf)?, 4);
            assert_eq!(&buf, msg);
        }
        assert!(fs::File::open("other").is_err());
    }
    assert!(fs::read_dir(".").is_err());
    assert!(fs::File::create("scratch/visible").is_err());
    assert!(fs::OpenOptions::new().write(true).open("input").is_err());
    assert!(fs::rename("input", "moved").is_err());
    assert!(fs::remove_file("input").is_err());
    Ok(())
}
fn main() {
    if let Some(mode) = env::args().nth(1) {
        probe(&mode).unwrap();
        return;
    }
    let exe = env::current_exe().unwrap();
    let dir = env::temp_dir().join(format!("rb-primitive-confine-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join("scratch")).unwrap();
    fs::File::create(dir.join("input"))
        .unwrap()
        .write_all(b"data")
        .unwrap();
    fs::write(dir.join("other"), b"private").unwrap();
    std::os::unix::fs::symlink(Path::new("input"), dir.join("link")).unwrap();
    for mode in ["metadata", "sort", "listing", "resize"] {
        assert!(
            Command::new(&exe)
                .current_dir(&dir)
                .arg(mode)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(fs::read(dir.join("input")).unwrap(), b"data");
        assert_eq!(fs::read_dir(dir.join("scratch")).unwrap().count(), 0);
    }
    let mut child = Command::new(&exe)
        .current_dir(&dir)
        .arg("resize-race")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0];
    child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
    assert_eq!(ready, *b"R");
    fs::rename(dir.join("input"), dir.join("original")).unwrap();
    for name in ["input", "absent"] {
        std::os::unix::fs::symlink("other", dir.join(name)).unwrap();
    }
    child.stdin.take().unwrap().write_all(b"G").unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(fs::read(dir.join("original")).unwrap(), b"d");
    assert_eq!(fs::read(dir.join("other")).unwrap(), b"private");
    fs::remove_dir_all(dir).unwrap();
    println!("Metadata, sort, listing and resize confinement checks passed");
}
