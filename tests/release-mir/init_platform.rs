// Run inside a fresh Linux guest with ALPHA=original and ALPHABET=second.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{format, string::{String, ToString}, vec::Vec};
use core::time::Duration;
use rustbox_init_abi::{self as abi, fs, net::UnixDatagram, process::Command};
abi::init_entry!(run);

fn run(argv: Vec<String>) {
    assert_eq!(argv, ["/test", "arg one", ""]);
    let dir = "/tmp/platform";
    fs::create_dir_all("test/dir///").unwrap();
    let bytes: Vec<_> = (0..65537).map(|x| (x * 37) as u8).collect();
    fs::write("source", &bytes).unwrap();
    assert!(fs::copy("source", "test/twin").is_err());
    assert_eq!(fs::read("source").unwrap(), bytes);
    fs::write("test/dest", &bytes).unwrap();
    for n in [0, 1, 16383, 16384, 16385, 65537] {
        fs::write("input", &bytes[..n]).unwrap();
        fs::copy("input", "test/dest").unwrap();
        assert_eq!(fs::read("test/dest").unwrap(), bytes[..n]);
    }
    for (name, replace, expected) in [("twin", false, "twin"), ("dest", false, "twin"), ("dest", true, "dest")] {
        fs::symlink_pinned(name, "test/link", replace).unwrap();
        assert_eq!(fs::read_link("test/link").unwrap().as_ref(), expected.as_bytes());
        assert!(fs::symlink_metadata("test/link").unwrap().is_symlink());
        assert!(fs::metadata("test/link").unwrap().is_file());
        assert_eq!(fs::canonicalize("test/link").unwrap().as_ref(),
                   format!("{dir}/test/{expected}").as_bytes());
    }
    let mut names: Vec<_> = fs::read_dir("test").unwrap()
        .map(|e| e.unwrap().path().as_ref().to_vec()).collect();
    names.sort();
    assert_eq!(names, ["test/dest", "test/dir", "test/link", "test/twin"].map(str::as_bytes));
    fs::remove_dir_all("test").unwrap();
    assert!(!fs::Path::new("test").exists());
    assert_eq!(fs::read("source").unwrap(), bytes);

    assert_eq!(abi::env_var("ALPHA").unwrap(), "original");
    for stderr in [false, true] {
        let mut command = Command::new("sh");
        command.env("ALPHA", "override").env("PATH", "/absent:/bin").current_dir("/tmp");
        command.args(["-c", "printf '%s' \"$PWD:$ALPHA:$ALPHABET:$1\"; printf err >&2; exit 37", "probe", "a b"]);
        let out = command.capture(stderr).unwrap();
        assert_eq!(out.bytes, if stderr { "err" } else { "/tmp:override:second:a b" }.as_bytes());
        assert_eq!(out.status.code(), Some(37));
        assert_eq!(out.status.to_string(), "exit status 37");
    }
    assert!(Command::new("/missing").spawn().is_err());
    assert!(Command::new("/bin/sh").current_dir("/missing").spawn().is_err());
    assert_eq!(Command::new("/bin/sh").args(["-c", "exit 127"]).status().unwrap().code(), Some(127));
    assert_eq!(abi::env_var("ALPHA").unwrap(), "original");

    for _ in 0..2 {
        let listener = UnixDatagram::log_listener("log").unwrap();
        assert!(UnixDatagram::log_listener("log").is_err());
        let d = Duration::from_millis(25);
        listener.0.timeouts(d, d).unwrap();
        listener.0.nonblocking().unwrap();
        let mut buf = [0; 8];
        assert!(listener.recv(&mut buf).is_err());
        UnixDatagram::connect("log").unwrap().send(b"hello").unwrap();
        assert_eq!(listener.recv(&mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
    }
    assert!(UnixDatagram::log_listener("source").is_err());
    assert_eq!(fs::read("source").unwrap(), bytes);
    let (h, m, s) = abi::local_clock_hms().unwrap();
    assert!(h < 24 && m < 60 && s < 60);
    abi::write_raw_nonblock(1, b"init platform passed\n");
}
