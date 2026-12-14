//! Run only as /init in a disposable initramfs with an initial console.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_init_abi::{self as abi, fs::OpenOptions, io::ErrorKind};

abi::init_entry!(run);

fn run(_: Vec<String>) {
    assert_eq!(abi::process::id(), 1);
    abi::close_fd(0).unwrap();
    let create = &mut OpenOptions::new();
    create.write(true).create_new(true).mode(0o600);
    let f = create.open("probe").unwrap();
    assert_eq!(f.as_raw_fd(), 0);
    assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o600);
    f.write_all(b"a").unwrap();
    drop(f);
    assert_eq!(
        create.open("probe").unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        OpenOptions::new().open("probe").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    OpenOptions::new()
        .append(true)
        .open("probe")
        .unwrap()
        .write_all(b"b")
        .unwrap();
    for n in 255..=257 {
        let mut p = alloc::vec![b'/'; n - 5];
        p.extend_from_slice(b"probe");
        let f = OpenOptions::new().read(true).open(&p).unwrap();
        assert_eq!(f.read_bytes(3).unwrap(), b"ab");
        p[n - 1] = 0;
        assert_eq!(create.open(&p).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    create
        .create_new(false)
        .truncate(true)
        .open("probe")
        .unwrap();
    assert!(abi::fs::read("probe").unwrap().is_empty());
    abi::write_raw_nonblock(1, b"RUSTBOX_OPTIONS_PASS\n");
    abi::park_forever();
}
