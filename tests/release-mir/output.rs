// Link the exact init ABI under test. No production fault hooks.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use rustbox_init_abi::{self as abi, io::print};
abi::init_entry!(run);

fn run(args: Vec<String>) {
    let size: usize = args[1].parse().unwrap();
    let text = "x".repeat(size);
    print(1, format_args!("{text}"));
    // Replacing the failed descriptor with a good one must not let a
    // later fragment appear after a missing prefix. Verify it is writable.
    abi::close_fd(1).unwrap();
    let file = abi::fs::OpenOptions::new().write(true).open("later").unwrap();
    assert_eq!(file.as_raw_fd(), 1);
    print(1, format_args!("suffix"));
    file.write_all(b"done").unwrap();
    print(2, format_args!("cleanup"));
}
