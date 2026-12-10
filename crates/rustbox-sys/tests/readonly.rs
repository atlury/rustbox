// Run the production entry and input confinement in an expendable child.
use std::{env, fs::OpenOptions, process::Command};

#[test]
fn readonly_descriptors() {
    const CHILD: &str = "RUSTBOX_READONLY_TEST_CHILD";
    if env::var_os(CHILD).is_some() {
        rustbox_sys::init().unwrap();
        rustbox_sys::elf_input(b"-").unwrap();
        // fd 0 was intentionally supplied read/write by the parent.
        let byte = b'!';
        let denied = |rc: i32| {
            assert_eq!(rc, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        };
        unsafe {
            denied(libc::write(0, (&byte as *const u8).cast(), 1) as i32);
            denied(libc::ftruncate(0, 0));
            denied(libc::flock(0, libc::LOCK_EX | libc::LOCK_NB));
            denied(libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_WRITE,
                libc::MAP_SHARED,
                0,
                0,
            )
        };
        assert_eq!(ptr, libc::MAP_FAILED);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        unsafe { libc::_exit(0) }
    }
    let path = env::temp_dir().join(format!("nm-stdin-{}", std::process::id()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    file.set_len(4096).unwrap();
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", "readonly_descriptors", "--nocapture"])
        .env(CHILD, "1")
        .stdin(file)
        .status()
        .unwrap();
    assert!(status.success());
}
