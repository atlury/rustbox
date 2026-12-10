//! Compare the installed size command against GNU size on real Kbuild products.
#![forbid(unsafe_code)]

use std::{env, fs, path::Path, process::Command};

fn main() {
    let [candidate, output] = env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("usage: kernel-size INSTALLED_SIZE KBUILD_DIR");
    let root = Path::new(&output);
    let scratch = env::temp_dir().join(format!("rustbox-size-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let archive = scratch.join("fixture.a");
    assert!(
        Command::new("ar")
            .current_dir(root)
            .arg("rcs")
            .arg(&archive)
            .args(["init/main.o", "kernel/fork.o"])
            .status()
            .unwrap()
            .success()
    );
    let archive = archive.to_str().unwrap();
    for args in [
        vec!["vmlinux"],
        vec!["-Bdt", "init/main.o", "kernel/fork.o"],
        vec!["--format=berkeley", "--totals", "--", archive],
    ] {
        let run = |cmd: &Path| {
            Command::new(cmd)
                .current_dir(root)
                .env("LC_ALL", "C")
                .args(&args)
                .output()
                .unwrap()
        };
        let expected = run(Path::new("size"));
        let actual = run(Path::new(&candidate));
        assert!(expected.status.success(), "{args:?}");
        assert!(
            actual.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(actual.stdout, expected.stdout, "{args:?}");
        assert_eq!(actual.stderr, expected.stderr, "{args:?}");
    }
    let malformed = scratch.join("bad.o");
    fs::write(&malformed, b"\x7fELF").unwrap();
    let result = Command::new(candidate).arg(malformed).output().unwrap();
    assert!(!result.status.success() && result.stdout.is_empty());
    fs::remove_dir_all(scratch).unwrap();
    println!("size matched GNU on linked kernel, object files, archive members and totals");
}
