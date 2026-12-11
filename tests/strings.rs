//! Compare the installed strings link and dispatcher with native GNU strings.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn output(bin: &Path, args: &[&str], input: &[u8], dir: &Path) -> (Option<i32>, Vec<u8>, bool) {
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out = std::thread::scope(|scope| {
        scope.spawn(move || {
            let _ = stdin.write_all(input);
        });
        child.wait_with_output().unwrap()
    });
    (out.status.code(), out.stdout, out.stderr.is_empty())
}
fn main() {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(std::path::PathBuf::from)
        .collect();
    let [bin, oracle] = args.as_slice() else {
        panic!("usage: strings-test INSTALLED_BIN_DIR GNU_STRINGS");
    };
    let bin = fs::canonicalize(bin).unwrap();
    let oracle = fs::canonicalize(oracle).unwrap();
    let dir = env::temp_dir().join(format!("rustbox-strings-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut data = vec![0x80; 16381];
    data.extend_from_slice(b"abcdef\0a\0a b\tcd\nend!");
    fs::write(dir.join("raw"), &data).unwrap();
    fs::copy(env::current_exe().unwrap(), dir.join("elf")).unwrap();
    for args in [
        &[][..],
        &["-n", "6", "-f", "-tx"],
        &["-o", "raw"],
        &["-n1", "-td", "raw"],
        &["-6", "raw"],
        &["-d", "raw"],
        &["-d", "-n8", "-tx", "elf"],
        &["-a", "-n20", "elf"],
        &["-f", "raw", "raw"],
        &["--", "raw"],
        &["missing", "raw"],
        &["-n", "0"],
        &["-t", "z"],
    ] {
        let expected = output(&oracle, args, &data, &dir);
        assert_eq!(
            output(&bin.join("strings"), args, &data, &dir),
            expected,
            "{args:?}"
        );
        let mut command = vec!["strings"];
        command.extend_from_slice(args);
        assert_eq!(
            output(&bin.join("rustbox-elf"), &command, &data, &dir),
            expected,
            "dispatcher {args:?}"
        );
    }
    if let Some(image) = env::var_os("VMLINUX") {
        let path = fs::canonicalize(image).unwrap();
        for mode in ["-a", "-d"] {
            let args = [mode, "-n8", "-tx", path.to_str().unwrap()];
            let expected = output(&oracle, &args, b"", &dir);
            assert_eq!(expected.0, Some(0));
            assert!(!expected.1.is_empty());
            assert!(
                output(&bin.join("strings"), &args, b"", &dir) == expected,
                "{mode} kernel strings differ"
            );
        }
        println!("whole-file and allocated-section kernel strings matched");
    }
    fs::remove_dir_all(dir).unwrap();
    println!("13 GNU comparisons passed through each strings entry point");
}
