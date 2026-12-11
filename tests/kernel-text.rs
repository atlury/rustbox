//! Run with the installed sed/grep directory and the two unmodified Linux
//! scripts scripts/kconfig/merge_config.sh and tools/testing/selftests/kselftest_deps.sh.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    path::Path,
    process::{Command, Output},
};

fn script(tool_dir: Option<&Path>, shell: &str, file: &Path, args: &[&str], cwd: &Path) -> Output {
    let mut cmd = Command::new(shell);
    if let Some(tools) = tool_dir {
        let original = env::var_os("PATH").unwrap();
        cmd.env(
            "PATH",
            env::join_paths(std::iter::once(tools.to_owned()).chain(env::split_paths(&original)))
                .unwrap(),
        );
    }
    let out = cmd
        .arg(file)
        .args(args)
        .current_dir(cwd)
        .env("TMPDIR", cwd)
        .env("LC_ALL", "C")
        .env_remove("KCONFIG_CONFIG")
        .output()
        .unwrap();
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    out
}

fn main() {
    let args: Vec<_> = env::args_os()
        .skip(1)
        .map(|p| fs::canonicalize(p).unwrap())
        .collect();
    let [tools, merge, deps] = args.as_slice() else {
        panic!("expected BIN_DIR MERGE_CONFIG KSELFTEST_DEPS")
    };
    let scratch = env::temp_dir().join(format!("rb-kernel-text-{}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    fs::write(
        scratch.join("base"),
        b"CONFIG_ALPHA=y\n# CONFIG_BETA is not set\n",
    )
    .unwrap();
    fs::write(scratch.join("fragment"), b"CONFIG_ALPHA=m\nCONFIG_BETA=y\n").unwrap();
    for (flags, alpha) in [
        (&["-m", "base", "fragment"][..], "m"),
        (&["-m", "-y", "base", "fragment"], "y"),
    ] {
        let run = |bin| {
            script(bin, "sh", merge, flags, &scratch);
            let file = scratch.join(".config");
            let bytes = fs::read(&file).unwrap();
            fs::remove_file(file).unwrap();
            bytes
        };
        let actual = run(Some(tools));
        assert_eq!(actual, run(None), "{flags:?}");
        let text = String::from_utf8(actual).unwrap();
        assert!(text.lines().any(|s| s == format!("CONFIG_ALPHA={alpha}")));
        assert!(text.lines().any(|s| s == "CONFIG_BETA=y"));
    }

    let tree = scratch.join("selftests");
    fs::create_dir_all(tree.join("sample")).unwrap();
    fs::write(tree.join("Makefile"), b"TARGETS = sample\n").unwrap();
    fs::write(tree.join("sample/Makefile"), b"LDLIBS += -lm\n").unwrap();
    fs::write(
        tree.join("sample/ignored.mk"),
        b"LDLIBS += -lshould_be_ignored\n",
    )
    .unwrap();
    let run = |bin| script(bin, "bash", deps, &["gcc"], &tree).stdout;
    let actual = run(Some(tools));
    assert_eq!(actual, run(None));
    assert!(
        String::from_utf8(actual)
            .unwrap()
            .contains("1 Pass: 1 Fail: 0")
    );
    if let Some(cc) = env::var_os("UBSAN_CC") {
        let src = scratch.join("consumer.c");
        fs::write(&src,b"#include <limits.h>\n#define VALUE 0\nint main(void) { volatile int v = VALUE; return INT_MAX / v != INT_MAX; }\n").unwrap();
        assert!(
            Command::new(tools.join("sed"))
                .args(["-i", "s/VALUE 0/VALUE 1/"])
                .arg(&src)
                .status()
                .unwrap()
                .success()
        );
        let binary = scratch.join("consumer");
        assert!(
            Command::new(cc)
                .args(["-fsanitize=undefined", "-fno-sanitize-recover=undefined"])
                .arg(src)
                .arg("-o")
                .arg(&binary)
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new(binary).status().unwrap().success());
        println!("UBSan C consumer of edited source passed");
    }
    fs::remove_dir_all(scratch).unwrap();
    println!("Linux merge_config.sh (2 modes) and kselftest_deps.sh matched system tools");
}
