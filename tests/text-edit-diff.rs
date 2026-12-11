//! AFL++ black-box differential driver: BIN_DIR INPUT_FILE. Exercises the
//! real executables. Build with -C panic=abort so AFL++ records mismatches.
#![forbid(unsafe_code)]
use std::{env, fs, path::Path, process::Command};

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [tools, input] = args.as_slice() else {
        panic!("expected BIN_DIR INPUT_FILE")
    };
    let tools = fs::canonicalize(tools).unwrap();
    let data = fs::read(input).unwrap();
    let Some((&code, rest)) = data.split_first() else {
        return;
    };
    let text = &rest[..rest.len().min(8192)];
    let dir = env::temp_dir().join(format!("rb-edit-diff-{}", std::process::id()));
    fs::create_dir_all(dir.join("tree/tmp")).unwrap();
    let script = ["s/a/A/g", "$d", "1q7", "N;P;D", "y/ab/BA/", "/a/d"][usize::from(code) % 6];
    let run = |bin: &Path| {
        fs::write(dir.join("tree/tmp/a1"), text).unwrap();
        fs::write(dir.join("tree/a2"), b"a\n").unwrap();
        let cmd = |name, flags: &[&str]| {
            let out = Command::new(bin.join(name))
                .args(flags)
                .current_dir(&dir)
                .env("LC_ALL", "C")
                .output()
                .unwrap();
            (out.status.code(), out.stdout, out.stderr.is_empty())
        };
        let edit = cmd("sed", &["-i.bak", script, "tree/tmp/a1"]);
        let atoms = ["*", "?", "a", "[12]", "[!1]", "[[:digit:]]", r"\*"];
        let glob: String = text
            .iter()
            .take(8)
            .map(|b| atoms[usize::from(*b) % atoms.len()])
            .collect();
        let grep = cmd("grep", &["-ra", "--include", &glob, "a", "tree"]);
        (
            edit,
            fs::read(dir.join("tree/tmp/a1")).unwrap(),
            fs::read(dir.join("tree/tmp/a1.bak")).unwrap(),
            grep,
        )
    };
    assert_eq!(run(&tools), run(Path::new("/usr/bin")));
    fs::remove_dir_all(dir).unwrap();
}
