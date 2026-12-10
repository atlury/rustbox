//! AFL++ entry point: SEED VALID_RELOCATABLE. Compare the real transform engine to GNU.
#![forbid(unsafe_code)]
use rustbox_core::{
    archive,
    edit::{Options, convert},
};
use std::{env, fs, path::PathBuf, process::Command};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn main() {
    let [seed, fixture] = env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("SEED OBJECT");
    let bytes = fs::read(seed).unwrap();
    let _ = convert(&bytes, &Options::default());
    let _ = archive::reindex(&bytes, |_| Err("no external members".into()));
    let mut file = fs::read(fixture).unwrap();
    let section = rustbox_core::read_elf(&file)
        .unwrap()
        .section_header_by_name(".text")
        .unwrap()
        .unwrap();
    let payload =
        &mut file[section.sh_offset as usize..(section.sh_offset + section.sh_size) as usize];
    for (out, byte) in payload.iter_mut().zip(bytes.iter().cycle()) {
        *out ^= byte;
    }
    let scratch = Scratch(env::temp_dir().join(format!("rb-elf-diff-{}", std::process::id())));
    fs::create_dir(&scratch.0).unwrap();
    fs::write(scratch.0.join("input.o"), &file).unwrap();
    let run = |cmd: &str, args: &[&str]| {
        let result = Command::new(cmd)
            .current_dir(&scratch.0)
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{cmd} {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    };
    let mode = bytes.first().copied().unwrap_or(0) % 4;
    let mut opt = Options::default();
    let flags: &[&str] = match mode {
        0 => {
            opt.binary = true;
            opt.only.push(b".text");
            &["-O", "binary", "-j", ".text"]
        }
        1 => {
            opt.debug = true;
            &["--strip-debug"]
        }
        2 => {
            opt.prefix = b"rb_";
            opt.remove.push(b".comment");
            &["--prefix-symbols=rb_", "-R", ".comment"]
        }
        _ => {
            opt.all = true;
            &["--strip-all"]
        }
    };
    let mut args = flags.to_vec();
    args.extend(["input.o", "gnu.o"]);
    run("objcopy", &args);
    let transformed = convert(&file, &opt).unwrap();
    if opt.binary {
        assert_eq!(transformed, fs::read(scratch.0.join("gnu.o")).unwrap());
    } else {
        fs::write(scratch.0.join("rb.o"), &transformed).unwrap();
        assert_eq!(run("nm", &["-g", "rb.o"]), run("nm", &["-g", "gnu.o"]));
        for name in ["gnu", "rb"] {
            run(
                "objcopy",
                &[
                    "-O",
                    "binary",
                    "-j",
                    ".text",
                    &format!("{name}.o"),
                    &format!("{name}.bin"),
                ],
            );
        }
        assert_eq!(
            fs::read(scratch.0.join("rb.bin")).unwrap(),
            fs::read(scratch.0.join("gnu.bin")).unwrap()
        );
    }
    run("ar", &["rcSD", "fixture.a", "input.o"]);
    let index = archive::reindex(&fs::read(scratch.0.join("fixture.a")).unwrap(), |_| {
        Err("unexpected thin member".into())
    })
    .unwrap();
    run("ranlib", &["-D", "fixture.a"]);
    assert_eq!(index, fs::read(scratch.0.join("fixture.a")).unwrap());
}
