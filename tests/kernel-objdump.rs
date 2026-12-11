//! Check instruction boundaries and mnemonics against GNU on both Linux hosts.
#![forbid(unsafe_code)]
use std::{env, fs, path::Path, process::Command};

fn assemble(dir: &Path, name: &str, code: &str) {
    fs::write(dir.join(format!("{name}.s")), code).unwrap();
    assert!(
        Command::new("as")
            .current_dir(&dir)
            .args([&format!("{name}.s"), "-o", &format!("{name}.o")])
            .status()
            .unwrap()
            .success()
    );
}

fn compare_relocations(dir: &Path, candidate: &Path, args: &[&str]) {
    let output = |exe: &Path| {
        let out = Command::new(exe)
            .current_dir(dir)
            .arg("-r")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    assert_eq!(output(candidate), output(Path::new("/usr/bin/objdump")));
}
fn main() {
    let mut args = env::args_os().skip(1);
    let candidate = fs::canonicalize(args.next().expect("OBJDUMP")).unwrap();
    let kernel_obj = args.next().expect("KERNEL_OBJECT or --reloc-fuzz SEED");
    let dir = env::temp_dir().join(format!("rustbox-objdump-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    if kernel_obj == "--reloc-fuzz" {
        let seed = fs::read(args.next().expect("SEED")).unwrap();
        assert!(args.next().is_none());
        let mut asm = String::from(".text\n");
        for row in seed.chunks_exact(4).take(64) {
            let section = if row[0] & 1 == 0 { ".data" } else { ".text" };
            let width = [2, 4, 8][usize::from(row[0] >> 1) % 3];
            let base = if row[0] & 8 == 0 { "" } else { "-." };
            let addend = i16::from_le_bytes([row[2], row[3]]);
            asm.push_str(&format!(
                "{section}\n.{width}byte s{}{base}{addend:+}\n",
                row[1]
            ));
        }
        assemble(&dir, "seed", &asm);
        compare_relocations(&dir, &candidate, &["seed.o"]);
        fs::remove_dir_all(dir).unwrap();
        return;
    }
    let source = args.next();
    let built = args.next();
    assert!(args.next().is_none());
    for opt in ["--help", "--version"] {
        let output = Command::new(&candidate).arg(opt).output().unwrap();
        assert!(output.status.success() && output.stdout.windows(7).any(|w| w == b"objdump"));
    }
    let (asm, insns): (&str, &[(&str, &str)]) = match env::consts::ARCH {
        "aarch64" => (
            ".text\nnop\n.word 0xd503201f\nret\n",
            &[("0:", "nop"), ("8:", "ret")],
        ),
        "x86_64" => (
            ".text\nnop\nmov $7, %eax\nret\n",
            &[("0:", "nop"), ("1:", "mov"), ("6:", "ret")],
        ),
        arch => panic!("unsupported host {arch}"),
    };
    assemble(&dir, "fixture", asm);
    let run = |exe: &Path, file: &Path| {
        let result = Command::new(exe)
            .current_dir(&dir)
            .args(["-d", "-j", ".text"])
            .arg(file)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    };
    for exe in [Path::new(&candidate), Path::new("objdump")] {
        let text = run(exe, Path::new("fixture.o"));
        for &(address, mnemonic) in insns {
            assert!(
                text.lines()
                    .any(|line| line.trim_start().starts_with(address)
                        && line.split_whitespace().any(|s| s == mnemonic)),
                "{text}"
            );
        }
        if env::consts::ARCH == "aarch64" {
            assert!(
                text.lines().any(|line| line.trim_start().starts_with("4:")
                    && (line.contains(".word") || line.contains(".byte"))),
                "{text}"
            );
        }
    }
    fs::create_dir(dir.join("objects")).unwrap();
    assemble(&dir, "objects/good", ".data\n.long external-.\n");
    assemble(
        &dir,
        "objects/bad",
        ".data\n.quad external-4\n.quad external+8\n.quad .text\n.long external-.\n",
    );
    for section in [".data", ".text"] {
        for object in ["objects/good.o", "objects/bad.o"] {
            compare_relocations(&dir, &candidate, &["-j", section, object]);
        }
    }
    if cfg!(target_arch = "x86_64") {
        assert!(
            Command::new("as")
                .current_dir(&dir)
                .args(["--32", "objects/good.s", "-o", "rel32.o"])
                .status()
                .unwrap()
                .success()
        );
        compare_relocations(&dir, &candidate, &["rel32.o"]);
    }
    if let Some(source) = source {
        fs::write(dir.join("checked.c"), "int value=7; int *ref=&value; int add(int n){return n+*ref;} int main(void){return add(1)!=8;}").unwrap();
        for args in [
            ["-c", "checked.c", "-o", "checked.o"],
            ["checked.o", "-o", "checked", "-Wl,-z,now"],
        ] {
            assert!(
                Command::new("cc")
                    .current_dir(&dir)
                    .args(["-fsanitize=undefined", "-fno-sanitize-recover=all"])
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        compare_relocations(&dir, &candidate, &["checked.o"]);
        assert!(
            Command::new(dir.join("checked"))
                .status()
                .unwrap()
                .success()
        );
        let tools = candidate.parent().unwrap();
        fs::write(dir.join("Makefile"), "obj := objects\nif_changed = set -e; $(cmd_$(1))\ninclude $(srctree)/drivers/firmware/efi/libstub/Makefile\n.PHONY: FORCE\n").unwrap();
        let make = |targets: &[String]| {
            Command::new("make")
                .current_dir(&dir)
                .arg(format!("srctree={}", Path::new(&source).display()))
                .arg(if env::consts::ARCH == "aarch64" {
                    "CONFIG_ARM64=y"
                } else {
                    "CONFIG_X86_64=y"
                })
                .arg(format!("OBJDUMP={}", candidate.display()))
                .arg(format!("STRIP={}", tools.join("strip").display()))
                .arg(format!("OBJCOPY={}", tools.join("objcopy").display()))
                .env(
                    "PATH",
                    env::join_paths(
                        std::iter::once(tools.to_owned())
                            .chain(env::split_paths(&env::var_os("PATH").unwrap())),
                    )
                    .unwrap(),
                )
                .args(targets)
                .output()
                .unwrap()
        };
        for (name, good) in [("good", true), ("bad", false)] {
            let target = format!("objects/{name}.stub.o");
            let result = make(&[target]);
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.success(), good, "{stderr}");
            assert_eq!(
                stderr.contains("absolute symbol references not allowed in the EFI stub"),
                !good,
                "{stderr}"
            );
        }
        if let Some(built) = built {
            let stubs = Path::new(&built).join("drivers/firmware/efi/libstub");
            let mut names = Vec::new();
            for entry in fs::read_dir(&stubs).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                if let Some(stem) = name.strip_suffix(".stub.o") {
                    let input = format!("{stem}.o");
                    fs::copy(stubs.join(&input), dir.join("objects").join(input)).unwrap();
                    names.push(name);
                }
            }
            assert!(!names.is_empty());
            let targets: Vec<_> = names.iter().map(|name| format!("objects/{name}")).collect();
            let result = make(&targets);
            assert!(
                result.status.success() && result.stderr.is_empty(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            for name in &names {
                assert!(
                    fs::read(stubs.join(name)).unwrap()
                        == fs::read(dir.join("objects").join(name)).unwrap(),
                    "EFI object differs: {name}"
                );
            }
            println!("Rebuilt {} byte-identical EFI stub objects", names.len());
        }
        println!(
            "Kbuild EFI stubcopy accepted a relative reference and rejected an absolute reference"
        );
    }
    let result = run(Path::new(&candidate), Path::new(&kernel_obj));
    assert!(result.contains("Disassembly of section .text:") && result.lines().count() > 20);
    assert!(
        !Command::new(candidate)
            .current_dir(&dir)
            .args(["-d", "-j", ".missing", "fixture.o"])
            .output()
            .unwrap()
            .status
            .success()
    );
    fs::remove_dir_all(dir).unwrap();
    println!(
        "objdump decoded the kernel object and matched GNU fixture instruction addresses and mnemonics"
    );
}
