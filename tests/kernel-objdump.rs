//! Check instruction boundaries and mnemonics against GNU on both Linux hosts.
#![forbid(unsafe_code)]
use std::{env, fs, path::Path, process::Command};

fn main() {
    let [candidate, kernel_obj] = env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("usage: kernel-objdump OBJDUMP KERNEL_OBJECT");
    for opt in ["--help", "--version"] {
        let output = Command::new(&candidate).arg(opt).output().unwrap();
        assert!(output.status.success() && output.stdout.windows(7).any(|w| w == b"objdump"));
    }
    let dir = env::temp_dir().join(format!("rustbox-objdump-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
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
    fs::write(dir.join("fixture.s"), asm).unwrap();
    assert!(
        Command::new("as")
            .current_dir(&dir)
            .args(["fixture.s", "-o", "fixture.o"])
            .status()
            .unwrap()
            .success()
    );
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
