//! Verify a fresh four-tool Kbuild after make all, and make dtbs on arm64.
#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::Path,
    process::{Command, Stdio},
};

fn count_dtbs(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                count_dtbs(&path)
            } else if path.extension().is_some_and(|ext| ext == "dtb") {
                assert!(
                    fs::read(&path)
                        .unwrap()
                        .starts_with(&[0xd0, 0x0d, 0xfe, 0xed]),
                    "invalid {}",
                    path.display()
                );
                1
            } else {
                0
            }
        })
        .sum()
}

fn main() {
    let mut args = env::args_os().skip(1);
    let [source, output, tools, oracle] = core::array::from_fn(|_| {
        args.next()
            .expect("SOURCE OUTPUT RUSTBOX_BIN_DIR GNU_NM [--elf-tools]")
    });
    let extended = match args.next() {
        None => false,
        Some(flag) if flag == "--elf-tools" => true,
        _ => panic!("unknown verification option"),
    };
    assert!(args.next().is_none());
    let out = fs::canonicalize(output).unwrap();
    let root = fs::canonicalize(tools).unwrap();
    let record = |path: &str, command: &str| {
        fs::read_to_string(out.join(path)).is_ok_and(|line| line.contains(command))
    };
    let bin = |name: &str| root.join(name).display().to_string();
    for (parser, lexer) in [
        ("kconfig/parser", "kconfig/lexer"),
        ("dtc/dtc-parser", "dtc/dtc-lexer"),
        ("genksyms/parse", "genksyms/lex"),
    ] {
        let (dir, stem) = parser.split_once('/').unwrap();
        assert!(
            ["c", "h"].iter().any(|ext| record(
                &format!("scripts/{dir}/.{stem}.tab.{ext}.cmd"),
                &format!("{} -o scripts/{parser}.tab.c", bin("bison"))
            )),
            "{parser}"
        );
        let (dir, stem) = lexer.split_once('/').unwrap();
        assert!(
            record(
                &format!("scripts/{dir}/.{stem}.lex.c.cmd"),
                &format!("{} -oscripts/{lexer}.lex.c", bin("flex"))
            ),
            "{lexer}"
        );
    }
    assert!(record(
        "init/.built-in.a.cmd",
        &format!("{} --build-root {} cDPrST", bin("ar"), out.display())
    ));
    let kernel = fs::read(out.join("vmlinux")).unwrap();
    assert_eq!(kernel.get(..6), Some(b"\x7fELF\x02\x01".as_slice()));
    let (image, dtbs) = match u16::from_le_bytes(kernel[18..20].try_into().unwrap()) {
        62 => {
            assert!(record("arch/x86/realmode/rm/.pasyms.h.cmd", &bin("nm")));
            ("arch/x86/boot/bzImage", 0)
        }
        183 => {
            let n = count_dtbs(&out.join("arch/arm64/boot/dts"));
            assert!(n > 0);
            ("arch/arm64/boot/Image", n)
        }
        machine => panic!("unexpected kernel machine {machine}"),
    };
    if extended {
        let record_path = if dtbs == 0 {
            "arch/x86/entry/vdso/.vdso64.so.dbg.cmd"
        } else {
            "arch/arm64/kernel/vdso/.vdso.so.dbg.cmd"
        };
        assert!(record(record_path, &format!("{} -rW ", bin("readelf"))));
        assert!(record(
            "drivers/firmware/efi/libstub/.gop.stub.o.cmd",
            &format!("{} --strip-debug ", bin("strip"))
        ));
        assert!(record(".modules.builtin.modinfo.cmd", &bin("objcopy")));
    }
    assert!(fs::metadata(out.join(image)).unwrap().len() > 0);
    let modules = fs::read_to_string(out.join("modules.order")).unwrap();
    for path in modules.lines() {
        assert!(
            fs::metadata(out.join(path).with_extension("ko"))
                .unwrap()
                .len()
                > 0
        );
    }
    assert!(modules.lines().count() > 0);
    let versions = fs::read_to_string(out.join("Module.symvers")).unwrap();
    assert!(versions.lines().any(|line| {
        line.split_whitespace()
            .next()
            .and_then(|crc| crc.strip_prefix("0x"))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .is_some_and(|crc| crc != 0)
    }));
    let mut nm = Command::new(oracle)
        .arg("-n")
        .arg(out.join("vmlinux"))
        .env("LC_ALL", "C")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let map = Command::new("sed")
        .arg("-f")
        .arg(Path::new(&source).join("scripts/mksysmap"))
        .stdin(nm.stdout.take().unwrap())
        .output()
        .unwrap();
    assert!(nm.wait().unwrap().success() && map.status.success() && !map.stdout.is_empty());
    assert!(
        map.stdout == fs::read(out.join("System.map")).unwrap(),
        "kernel System.map differs from GNU nm"
    );
    println!(
        "{image}, {} modules, {dtbs} device trees, GNU-equivalent System.map",
        modules.lines().count()
    );
}
