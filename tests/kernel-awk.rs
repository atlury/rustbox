//! On a Linux build host, run: kernel-awk SOURCE FRESH_OUTPUT RUSTBOX_BIN_DIR [GNU_BC|--prepare|--vmlinux].
//! Use --prepare as the last argument for a PATH-restricted defconfig/prepare/scripts run.
//! Use --vmlinux for a restricted allnoconfig link and ELF machine check.
//! Install the candidate as /usr/bin/awk as well to cover absolute shebangs.
//! When qualifying bc, install it as /usr/bin/bc and save the GNU oracle separately.
#![forbid(unsafe_code)]
use std::{
    env, fs, io,
    io::{BufRead, Write},
    path::Path,
    process::{Command, Output, Stdio},
};

fn output(cmd: &mut Command) -> io::Result<Output> {
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if !(3..=4).contains(&args.len()) {
        return Err(
            "usage: kernel-awk SOURCE FRESH_OUTPUT RUSTBOX_BIN_DIR [GNU_BC|--prepare|--vmlinux]".into(),
        );
    }
    let src = fs::canonicalize(&args[0])?;
    fs::create_dir(&args[1])?;
    let out = fs::canonicalize(&args[1])?;
    let bin = fs::canonicalize(&args[2])?;
    let awk = bin.join("awk");
    let prepare = args.get(3).is_some_and(|s| s == "--prepare");
    let link = args.get(3).is_some_and(|s| s == "--vmlinux");
    let bc_oracle = args
        .get(3)
        .filter(|_| !prepare && !link)
        .map(fs::canonicalize)
        .transpose()?;
    if let Some(reference) = &bc_oracle {
        let bc = bin.join("bc");
        assert!(
            output(Command::new(&bc).arg("--version"))?
                .stdout
                .starts_with(b"bc (Rustbox) ")
        );
        let candidate = fs::read(&bc)?;
        assert!(fs::read(reference)? != candidate, "bc oracle is the candidate");
        assert!(
            fs::read("/usr/bin/bc")? == candidate,
            "/usr/bin/bc resolves to another calculator"
        );
    }
    let version = output(Command::new(&awk).arg("--version"))?;
    assert!(version.stdout.starts_with(b"awk (Rustbox) "));
    // The kernel also uses literal awk commands and #!/bin/awk scripts.
    if !prepare && !link {
        let candidate = fs::read(&awk)?;
        assert!(Path::new("/bin/awk").is_file());
        for path in ["/bin/awk", "/usr/bin/awk", "/usr/bin/mawk", "/usr/bin/gawk"] {
            if Path::new(path).exists() {
                assert!(fs::read(path)? == candidate, "{path} resolves to another AWK")
            }
        }
    }
    let (arch, config, image) = match env::consts::ARCH {
        "aarch64" => ("arm64", "defconfig", "arch/arm64/boot/Image"),
        "x86_64" => ("x86", "x86_64_defconfig", "arch/x86/boot/bzImage"),
        _ => return Err("unsupported host".into()),
    };
    let integrated = env::var_os("RUSTBOX_TEST_INTEGRATED").is_some();
    let strict = integrated || prepare || link;
    let path = if strict {
        // Only the external shell, Make and bootstrap compiler tools. No
        // implicit search of the host's other utilities.
        let tools = out.join(".bootstrap");
        fs::create_dir(&tools)?;
        for name in ["bash", "sh", "make", "cc", "gcc", "as", "ld"] {
            let target = if name == "sh" { "bash" } else { name };
            let source = fs::canonicalize(Path::new("/usr/bin").join(target))?;
            println!("bootstrap {name} = {}", source.display());
            std::os::unix::fs::symlink(source, tools.join(name))?;
        }
        for name in [
            "awk", "bison", "flex", "sed", "grep", "diff", "cmp", "xargs", "find", "file", "sha1sum",
        ] {
            let tool = fs::canonicalize(bin.join(name))?;
            if tool.parent() != Some(&bin) {
                return Err(format!("{name} resolves outside the staged installation").into());
            }
        }
        env::join_paths([&bin, &tools])?
    } else {
        env::join_paths(
            std::iter::once(bin.clone()).chain(env::split_paths(&env::var_os("PATH").ok_or("missing PATH")?)),
        )?
    };
    let build = |target: &str| -> Result<(), Box<dyn std::error::Error>> {
        let mut make = Command::new("make");
        if strict {
            make.env_clear().env("HOME", &out).arg("SHELL=/bin/bash");
        }
        if let Some(tool) = env::var_os("RUSTBOX_TEST_HOSTPKG_CONFIG") {
            make.arg(format!("HOSTPKG_CONFIG={}", Path::new(&tool).display()));
        }
        if integrated {
            make.arg(format!(
                "AR={} --build-root {}",
                bin.join("ar").display(),
                out.display()
            ));
            for name in ["nm", "readelf", "strip", "objcopy", "objdump"] {
                make.arg(format!(
                    "{}={}",
                    name.to_ascii_uppercase(),
                    bin.join(name).display()
                ));
            }
        }
        let mut child = make
            .arg("-C")
            .arg(&src)
            .arg(format!("O={}", out.display()))
            .arg(format!("ARCH={arch}"))
            .arg(format!("AWK={}", awk.display()))
            .arg(format!("YACC={}", bin.join("bison").display()))
            .arg(format!("LEX={}", bin.join("flex").display()))
            .arg(format!("-j{}", env::var("JOBS").unwrap_or_else(|_| "4".into())))
            .arg(target)
            .env("PATH", &path)
            .env("LC_ALL", "C")
            .env_remove("MAKEFLAGS")
            .env("KBUILD_BUILD_USER", "rustbox")
            .env("KBUILD_BUILD_HOST", "qualification")
            .stderr(Stdio::piped())
            .spawn()?;
        let mut diagnostic = None;
        for line in io::BufReader::new(child.stderr.take().unwrap()).lines() {
            let line = line?;
            eprintln!("{line}");
            if line.contains("not found")
                || line.contains("No such file or directory")
                || line.contains("Warning: Kernel ABI header")
                || line.starts_with("diff:")
                || line.starts_with("awk:")
                || line.starts_with("bc:")
                || (strict
                    && [
                        "ar:", "nm:", "objcopy:", "objdump:", "readelf:", "strip:", "sed:", "grep:", "cmp:",
                        "xargs:", "find:",
                    ]
                    .iter()
                    .any(|prefix| line.starts_with(prefix)))
                || line.contains("version generation failed")
                || line.contains("has no CRC!")
            {
                diagnostic.get_or_insert(line);
            }
        }
        let status = child.wait()?;
        if let Some(line) = diagnostic {
            return Err(format!("make {target}: {line}").into());
        }
        if !status.success() {
            return Err(format!("make {target} failed with {status}").into());
        }
        Ok(())
    };
    if link {
        build("allnoconfig")?;
        build("vmlinux")?;
        let kernel = out.join("vmlinux");
        let mut header = [0u8; 20];
        io::Read::read_exact(&mut fs::File::open(&kernel)?, &mut header)?;
        assert_eq!(&header[..6], b"\x7fELF\x02\x01");
        assert_eq!(
            u16::from_le_bytes([header[18], header[19]]),
            if arch == "arm64" { 183 } else { 62 }
        );
        assert!(Command::new(bin.join("file")).arg(&kernel).status()?.success());
        assert!(
            Command::new(bin.join("sha256sum"))
                .arg(kernel)
                .status()?
                .success()
        );
        println!("{arch} PATH-restricted allnoconfig vmlinux passed");
        return Ok(());
    }
    build(config)?;
    if prepare {
        build("prepare")?;
        build("scripts")?;
        let release = fs::read_to_string(out.join("include/config/kernel.release"))?;
        if !release.starts_with("6.12.") && release.trim() != "6.12" {
            return Err("expected Linux 6.12".into());
        }
        for file in [
            "scripts/kconfig/conf",
            "include/generated/autoconf.h",
            "include/generated/timeconst.h",
        ] {
            assert!(fs::metadata(out.join(file))?.len() > 0, "missing {file}");
        }
        println!(
            "Linux {} {arch} PATH-restricted preparation passed",
            release.trim()
        );
        return Ok(());
    }
    let mut config_tool = Command::new(src.join("scripts/config"));
    if strict {
        config_tool.env_clear().env("PATH", &path).env("LC_ALL", "C");
    }
    config_tool.arg("--file").arg(out.join(".config")).args([
        "-e",
        "OF",
        "-e",
        "MODULES",
        "-e",
        "MODVERSIONS",
    ]);
    if env::var_os("RUSTBOX_TEST_HOSTPKG_CONFIG").is_some() {
        config_tool.args(["-e", "MODULE_SIG"]);
    }
    if integrated {
        config_tool.args(["-e", "SECURITY", "-e", "SECURITY_LANDLOCK"]);
    }
    let st = config_tool.status()?;
    if !st.success() {
        return Err("scripts/config failed".into());
    }
    build("olddefconfig")?;
    let configuration = fs::read_to_string(out.join(".config"))?;
    if integrated {
        assert!(configuration.lines().any(|l| l == "CONFIG_SECURITY_LANDLOCK=y"));
    }
    for setting in ["CONFIG_OF=y", "CONFIG_MODULES=y", "CONFIG_MODVERSIONS=y"] {
        assert!(configuration.lines().any(|l| l == setting), "{setting}");
    }
    build("all")?;
    if integrated {
        let recipe = fs::read_to_string(out.join("drivers/firmware/efi/libstub/.gop.stub.o.cmd"))?;
        let check = format!(
            "{} -r drivers/firmware/efi/libstub/gop.stub.o | grep ",
            bin.join("objdump").display()
        );
        assert!(recipe.contains(&check), "missing Rustbox EFI relocation check");
    }
    if let Some(reference) = bc_oracle {
        let hz = configuration
            .lines()
            .find_map(|l| l.strip_prefix("CONFIG_HZ="))
            .ok_or("missing CONFIG_HZ")?;
        let mut child = Command::new(reference)
            .args(["-q"])
            .arg(src.join("kernel/time/timeconst.bc"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        writeln!(child.stdin.take().unwrap(), "{hz}")?;
        let result = child.wait_with_output()?;
        assert!(result.status.success() && !result.stdout.is_empty());
        assert_eq!(
            fs::read(out.join("include/generated/timeconst.h"))?,
            result.stdout
        );
        assert!(Command::new("sha256sum").arg(bin.join("bc")).status()?.success());
        println!("Kbuild timeconst.h matched GNU bc at CONFIG_HZ={hz}");
    }
    let release = fs::read_to_string(out.join("include/config/kernel.release"))?;
    assert!(release.trim() == "6.12" || release.starts_with("6.12."));
    println!("Linux {}", release.trim());
    if arch == "x86" {
        // An awk error in orc_hash.sh otherwise hashes an empty stream and
        // the succeeding pipeline commands still return success.
        let mut lines = Vec::new();
        let mut entry = false;
        for line in fs::read_to_string(src.join("arch/x86/include/asm/orc_types.h"))?.lines() {
            if line.starts_with("#define ORC_REG_") || line.starts_with("#define ORC_TYPE_") {
                writeln!(lines, "{line}")?
            }
            if line == "struct orc_entry {" {
                entry = true
            }
            if entry {
                writeln!(lines, "{line}")?
            }
            if line.starts_with('}') {
                entry = false
            }
        }
        assert!(!lines.is_empty());
        let mut sha = Command::new("sha1sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        sha.stdin.take().unwrap().write_all(&lines)?;
        let digest = sha.wait_with_output()?;
        assert!(digest.status.success());
        let hex = std::str::from_utf8(&digest.stdout)?
            .split_ascii_whitespace()
            .next()
            .unwrap();
        assert_eq!(hex.len(), 40);
        let mut expected = String::from("#define ORC_HASH ");
        for i in (0..40).step_by(2) {
            expected.push_str(&format!("0x{},", &hex[i..i + 2]))
        }
        expected.push('\n');
        assert_eq!(
            fs::read_to_string(out.join("arch/x86/include/generated/asm/orc_hash.h"))?,
            expected
        );
    }
    let modules = fs::read_to_string(out.join("modules.order"))?;
    let mut n = 0;
    for name in modules.lines() {
        assert!(fs::metadata(out.join(name).with_extension("ko"))?.len() > 0);
        n += 1
    }
    assert!(n > 0);
    let first = modules.lines().next().unwrap();
    let headers = output(
        Command::new("readelf")
            .arg("-SW")
            .arg(out.join(first).with_extension("ko")),
    )?;
    assert!(
        String::from_utf8_lossy(&headers.stdout)
            .split_ascii_whitespace()
            .any(|s| s == "__versions")
    );
    let crc = Command::new(&awk)
        .arg("$1 ~ /^0x[0-9a-fA-F]+$/ && $1 !~ /^0x0+$/ {found=1} END {exit !found}")
        .arg(out.join("Module.symvers"))
        .status()?;
    assert!(crc.success());
    if arch == "arm64" {
        build("dtbs")?;
        let dtbs = output(
            Command::new("find")
                .arg(out.join("arch/arm64/boot/dts"))
                .args(["-type", "f", "-name", "*.dtb", "-size", "+0c"]),
        )?;
        let count = dtbs.stdout.iter().filter(|&&b| b == b'\n').count();
        assert!(count > 0);
        println!("{count} device trees");
    }
    for name in ["vmlinux", image, "System.map", "Module.symvers", ".config"] {
        assert!(fs::metadata(out.join(name))?.len() > 0);
        assert!(Command::new("sha256sum").arg(out.join(name)).status()?.success());
    }
    assert!(Command::new("sha256sum").arg(awk).status()?.success());
    println!("{arch} full build passed with {n} modules");
    Ok(())
}
