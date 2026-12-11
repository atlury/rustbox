//! Check the arguments received by the shell, compiler and linker.
use super::{Command, Path, compare, env, fixture, fs, run};

fn flags(bin: &Path, dir: &Path, args: &[&str]) -> String {
    let out = run(bin, args, dir, &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .trim_end_matches([' ', '\n'])
        .to_owned()
}

pub(super) fn check(bin: &Path, oracle: &Path, dir: &Path) {
    let mixed = "-L/usr/lib -I/usr/include -I/sdk//inc -L/sdk//inc -lib:alpha -lb";
    fixture(dir, "mixed", &format!("Cflags: {mixed}\nLibs: {mixed}"));
    for root in ["", "/sysroot"] {
        for mode in [
            "--libs",
            "--libs-only-L",
            "--libs-only-l",
            "--libs-only-other",
            "--cflags",
            "--cflags-only-I",
            "--cflags-only-other",
        ] {
            for keep in [
                None,
                Some("--keep-system-cflags"),
                Some("--keep-system-libs"),
            ] {
                let mut args = vec![mode, "mixed"];
                args.extend(keep);
                compare(
                    bin,
                    oracle,
                    dir,
                    &args,
                    &[
                        ("PKG_CONFIG_SYSROOT_DIR", root),
                        ("PKG_CONFIG_SYSTEM_INCLUDE_PATH", "/usr/include"),
                        ("PKG_CONFIG_SYSTEM_LIBRARY_PATH", "/usr/lib"),
                    ],
                );
            }
        }
    }

    fixture(dir, "literal", "Cflags: -DOK ${arg}");
    for word in [
        "~",
        "~/directory",
        "two words",
        "first\nsecond",
        "a\tb",
        "a'b",
        r#"a"b"#,
        "a\\b",
        "é",
        "*",
        "$HOME",
        "x;y",
        "pipe|word",
    ] {
        let quoted = format!(
            "--define-variable=arg=\"{}\"",
            word.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let rendered = flags(bin, dir, &["--cflags", &quoted, "literal"]);
        let shell = Command::new("sh")
            .args(["-c", &format!("set -- {rendered}; printf '%s\\0' \"$@\"")])
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(shell.status.success());
        assert_eq!(
            shell.stdout,
            format!("-DOK\0{word}\0").as_bytes(),
            "{word:?} -> {rendered:?}"
        );
    }

    for controls in [
        "-Wl,--push-state -la -Wl,--pop-state -Wl,--push-state -lb -Wl,--pop-state",
        "-Xlinker --push-state -la -Xlinker --pop-state -Xlinker --push-state -lb -Xlinker --pop-state",
        "liba.a -Wl,--as-needed liba.a",
    ] {
        fixture(dir, "controls", &format!("Libs: {controls}"));
        assert_eq!(flags(bin, dir, &["--libs", "controls"]), controls);
    }

    let groups = "-Wl,--start-group -la -lb -Wl,--end-group -Wl,--start-group -lc2 -Wl,--end-group";
    fixture(dir, "groups", &format!("Libs: {groups}"));
    compare(bin, oracle, dir, &["--libs", "groups"], &[]);
    if let Some(cc) = env::var_os("UBSAN_CC") {
        // libb introduces an unresolved symbol in an already visited liba.
        // Losing the first opening delimiter makes a one-pass link fail.
        fn checked(mut c: Command, dir: &Path) {
            let o = c.current_dir(dir).output().unwrap();
            assert!(
                o.status.success(),
                "{c:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
        }
        for (name, body) in [
            ("entry", "int a(void); int main(void){return a()!=42;}"),
            ("one", "int b(void); int a(void){return b();}"),
            ("two", "int two(void){return 42;}"),
            ("b", "int two(void); int b(void){return two();}"),
            ("c2", "int c2(void){return 0;}"),
        ] {
            fs::write(dir.join(format!("{name}.c")), body).unwrap();
            let mut cmd = Command::new(&cc);
            cmd.args(["-c", &format!("{name}.c")]);
            checked(cmd, dir);
        }
        for (lib, objs) in [
            ("a", &["one.o", "two.o"][..]),
            ("b", &["b.o"][..]),
            ("c2", &["c2.o"][..]),
        ] {
            let mut cmd = Command::new("ar");
            cmd.args(["crs", &format!("lib{lib}.a")]).args(objs);
            checked(cmd, dir);
        }
        let rendered = flags(bin, dir, &["--libs", "groups"]);
        let link = |args: &str| {
            let mut cmd = Command::new("sh");
            cmd.args([
                "-c",
                &format!("\"$1\" entry.o -L. {args} -o linked"),
                "link",
            ])
            .arg(&cc);
            cmd
        };
        let missing_group =
            rendered
                .replacen("-Wl,--start-group ", "", 1)
                .replacen(" -Wl,--end-group", "", 1);
        let rejected = link(&missing_group).current_dir(dir).output().unwrap();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("two"));
        checked(link(&rendered), dir);
        checked(Command::new(dir.join("linked")), dir);
    }
    println!(
        "Flag rendering passed 42 selector profiles, 13 shell arguments and linker-state checks"
    );
}

// Every forwarded fragment is position-sensitive. Vary the control spellings,
// archive repetition and the number of adjacent groups independently.
pub(super) fn fuzz(bin: &Path, dir: &Path, bytes: &[u8]) {
    let mut groups = Vec::new();
    for b in bytes.iter().take(24) {
        let (start, end) = if b & 1 == 0 {
            ("-Wl,--start-group", "-Wl,--end-group")
        } else {
            ("-Xlinker --start-group", "-Xlinker --end-group")
        };
        groups.push(format!(
            "{start} -la{} -la{} {end}",
            (b >> 1) % 4,
            (b >> 4) % 4
        ));
    }
    let expected = groups.join(" ");
    fixture(dir, "render-fuzz", &format!("Libs: {expected}"));
    assert_eq!(flags(bin, dir, &["--libs", "render-fuzz"]), expected);
}

// Emit the installed binary's spelling so Lean can independently check each
// argument against its encoder. Code points avoid host-language escape rules.
pub(super) fn certificate(bin: &Path, output: &Path) {
    use std::io::Write;
    let dir = env::temp_dir().join(format!("pkgconf-render-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fixture(&dir, "literal", "Cflags: ${arg}");
    let mut cert = fs::File::create(output).unwrap();
    writeln!(cert, "import PkgFragment\nopen PkgFragment\nprivate def chars (xs : List Nat) := xs.map Char.ofNat").unwrap();
    let chars = (1..=127)
        .map(|n| char::from_u32(n).unwrap())
        .chain(['é', '文', '🦀']);
    let mut count = 0;
    for ch in chars {
        for word in [format!("{ch}x"), format!("x{ch}y")] {
            let opt = format!(
                "--define-variable=arg=\"{}\"",
                word.replace('\\', "\\\\").replace('"', "\\\"")
            );
            let rendered = flags(bin, &dir, &["--cflags", &opt, "literal"]);
            let points = |s: &str| s.chars().map(u32::from).collect::<Vec<_>>();
            writeln!(
                cert,
                "#guard shellWord (chars {:?}) == chars {:?}",
                points(&word),
                points(&rendered)
            )
            .unwrap();
            count += 1;
        }
    }
    fs::remove_dir_all(dir).unwrap();
    println!("{count} installed flag encodings recorded");
}
