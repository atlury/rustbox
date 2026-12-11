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

// Feed the same raw files and ordered request to the installed program and
// the Lean parser, lookup, traversal and flag renderer. Failed lookups and
// malformed fields must produce a nonzero status and no compiler arguments.
fn library_queries(bin: &Path, base: &Path, cert: &mut fs::File) -> usize {
    use std::io::Write;
    let db = base.join("query");
    fs::create_dir(&db).unwrap();
    writeln!(cert, r#"private def cliLibs (files : List (String × Option String)) : Option String := do
  let args ← PkgDirectory.publicLibraries [⟨"/pc",files,true⟩] [] 1048576 64 false false [⟨"root",.any,""⟩]
  return PkgDirectory.libraryLine args"#).unwrap();
    let mut count = 0;
    for edges in [
        "",
        "Requires: dep >= 1",
        "Requires: dep, dep",
        "Requires: absent",
        "Requires: dep\nConflicts: dep",
    ] {
        for (lib, child, back) in [
            ("-la -lb -la", "-lb -lc", ""),
            ("-l first -lsecond -l first", "-l -lsecond", ""),
            ("-Xlinker", "-lchild", ""),
            ("-Wl,--start-group -la -la", "-la -Wl,--end-group -la", ""),
            (
                "-Xlinker --push-state -la -Xlinker --pop-state -la",
                "-la",
                "",
            ),
            (
                "-lalpha -l'b eta' -lib:special",
                "-l'b eta'",
                "Requires: root",
            ),
            ("-lprivate -la", "-la -lb", "Requires.private: absent"),
            ("-lbad'", "-lc", ""),
            ("-lok", "-lbad'", ""),
            ("-l文 -lβ", "-l文", ""),
            ("-lone\0two", "-lchild", ""),
            ("-Dignore\0here -lvisible", "-lchild", ""),
        ] {
            fixture(
                &db,
                "root",
                &format!("{edges}\narg={lib}\nLibs: ${{arg}}\nLibs.private: -lprivate"),
            );
            fixture(&db, "dep", &format!("{back}\nLibs: {child}"));
            let root = fs::read_to_string(db.join("root.pc")).unwrap();
            let dep = fs::read_to_string(db.join("dep.pc")).unwrap();
            let out = run(
                bin,
                &["--no-uninstalled", "--no-provides", "--libs-only-l", "root"],
                &db,
                &[],
            );
            let observed = if out.status.success() {
                format!("some {:?}", std::str::from_utf8(&out.stdout).unwrap())
            } else {
                assert_eq!(out.status.code(), Some(1));
                assert!(out.stdout.is_empty());
                "none".into()
            };
            let literal = |s: &str| {
                format!(
                    "(String.ofList (chars {:?}))",
                    s.chars().map(u32::from).collect::<Vec<_>>()
                )
            };
            writeln!(
                cert,
                "#guard cliLibs [(\"root.pc\",some {}),(\"dep.pc\",some {})] == {observed}",
                literal(&root),
                literal(&dep)
            )
            .unwrap();
            count += 1;
        }
    }
    count
}

// Compare complete flag lines with the indexed map model. Private fields may
// repeat ordinary flags, and controls may open in one field and close in another.
fn ordering_queries(bin: &Path, db: &Path, cert: &mut fs::File) -> usize {
    use std::io::Write;
    writeln!(
        cert,
        r#"private def mapLine (pub priv : String) (staticLink : Bool) : Option String := do
  let a ← tokenize pub
  let b ← tokenize priv
  let fields := [(a,false)] ++ (if staticLink then [(b,true)] else [])
  return PkgDirectory.libraryLine ((indexedFlags fields).map (fun w => shellWord w.toList))"#
    )
    .unwrap();
    let mut count = 0;
    for (open, close) in [
        ("-Wl,--start-group", "-Wl,--end-group"),
        ("-Xlinker --start-group", "-Xlinker --end-group"),
        ("-Wl,-(", "-Wl,-)"),
        (
            "-Wl,--start-group,--start-group",
            "-Wl,--end-group,--end-group",
        ),
        ("-Xlinker --push-state", "-Xlinker --pop-state"),
    ] {
        for flags in [
            "-la -la",
            "-la -pthread -la",
            "-lx -L/sdk -lx -L/sdk",
            "-Xlinker --as-needed -la -Xlinker --as-needed",
            "-l first -lfirst -framework X -framework X",
        ] {
            for (public, private) in [
                (
                    format!("{flags} {open} {flags} {close} {flags}"),
                    flags.to_owned(),
                ),
                (
                    format!("{close} {open} {flags}"),
                    format!("{flags} {close} {flags}"),
                ),
            ] {
                fixture(
                    db,
                    "order",
                    &format!("Libs: {public}\nLibs.private: {private}"),
                );
                for static_link in [false, true] {
                    let mut args = vec!["--libs", "order"];
                    if static_link {
                        args.push("--static");
                    }
                    let out = run(bin, &args, db, &[]);
                    assert!(
                        out.status.success(),
                        "{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let actual = std::str::from_utf8(&out.stdout).unwrap();
                    writeln!(
                        cert,
                        "#guard mapLine {public:?} {private:?} {static_link} == some {actual:?}"
                    )
                    .unwrap();
                    count += 1;
                }
            }
        }
    }
    count
}

// Emit the installed binary's spelling so Lean can independently check each
// argument against its encoder. Code points avoid host-language escape rules.
pub(super) fn certificate(bin: &Path, output: &Path) {
    use std::io::Write;
    let dir = env::temp_dir().join(format!("pkgconf-render-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fixture(&dir, "literal", "Cflags: ${arg}");
    fixture(&dir, "response", "Cflags: -D${arg}\nLibs: -l${arg}");
    let mut cert = fs::File::create(output).unwrap();
    writeln!(cert, "import PkgFragment\nimport PkgResponse\nimport PkgDirectory\nopen PkgFragment\nprivate def chars (xs : List Nat) := xs.map Char.ofNat").unwrap();
    let chars = (1..=127)
        .map(|n| char::from_u32(n).unwrap())
        .chain(['é', '文', '🦀']);
    let mut count = 0;
    let single = chars.flat_map(|ch| [format!("{ch}x"), format!("x{ch}y")]);
    let trailing = (0..=8).flat_map(|n| {
        let slashes = "\\".repeat(n);
        [
            format!("two words{slashes}"),
            format!("q{slashes}\"{slashes}"),
        ]
    });
    for word in single.chain(trailing) {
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
        for (ty, mode) in [('D', "--cflags"), ('l', "--libs")] {
            let rendered = flags(bin, &dir, &["--msvc-syntax", mode, &opt, "response"]);
            writeln!(
                cert,
                "#guard PkgResponse.word '{ty}' (chars {:?}) == chars {:?}",
                points(&word),
                points(&rendered)
            )
            .unwrap();
            count += 1;
        }
    }
    // Selectors expose whether an option consumed its following word. Keep
    // library names distinct so duplicate elimination cannot mask a grouping error.
    for option in [
        "-I",
        "-L",
        "-l",
        "-framework",
        "-isystem",
        "-idirafter",
        "-include",
        "-imacros",
        "-iquote",
        "-Xlinker",
        "-Xassembler",
        "-Xpreprocessor",
        "-lib:alpha",
        "-lalpha",
        "-pthread",
        "-Wl,--as-needed",
        "-λ",
        "plain",
    ] {
        for operand in [None, Some("lib"), Some("-lsecond")] {
            let mut words = vec![option];
            words.extend(operand);
            fixture(&dir, "selector", &format!("Libs: {}", words.join(" ")));
            let observed = flags(bin, &dir, &["--libs-only-l", "selector"]);
            let names: Vec<_> = observed.split_ascii_whitespace().collect();
            writeln!(cert, "#guard libraryArguments {words:?} == {names:?}").unwrap();
            count += 1;
        }
    }
    count += library_queries(bin, &dir, &mut cert);
    count += ordering_queries(bin, &dir, &mut cert);
    fs::remove_dir_all(dir).unwrap();
    println!("{count} installed flag encodings, selectors and package queries recorded");
}
