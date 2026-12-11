//! Rust driver for installed pkgconf, its pkg-config link, GNU-style queries and Kbuild consumers.
#![forbid(unsafe_code)]
mod pkgconf_budget;
mod pkgconf_cache;
mod pkgconf_render;
use std::{
    env, fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

fn normalized(out: &Output) -> Vec<u8> {
    // pkgconf 1.8 appends a blank before the newline of flag lists.
    let s = std::str::from_utf8(&out.stdout).unwrap();
    s.trim_end_matches([' ', '\n']).as_bytes().to_vec()
}
fn run(bin: &Path, args: &[&str], dir: &Path, settings: &[(&str, &str)]) -> Output {
    run_with_libdir(bin, args, Some(dir), settings)
}
fn run_with_libdir(
    bin: &Path,
    args: &[&str],
    libdir: Option<&Path>,
    settings: &[(&str, &str)],
) -> Output {
    let mut c = Command::new(bin);
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().starts_with("PKG_CONFIG_")
            || matches!(
                k.to_str(),
                Some(
                    "LIBRARY_PATH" | "CPATH" | "C_INCLUDE_PATH" | "CPLUS_INCLUDE_PATH" | "DESTDIR"
                )
            )
        {
            c.env_remove(k);
        }
    }
    if let Some(dir) = libdir {
        c.env("PKG_CONFIG_LIBDIR", dir);
    }
    c.env("LC_ALL", "C").args(args);
    for &(k, v) in settings {
        c.env(k, v);
    }
    c.output().unwrap()
}
fn fixture(dir: &Path, name: &str, tail: &str) {
    fs::write(
        dir.join(format!("{name}.pc")),
        format!("Name: {name}\nDescription: test {name}\nVersion: 1.2\n{tail}\n"),
    )
    .unwrap();
}
fn compare(bin: &Path, oracle: &Path, dir: &Path, args: &[&str], settings: &[(&str, &str)]) {
    let a = run(bin, args, dir, settings);
    let b = run(oracle, args, dir, settings);
    assert_eq!(
        (a.status.code(), normalized(&a)),
        (b.status.code(), normalized(&b)),
        "{args:?}: candidate {} reference {}",
        String::from_utf8_lossy(&a.stderr),
        String::from_utf8_lossy(&b.stderr)
    );
}

// Compile a real libelf + libcrypto consumer using only the flags under test.
// The Linux C dependencies exercise their normal ABI under UBSan.
fn consumer(bin: &Path, db: &Path, temp: &Path, cc: &std::ffi::OsStr) {
    let output = run(bin, &["--cflags", "--libs", "libelf", "libcrypto"], db, &[]);
    assert!(output.status.success());
    let source = temp.join("consumer.c");
    fs::write(&source, b"#include <libelf.h>\n#include <openssl/evp.h>\nint main(void){return elf_version(EV_CURRENT)==EV_NONE || EVP_sha256()==0;}\n").unwrap();
    let executable = temp.join("consumer");
    let build = Command::new(cc)
        .arg(&source)
        .args(["-fsanitize=undefined", "-fno-sanitize-recover=all"])
        .args(
            std::str::from_utf8(&output.stdout)
                .unwrap()
                .split_ascii_whitespace(),
        )
        .arg("-o")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert!(Command::new(executable).status().unwrap().success());
    println!("UBSan libelf and libcrypto consumer passed");
}

fn kconfig(bin: &Path, oracle: &Path, source: &Path, dir: &Path) {
    let pc = dir.join("kconfig-db");
    fs::create_dir(&pc).unwrap();
    for name in [
        "ncursesw",
        "menuw",
        "panelw",
        "gtk+-2.0",
        "gmodule-2.0",
        "libglade-2.0",
        "Qt6Core",
        "Qt6Widgets",
        "Qt6Gui",
    ] {
        fs::write(pc.join(format!("{name}.pc")),format!("Name: {name}\nDescription: fixture\nVersion: 6.1\nlibexecdir=/fixture/qt/libexec\nCflags: -I/fixture/include/{name}\nLibs: -L/fixture/lib -l{name}\n")).unwrap();
    }
    for script in ["mconf", "nconf", "gconf", "qconf"] {
        let mut results = Vec::new();
        for tool in [oracle, bin] {
            let files = [dir.join("cflags"), dir.join("libs"), dir.join("bins")];
            for f in &files {
                fs::write(f, b"untouched").unwrap();
            }
            let output = Command::new("sh")
                .arg(source.join(format!("scripts/kconfig/{script}-cfg.sh")))
                .args(&files)
                .env("HOSTPKG_CONFIG", tool)
                .env_remove("PKG_CONFIG_PATH")
                .env("PKG_CONFIG_LIBDIR", &pc)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{script}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let values: Vec<_> = files
                .iter()
                .map(|f| {
                    fs::read_to_string(f)
                        .unwrap()
                        .lines()
                        .map(str::trim_end)
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .collect();
            assert!(
                values[0].contains("/fixture/include/") && values[1].contains("/fixture/lib"),
                "{script}: {values:?}"
            );
            results.push(values);
        }
        assert_eq!(results[0], results[1], "{script}");
    }
    println!("four Linux Kconfig scripts agreed on compiler, linker and tool paths");
}

fn flags_and_relocation(bin: &Path, oracle: &Path, dir: &Path) {
    let sdk = dir.join("sdk");
    let db = sdk.join("lib/pkgconfig");
    fs::create_dir_all(&db).unwrap();
    fixture(
        &db,
        "flags",
        r#"prefix=/original
inc=${prefix}/include
Cflags: -I'${inc}/two words' -DVALUE="a\qb" -isystem /a -isystem /b -include first.h -include second.h
Libs: -L${prefix}/lib -framework Core -framework Audio -Wl,--start-group -lx -ly -lx -Wl,--end-group"#,
    );
    let file = db.join("flags.pc");
    let file = file.to_str().unwrap();
    for flag in [
        "--cflags",
        "--libs",
        "--libs-only-l",
        "--libs-only-other",
        "--cflags-only-I",
        "--cflags-only-other",
    ] {
        compare(bin, oracle, &db, &[flag, "flags"], &[]);
        compare(bin, oracle, &db, &["--define-prefix", flag, file], &[]);
    }
    for args in [
        &["--define-prefix", "--variable=prefix", "flags"][..],
        &["--define-prefix", "--variable=inc", "flags"],
        &["--dont-define-prefix", "--variable=inc", "flags"],
        &["--exists", file, ">=", "2"],
    ] {
        compare(bin, oracle, &db, args, &[]);
    }
    fixture(dir, "flags-uninstalled", "Libs: -lwrong");
    compare(
        bin,
        oracle,
        dir,
        &["--libs", file],
        &[("PKG_CONFIG_PATH", db.to_str().unwrap())],
    );
    for blocked in [
        file.to_owned(),
        format!("{}/../lib/pkgconfig/flags.pc", sdk.join("lib").display()),
    ] {
        let out = run(bin, &["--libs", &blocked], dir, &[]);
        assert!(!out.status.success() && out.stdout.is_empty(), "{blocked}");
    }
    fixture(
        &db,
        "split-flags",
        "Cflags: -I /a -I /b\nLibs: -L /one -l alpha -l beta",
    );
    let split = run(bin, &["--cflags", "--libs", "split-flags"], &db, &[]);
    assert!(split.status.success());
    assert_eq!(normalized(&split), b"-I/a -I/b -L/one -lalpha -lbeta");

    if let Some(cc) = env::var_os("UBSAN_CC") {
        // Each header is a separate operand. Dropping either -include breaks compilation.
        fs::write(db.join("first.h"), "#define FIRST 19\n").unwrap();
        fs::write(db.join("second.h"), "#define SECOND 23\n").unwrap();
        fs::write(
            db.join("paired.c"),
            "int main(void){return FIRST+SECOND!=42;}\n",
        )
        .unwrap();
        fixture(&db, "headers", "Cflags: -include first.h -include second.h");
        let flags = run(bin, &["--cflags", "headers"], &db, &[]);
        assert!(flags.status.success());
        assert!(
            Command::new(cc)
                .current_dir(&db)
                .args(
                    std::str::from_utf8(&flags.stdout)
                        .unwrap()
                        .split_ascii_whitespace()
                )
                .args(["-fsanitize=undefined", "paired.c", "-o", "paired"])
                .status()
                .unwrap()
                .success()
        );
        assert!(Command::new(db.join("paired")).status().unwrap().success());
    }
}

// Exercise direct version probes, dependency operators and advertised provider versions.
fn version_profiles(bin: &Path, oracle: &Path, dir: &Path) {
    let db = dir.join("versions");
    fs::create_dir(&db).unwrap();
    let cases = [
        ("1a", "1A", 0),
        ("1a", "1A.", 1),
        ("1a", "1A1", 1),
        ("1a1", "1A2", 1),
        ("1Z", "1a", -1),
        ("2.0007", "2.7", 0),
        ("1.09", "1.10", -1),
        ("1.000", "1.0", 0),
        ("1", "1.0", -1),
        ("1a", "1ab", -1),
        ("1z", "1.0", -1),
        ("1~rc", "1", -1),
        ("1~~", "1~", -1),
        ("1~.~", "1~~", 0),
        ("1-..", "1", 0),
        ("1é2", "1.2", 0),
        ("1-1", "1.01", 0),
        ("000", "0~", 1),
    ];
    for (a, b, order) in cases {
        for (actual, want, cmp) in [(a, b, order), (b, a, -order)] {
            fs::write(db.join("item.pc"), format!("Name: item\nDescription: version probe\nVersion: {actual}\nProvides: vitem = {actual}\n")).unwrap();
            for (option, accept) in [
                ("--exact-version", cmp == 0),
                ("--max-version", cmp <= 0),
                ("--atleast-version", cmp >= 0),
            ] {
                for tool in [bin, oracle] {
                    assert_eq!(
                        run(tool, &[option, want, "item"], &db, &[]).status.code(),
                        Some(i32::from(!accept)),
                        "{tool:?} {actual} {option} {want}"
                    );
                }
            }
            for name in ["item", "vitem"] {
                compare(
                    bin,
                    oracle,
                    &db,
                    &["--exists", &format!("{name} >= {want}")],
                    &[],
                );
            }
        }
    }
    for (n, oracle_equal) in [(5118, false), (5119, true), (5120, true)] {
        let prefix = "1".repeat(n);
        fs::write(
            db.join("item.pc"),
            format!("Name: item\nDescription: long version\nVersion: {prefix}x\n"),
        )
        .unwrap();
        let want = format!("{prefix}y");
        for (tool, equal) in [(bin, false), (oracle, oracle_equal)] {
            assert_eq!(
                run(tool, &["--exact-version", &want, "item"], &db, &[])
                    .status
                    .code(),
                Some(i32::from(!equal))
            );
        }
    }
    fixture(
        &db,
        "provider",
        "api=1A\nProvides: vapi = ${api}\nLibs: -lprovider",
    );
    fixture(&db, "helper", "Libs: -lhelper");
    fixture(
        &db,
        "consumer",
        "floor=1a\nRequires: vapi = ${floor}\nRequires.private: helper\nLibs: -lconsumer",
    );
    for tool in [bin, oracle] {
        for (args, flags) in [
            (&["--libs", "consumer"][..], &b"-lconsumer -lprovider"[..]),
            (
                &["--static", "--libs", "consumer"][..],
                &b"-lconsumer -lprovider -lhelper"[..],
            ),
        ] {
            let out = run(tool, args, &db, &[]);
            assert!(out.status.success(), "{tool:?} {args:?}");
            assert_eq!(normalized(&out), flags, "{tool:?} {args:?}");
        }
        let out = run(
            tool,
            &["--define-variable=floor=2", "--libs", "consumer"],
            &db,
            &[],
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
}

fn command_profiles(bin: &Path, oracle: &Path, dir: &Path) {
    let db = dir.join("profiles");
    fs::create_dir(&db).unwrap();
    fixture(
        &db,
        "top",
        "p=1\nq=2\np=3\nRequires: dep >= 1\nRequires.private: helper\nLibs: -ltop\nCflags: -DTOP",
    );
    fixture(&db, "dep", "Libs: -ldep");
    fixture(&db, "dep-uninstalled", "Libs: -ldev");
    fixture(&db, "helper", "Cflags: -DPRIVATE");
    fixture(&db, "incompatible", "Requires: dep\nConflicts: dep");
    for args in [
        &["--print-requires", "top"][..],
        &["--print-requires-private", "top"],
        &["--print-variables", "--define-variable=extra=3", "top"],
        &["--path", "--modversion", "top", "dep"],
        &["--exists", "--modversion", "top"],
        &["--validate", "top"],
        &["--digraph", "top"],
        &["--simulate", "top"],
        &["--simulate", "--maximum-traverse-depth=1", "top"],
        &["--simulate", "--env=TEST", "--libs", "top"],
        &["--simulate", "--validate", "top"],
        &["--simulate", "missing"],
        &["--uninstalled", "top"],
        &["--no-uninstalled", "--uninstalled", "top"],
        &["--uninstalled", "dep-uninstalled"],
        &["--no-uninstalled", "--libs", "top"],
        &["--ignore-conflicts", "--exists", "incompatible"],
        &["--env-only", "--exists", "top"],
        &["--maximum-traverse-depth=1", "--libs", "top"],
        &["--maximum-traverse-depth=2", "--libs", "top"],
        &["--env=TEST", "--libs", "top"],
        &["--relocate=//sdk//dir/../lib//"],
    ] {
        compare(bin, oracle, &db, args, &[]);
    }
    fixture(
        &db,
        "paths",
        "prefix=/usr\nCflags: -I/rb/inc\nLibs: -L/rb/lib",
    );
    for key in ["CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH"] {
        compare(
            bin,
            oracle,
            &db,
            &["--cflags", "paths"],
            &[(key, "/rb/inc")],
        );
        compare(
            bin,
            oracle,
            &db,
            &["--keep-system-cflags", "--cflags", "paths"],
            &[(key, "/rb/inc")],
        );
    }
    compare(
        bin,
        oracle,
        &db,
        &["--libs", "paths"],
        &[("LIBRARY_PATH", "/rb/lib")],
    );
    for dest in ["/sdk", "/stage"] {
        compare(
            bin,
            oracle,
            &db,
            &["--variable=prefix", "paths"],
            &[("DESTDIR", dest), ("PKG_CONFIG_SYSROOT_DIR", "/sdk")],
        );
    }
    for args in [
        &["--no-cache", "--libs", "top"][..],
        &["--version"],
        &["--modv", "top"],
        &["-libs", "top"],
        &["--print-re", "top"],
        &["--maximum-traverse-depth=2", "--libs", "top"],
        &["--print-variables", "pkg-config"],
        &["--path", "pkgconf"],
        &["--atleast-version=1.8", "pkgconf"],
        &["--atleast-version=1.5", "dep", "pkgconf"],
    ] {
        compare(bin, oracle, &db, args, &[]);
    }
    for f in ["--short-errors", "--errors-to-stdout"] {
        let args = ["--exists", "--print-errors", f, "missing"];
        let left = run(bin, &args, &db, &[]);
        let right = run(oracle, &args, &db, &[]);
        assert_eq!(
            (left.status.code(), left.stdout, left.stderr),
            (right.status.code(), right.stdout, right.stderr)
        );
    }
    let args = ["--exists", "--silence-errors", "missing"];
    let settings = [("PKG_CONFIG_DEBUG_SPEW", "1")];
    let a = run(bin, &args, &db, &settings);
    let b = run(oracle, &args, &db, &settings);
    assert_eq!((a.status.code(), a.stderr), (b.status.code(), b.stderr));
    fixture(&db, "builddir", "work=${pc_top_builddir}/obj");
    for settings in [&[][..], &[("PKG_CONFIG_TOP_BUILD_DIR", "/build")][..]] {
        compare(bin, oracle, &db, &["--variable=work", "builddir"], settings);
    }
    fixture(&db, "quoted", r#"Libs: "-L/opt/O'Brien SDK""#);
    let flags = run(bin, &["--libs", "quoted"], &db, &[]);
    let assignment = run(bin, &["--env=SDK", "--libs", "quoted"], &db, &[]);
    assert!(flags.status.success() && assignment.status.success());
    let shell = Command::new("sh")
        .args([
            "-c",
            &format!(
                "{}printf '%s\\n' \"$SDK_LIBS\"",
                String::from_utf8(assignment.stdout).unwrap()
            ),
        ])
        .output()
        .unwrap();
    assert!(shell.status.success());
    assert_eq!(shell.stdout, flags.stdout);
    let trace = run(bin, &["--debug", "--libs", "top"], &db, &[]);
    assert!(trace.status.success() && String::from_utf8_lossy(&trace.stderr).contains("top.pc"));
    fixture(&db, "one", "Requires: two\nLibs: -lone");
    fixture(&db, "two", "Requires: one\nLibs: -ltwo");
    let file = db.join("one.pc");
    for root in ["one", file.to_str().unwrap()] {
        compare(bin, oracle, &db, &["--libs", root], &[]);
    }
    let audit = dir.join("audit");
    let logopt = format!("--log-file={}", audit.display());
    for tool in [oracle, bin] {
        let out = run(tool, &[&logopt, "--exists", "top"], &db, &[]);
        assert!(out.status.success(), "{:?}", out.stderr);
        let log = fs::read_to_string(&audit).unwrap();
        assert_eq!(log, "top [1.2]\ndep-uninstalled >= 1 [1.2]\nhelper [1.2]\n");
    }
    for args in [
        &["--modversion", "top"][..],
        &["--cflags", "top"],
        &["--libs", "top"],
        &["--print-requires-private", "top"],
        &["--static", "--libs", "top"],
        &["--exists", "missing"],
    ] {
        let read_log = |exe: &Path| {
            let result = run(
                exe,
                args,
                &db,
                &[("PKG_CONFIG_LOG", audit.to_str().unwrap())],
            );
            (result.status.code(), fs::read_to_string(&audit).unwrap())
        };
        assert_eq!(read_log(bin), read_log(oracle), "{args:?}");
    }
    let link = dir.join("log-link");
    symlink(&audit, &link).unwrap();
    let original = fs::read(&audit).unwrap();
    assert!(
        !run(
            bin,
            &["--exists", "dep"],
            &db,
            &[("PKG_CONFIG_LOG", link.to_str().unwrap())]
        )
        .status
        .success()
    );
    assert_eq!(fs::read(&audit).unwrap(), original);
    {
        let locked = fs::File::open(&audit).unwrap();
        locked.lock().unwrap();
        assert!(
            !run(bin, &[&logopt, "--exists", "top"], &db, &[])
                .status
                .success()
        );
        assert_eq!(fs::read(&audit).unwrap(), original);
    }
    let hard = dir.join("log-hardlink");
    fs::hard_link(&audit, &hard).unwrap();
    assert!(
        !run(bin, &[&logopt, "--exists", "top"], &db, &[])
            .status
            .success()
    );
    assert_eq!(fs::read(&hard).unwrap(), original);
    let outside_profile = dir.join("outside.personality");
    fs::write(&outside_profile, "Triplet: forbidden\n").unwrap();
    let profile_link = db.join("escape.personality");
    symlink(&outside_profile, &profile_link).unwrap();
    assert!(
        !run(
            bin,
            &[
                &format!("--personality={}", profile_link.display()),
                "--dump-personality"
            ],
            &db,
            &[]
        )
        .status
        .success()
    );
    let profile = dir.join("target.personality");
    fs::write(&profile, format!("Triplet: fixture\nSysrootDir: /sdk\nDefaultSearchPaths: {}\nSystemIncludePaths: /inc:/include\nSystemLibraryPaths: /lib\n", db.display())).unwrap();
    compare(
        bin,
        oracle,
        &db,
        &[
            &format!("--personality={}", profile.display()),
            "--dump-personality",
        ],
        &[],
    );
}

fn discovery(bin: &Path, oracle: &Path, dir: &Path) {
    let db = dir.join("providers");
    fs::create_dir(&db).unwrap();
    fixture(&db, "impl", "Provides: api = 4.2\nLibs: -limpl");
    fixture(&db, "client", "Requires: api >= 4\nLibs: -lclient");
    fixture(&db, "local-uninstalled", "Libs: -llocal");
    for flag in ["--list-all", "--list-package-names"] {
        compare(bin, oracle, &db, &[flag], &[]);
        compare(
            bin,
            oracle,
            &db,
            &[flag],
            &[("PKG_CONFIG_PATH", db.to_str().unwrap())],
        );
    }
    for args in [
        &["--libs", "client"][..],
        &["--modversion", "api"],
        &["--print-provides", "api"],
        &["--libs", "api", "impl"],
        &["--libs", "api >= 5"],
        &["--no-provides", "--exists", "api"],
        &["--no-provides", "--libs", "impl"],
    ] {
        compare(bin, oracle, &db, args, &[]);
    }
    let ops = ["", "=", "!=", "<", "<=", ">", ">="];
    for offer in ops {
        let rule = if offer.is_empty() {
            "api".into()
        } else {
            format!("api {offer} 4")
        };
        fixture(&db, "impl", &format!("Provides: {rule}"));
        for request in ops {
            for v in ["3", "4", "5"] {
                let dep = if request.is_empty() {
                    "api".into()
                } else {
                    format!("api {request} {v}")
                };
                compare(bin, oracle, &db, &["--exists", &dep], &[]);
            }
        }
    }
    fixture(&db, "api", "Libs: -ldirect");
    fixture(&db, "impl", "Provides: api = 4.2\nLibs: -limpl");
    compare(bin, oracle, &db, &["--libs", "api"], &[]);
    compare(bin, oracle, &db, &["--exists", "api >= 4"], &[]);

    let many = (0..300)
        .map(|i| format!("-L/{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    fixture(&db, "long", &format!("Libs: {many}"));
    let root = format!("/{}", "r".repeat(60000));
    let large = run(
        bin,
        &["--msvc-syntax", "--libs", "long"],
        &db,
        &[("PKG_CONFIG_SYSROOT_DIR", &root)],
    );
    assert!(!large.status.success() && large.stdout.is_empty());
    // Directory discovery uses the same confined reader as a named lookup.
    let outside = dir.join("outside");
    fs::create_dir(&outside).unwrap();
    fixture(&outside, "external", "Provides: forbidden = 4");
    symlink(outside.join("external.pc"), db.join("escape.pc")).unwrap();
    symlink("/dev/zero", db.join("device.pc")).unwrap();
    fs::create_dir(db.join("child")).unwrap();
    fixture(&db.join("child"), "nested", "Provides: forbidden = 4");
    let listing = run(bin, &["--list-package-names"], &db, &[]);
    assert!(listing.status.success());
    assert!(
        !String::from_utf8(listing.stdout)
            .unwrap()
            .lines()
            .any(|s| matches!(s, "escape" | "device" | "nested"))
    );
    assert!(
        !run(bin, &["--exists", "forbidden"], &db, &[])
            .status
            .success()
    );
    let racing = db.join("moving.pc");
    let pending = db.join("next");
    symlink("impl.pc", &racing).unwrap();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            start.wait();
            for _ in 0..128 {
                for name in ["../outside/external.pc", "impl.pc"] {
                    symlink(name, &pending).unwrap();
                    fs::rename(&pending, &racing).unwrap();
                }
            }
        });
        start.wait();
        for _ in 0..12 {
            let result = run(bin, &["--list-all"], &db, &[]);
            assert!(result.status.success());
            assert!(
                !String::from_utf8(result.stdout)
                    .unwrap()
                    .contains("external")
            );
        }
    });
    let search_only = dir.join("search-only");
    fs::create_dir(&search_only).unwrap();
    fixture(&search_only, "named", "Libs: -lnamed");
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o111)).unwrap();
    compare(bin, oracle, &search_only, &["--libs", "named"], &[]);
    compare(bin, oracle, &search_only, &["--list-package-names"], &[]);
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o700)).unwrap();
    println!(
        "pinned directory enumeration, confinement and 147 provider constraint combinations passed"
    );
}

fn upstream_flags(bin: &Path, oracle: &Path, db: &Path) {
    let profiles: &[&[&str]] = &[
        &["--cflags"],
        &["--libs"],
        &["--static", "--cflags", "--libs"],
        &["--static", "--libs"],
        &["--static", "--pure", "--libs"],
        &["--internal-cflags", "--cflags"],
        &["--fragment-filter=DILl", "--cflags", "--libs"],
        &["--msvc-syntax", "--cflags", "--libs"],
    ];
    let mut total = 0;
    for file in fs::read_dir(db).unwrap() {
        let p = file.unwrap().path();
        if p.extension().is_none_or(|e| e != "pc") {
            continue;
        }
        let id = p.file_stem().unwrap().to_str().unwrap();
        for profile in profiles {
            let mut args = profile.to_vec();
            args.push(id);
            let a = run(bin, &args, db, &[]);
            if matches!(id, "billion-laughs" | "malformed-quoting") {
                assert!(!a.status.success() && a.stdout.is_empty(), "{args:?}");
            } else {
                let b = run(oracle, &args, db, &[]);
                assert_eq!(a.status.code(), b.status.code(), "{args:?}");
                let mut want = String::from_utf8(normalized(&b)).unwrap();
                // The grouped Linux CLI keeps a detached -I and its operand together,
                // including during type filtering. Shell substitutions remain literal.
                if id == "cflags-whitespace" {
                    want = match want.as_str() {
                        "-I /opt/bad/include" | "-I" => "-I/opt/bad/include".into(),
                        "/I" => "/I/opt/bad/include".into(),
                        _ => want,
                    };
                } else if matches!(id, "quotes" | "fragment-quoting" | "fragment-quoting-3")
                    && profile.contains(&"--msvc-syntax")
                {
                    // Windows response-file parsing consumes unescaped internal quotes.
                    let value = if id == "quotes" {
                        "bla"
                    } else {
                        "/test/share/doc"
                    };
                    let old = format!(r#"/D"QUOTED="{value}"""#);
                    assert!(want.contains(&old));
                    want = want.replace(&old, &format!(r#"/D"QUOTED=\"{value}\"""#));
                } else if id == "paren-quoting" && !profile.contains(&"--msvc-syntax") {
                    want = want.replace("$(", r"\$\(").replace(')', r"\)");
                }
                assert_eq!(normalized(&a), want.as_bytes(), "{args:?}");
            }
            total += 1;
        }
    }
    assert_eq!(
        total,
        76 * profiles.len(),
        "expected pkgconf 1.8.1 tests/lib1"
    );
    println!("{total} upstream fixture/profile checks passed");
}

fn record() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let out = Command::new(env::var_os("RUSTBOX_TEST_PKGCONF").unwrap())
        .args(&args)
        .output()
        .unwrap();
    let words: Vec<_> = args.iter().map(|s| s.to_str().unwrap()).collect();
    let line = format!(
        "{}\t{}\t{}\n",
        out.status.success(),
        words.join(" "),
        String::from_utf8_lossy(&out.stdout).trim_end()
    );
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(env::var_os("RUSTBOX_TEST_PKG_LOG").unwrap())
        .unwrap()
        .write_all(line.as_bytes())
        .unwrap();
    std::io::stdout().write_all(&out.stdout).unwrap();
    std::io::stderr().write_all(&out.stderr).unwrap();
    std::process::exit(out.status.code().unwrap_or(1));
}

fn kernel(args: &[String]) {
    let [driver, source, out, bin, bc] = args else {
        panic!("--kernel KERNEL_DRIVER SOURCE FRESH_OUTPUT BIN_DIR GNU_BC")
    };
    let bin = fs::canonicalize(bin).unwrap();
    let record_dir = env::temp_dir().join(format!("pkgconf-kbuild-{}", std::process::id()));
    fs::create_dir(&record_dir).unwrap();
    let wrapper = record_dir.join("record-host-pkg-config");
    symlink(env::current_exe().unwrap(), &wrapper).unwrap();
    let log = record_dir.join("queries");
    let status = Command::new(driver)
        .args([source, out])
        .arg(&bin)
        .arg(bc)
        .env("RUSTBOX_TEST_HOSTPKG_CONFIG", &wrapper)
        .env("RUSTBOX_TEST_PKGCONF", bin.join("pkg-config"))
        .env("RUSTBOX_TEST_PKG_LOG", &log)
        .status()
        .unwrap();
    assert!(status.success());
    let queries = fs::read_to_string(&log).unwrap();
    for (pkg, flag) in [("libcrypto", "-lcrypto"), ("libelf", "-lelf")] {
        if pkg == "libelf" && cfg!(target_arch = "aarch64") {
            continue;
        }
        let mut compile = false;
        let mut link = false;
        for line in queries.lines() {
            let mut fields = line.split('\t');
            let (status, args, output) = (
                fields.next().unwrap(),
                fields.next().unwrap(),
                fields.next().unwrap(),
            );
            let words: Vec<_> = args.split_ascii_whitespace().collect();
            if !words.contains(&pkg) {
                continue;
            }
            assert_eq!(status, "true", "{line}");
            compile |= words.contains(&"--cflags");
            link |= words.contains(&"--libs") && output.split_ascii_whitespace().any(|s| s == flag);
        }
        assert!(
            compile && link,
            "missing Kbuild queries for {pkg}: {queries}"
        );
    }
    println!(
        "{} recorded Kbuild package queries; required compiler and linker queries passed",
        queries.lines().count()
    );
    fs::remove_dir_all(record_dir).unwrap();
}

// Emit Lean equalities from the observed Linux exit codes. Byte lists keep
// metadata out of the generated Lean syntax.
fn version_certificate(bin: &Path, oracle: &Path, output: &Path) {
    let db = env::temp_dir().join(format!("rustbox-version-{}", std::process::id()));
    fs::create_dir(&db).unwrap();
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    writeln!(cert, "import PkgVersion\nopen PkgVersion").unwrap();
    let versions = [
        "0",
        "00",
        "1",
        "1.",
        "1a",
        "1A",
        "1A.",
        "1a1",
        "1A2",
        "1a01",
        "1ab",
        "1AB",
        "1~",
        "1~~",
        "1~.~",
        "1~rc1",
        "1~RC2",
        "1.0",
        "1.000",
        "1.09",
        "1.10",
        "1é2",
        "1.2",
        "999999999999999999999",
    ];
    for actual in versions {
        fs::write(
            db.join("item.pc"),
            format!("Name: item\nDescription: observation\nVersion: {actual}\n"),
        )
        .unwrap();
        for want in versions {
            let observe = |tool| {
                let status = |option| run(tool, &[option, want, "item"], &db, &[]).status.code();
                match (status("--max-version"), status("--atleast-version")) {
                    (Some(0), Some(1)) => "lt",
                    (Some(0), Some(0)) => "eq",
                    (Some(1), Some(0)) => "gt",
                    other => panic!("inconsistent bounds for {actual}, {want}: {other:?}"),
                }
            };
            let observed = observe(bin);
            assert_eq!(observed, observe(oracle), "{actual}, {want}");
            writeln!(
                cert,
                "example : program.eval {:?} {:?} = .{observed} := by cbv",
                actual.as_bytes(),
                want.as_bytes()
            )
            .unwrap();
        }
    }
    fs::remove_dir_all(db).unwrap();
}

fn graph_nodes(output: &Output, names: &[&str]) -> Option<Vec<usize>> {
    match output.status.code() {
        Some(0) => {
            let mut nodes = std::str::from_utf8(&output.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.strip_suffix(" [fontname=Sans fontsize=8]"))
                .filter(|line| line.starts_with('"') && !line.contains(" -- "))
                .map(|line| line.strip_prefix('"').unwrap().strip_suffix('"').unwrap());
            assert_eq!(nodes.next(), Some("virtual:world"));
            Some(
                nodes
                    .map(|node| {
                        names
                            .iter()
                            .position(|name| *name == node)
                            .unwrap_or_else(|| panic!("unexpected graph node {node}"))
                    })
                    .collect(),
            )
        }
        Some(1) => {
            assert!(output.stdout.is_empty());
            None
        }
        other => panic!("unexpected graph status {other:?}"),
    }
}

// Record the order emitted by the installed executable and its failure status.
// Lean checks each observation against resolve, which has a general correctness theorem.
fn graph_certificate(bin: &Path, output: &Path) {
    let dir = env::temp_dir().join(format!("rustbox-graph-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    writeln!(cert, "import PkgTraversal\nopen PkgTraversal").unwrap();
    writeln!(
        cert,
        r#"private def db (mask missing conflict : Nat) : Database Nat where
  lookup := fun id => if id < missing then some id else none
  needs := fun id => (List.range 3).filter (fun j => mask.testBit (3*id+j))
  conflicts := fun p q => conflict == 1 && p == 1 && q == 2"#
    )
    .unwrap();
    for mask in 0u16..512 {
        for profile in 0..4 {
            let missing = if profile == 1 { 2 } else { 3 };
            let conflict = u8::from(profile == 2);
            let fuel = if profile == 3 { mask as usize % 3 } else { 3 };
            for i in 0..3 {
                let name = format!("g{i}");
                if i == missing {
                    fs::remove_file(dir.join(format!("{name}.pc"))).unwrap();
                    continue;
                }
                let deps: Vec<_> = (0..3)
                    .filter(|j| mask & (1 << (3 * i + j)) != 0)
                    .map(|j| format!("g{j}"))
                    .collect();
                let conflicts = if conflict == 1 && i == 1 {
                    "Conflicts: g2"
                } else {
                    ""
                };
                fixture(
                    &dir,
                    &name,
                    &format!("Requires: {}\n{conflicts}", deps.join(" ")),
                );
            }
            let depth = format!("--maximum-traverse-depth={}", fuel + 1);
            let result = run(bin, &["--digraph", &depth, "g0"], &dir, &[]);
            let observed = graph_nodes(&result, &["g0", "g1", "g2"])
                .map_or_else(|| "none".into(), |ids| format!("some {ids:?}"));
            writeln!(cert, "example : resolve (db {mask} {missing} {conflict}) {fuel} [0] = {observed} := by decide").unwrap();
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
// Capture raw .pc text, successful variable expansion and ordered graph visits.
// The Lean checker parses the same text from scratch.
fn metadata_certificate(bin: &Path, oracle: &Path, output: &Path) {
    let dir = env::temp_dir().join(format!("rustbox-metadata-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    writeln!(
        cert,
        "import PkgMetadata\nopen PkgMetadata\nset_option maxRecDepth 10000"
    )
    .unwrap();
    let packages = [
        ("root", ""),
        ("dep", ""),
        ("impl", "Provides: api = 1A\n"),
        ("helper", ""),
        ("hidden", ""),
    ];
    let header = "Name: package\nDescription: graph\nVersion: 1.2\n";
    for (name, tail) in packages {
        fs::write(dir.join(format!("{name}.pc")), format!("{header}{tail}")).unwrap();
    }
    // Only compare the reference in profiles where its expansion and validation
    // contracts match Rustbox. Every case is checked against the Lean model.
    let cases = [
        ("a=dep\nprobe=${a}\nRequires: ${probe} >= 01.2\n", true),
        (
            "a=de\\\r\n  p\nprobe=${a}\nRequires: ${probe}, api = 1a # comment\n",
            false,
        ),
        (
            "major=1\nminor=2\nfloor=${major}.${minor}\nprobe=${floor}\nRequires: dep >= ${floor}\n",
            true,
        ),
        (
            "Requires: dep\nRequires.private: helper\nRequires.internal: hidden\n",
            true,
        ),
        ("Requires: dep, dep\nRequires: api = 1a\n", true),
        ("Requires: root, dep\n", true),
        ("Requires: dep\nConflicts: dep > 1\n", true),
        ("Requires.private: missing\n", true),
        ("Requires: api\nConflicts: api = 1A\n", true),
        ("probe=left${undefined}right\n", true),
        ("a=été\nprobe=${a}:${a}\n", true),
        ("a=old\na=new\nprobe=${a}\n", true),
        ("probe=${later}\nlater=dep\nRequires: ${probe}\n", false),
        ("a=one\nprobe=$$${a}-$x-$\n", false),
        ("probe=left\\#right # discarded\n", true),
        ("probe=left\\\\#discarded\n", true),
        ("probe=ok # ignored\\\nRequires: missing\n", true),
        ("probe=value\\\\\nRequires: missing\n", true),
        ("probe=de\\\n  p\nRequires: ${probe}\n", true),
        ("Requires: dep>=1,api=1a\n", false),
        ("Requires: dep >=\n", false),
        ("Requires: dep >< 1\n", false),
        ("Requires: ../dep\n", false),
        ("a=${b}\nb=${a}\nprobe=${a}\n", false),
        ("unreferenced=${unreferenced}\n", false),
        ("probe=${unterminated\n", false),
    ];
    writeln!(
        cert,
        "private def seed : Bindings := [(\"pcfiledir\", {:?})]",
        dir.to_str().unwrap()
    )
    .unwrap();
    for (i, (tail, differential)) in cases.into_iter().enumerate() {
        let raw = format!("{header}{tail}");
        fs::write(dir.join("root.pc"), &raw).unwrap();
        let files = packages.map(|(name, _)| {
            let text = fs::read_to_string(dir.join(format!("{name}.pc"))).unwrap();
            format!("({name:?}, {text:?})")
        });
        writeln!(
            cert,
            "private def files{i} : Files := [{}]",
            files.join(", ")
        )
        .unwrap();
        for override_a in [false, true] {
            let mut options = Vec::new();
            if override_a {
                options.push("--define-variable=a=dep");
            }
            let seed = if override_a {
                "((\"a\", \"dep\") :: seed)"
            } else {
                "seed"
            };
            let mut checked_value = false;
            for private in [false, true] {
                let mut args = options.clone();
                if private {
                    args.push("--static");
                }
                args.extend(["--digraph", "root"]);
                let out = run(bin, &args, &dir, &[]);
                let observed = match graph_nodes(&out, &packages.map(|(name, _)| name)) {
                    Some(ids) => {
                        assert_eq!(ids.first(), Some(&0));
                        if !checked_value {
                            let mut args = options.clone();
                            args.extend(["--variable=probe", "root"]);
                            let value = run(bin, &args, &dir, &[]);
                            assert!(value.status.success());
                            if differential {
                                let reference = run(oracle, &args, &dir, &[]);
                                assert_eq!(
                                    value.status.code(),
                                    reference.status.code(),
                                    "case {i}"
                                );
                                assert_eq!(value.stdout, reference.stdout, "case {i}");
                            }
                            let value = std::str::from_utf8(&value.stdout)
                                .unwrap()
                                .strip_suffix('\n')
                                .unwrap();
                            writeln!(cert, "#guard ((parse {:?} {seed} 1048576).map (fun p => (p.2.lookup \"probe\").getD \"\")) == some {value:?}",raw).unwrap();
                            checked_value = true;
                        }
                        format!("some {ids:?}")
                    }
                    None => "none".into(),
                };
                if differential {
                    let reference = run(oracle, &args, &dir, &[]);
                    assert_eq!(
                        out.status.code(),
                        reference.status.code(),
                        "case {i}, {args:?}"
                    );
                }
                writeln!(cert, "#guard query files{i} {seed} 1048576 64 {private} false [⟨\"root\", .any, \"\"⟩] == {observed}").unwrap();
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

// Record the order and contents of stable fixtures containing files and directories.
fn lookup_snapshot(out: &mut fs::File, name: &str, dirs: &[&Path]) {
    let mut roots = Vec::new();
    for &dir in dirs {
        let files: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let leaf = entry.file_name().into_string().unwrap();
                let ty = entry.file_type().unwrap();
                let raw = if ty.is_dir() {
                    "none".into()
                } else {
                    assert!(ty.is_file());
                    format!("some {:?}", fs::read_to_string(entry.path()).unwrap())
                };
                format!("({leaf:?}, {raw})")
            })
            .collect();
        roots.push(format!(
            "⟨{:?}, [{}], true⟩",
            dir.to_str().unwrap(),
            files.join(", ")
        ));
    }
    writeln!(
        out,
        "private def {name} : List Dir := [{}]",
        roots.join(", ")
    )
    .unwrap();
}

// Compare the exact physical path chosen, or the missing-package exit status.
fn lookup_answer(out: Output, reference: Option<Output>, label: &str) -> String {
    if let Some(other) = reference {
        assert_eq!(
            (out.status.code(), &out.stdout),
            (other.status.code(), &other.stdout),
            "{label}: {}",
            String::from_utf8_lossy(&other.stderr)
        );
    }
    match out.status.code() {
        Some(0) => {
            let path = std::str::from_utf8(&out.stdout)
                .unwrap()
                .strip_suffix('\n')
                .unwrap();
            assert!(!path.is_empty() && !path.contains('\n'));
            format!("some {path:?}")
        }
        Some(1) => {
            assert!(out.stdout.is_empty());
            "none".into()
        }
        status => panic!("{label}: {status:?}"),
    }
}

fn lookup_settings(bin: &Path, oracle: &Path, base: &Path, cert: &mut fs::File) {
    let roots = ["env", "libdir", "defaults", "sdk:overlay"].map(|s| base.join(s));
    for dir in &roots {
        fs::create_dir(dir).unwrap();
    }
    let profile = base.join("test.personality");
    fs::write(
        &profile,
        format!(
            "Triplet: probe\nDefaultSearchPaths: {}\n",
            roots[2].display()
        ),
    )
    .unwrap();
    let profile = format!("--personality={}", profile.display());
    let extra = format!("--with-path={}", roots[3].display());
    compare(
        bin,
        oracle,
        &roots[1],
        &[&profile, &extra, "--dump-personality"],
        &[],
    );
    for mask in 0u8..16 {
        for (bit, dir) in roots.iter().enumerate() {
            let file = dir.join("priority.pc");
            if mask & (1 << bit) != 0 {
                fixture(dir, "priority", "");
            } else if file.exists() {
                fs::remove_file(file).unwrap();
            }
            lookup_snapshot(cert, &format!("root{mask}_{bit}"), &[dir]);
        }
        let path = [("PKG_CONFIG_PATH", roots[0].to_str().unwrap())];
        for (value, libdir) in [
            (None, "none".into()),
            (Some(Path::new("")), "(some [])".into()),
            (Some(roots[1].as_path()), format!("(some root{mask}_1)")),
        ] {
            for only in [false, true] {
                let mut args = vec![profile.as_str(), extra.as_str(), "--path", "priority"];
                if only {
                    args.push("--env-only");
                }
                let run = |tool| run_with_libdir(tool, &args, value, &path);
                let actual = lookup_answer(
                    run(bin),
                    Some(run(oracle)),
                    &format!("{mask} {libdir} {args:?}"),
                );
                writeln!(cert, "#guard selected (searchDirs root{mask}_0 {libdir} root{mask}_2 root{mask}_3 {only}) [] 1048576 true true ⟨\"priority\",.any,\"\"⟩ == {actual}").unwrap();
            }
        }
    }
}

fn lookup_certificate(bin: &Path, oracle: &Path, output: &Path) {
    let base = env::temp_dir().join(format!("rustbox-lookup-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let high = base.join("high");
    let low = base.join("low");
    for d in [&high, &low] {
        fs::create_dir(d).unwrap();
    }
    let mut cert = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .unwrap();
    writeln!(cert, "import PkgDirectory\nopen PkgDirectory PkgMetadata").unwrap();

    let probe = |cert: &mut fs::File,
                 tree: &str,
                 [first, second]: [&Path; 2],
                 request: &str,
                 flags: &[&str],
                 reference: bool| {
        let mut args = vec!["--path", request];
        args.extend_from_slice(flags);
        let env = [("PKG_CONFIG_PATH", first.to_str().unwrap())];
        let answer = lookup_answer(
            run(bin, &args, second, &env),
            reference.then(|| run(oracle, &args, second, &env)),
            &format!("{tree} {args:?}"),
        );
        let (name, op) = request
            .split_once(" >= ")
            .map_or((request, ".any, \"\"".into()), |(name, minimum)| {
                (name, format!(".ge, {minimum:?}"))
            });
        let uninstalled = !flags.contains(&"--no-uninstalled");
        let providers = !flags.contains(&"--no-provides");
        writeln!(cert, "#guard selected {tree} [] 1048576 {uninstalled} {providers} ⟨{name:?}, {op}⟩ == {answer}").unwrap();
    };
    let slots = [
        (&high, "x-uninstalled", 1, ""),
        (&high, "x", 3, ""),
        (&low, "x-uninstalled", 4, ""),
        (&low, "x", 1, ""),
        (&high, "p", 8, "Provides: x = 2\n"),
        (&low, "q", 9, "Provides: x = 3\n"),
    ];
    for mask in 0u8..64 {
        for (bit, (dir, name, version, offer)) in slots.iter().enumerate() {
            let file = dir.join(format!("{name}.pc"));
            if mask & (1 << bit) != 0 {
                fs::write(
                    file,
                    format!("Name: {name}\nDescription: lookup\nVersion: {version}\n{offer}"),
                )
                .unwrap();
            } else if file.exists() {
                fs::remove_file(file).unwrap();
            }
        }
        for (j, (first, second)) in [(&high, &low), (&low, &high)].into_iter().enumerate() {
            let tree = format!("layout{mask}_{j}");
            lookup_snapshot(&mut cert, &tree, &[first, second]);
            for request in ["x", "x >= 2"] {
                for flags in [
                    &[][..],
                    &["--no-uninstalled"],
                    &["--no-provides"],
                    &["--no-uninstalled", "--no-provides"],
                ] {
                    probe(&mut cert, &tree, [first, second], request, flags, true);
                }
            }
        }
    }
    fixture(&high, "x-uninstalled-uninstalled", "Libs: -ldouble");
    // An otherwise valid lower candidate has to stay shadowed by a malformed or
    // unreadable direct entry. An unrelated malformed file is skipped by discovery.
    fs::write(high.join("bad.pc"), "Name: incomplete\n").unwrap();
    fixture(&low, "bad", "Libs: -llower");
    fs::create_dir(high.join("blocked.pc")).unwrap();
    fixture(&low, "blocked", "Libs: -lblocked");
    fixture(&high, "offer", "Provides: virtual = 1, virtual = 4");
    fixture(&low, "other", "Provides: virtual = 4");
    let pins = [high.as_path(), low.as_path()];
    lookup_snapshot(&mut cert, "special", &pins);
    for flags in [&[][..], &["--no-uninstalled"]] {
        probe(&mut cert, "special", pins, "x-uninstalled", flags, true);
    }
    for name in ["bad", "blocked"] {
        probe(&mut cert, "special", pins, name, &[], false);
    }
    for file in [high.join("x.pc"), low.join("x.pc"), high.join("absent.pc")] {
        probe(
            &mut cert,
            "special",
            pins,
            file.to_str().unwrap(),
            &[],
            true,
        );
    }
    let outside = base.join("x.pc");
    fixture(&base, "x", "Libs: -loutside");
    probe(
        &mut cert,
        "special",
        pins,
        outside.to_str().unwrap(),
        &[],
        false,
    );
    probe(&mut cert, "special", pins, "virtual >= 2", &[], true);
    lookup_settings(bin, oracle, &base, &mut cert);
    fs::remove_dir_all(base).unwrap();
}

fn main() {
    if env::args()
        .next()
        .unwrap()
        .ends_with("/record-host-pkg-config")
    {
        record();
    }
    let args: Vec<_> = env::args().skip(1).collect();
    if let [mode, bin, output] = args.as_slice()
        && mode == "--render-certificate"
    {
        pkgconf_render::certificate(Path::new(bin), Path::new(output));
        return;
    }
    if let [mode, bin, oracle, output] = args.as_slice()
        && mode == "--cache-certificate"
    {
        pkgconf_cache::certificate(Path::new(bin), Path::new(oracle), Path::new(output));
        return;
    }
    if let [mode, bin, output] = args.as_slice()
        && mode == "--budget-certificate"
    {
        pkgconf_budget::certificate(Path::new(bin), Path::new(output));
        return;
    }
    if let [mode, bin, oracle, output] = args.as_slice()
        && mode == "--lookup-certificate"
    {
        lookup_certificate(Path::new(bin), Path::new(oracle), Path::new(output));
        return;
    }
    if let [mode, bin, oracle, output] = args.as_slice()
        && mode == "--metadata-certificate"
    {
        metadata_certificate(Path::new(bin), Path::new(oracle), Path::new(output));
        return;
    }
    if let [mode, bin, oracle, output] = args.as_slice()
        && mode == "--version-certificate"
    {
        version_certificate(Path::new(bin), Path::new(oracle), Path::new(output));
        return;
    }
    if let [mode, bin, output] = args.as_slice()
        && mode == "--graph-certificate"
    {
        graph_certificate(Path::new(bin), Path::new(output));
        return;
    }
    if args.first().map(String::as_str) == Some("--kernel") {
        kernel(&args[1..]);
        return;
    }
    let [bin, oracle, db, rest @ ..] = args.as_slice() else {
        panic!("pkgconf-test PKGCONF ORACLE NATIVE_PC_DIR [AFL_SEED]")
    };
    let bin = fs::canonicalize(bin).unwrap();
    let oracle = fs::canonicalize(oracle).unwrap();
    let alias = bin.with_file_name("pkg-config");
    let dir = env::temp_dir().join(format!("pkgconf-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    if let [seed] = rest {
        let bytes = fs::read(seed).unwrap();
        pkgconf_budget::fuzz(&bin, &oracle, &dir, &bytes);
        pkgconf_cache::fuzz(&bin, &oracle, &dir, &bytes);
        pkgconf_render::fuzz(&bin, &dir, &bytes);
        let mask = bytes.first().copied().unwrap_or(0);
        let overlay = dir.join("overlay");
        fs::create_dir(&overlay).unwrap();
        for (i, name) in [
            "target",
            "target-uninstalled",
            "target-uninstalled-uninstalled",
            "impl",
        ]
        .iter()
        .enumerate()
        {
            for (shift, root) in [(0, &dir), (4, &overlay)] {
                if mask & (1 << (i + shift)) != 0 {
                    fixture(root, name, "Provides: target = 2");
                }
            }
        }
        let request = ["target", "target >= 2", "target-uninstalled"][bytes.len() % 3];
        compare(
            &bin,
            &oracle,
            &dir,
            &["--path", request],
            &[("PKG_CONFIG_PATH", overlay.to_str().unwrap())],
        );
        let slash_run = |i| "\\".repeat(usize::from(bytes.get(i).copied().unwrap_or(0) % 6));
        fixture(&dir, "leaf", "");
        let dep = if bytes.len() % 2 == 0 {
            "leaf"
        } else {
            "missing"
        };
        fixture(
            &dir,
            "lines",
            &format!(
                "probe=pre{}#value{}\nRequires: {dep}",
                slash_run(0),
                slash_run(1)
            ),
        );
        compare(&bin, &oracle, &dir, &["--variable=probe", "lines"], &[]);
        let parts = |v: &[u8]| {
            v.iter()
                .take(20)
                .map(|b| {
                    ["1", "0", "a", ".", "~", "-", "9", "b", "A", "B", "é", "00"][(b % 12) as usize]
                })
                .collect::<String>()
        };
        let (a, b) = bytes.split_at(bytes.len() / 2);
        let (a, b) = (format!("1{}", parts(a)), format!("1{}", parts(b)));
        fs::write(
            dir.join("a.pc"),
            format!("Name: a\nDescription: a\nVersion: {a}\n"),
        )
        .unwrap();
        for (op, want) in [
            (">=", b.as_str()),
            ("<=", b.as_str()),
            ("=", &a.to_ascii_uppercase()),
        ] {
            compare(
                &bin,
                &oracle,
                &dir,
                &["--exists", &format!("a {op} {want}")],
                &[],
            );
        }
        let mut flags = String::new();
        for (i, &byte) in bytes.iter().take(32).enumerate() {
            let flag = match byte % 4 {
                0 => format!(" -I'/sdk/inc {}'", byte % 7),
                1 => format!(" -DOPT{i}=\"x\\q{byte}\""),
                2 => format!(" -include hdr{i}.h"),
                _ => format!(" -isystem /sdk/sys{i}"),
            };
            flags.push_str(&flag);
        }
        fixture(&dir, "flags", &format!("Cflags:{flags}"));
        compare(&bin, &oracle, &dir, &["--cflags", "flags"], &[]);
        let offer = bytes.first().copied().unwrap_or(0) as usize;
        let req = bytes.last().copied().unwrap_or(1) as usize;
        let ops = ["=", "!=", "<", "<=", ">", ">="];
        fixture(
            &dir,
            "implementation",
            &format!("Provides: virtual {} {}", ops[offer % 6], offer % 9),
        );
        let dep = format!("virtual {} {}", ops[req % 6], req % 9);
        compare(&bin, &oracle, &dir, &["--exists", &dep], &[]);
        fixture(
            &dir,
            "root",
            &format!("Requires: a, {dep}\nRequires.private: flags\nLibs: -lroot"),
        );
        let selector = [
            "--simulate",
            "--digraph",
            "--print-requires",
            "--print-requires-private",
            "--path",
            "--modversion",
            "--validate",
        ][req % 7];
        let depth = format!("--maximum-traverse-depth={}", offer % 4 + 1);
        compare(&bin, &oracle, &dir, &[selector, &depth, "root"], &[]);
        compare(
            &bin,
            &oracle,
            &dir,
            &["--env=SDK", "--cflags", "flags"],
            &[],
        );
        fs::remove_dir_all(&dir).unwrap();
        return;
    }
    assert!(rest.is_empty());
    if let Some(cc) = env::var_os("UBSAN_CC") {
        consumer(&alias, Path::new(db), &dir, &cc);
    }
    if let Some(src) = env::var_os("LINUX_SOURCE") {
        kconfig(&alias, &oracle, Path::new(&src), &dir);
    }

    for tool in [&bin, &alias] {
        for pkg in ["libelf", "libcrypto"] {
            for flag in ["--exists", "--cflags", "--libs", "--modversion", "--static"] {
                compare(tool, &oracle, Path::new(db), &[flag, pkg], &[]);
            }
        }
    }
    pkgconf_render::check(&alias, &oracle, &dir);
    version_profiles(&alias, &oracle, &dir);
    command_profiles(&alias, &oracle, &dir);
    discovery(&alias, &oracle, &dir);
    if let Some(db) = env::var_os("PKGCONF_UPSTREAM_TESTS") {
        upstream_flags(&alias, &oracle, Path::new(&db));
    }
    flags_and_relocation(&alias, &oracle, &dir);
    fixture(&dir, "base", "Libs: -lbase\nCflags: -DBASE");
    fixture(
        &dir,
        "util",
        "Requires: base >= 1.01\nLibs: -lutil\nCflags: -DUTIL",
    );
    fixture(&dir, "private", "Libs: -lpriv\nCflags: -DPRIV");
    fixture(
        &dir,
        "root",
        "prefix=/opt/sdk\ninc=${prefix}/include\nRequires: util, base\nRequires.private: private\nCflags: -I${inc} -DROOT\nLibs: -L${prefix}/lib -lroot\nLibs.private: -lm",
    );
    for args in [
        &["--exists", "root >= 1.2"][..],
        &["--exists", "root > 1.2"],
        &["--exists", "absent"],
        &["--modversion", "root", "base"],
        &["--cflags", "root"],
        &["--libs", "root"],
        &["--libs", "--cflags", "root"],
        &["--static", "--libs", "root"],
        &["--variable=inc", "root"],
        &["--libs-only-L", "root"],
        &["--libs-only-l", "root"],
        &["--atleast-version=1.1", "root"],
        &["--max-version", "1.1", "root"],
        &["--define-variable=prefix=/other", "--variable=inc", "root"],
    ] {
        compare(&bin, &oracle, &dir, args, &[]);
    }
    compare(
        &bin,
        &oracle,
        &dir,
        &["--cflags", "--libs", "root"],
        &[("PKG_CONFIG_SYSROOT_DIR", "/cross")],
    );
    compare(
        &bin,
        &oracle,
        &dir,
        &["--variable=inc", "root"],
        &[("PKG_CONFIG_SYSROOT_DIR", "/cross")],
    );
    fixture(&dir, "cycle-a", "Requires: cycle-b\nLibs: -la");
    fixture(&dir, "cycle-b", "Requires: cycle-a\nLibs: -lb");
    compare(&bin, &oracle, &dir, &["--libs", "cycle-a"], &[]);
    fixture(&dir, "incompatible", "Requires: base >= 2");
    compare(
        &bin,
        &oracle,
        &dir,
        &["--exists", "util", "incompatible"],
        &[],
    );
    fixture(&dir, "conflict", "Requires: base\nConflicts: base >= 1");
    compare(&bin, &oracle, &dir, &["--exists", "conflict"], &[]);
    symlink("base.pc", dir.join("alias.pc")).unwrap();
    compare(&bin, &oracle, &dir, &["--libs", "alias"], &[]);
    let high = dir.join("other");
    fs::create_dir(&high).unwrap();
    fixture(&high, "base", "Libs: -loverride");
    compare(
        &bin,
        &oracle,
        &dir,
        &["--libs", "base"],
        &[("PKG_CONFIG_PATH", high.to_str().unwrap())],
    );
    fixture(&high, "base-uninstalled", "Libs: -lbuild");
    fixture(&high, "base-uninstalled-uninstalled", "Libs: -ldouble");
    fixture(&dir, "nested", "Requires: base-uninstalled");
    let search = ("PKG_CONFIG_PATH", high.to_str().unwrap());
    for (args, settings, flags) in [
        (&["--libs", "nested"][..], vec![search], &b"-ldouble"[..]),
        (
            &["--no-uninstalled", "--libs", "nested"],
            vec![search],
            &b"-lbuild"[..],
        ),
        (
            &["--libs", "nested"],
            vec![search, ("PKG_CONFIG_DISABLE_UNINSTALLED", "1")],
            &b"-lbuild"[..],
        ),
    ] {
        for tool in [&bin, &oracle] {
            let out = run(tool, args, &dir, &settings);
            assert!(out.status.success());
            assert_eq!(normalized(&out), flags, "{tool:?} {args:?}");
        }
    }
    let priority = format!("--with-path={}", dir.display());
    let args = [priority.as_str(), "--path", "base"];
    for tool in [&bin, &oracle] {
        let out = run(tool, &args, &dir, &[search]);
        assert!(out.status.success());
        assert_eq!(
            normalized(&out),
            high.join("base-uninstalled.pc")
                .as_os_str()
                .as_encoded_bytes()
        );
    }
    for op in [
        "--atleast-pkgconfig-version=0.9.0",
        "--atleast-pkgconfig-version=99",
    ] {
        compare(&bin, &oracle, &dir, &[op], &[]);
    }
    // Exhaust the 64 forward-edge graphs on four ordered packages.
    for mask in 0..64 {
        let mut edge = 0;
        let ids = ["node0", "node1", "node2", "node3"];
        for (i, id) in ids.iter().enumerate() {
            let mut deps = Vec::new();
            for child in &ids[i + 1..] {
                if mask & (1 << edge) != 0 {
                    deps.push(*child);
                }
                edge += 1;
            }
            fixture(
                &dir,
                id,
                &format!("Requires: {}\nCflags: -D{id}\nLibs: -l{id}", deps.join(" ")),
            );
        }
        compare(
            &bin,
            &oracle,
            &dir,
            &["--static", "--cflags", "--libs", "node0"],
            &[],
        );
    }
    let restricted = dir.join("restricted");
    fs::create_dir(&restricted).unwrap();
    symlink("../base.pc", restricted.join("escape.pc")).unwrap();
    symlink("/dev/zero", restricted.join("device.pc")).unwrap();
    fixture(&restricted, "bad", "Requires: ../base");
    fixture(&restricted, "loop", "x=${x}\nCflags: ${x}");
    for name in ["escape", "device", "../base", "bad", "loop"] {
        let a = run(&bin, &["--cflags", name], &restricted, &[]);
        assert!(
            !a.status.success() && a.stdout.is_empty() && !a.stderr.is_empty(),
            "{name}"
        );
    }
    assert!(
        !run(&alias, &["--exists", "libelf"], Path::new(""), &[])
            .status
            .success()
    );
    fs::remove_dir_all(dir).unwrap();
    println!(
        "both entry points, native metadata, query fixtures, 64 dependency graphs, cross sysroot and confinement passed"
    );
}
