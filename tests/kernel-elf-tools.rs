//! Differential tests of the installed ELF group against GNU tools and Kbuild products.
#![forbid(unsafe_code)]
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Case {
    dir: PathBuf,
    bin: PathBuf,
}
impl Drop for Case {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
impl Case {
    fn invoke(&self, tool: impl AsRef<Path>, args: &[&str]) -> Output {
        Command::new(tool.as_ref())
            .args(args)
            .current_dir(&self.dir)
            .env("LC_ALL", "C")
            .output()
            .unwrap()
    }
    fn run(&self, tool: impl AsRef<Path>, args: &[&str]) -> Vec<u8> {
        let output = self.invoke(&tool, args);
        assert!(
            output.status.success(),
            "{:?} {args:?}: {}",
            tool.as_ref(),
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
    fn candidate(&self, name: &str, args: &[&str]) -> Vec<u8> {
        self.run(self.bin.join(name), args)
    }
    fn same_file(&self, left: &str, right: &str) {
        let stat = |name: &str| fs::metadata(self.dir.join(name)).unwrap().len();
        assert_eq!(stat(left), stat(right), "{left} vs {right}");
        assert!(
            self.invoke("cmp", &[left, right]).status.success(),
            "{left} differs from {right}"
        );
    }
    fn fixture(&self) {
        fs::write(self.dir.join("a.c"), "int f(void){return 42;}").unwrap();
        fs::write(
            self.dir.join("main.c"),
            "extern int f(void); int main(void){return f()!=42;}",
        )
        .unwrap();
        self.run("cc", &["-g", "-c", "a.c", "-o", "a.o"]);
        self.run("cc", &["-c", "main.c", "-o", "main.o"]);
        assert_eq!(
            self.candidate("readelf", &["-h", "a.o"]),
            self.run("readelf", &["-h", "a.o"])
        );
        let rels = |bytes: Vec<u8>| {
            String::from_utf8(bytes)
                .unwrap()
                .split_whitespace()
                .filter(|s| s.starts_with("R_"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            rels(self.candidate("readelf", &["-rW", "a.o"])),
            rels(self.run("readelf", &["-rW", "a.o"]))
        );
        for thin in [false, true] {
            self.run("ar", &[if thin { "rcST" } else { "rcS" }, "orig.a", "a.o"]);
            fs::copy(self.dir.join("orig.a"), self.dir.join("one.a")).unwrap();
            fs::copy(self.dir.join("orig.a"), self.dir.join("two.a")).unwrap();
            self.run("ranlib", &["-D", "one.a"]);
            self.candidate("ranlib", &["-D", "two.a"]);
            self.same_file("one.a", "two.a");
            self.candidate("ranlib", &["--", "one.a", "two.a"]);
            self.run("cc", &["main.o", "two.a", "-o", "program"]);
            self.run("./program", &[]);
            fs::remove_file(self.dir.join("orig.a")).unwrap();
        }
        assert!(
            !self
                .invoke(self.bin.join("ranlib"), &["missing.a"])
                .status
                .success()
        );
        assert!(!self.dir.join("missing.a").exists());
        self.candidate("strip", &["-g", "-o", "stripped.o", "a.o"]);
        let listing = String::from_utf8(self.run("readelf", &["-SW", "stripped.o"])).unwrap();
        assert!(!listing.contains(".debug_info"));
        self.run("cc", &["main.o", "stripped.o", "-o", "program"]);
        self.run("./program", &[]);
        self.candidate("strip", &["program"]);
        self.run("./program", &[]);
        self.candidate("objcopy", &["-R", ".comment", "a.o", "copy.o"]);
        assert!(
            !String::from_utf8(self.run("readelf", &["-SW", "copy.o"]))
                .unwrap()
                .contains(".comment")
        );
        self.run("cc", &["main.o", "copy.o", "-o", "program"]);
        self.run("./program", &[]);
        for name in ["ar", "nm", "size", "readelf", "strip", "objcopy", "ranlib"] {
            assert!(!self.candidate(name, &["--help"]).is_empty());
            assert!(
                self.candidate(name, &["--version"])
                    .starts_with(b"Rustbox ")
            );
        }
        assert_eq!(
            self.candidate("readelf", &["-p", ".comment", "a.o"]),
            self.run("readelf", &["-p", ".comment", "a.o"])
        );
        self.run("ar", &["rcs", "library.a", "a.o", "main.o"]);
        self.candidate("ranlib", &["-Dt", "library.a"]);
        self.candidate("strip", &["--strip-debug", "library.a"]);
        self.run("cc", &["main.o", "library.a", "-o", "linked-archive"]);
        self.run("./linked-archive", &[]);
        let content = self.run("ar", &["p", "library.a", "a.o"]);
        fs::write(self.dir.join("from-archive.o"), content).unwrap();
        assert!(
            !String::from_utf8(self.run("readelf", &["-SW", "from-archive.o"]))
                .unwrap()
                .contains(".debug_info")
        );
        use std::os::unix::fs::{PermissionsExt, symlink};
        assert_eq!(
            fs::metadata(self.dir.join("copy.o"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
        symlink("a.o", self.dir.join("alias.o")).unwrap();
        let original = fs::read(self.dir.join("a.o")).unwrap();
        assert!(
            !self
                .invoke(self.bin.join("strip"), &["alias.o"])
                .status
                .success()
        );
        assert_eq!(original, fs::read(self.dir.join("a.o")).unwrap());
        fs::create_dir(self.dir.join("confined")).unwrap();
        self.run("ar", &["rcST", "confined/thin.a", "a.o"]);
        let before = fs::read(self.dir.join("confined/thin.a")).unwrap();
        assert!(
            !self
                .invoke(self.bin.join("ranlib"), &["confined/thin.a"])
                .status
                .success()
        );
        assert_eq!(before, fs::read(self.dir.join("confined/thin.a")).unwrap());
        fs::write(self.dir.join("alpha"), b"alpha").unwrap();
        fs::write(self.dir.join("beta"), b"beta").unwrap();
        self.run(
            "objcopy",
            &[
                "--add-section",
                ".alpha=alpha",
                "--add-section",
                ".beta=beta",
                "a.o",
                "both.o",
            ],
        );
        for _ in 0..6 {
            fs::copy(self.dir.join("both.o"), self.dir.join("race.o")).unwrap();
            let mut children: Vec<_> = [".alpha", ".beta"]
                .iter()
                .map(|key| {
                    Command::new(self.bin.join("objcopy"))
                        .current_dir(&self.dir)
                        .args(["-R", key, "race.o"])
                        .spawn()
                        .unwrap()
                })
                .collect();
            for child in &mut children {
                assert!(child.wait().unwrap().success());
            }
            let rows = String::from_utf8(self.run("readelf", &["-SW", "race.o"])).unwrap();
            assert!(!rows.contains(".alpha") && !rows.contains(".beta"));
        }
        let dynamic = self.candidate("readelf", &["-d", "program"]);
        assert!(
            String::from_utf8(dynamic)
                .unwrap()
                .contains("Shared library: [libc.so.6]")
        );
        fs::write(self.dir.join("bad"), b"\x7fELF").unwrap();
        for cmd in ["objcopy", "strip", "ranlib"] {
            assert!(!self.invoke(self.bin.join(cmd), &["bad"]).status.success());
            assert_eq!(fs::read(self.dir.join("bad")).unwrap(), b"\x7fELF");
        }
        assert!(
            !fs::read_dir(&self.dir)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".rustbox-"))
        );
    }
    fn readonly_outputs(&self) {
        use std::os::unix::fs::PermissionsExt;
        for (name, input, mode) in [
            ("strip", "program", 0o555),
            ("objcopy", "a.o", 0o444),
            ("ranlib", "library.a", 0o444),
        ] {
            let mut statuses = Vec::new();
            for (tool, dest) in [
                (PathBuf::from(name), "readonly-gnu"),
                (self.bin.join(name), "readonly-rb"),
            ] {
                let path = self.dir.join(dest);
                fs::copy(self.dir.join(input), &path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                let before = fs::read(&path).unwrap();
                let success = self.invoke(tool, &[dest]).status.success();
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    mode
                );
                if !success {
                    assert_eq!(fs::read(&path).unwrap(), before);
                }
                fs::remove_file(&path).unwrap();
                statuses.push(success);
            }
            assert_eq!(statuses[0], statuses[1], "{name} on {mode:o} destination");
        }
    }

    fn xattr_errors(&self) {
        let original = fs::read(self.dir.join("a.o")).unwrap();
        let strip = self.bin.join("strip");
        for (injection, success) in [
            ("error=EOPNOTSUPP", true),
            ("error=EACCES", false),
            ("retval=1", false),
        ] {
            fs::write(self.dir.join("attrs.o"), &original).unwrap();
            let result = self.invoke(
                "strace",
                &[
                    "-qq",
                    "-o",
                    "/dev/null",
                    "-e",
                    &format!("inject=flistxattr:{injection}"),
                    strip.to_str().unwrap(),
                    "-g",
                    "attrs.o",
                ],
            );
            assert_eq!(
                result.status.success(),
                success,
                "{injection}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                fs::read(self.dir.join("attrs.o")).unwrap() != original,
                success
            );
        }
    }

    fn thin_paths(&self) {
        fs::create_dir(self.dir.join("sub")).unwrap();
        fs::copy(self.dir.join("a.o"), self.dir.join("sub/local.o")).unwrap();
        let local = self.dir.join("sub/local.o");
        let local = local.to_str().unwrap();
        for (name, candidate) in [("ref.a", false), ("rb.a", true)] {
            let archive = self.dir.join("sub").join(name);
            let ar = if candidate {
                self.bin.join("ar")
            } else {
                "ar".into()
            };
            self.run(&ar, &["cDPrsT", archive.to_str().unwrap(), local]);
            assert_eq!(
                self.run(&ar, &["t", archive.to_str().unwrap()]),
                format!("{local}\n").as_bytes()
            );
        }
        self.same_file("sub/rb.a", "sub/ref.a");
        self.candidate("ar", &["cDPrST", "sub/relative.a", "sub/local.o"]);
        let relative = self.dir.join("sub/relative.a");
        let list = ["t", relative.to_str().unwrap()];
        assert_eq!(self.candidate("ar", &list), self.run("ar", &list));
        for (archive, candidate) in [("sub/ref-move.a", false), ("sub/rb-move.a", true)] {
            let mut args = Vec::new();
            if candidate {
                args.extend(["--build-root", self.dir.to_str().unwrap()]);
            }
            let ar = if candidate {
                self.bin.join("ar")
            } else {
                "ar".into()
            };
            let mut create = args.clone();
            create.extend(["cDPrsT", archive, "sub/local.o", "a.o", "main.o"]);
            self.run(&ar, &create);
            args.extend(["mPiT", "sub/../a.o", archive, "sub/../main.o"]);
            self.run(&ar, &args);
        }
        self.same_file("sub/rb-move.a", "sub/ref-move.a");
        let outside = self.dir.join("a.o");
        let before = fs::read(self.dir.join("sub/rb.a")).unwrap();
        assert!(
            !self
                .invoke(
                    self.bin.join("ar"),
                    &["cDPrsT", "sub/rb.a", outside.to_str().unwrap()]
                )
                .status
                .success()
        );
        // Reindexing an existing GNU archive must check stored absolute paths as well.
        self.run(
            "ar",
            &["cDPrsT", "sub/outside.a", outside.to_str().unwrap()],
        );
        assert!(
            !self
                .invoke(self.bin.join("ar"), &["cDPrsT", "sub/outside.a"])
                .status
                .success()
        );
        assert_eq!(before, fs::read(self.dir.join("sub/rb.a")).unwrap());
    }

    fn section_symbols(&self) {
        use std::fmt::Write;
        let mut source = String::new();
        for i in 0..0xff00 {
            writeln!(source, ".section .pad_{i}").unwrap();
        }
        source.push_str(".section .high_target,\"a\"\n.byte 1\n.data\n.quad .high_target\n");
        fs::write(self.dir.join("high.s"), source).unwrap();
        self.run("as", &["high.s", "-o", "high.o"]);
        for flag in ["-sW", "-rW"] {
            for listing in [
                self.run("readelf", &[flag, "high.o"]),
                self.candidate("readelf", &[flag, "high.o"]),
            ] {
                let listing = String::from_utf8(listing).unwrap();
                let row = listing
                    .lines()
                    .find(|line| line.split_whitespace().any(|v| v == ".high_target"))
                    .unwrap();
                if flag == "-sW" {
                    let index = row
                        .split_whitespace()
                        .rev()
                        .nth(1)
                        .unwrap()
                        .parse::<u32>()
                        .unwrap();
                    assert!(index >= 0xff00, "{row}");
                } else {
                    assert!(row.contains("R_"), "{row}");
                }
            }
        }
        let mut obj = fs::read(self.dir.join("a.o")).unwrap();
        obj[7] = 3; // EI_OSABI = GNU, independent of the assembler's choice of ABI.
        fs::write(self.dir.join("gnu.o"), obj).unwrap();
        assert_eq!(
            self.candidate("readelf", &["-h", "gnu.o"]),
            self.run("readelf", &["-h", "gnu.o"])
        );
    }

    fn archive_map(&self) {
        self.run("ar", &["rcs", "map.a", "a.o"]);
        for (file, tool) in [
            ("gnu-strip.a", PathBuf::from("strip")),
            ("rb-strip.a", self.bin.join("strip")),
        ] {
            fs::copy(self.dir.join("map.a"), self.dir.join(file)).unwrap();
            self.run(tool, &["--strip-all", file]);
            assert!(fs::read(self.dir.join(file)).unwrap()[8..24].starts_with(b"a.o/"));
            self.candidate("ranlib", &[file]);
            let bytes = fs::read(self.dir.join(file)).unwrap();
            assert_eq!(&bytes[8..10], b"/ ");
            assert_eq!(&bytes[68..72], &[0; 4]);
        }
    }

    fn kernel(&self, k: &Path) {
        let kernel = k.join("vmlinux");
        let kernel = kernel.to_str().unwrap();
        let input = k.join("vmlinux.o");
        let input = input.to_str().unwrap();
        self.candidate(
            "objcopy",
            &["-j", ".modinfo", "-O", "binary", input, "modinfo"],
        );
        self.same_file(
            "modinfo",
            k.join("modules.builtin.modinfo").to_str().unwrap(),
        );
        let vdso = if cfg!(target_arch = "aarch64") {
            "arch/arm64/kernel/vdso/vdso.so.dbg"
        } else {
            "arch/x86/entry/vdso/vdso64.so.dbg"
        };
        let vdso = k.join(vdso);
        let vdso = vdso.to_str().unwrap();
        assert_eq!(
            self.candidate("readelf", &["-rW", vdso]),
            self.run("readelf", &["-rW", vdso])
        );
        self.candidate(
            "objcopy",
            &["-S", "--remove-section", "__ex_table", vdso, "vdso.so"],
        );
        let names = |file: &str| self.run("nm", &["-D", "--defined-only", file]);
        assert_eq!(names(vdso), names("vdso.so"));
        self.candidate(
            "strip",
            &[
                "--strip-debug",
                "-o",
                "gop.stub.o",
                k.join("drivers/firmware/efi/libstub/gop.o")
                    .to_str()
                    .unwrap(),
            ],
        );
        self.run("ld", &["-r", "gop.stub.o", "-o", "gop.rel.o"]);
        if cfg!(target_arch = "aarch64") {
            self.candidate(
                "objcopy",
                &[
                    "-O",
                    "binary",
                    "-R",
                    ".note",
                    "-R",
                    ".note.gnu.build-id",
                    "-R",
                    ".comment",
                    "-S",
                    kernel,
                    "Image",
                ],
            );
            self.same_file("Image", k.join("arch/arm64/boot/Image").to_str().unwrap());
            let pi = k.join("arch/arm64/kernel/pi");
            let obj = pi.join("lib-fdt.o");
            let obj = obj.to_str().unwrap();
            self.candidate(
                "objcopy",
                &[
                    "--prefix-symbols=__pi_",
                    "--remove-section=.note.gnu.property",
                    "--prefix-alloc-sections=.init",
                    obj,
                    "pi.o",
                ],
            );
            self.run("objcopy", &["--prefix-symbols=__pi_", obj, "native-pi.o"]);
            let mapping = |path| {
                let text = String::from_utf8(self.run("readelf", &["-sW", path])).unwrap();
                let mut names: Vec<_> = text
                    .lines()
                    .filter_map(|line| line.split_whitespace().last())
                    .filter(|name| name.starts_with("__pi_$x") || name.starts_with("__pi_$d"))
                    .map(str::to_owned)
                    .collect();
                names.sort();
                names
            };
            // Compare identical transforms since section removal can drop mapping symbols.
            self.candidate("objcopy", &["--prefix-symbols=__pi_", obj, "rb-pi.o"]);
            let expected = mapping("native-pi.o");
            assert!(!expected.is_empty());
            assert_eq!(mapping("rb-pi.o"), expected);
            self.run(pi.join("relacheck"), &["pi.o", obj]);
            assert_eq!(
                self.run("nm", &["-g", "pi.o"]),
                self.run("nm", &["-g", pi.join("lib-fdt.pi.o").to_str().unwrap()])
            );
        } else {
            for name in ["arch/x86/boot/setup", "arch/x86/realmode/rm/realmode"] {
                self.candidate(
                    "objcopy",
                    &[
                        "-O",
                        "binary",
                        k.join(format!("{name}.elf")).to_str().unwrap(),
                        "image",
                    ],
                );
                self.same_file("image", k.join(format!("{name}.bin")).to_str().unwrap());
            }
            self.candidate(
                "objcopy",
                &["-R", ".comment", "-S", kernel, "compressed.elf"],
            );
            self.candidate(
                "objcopy",
                &[
                    "-O",
                    "binary",
                    "-R",
                    ".note",
                    "-R",
                    ".comment",
                    "-S",
                    k.join("arch/x86/boot/compressed/vmlinux").to_str().unwrap(),
                    "boot.bin",
                ],
            );
            self.same_file(
                "boot.bin",
                k.join("arch/x86/boot/vmlinux.bin").to_str().unwrap(),
            );
        }
    }
}
fn main() {
    let [bin, k] = env::args_os()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .expect("BIN_DIR KBUILD_DIR");
    let c = Case {
        dir: env::temp_dir().join(format!("rustbox-elf-tools-{}", std::process::id())),
        bin: fs::canonicalize(bin).unwrap(),
    };
    fs::create_dir(&c.dir).unwrap();
    c.fixture();
    c.readonly_outputs();
    c.xattr_errors();
    c.thin_paths();
    c.section_symbols();
    c.archive_map();
    c.kernel(&fs::canonicalize(k).unwrap());
    println!("four ELF applets passed GNU and Kbuild workload comparisons");
}
