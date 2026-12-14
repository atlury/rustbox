//! GNU differential coverage for the Kbuild nm surface and large section tables.
#![forbid(unsafe_code)]

use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before Unix epoch")
            .as_nanos();
        let path = env::temp_dir().join(format!("rustbox-nm-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).expect("create scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct Tool {
    program: OsString,
    prefix: Vec<OsString>,
}

impl Tool {
    fn run(&self, cwd: &Path, args: &[&OsStr], input: Option<&[u8]>) -> Output {
        let mut command = Command::new(&self.program);
        command
            .args(&self.prefix)
            .args(args)
            .current_dir(cwd)
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().expect("start tool");
        if let Some(bytes) = input {
            child
                .stdin
                .take()
                .expect("piped input")
                .write_all(bytes)
                .expect("write tool input");
        }
        child.wait_with_output().expect("wait for tool")
    }

    fn checked(&self, cwd: &Path, args: &[&OsStr]) -> Output {
        let output = self.run(cwd, args, None);
        assert!(
            output.status.success(),
            "{:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

fn compile(cwd: &Path, source: &[u8], output: &str, extra: &[&OsStr]) {
    let mut args = vec![
        OsStr::new("-x"),
        OsStr::new("c"),
        OsStr::new("-c"),
        OsStr::new("-"),
        OsStr::new("-o"),
        OsStr::new(output),
    ];
    args.extend_from_slice(extra);
    let cc = Tool {
        program: "cc".into(),
        prefix: Vec::new(),
    };
    let result = cc.run(cwd, &args, Some(source));
    assert!(
        result.status.success(),
        "C compilation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn assemble(cwd: &Path, source: &[u8], output: &str) {
    let cc = Tool {
        program: "cc".into(),
        prefix: Vec::new(),
    };
    let result = cc.run(
        cwd,
        &[
            OsStr::new("-x"),
            OsStr::new("assembler"),
            OsStr::new("-c"),
            OsStr::new("-"),
            OsStr::new("-o"),
            OsStr::new(output),
        ],
        Some(source),
    );
    assert!(
        result.status.success(),
        "assembly failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn compare(reference: &Tool, candidate: &Tool, cwd: &Path, args: &[&OsStr]) {
    let expected = reference.checked(cwd, args);
    let actual = candidate.checked(cwd, args);
    assert_eq!(
        expected.stdout, actual.stdout,
        "nm stdout differs for {args:?}"
    );
    assert_eq!(
        expected.stderr, actual.stderr,
        "nm stderr differs for {args:?}"
    );
}

fn main() {
    let mut args = env::args_os().skip(1);
    let rustbox = fs::canonicalize(args.next().expect("rustbox path")).expect("canonical rustbox");
    let vmlinux = args
        .next()
        .map(|path| fs::canonicalize(path).expect("canonical vmlinux"));
    assert!(args.next().is_none(), "usage: kernel-nm RUSTBOX [VMLINUX]");

    let reference = Tool {
        program: "nm".into(),
        prefix: Vec::new(),
    };
    let candidate = Tool {
        program: rustbox.clone().into_os_string(),
        prefix: vec!["nm".into()],
    };
    let ar = Tool {
        program: rustbox.into_os_string(),
        prefix: vec!["ar".into()],
    };
    let scratch = Scratch::new();
    let root = &scratch.0;

    compile(
        root,
        b"extern int missing(void); static int local(void) { return 2; } int global(void) { return missing() + local(); }\n",
        "mixed.o",
        &[],
    );
    for options in [
        vec![OsStr::new("mixed.o")],
        vec![OsStr::new("-n"), OsStr::new("mixed.o")],
        vec![OsStr::new("-p"), OsStr::new("mixed.o")],
        vec![OsStr::new("-g"), OsStr::new("mixed.o")],
        vec![OsStr::new("-u"), OsStr::new("mixed.o")],
        vec![OsStr::new("--defined-only"), OsStr::new("mixed.o")],
        vec![OsStr::new("-gp"), OsStr::new("mixed.o")],
    ] {
        compare(&reference, &candidate, root, &options);
    }

    #[cfg(target_arch = "x86_64")]
    {
        compile(
            root,
            b"extern int missing; int realmode(void) { return missing; }",
            "realmode.o",
            &[OsStr::new("-m32")],
        );
        compare(
            &reference,
            &candidate,
            root,
            &[OsStr::new("realmode.o"), OsStr::new("mixed.o")],
        );
        let archive = |name| {
            [
                OsStr::new("rcs"),
                OsStr::new(name),
                OsStr::new("realmode.o"),
            ]
        };
        ar.checked(root, &archive("candidate.a"));
        Tool {
            program: "ar".into(),
            prefix: Vec::new(),
        }
        .checked(root, &archive("reference.a"));
        assert_eq!(
            fs::read(root.join("candidate.a")).unwrap(),
            fs::read(root.join("reference.a")).unwrap()
        );
    }

    let classification = br#"
.globl undefined_ifunc
.type undefined_ifunc, @gnu_indirect_function
.weak undefined_weak_ifunc
.type undefined_weak_ifunc, @gnu_indirect_function
.section .note.rustbox,"",@progbits
.globl global_readonly_nonalloc
global_readonly_nonalloc: .byte 0
.local local_readonly_nonalloc
local_readonly_nonalloc: .byte 0
.section .rustbox_write,"w",@progbits
.globl global_writable_nonalloc
global_writable_nonalloc: .byte 0
"#;
    assemble(root, classification, "classification.o");
    compare(
        &reference,
        &candidate,
        root,
        &[OsStr::new("classification.o")],
    );

    let shared_source = b"int dynamic_export(void) { return 4; }\n";
    fs::write(root.join("shared.c"), shared_source).expect("write shared source");
    let shared = Tool {
        program: "cc".into(),
        prefix: Vec::new(),
    }
    .checked(
        root,
        &[
            OsStr::new("-shared"),
            OsStr::new("-fPIC"),
            OsStr::new("shared.c"),
            OsStr::new("-o"),
            OsStr::new("shared.so"),
        ],
    );
    assert!(shared.status.success());
    compare(
        &reference,
        &candidate,
        root,
        &[OsStr::new("-D"), OsStr::new("shared.so")],
    );

    // Always exercise a version requirement, a default definition, a
    // non-default definition and the ABS version marker, even with musl.
    fs::write(root.join("version.c"), b"int old(void){return 1;} int new_api(void){return 2;} __asm__(\".symver old,api@V1\"); __asm__(\".symver new_api,api@@V2\");").unwrap();
    fs::write(root.join("version.map"), b"V1 {}; V2 {} V1;").unwrap();
    fs::write(
        root.join("consumer.c"),
        b"extern int api(void); int call(void){return api();}",
    )
    .unwrap();
    for args in [
        [
            "version.c",
            "-Wl,--version-script=version.map",
            "libversion.so",
        ],
        ["consumer.c", "./libversion.so", "consumer.so"],
    ] {
        let [src, link, dest] = args;
        Tool {
            program: "cc".into(),
            prefix: Vec::new(),
        }
        .checked(
            root,
            &["-shared", "-fPIC", src, link, "-o", dest].map(OsStr::new),
        );
        for opt in ["-D", "-Du", "-Dn"] {
            compare(
                &reference,
                &candidate,
                root,
                &[OsStr::new(opt), OsStr::new(dest)],
            );
        }
    }

    let mut high = Vec::new();
    for section in 0..65_300u32 {
        writeln!(high, ".section .rustbox_{section},\"ax\",@progbits").unwrap();
        high.extend_from_slice(b".byte 0\n");
    }
    high.extend_from_slice(
        b".globl high_sec_fn\n.type high_sec_fn,@function\nhigh_sec_fn:\n.byte 0\n",
    );
    assemble(root, &high, "high.o");
    compare(&reference, &candidate, root, &[OsStr::new("high.o")]);

    compile(
        root,
        b"extern void high_sec_fn(void); void caller(void) { high_sec_fn(); }\n",
        "caller.o",
        &[],
    );
    ar.checked(
        root,
        &[
            OsStr::new("cDPrsT"),
            OsStr::new("high.a"),
            OsStr::new("high.o"),
        ],
    );
    Tool {
        program: "ld".into(),
        prefix: Vec::new(),
    }
    .checked(
        root,
        &[
            OsStr::new("-r"),
            OsStr::new("caller.o"),
            OsStr::new("high.a"),
            OsStr::new("-o"),
            OsStr::new("linked.o"),
        ],
    );
    let linked = reference.checked(root, &[OsStr::new("linked.o")]);
    assert!(
        linked
            .stdout
            .windows(b"high_sec_fn".len())
            .any(|window| window == b"high_sec_fn")
    );

    if let Some(vmlinux) = vmlinux {
        for option in [OsStr::new("-n"), OsStr::new("--defined-only")] {
            compare(&reference, &candidate, root, &[option, vmlinux.as_os_str()]);
        }
    }
    println!("nm differential and SHN_XINDEX archive link passed");
}
