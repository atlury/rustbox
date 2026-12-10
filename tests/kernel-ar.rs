//! Differential qualification for Rustbox ar and retained Kbuild archives.
#![forbid(unsafe_code)]

use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    io::Write,
    os::unix::{ffi::OsStringExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!("rustbox-ar-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Clone)]
struct Tool {
    program: OsString,
    prefix: Vec<OsString>,
}

impl Tool {
    fn run(&self, cwd: &Path, args: &[OsString], input: Option<&[u8]>) -> Output {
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
        let mut child = command.spawn().unwrap();
        if let Some(bytes) = input {
            child.stdin.take().unwrap().write_all(bytes).unwrap();
        }
        child.wait_with_output().unwrap()
    }

    fn checked(&self, cwd: &Path, args: &[OsString]) -> Vec<u8> {
        let output = self.run(cwd, args, None);
        assert!(
            output.status.success(),
            "{:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }
}

fn words(items: &[&OsStr]) -> Vec<OsString> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn compile_object(cwd: &Path, name: &str, source: &[u8]) {
    let compiler = Tool {
        program: "cc".into(),
        prefix: Vec::new(),
    };
    let output = compiler.run(
        cwd,
        &words(&[
            OsStr::new("-x"),
            OsStr::new("c"),
            OsStr::new("-c"),
            OsStr::new("-"),
            OsStr::new("-o"),
            OsStr::new(name),
        ]),
        Some(source),
    );
    assert!(output.status.success(), "cc failed");
}

fn compare_pair(
    root: &Path,
    gnu: &Tool,
    rustbox: &Tool,
    flags: &OsStr,
    members: &[OsString],
) -> PathBuf {
    let gnu_path = root.join("gnu.a");
    let rustbox_path = root.join("rustbox.a");
    let _ = fs::remove_file(&gnu_path);
    let _ = fs::remove_file(&rustbox_path);
    let mut gnu_args = vec![flags.to_owned(), OsString::from("gnu.a")];
    let mut rustbox_args = vec![flags.to_owned(), OsString::from("rustbox.a")];
    gnu_args.extend_from_slice(members);
    rustbox_args.extend_from_slice(members);
    gnu.checked(root, &gnu_args);
    rustbox.checked(root, &rustbox_args);
    assert_archive_equivalent(&gnu_path, &rustbox_path);
    assert_eq!(
        gnu.checked(root, &words(&[OsStr::new("t"), OsStr::new("gnu.a")])),
        rustbox.checked(root, &words(&[OsStr::new("t"), OsStr::new("rustbox.a")]))
    );
    rustbox_path
}

fn header_pad_offsets(bytes: &[u8]) -> Vec<usize> {
    if bytes == b"!<arch>\n" {
        return Vec::new();
    }
    assert!(bytes.starts_with(b"!<thin>\n"));
    let mut offsets = Vec::new();
    let mut at = 8usize;
    while at < bytes.len() {
        let header = &bytes[at..at + 60];
        offsets.push(at + 15);
        let name = header[..16].split(|&byte| byte == b' ').next().unwrap();
        let size = std::str::from_utf8(&header[48..58])
            .unwrap()
            .trim()
            .parse::<usize>()
            .unwrap();
        at += 60;
        if matches!(name, b"/" | b"/SYM64/" | b"//") {
            at += size + (size & 1);
        }
    }
    assert_eq!(at, bytes.len());
    offsets
}

fn assert_archive_equivalent(left: &Path, right: &Path) {
    let left_name = left.display().to_string();
    let right_name = right.display().to_string();
    let left = fs::read(left).unwrap();
    let right = fs::read(right).unwrap();
    assert_eq!(
        left.len(),
        right.len(),
        "{left_name} and {right_name} archive lengths differ"
    );
    let pads = header_pad_offsets(&left);
    for (at, (&left, &right)) in left.iter().zip(&right).enumerate() {
        assert!(
            left == right
                || (pads.contains(&at) && matches!((left, right), (b'/', b' ') | (b' ', b'/'))),
            "{left_name} and {right_name} differ at byte {at}: GNU={left:#x}, Rustbox={right:#x}"
        );
    }
}

fn indexed(path: &Path) -> bool {
    let bytes = fs::read(path).unwrap();
    bytes
        .get(8..24)
        .is_some_and(|name| name.iter().copied().take_while(|&b| b != b' ').eq([b'/']))
}

fn collect_archives(directory: &Path, result: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            collect_archives(&entry.path(), result);
        } else if kind.is_file() && entry.path().extension() == Some(OsStr::new("a")) {
            let bytes = fs::read(entry.path()).unwrap();
            if bytes.starts_with(b"!<thin>\n") || bytes == b"!<arch>\n" {
                result.push(entry.path());
            }
        }
    }
}

fn main() {
    let mut arguments = env::args_os().skip(1);
    let binary = fs::canonicalize(arguments.next().expect("rustbox path")).unwrap();
    let kbuild = fs::canonicalize(arguments.next().expect("Kbuild output")).unwrap();
    assert!(arguments.next().is_none());
    let gnu = Tool {
        program: "ar".into(),
        prefix: Vec::new(),
    };
    let rustbox = Tool {
        program: binary.into_os_string(),
        prefix: vec!["ar".into()],
    };
    let scratch = Scratch::new();
    let root = &scratch.0;
    fs::create_dir(root.join("objects")).unwrap();
    let sources = [
        (
            "objects/head.o",
            b"int head(void) { return 1; }\n".as_slice(),
        ),
        (
            "objects/weak.o",
            b"__attribute__((weak)) int weak(void) { return 2; }\n".as_slice(),
        ),
        (
            "objects/a-long-object-name.o",
            b"int long_name(void) { return 3; }\n".as_slice(),
        ),
        (
            "plain.o",
            b"static int local __attribute__((used)); int public(void) { return local; }\n"
                .as_slice(),
        ),
    ];
    for &(name, source) in &sources {
        compile_object(root, name, source);
    }
    let members: Vec<OsString> = sources.iter().map(|(name, _)| (*name).into()).collect();

    for tool in [&gnu, &rustbox] {
        let archive = if tool.prefix.is_empty() {
            "host-gnu.a"
        } else {
            "host-rb.a"
        };
        let mut args = vec!["rcs".into(), archive.into()];
        args.extend_from_slice(&members);
        tool.checked(root, &args);
        tool.checked(root, &args[..3]);
    }
    assert_eq!(
        fs::read(root.join("host-gnu.a")).unwrap(),
        fs::read(root.join("host-rb.a")).unwrap()
    );

    let rooted = Tool {
        program: rustbox.program.clone(),
        prefix: vec![
            "ar".into(),
            "--build-root".into(),
            root.join("objects").into_os_string(),
        ],
    };
    fs::create_dir(root.join("objects/vhe")).unwrap();
    let sibling = "objects/vhe/../head.o";
    rooted.checked(
        root,
        &["cDPrsT".into(), "objects/vhe/rb.a".into(), sibling.into()],
    );
    gnu.checked(
        root,
        &["cDPrsT".into(), "objects/vhe/gnu.a".into(), sibling.into()],
    );
    assert_archive_equivalent(
        &root.join("objects/vhe/gnu.a"),
        &root.join("objects/vhe/rb.a"),
    );
    assert_eq!(
        rooted.checked(root, &["t".into(), "objects/vhe/rb.a".into()]),
        format!("{sibling}\n").as_bytes()
    );
    symlink("../plain.o", root.join("objects/outside.o")).unwrap();
    for operand in ["objects/../plain.o", "objects/outside.o"] {
        assert!(
            !rooted
                .run(
                    root,
                    &["cDPrsT".into(), "objects/vhe/rb.a".into(), operand.into()],
                    None
                )
                .status
                .success()
        );
    }
    assert_archive_equivalent(
        &root.join("objects/vhe/gnu.a"),
        &root.join("objects/vhe/rb.a"),
    );

    compare_pair(root, &gnu, &rustbox, OsStr::new("cDPrST"), &members);
    let indexed_archive = compare_pair(root, &gnu, &rustbox, OsStr::new("cDPrsT"), &members);
    let nm = Tool {
        program: "nm".into(),
        prefix: Vec::new(),
    };
    assert!(
        nm.checked(
            root,
            &words(&[OsStr::new("-s"), indexed_archive.as_os_str()])
        )
        .windows(6)
        .any(|window| window == b"public")
    );
    Tool {
        program: "ld".into(),
        prefix: Vec::new(),
    }
    .checked(
        root,
        &words(&[
            OsStr::new("-r"),
            OsStr::new("--whole-archive"),
            indexed_archive.as_os_str(),
            OsStr::new("--no-whole-archive"),
            OsStr::new("-o"),
            OsStr::new("all.o"),
        ]),
    );

    fs::create_dir_all(root.join("sub1/sub2")).unwrap();
    compile_object(
        root,
        "sub1/sub2/foo.o",
        b"int subdirectory_symbol(void) { return 7; }\n",
    );
    let sub_member = OsString::from("sub1/sub2/foo.o");
    gnu.checked(
        root,
        &[
            "cDPrsT".into(),
            "sub1/sub2/gnu-sub.a".into(),
            sub_member.clone(),
        ],
    );
    rustbox.checked(
        root,
        &[
            "cDPrsT".into(),
            "sub1/sub2/rustbox-sub.a".into(),
            sub_member.clone(),
        ],
    );
    assert_eq!(
        gnu.checked(
            root,
            &words(&[OsStr::new("t"), OsStr::new("sub1/sub2/gnu-sub.a")])
        ),
        rustbox.checked(
            root,
            &words(&[OsStr::new("t"), OsStr::new("sub1/sub2/rustbox-sub.a")])
        )
    );
    assert_eq!(
        gnu.checked(
            &root.join("sub1/sub2"),
            &words(&[OsStr::new("t"), OsStr::new("gnu-sub.a")])
        ),
        rustbox.checked(
            &root.join("sub1/sub2"),
            &words(&[OsStr::new("t"), OsStr::new("rustbox-sub.a")])
        )
    );
    Tool {
        program: "ld".into(),
        prefix: Vec::new(),
    }
    .checked(
        root,
        &words(&[
            OsStr::new("-r"),
            OsStr::new("--whole-archive"),
            OsStr::new("sub1/sub2/rustbox-sub.a"),
            OsStr::new("--no-whole-archive"),
            OsStr::new("-o"),
            OsStr::new("sub-linked.o"),
        ]),
    );
    assert!(
        nm.checked(root, &words(&[OsStr::new("sub-linked.o")]))
            .windows(b"subdirectory_symbol".len())
            .any(|window| window == b"subdirectory_symbol")
    );
    compare_pair(
        root,
        &gnu,
        &rustbox,
        OsStr::new("cDPrsT"),
        &["sub1/sub2/gnu-sub.a".into()],
    );

    for name in ["gnu.a", "rustbox.a"] {
        let _ = fs::remove_file(root.join(name));
    }
    for chunk in [&members[..2], &members[2..]] {
        let mut gnu_args = words(&[OsStr::new("cDPrST"), OsStr::new("gnu.a")]);
        let mut rustbox_args = words(&[OsStr::new("cDPrST"), OsStr::new("rustbox.a")]);
        gnu_args.extend_from_slice(chunk);
        rustbox_args.extend_from_slice(chunk);
        gnu.checked(root, &gnu_args);
        rustbox.checked(root, &rustbox_args);
    }
    assert_archive_equivalent(&root.join("gnu.a"), &root.join("rustbox.a"));
    gnu.checked(
        root,
        &[
            "mPiT".into(),
            members[0].clone(),
            "gnu.a".into(),
            members[0].clone(),
            members[1].clone(),
        ],
    );
    rustbox.checked(
        root,
        &[
            "mPiT".into(),
            members[0].clone(),
            "rustbox.a".into(),
            members[0].clone(),
            members[1].clone(),
        ],
    );
    assert_eq!(
        gnu.checked(root, &words(&[OsStr::new("t"), OsStr::new("gnu.a")])),
        rustbox.checked(root, &words(&[OsStr::new("t"), OsStr::new("rustbox.a")]))
    );
    assert_archive_equivalent(&root.join("gnu.a"), &root.join("rustbox.a"));

    let mut nested_args = words(&[OsStr::new("cDPrST"), OsStr::new("nested.a")]);
    nested_args.extend_from_slice(&members[1..]);
    gnu.checked(root, &nested_args);
    compare_pair(
        root,
        &gnu,
        &rustbox,
        OsStr::new("cDPrST"),
        &["nested.a".into(), members[0].clone()],
    );
    gnu.checked(
        root,
        &[
            "mPiT".into(),
            members[1].clone(),
            "gnu.a".into(),
            members[3].clone(),
        ],
    );
    rustbox.checked(
        root,
        &[
            "mPiT".into(),
            members[1].clone(),
            "rustbox.a".into(),
            members[3].clone(),
        ],
    );
    assert_archive_equivalent(&root.join("gnu.a"), &root.join("rustbox.a"));

    let raw = OsString::from_vec(b"objects/raw-\xff.o".to_vec());
    fs::hard_link(root.join("plain.o"), root.join(&raw)).unwrap();
    let raw_member = [raw];
    let mut gnu_args = words(&[OsStr::new("cDPrST"), OsStr::new("gnu.a")]);
    let mut rustbox_args = words(&[OsStr::new("cDPrST"), OsStr::new("rustbox.a")]);
    gnu_args.extend_from_slice(&raw_member);
    rustbox_args.extend_from_slice(&raw_member);
    gnu.checked(root, &gnu_args);
    rustbox.checked(root, &rustbox_args);
    assert_eq!(
        gnu.checked(root, &words(&[OsStr::new("t"), OsStr::new("gnu.a")])),
        rustbox.checked(root, &words(&[OsStr::new("t"), OsStr::new("rustbox.a")]))
    );

    symlink("plain.o", root.join("linked-input.o")).unwrap();
    compare_pair(
        root,
        &gnu,
        &rustbox,
        OsStr::new("cDPrsT"),
        &["linked-input.o".into()],
    );

    fs::write(root.join("bad.a"), b"!<thin>\nshort").unwrap();
    let failed = rustbox.run(root, &words(&[OsStr::new("t"), OsStr::new("bad.a")]), None);
    assert!(!failed.status.success() && failed.stdout.is_empty() && !failed.stderr.is_empty());
    fs::write(root.join("kept"), b"unchanged").unwrap();
    symlink("kept", root.join("alias.a")).unwrap();
    let failed = rustbox.run(
        root,
        &["cDPrST".into(), "alias.a".into(), members[0].clone()],
        None,
    );
    assert!(!failed.status.success());
    assert_eq!(fs::read(root.join("kept")).unwrap(), b"unchanged");
    let failed = rustbox.run(
        root,
        &["cDPrST".into(), "../escape.a".into(), members[0].clone()],
        None,
    );
    assert!(!failed.status.success());

    for round in 0..32 {
        let archive = format!("concurrent-{round}.a");
        rustbox.checked(
            root,
            &["cDPrST".into(), archive.clone().into(), members[0].clone()],
        );
        let mut children = Vec::new();
        for member in [&members[1], &members[2]] {
            children.push(
                Command::new(&rustbox.program)
                    .args(&rustbox.prefix)
                    .args([
                        OsStr::new("cDPrST"),
                        OsStr::new(&archive),
                        member.as_os_str(),
                    ])
                    .current_dir(root)
                    .env("LC_ALL", "C")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
        }
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "concurrent ar failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut listing = rustbox
            .checked(root, &words(&[OsStr::new("t"), OsStr::new(&archive)]))
            .split(|&byte| byte == b'\n')
            .filter(|name| !name.is_empty())
            .map(Vec::from)
            .collect::<Vec<_>>();
        listing.sort();
        let mut expected = vec![
            members[0].clone().into_vec(),
            members[1].clone().into_vec(),
            members[2].clone().into_vec(),
        ];
        expected.sort();
        assert_eq!(listing, expected, "lost concurrent archive update");
    }

    let mut state = 0xA612_u64;
    for _ in 0..64 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let count = (state as usize % 8) + 1;
        let mut selected = Vec::new();
        for _ in 0..count {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            selected.push(members[state as usize % members.len()].clone());
        }
        compare_pair(root, &gnu, &rustbox, OsStr::new("cDPrST"), &selected);
    }

    let kbuild_ar = Tool {
        program: rustbox.program.clone(),
        prefix: vec![
            "ar".into(),
            "--build-root".into(),
            kbuild.clone().into_os_string(),
        ],
    };
    let mut archives = Vec::new();
    collect_archives(&kbuild, &mut archives);
    archives.sort();
    let candidate_name = OsString::from(format!(".rustbox-ar-candidate-{}.a", std::process::id()));
    for original in &archives {
        let archive_dir = original.parent().unwrap();
        let candidate_path = archive_dir.join(&candidate_name);
        let listing = gnu
            .checked(
                archive_dir,
                &words(&[OsStr::new("t"), original.file_name().unwrap()]),
            )
            .split(|&byte| byte == b'\n')
            .filter(|name| !name.is_empty())
            .map(|name| OsString::from_vec(name.to_vec()))
            .collect::<Vec<_>>();
        let _ = fs::remove_file(&candidate_path);
        let mut start = 0;
        while start < listing.len() || start == 0 {
            let mut end = start;
            let mut bytes = 0;
            while end < listing.len() && (end == start || bytes + listing[end].len() + 1 <= 32768) {
                bytes += listing[end].len() + 1;
                end += 1;
            }
            let mut args = words(&[OsStr::new("cDPrST"), candidate_name.as_os_str()]);
            args.extend_from_slice(&listing[start..end]);
            kbuild_ar.checked(archive_dir, &args);
            if end == listing.len() {
                break;
            }
            start = end;
        }
        if indexed(original) {
            kbuild_ar.checked(
                archive_dir,
                &words(&[OsStr::new("cDPrsT"), candidate_name.as_os_str()]),
            );
        }
        assert_archive_equivalent(original, &candidate_path);
        fs::remove_file(&candidate_path).unwrap();
    }
    println!(
        "reconstructed {} GNU-format-equivalent Kbuild archives",
        archives.len()
    );
}
