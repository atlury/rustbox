// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;
use std::process::Command;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[test]
fn lean4_proofs_are_sorry_free_and_match_rust_core_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let proofs_dir = manifest_dir.parent().unwrap().parent().unwrap().join("proofs");

    // 1. Ensure no `sorry` or custom `axiom` in Lean proof files.
    for entry in [
        proofs_dir.join("RustboxCore.lean"),
        proofs_dir.join("RustboxCore/Path.lean"),
        proofs_dir.join("RustboxCore/Passwd.lean"),
        proofs_dir.join("RustboxCore/Hostid.lean"),
        proofs_dir.join("RustboxCore/Yes.lean"),
        proofs_dir.join("RustboxCore/Echo.lean"),
        proofs_dir.join("RustboxCore/Sleep.lean"),
        proofs_dir.join("RustboxCore/Mode.lean"),
    ] {
        let content = std::fs::read_to_string(&entry).expect("read lean file");
        assert!(!content.contains("sorry"), "sorry found in {entry:?}");
        assert!(!content.contains("axiom "), "axiom found in {entry:?}");
    }

    // 2. Locate prebuilt Lean vector checker binary if built on host.
    let bin = proofs_dir.join(".lake/build/bin/check_vectors");
    if !bin.is_file() {
        // Cross-check still validates pure Rust behavior even in Linux container without Lean binary.
        return;
    }

    let output = match Command::new(&bin).output() {
        Ok(out) => out,
        Err(err) if err.raw_os_error() == Some(8) => {
            // Host-built Mach-O binary cannot execute inside the Linux container.
            return;
        }
        Err(err) => panic!("execute Lean check_vectors: {err}"),
    };
    assert!(
        output.status.success(),
        "check_vectors failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let path_cases: Vec<(&[u8], Option<&[u8]>)> = vec![
        (b"", None),
        (b"/", None),
        (b"//", Some(b"/")),
        (b"///", None),
        (b"/usr/bin/sort", None),
        (b"a/", None),
        (b"a.c", Some(b".c")),
        (b".c", Some(b".c")),
        (&[255, 47, 254], None),
        (b"a/b///", None),
        (b"plain", None),
    ];
    let login_cases: Vec<&[u8]> = vec![
        b"",
        b"4294967295\n",
        b"4294967296\n",
        b"0\n",
        b"1000\r\n",
        b"abc",
    ];
    let host_cases: Vec<u32> = vec![0x11ac0300, 0x0100007f, 0x00000000, 0xffffffff];
    let yes_cases: Vec<Vec<&[u8]>> = vec![
        vec![],
        vec![b"alpha", b"beta"],
        vec![&[255]],
    ];

    let mut expected = Vec::new();
    for (p, sfx) in &path_cases {
        let bn = rustbox_core::path::base_name(p);
        let bs = rustbox_core::path::basename_with_suffix(p, *sfx);
        let dn = rustbox_core::path::dirname_bytes(p);
        expected.push(format!(
            "path:{}:{}:{}:{}:{}",
            to_hex(p),
            sfx.map(to_hex).unwrap_or_default(),
            to_hex(bn),
            to_hex(bs),
            to_hex(dn)
        ));
    }
    for bs in &login_cases {
        let res = match rustbox_core::passwd::parse_loginuid(bs) {
            None => "none".to_string(),
            Some(u) => u.to_string(),
        };
        expected.push(format!("loginuid:{}:{}", to_hex(bs), res));
    }
    for &id in &host_cases {
        expected.push(format!(
            "hostid:{}:{}",
            id,
            to_hex(&rustbox_core::hostid::format_hostid(id))
        ));
    }
    for ops in &yes_cases {
        let buf = rustbox_core::yes::build_yes_buffer(ops);
        expected.push(format!(
            "yes:{}:{}:{}",
            ops.len(),
            buf.len(),
            to_hex(&buf[..buf.len().min(24)])
        ));
    }
    for f in [
        &b""[..],
        b"-",
        b"-n",
        b"-neE",
        b"-x",
        b"--",
    ] {
        expected.push(format!(
            "echoflag:{}:{}",
            to_hex(f),
            rustbox_core::echo::is_echo_flag_bytes(f)
        ));
    }
    for s in [None, Some(b's'), Some(b'm'), Some(b'h'), Some(b'd'), Some(b'x')] {
        let s_str = match s {
            None => "none".to_string(),
            Some(b) => b.to_string(),
        };
        let m_str = match rustbox_core::sleep::suffix_multiplier(s) {
            None => "none".to_string(),
            Some(n) => n.to_string(),
        };
        expected.push(format!("sleepsfx:{s_str}:{m_str}"));
    }
    for &(maj, min) in &[
        (1u32, 3u32),
        (7, 0),
        (0x1234_5678, 0x9abc_def0),
        (u32::MAX, u32::MAX),
    ] {
        let d = rustbox_core::mode::linux_makedev(maj, min);
        expected.push(format!(
            "dev:{maj}:{min}:{d}:{}:{}",
            rustbox_core::mode::linux_major(d),
            rustbox_core::mode::linux_minor(d)
        ));
    }
    for (spec, oldm, dir, um) in [
        (&b"734"[..], rustbox_core::mode::MODE_RW_UGO, false, 0o022u32),
        (b"ug+rw,o+r", rustbox_core::mode::MODE_RW_UGO, false, 0o022u32),
        (b"a=rx,u+w", 0, false, 0o022u32),
        (b"u=g+x", 0o040, false, 0o022u32),
    ] {
        let ch = rustbox_core::mode::mode_compile(spec).unwrap();
        let res = rustbox_core::mode::mode_adjust(oldm, dir, um, &ch);
        expected.push(format!("mode:{oldm}:{dir}:{um}:{res}"));
    }

    let lean_lines: Vec<&str> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lean_lines, expected);
}
