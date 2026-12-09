// SPDX-License-Identifier: GPL-3.0-or-later
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

macro_rules! push_bytes {
    ($buf:expr, $($part:expr),+ $(,)?) => {{
        use $crate::common::PushBytesExt as _;
        $( ($buf).push_piece($part); )+
    }};
}

macro_rules! parse_cli_or_ret {
    ($prog:expr, $args:expr, $specs:expr, $mode:expr, $locale:expr, $err:expr, $sys:expr) => {
        match $crate::common::parse_cli($prog, $args, $specs, $mode, $locale, $err, $sys) {
            Ok(p) => p,
            Err(rc) => return rc,
        }
    };
}

// Emit policy-only data separately: a budget lookup must never retain every handler.
macro_rules! applet_registry {
    ($(#[$cfg:meta] NativeApplet { name: $name:literal, run: $run:path, policy: $policy:expr },)*) => {
        pub static NATIVE_APPLETS: &[NativeApplet] = &[
            $(#[$cfg] NativeApplet { name: $name, run: $run, policy: $policy },)*
        ];
        #[cfg(feature = "standalone")]
        static POLICIES: &[(&str, AppletPolicy)] = &[$(#[$cfg] ($name, $policy),)*];
    };
}

include!("generated_registry.rs");

pub mod safe_fs;
pub mod security_gate;

pub fn find(name: &[u8]) -> Option<&'static NativeApplet> {
    NATIVE_APPLETS
        .binary_search_by(|a| a.name.as_bytes().cmp(name))
        .ok()
        .map(|idx| &NATIVE_APPLETS[idx])
}

/// Evaluated in each release entry point, copying only its selected manifest records.
pub const fn standalone_entry(name: &str) -> NativeApplet {
    let mut i = 0;
    while i < NATIVE_APPLETS.len() {
        if NATIVE_APPLETS[i].name.eq_ignore_ascii_case(name) {
            return NATIVE_APPLETS[i];
        }
        i += 1;
    }
    panic!("standalone applet missing from the release manifest")
}

pub fn run_standalone(entries: &[NativeApplet], raw: &[alloc::vec::Vec<u8>], sys: &mut dyn Sys) -> i32 {
    let argv0 = raw.first().map(alloc::vec::Vec::as_slice).unwrap_or_default();
    let invoked = argv0.rsplit(|&b| b == b'/').next().unwrap_or_default();
    let entry = match entries {
        [only] => only,
        _ => {
            let Some(entry) = entries.iter().find(|a| a.name.as_bytes() == invoked) else {
                if let Err(rc) = security_gate::enforce_non_applet_invocation(b"rustbox", sys) {
                    return rc;
                }
                let _ = sys.write_stderr(b"unknown applet name for this executable\n");
                return 127;
            };
            entry
        }
    };
    let name = entry.name.as_bytes();
    let args = raw.iter().skip(1).map(alloc::vec::Vec::as_slice).collect::<alloc::vec::Vec<_>>();
    let ctx = security_gate::DispatchContext::direct_applet(name);
    let program_name = if invoked == name { argv0 } else { name };
    let rc = security_gate::enforce_resolved(&ctx, entry, program_name, &args, sys);
    rustbox_sys::promote_exit_on_stderr_error(name, rc, sys)
}

pub fn policy_for(name: &[u8]) -> Option<&'static AppletPolicy> {
    let resolved = if name == b"ginstall" {
        b"install".as_slice()
    } else {
        name
    };
    #[cfg(feature = "standalone")]
    {
        let i = POLICIES.binary_search_by(|a| a.0.as_bytes().cmp(resolved)).ok()?;
        Some(&POLICIES[i].1)
    }
    #[cfg(not(feature = "standalone"))]
    { find(resolved).map(|a| &a.policy) }
}

pub fn dispatch_with_context(
    ctx: &security_gate::DispatchContext<'_>,
    applet_name: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Option<i32> {
    security_gate::enforce_and_dispatch(ctx, applet_name, program_name, args, sys)
}

pub fn dispatch(
    applet_name: &[u8],
    program_name: &[u8],
    args: &[&[u8]],
    sys: &mut dyn Sys,
) -> Option<i32> {
    let ctx = security_gate::DispatchContext::direct_applet(applet_name);
    security_gate::enforce_and_dispatch(&ctx, applet_name, program_name, args, sys)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "fam-coreutils")]
    use alloc::vec;
    #[cfg(feature = "fam-coreutils")]
    use rustbox_sys::mock::MockSys;

    #[test]
    fn registry_is_strictly_sorted_and_matches_profile() {
        for pair in NATIVE_APPLETS.windows(2) {
            assert!(pair[0].name < pair[1].name, "{} !< {}", pair[0].name, pair[1].name);
        }
        #[cfg(feature = "profile-rustbox-target")]
        {
            assert_eq!(NATIVE_APPLETS.len(), 190);
            assert!(find(b"sh").is_none());
            assert!(find(b"make").is_none());
            assert!(find(b"curl").is_some());
            assert!(find(b"wget").is_some());
        }

        #[cfg(all(feature = "profile-kernel-builder", not(feature = "fam-storage")))]
        {
            assert_eq!(NATIVE_APPLETS.len(), 152);
            assert!(find(b"sh").is_none());
            assert!(find(b"make").is_none());
            assert!(find(b"bison").is_some());
            assert!(find(b"file").is_some());
            assert!(find(b"tar").is_some());
            assert!(find(b"curl").is_some());
            assert!(find(b"wget").is_some());
            assert!(find(b"mount").is_none());
            assert!(find(b"fdisk").is_none());
            assert!(find(b"sfdisk").is_none());
            assert!(find(b"swapon").is_none());
            assert!(find(b"setpriv").is_none());
        }

        #[cfg(all(feature = "profile-modern-storage", not(feature = "fam-kernel-build")))]
        {
            assert_eq!(NATIVE_APPLETS.len(), 142);
            assert!(find(b"sh").is_none());
            assert!(find(b"make").is_none());
            assert!(find(b"mount").is_some());
            assert!(find(b"fdisk").is_some());
            assert!(find(b"sfdisk").is_some());
            assert!(find(b"swapon").is_some());
            assert!(find(b"setpriv").is_some());
            assert!(find(b"bison").is_none());
            assert!(find(b"flex").is_none());
            assert!(find(b"file").is_none());
            assert!(find(b"tar").is_none());
            assert!(find(b"gawk").is_none());
            assert!(find(b"curl").is_none());
            assert!(find(b"wget").is_none());
        }
    }

    #[cfg(feature = "fam-coreutils")]
    #[test]
    fn applets_behave_correctly_with_mocksys() {
        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"basename", b"basename", &[b"/usr/bin/sort"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"sort\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"dirname", b"dirname", &[b"/usr/bin"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"/usr\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"true", b"true", &[], &mut sys), Some(0));
        assert_eq!(dispatch(b"false", b"false", &[], &mut sys), Some(1));

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"echo", b"echo", &[b"-ne", br"\x41\101"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"AA");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"arch", b"arch", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"x86_64\n");

        let mut sys = MockSys::default();
        sys.cpu_count = 8;
        assert_eq!(dispatch(b"nproc", b"nproc", &[b"--ignore=2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"6\n");

        let mut sys = MockSys::default();
        sys.dirs.push(b"/prefix".to_vec());
        assert_eq!(
            dispatch(b"readlink", b"readlink", &[b"-m", b"/prefix/missing/../leaf"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b"/prefix/leaf\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"sync", b"sync", &[], &mut sys), Some(0));
        assert!(sys.synced_all);

        let mut sys = MockSys::default();
        sys.files.insert(
            b"/etc/passwd".to_vec(),
            b"alice:x:1000:1000::/home/alice:/bin/sh\n".to_vec(),
        );
        sys.euid = 1000;
        assert_eq!(dispatch(b"whoami", b"whoami", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"alice\n");

        let mut sys = MockSys::default();
        sys.stdout_fail_after = Some(200);
        assert_eq!(dispatch(b"yes", b"yes", &[], &mut sys), Some(1));
        assert!(sys.stderr.starts_with(b"yes: standard output:"));

        let mut sys = MockSys::default();
        sys.env = vec![(b"K".to_vec(), b"v".to_vec())];
        assert_eq!(dispatch(b"printenv", b"printenv", &[b"K"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"v\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mkfifo", b"mkfifo", &[b"-m", b"734", b"fifo"], &mut sys), Some(0));
        assert_eq!(sys.created_nodes, vec![(b"fifo".to_vec(), 0o010734, 0)]);
        assert_eq!(sys.chmod_calls, vec![(b"fifo".to_vec(), 0o734)]);

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"mknod", b"mknod", &[b"node", b"c", b"1", b"3"], &mut sys), Some(0));
        assert_eq!(sys.created_nodes, vec![(b"node".to_vec(), 0o020666, 259)]);

        let mut sys = MockSys::default();
        sys.stdin = b"abc".to_vec();
        assert_eq!(dispatch(b"base64", b"base64", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"YWJj\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a b\nb c\n".to_vec();
        assert_eq!(dispatch(b"tsort", b"tsort", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"a\nb\nc\n");

        let mut sys = MockSys::default();
        sys.stdin = b"abcdefgh\n".to_vec();
        assert_eq!(dispatch(b"fold", b"fold", &[b"-w", b"4"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"abcd\nefgh\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"kill", b"kill", &[b"-l", b"TERM"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"15\n");

        let mut sys = MockSys::default();
        sys.dirs.push(b"empty_dir".to_vec());
        assert_eq!(dispatch(b"rmdir", b"rmdir", &[b"empty_dir"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"a\n\nb\n".to_vec();
        assert_eq!(dispatch(b"cat", b"cat", &[b"-ns"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"     1\ta\n     2\t\n     3\tb\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a\nb\nc\n".to_vec();
        assert_eq!(dispatch(b"tac", b"tac", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"c\nb\na\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a\na\nb\n".to_vec();
        assert_eq!(dispatch(b"uniq", b"uniq", &[b"-c"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"      2 a\n      1 b\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"timeout", b"timeout", &[b"1", b"/bin/true"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"a\tb\n".to_vec();
        assert_eq!(dispatch(b"expand", b"expand", &[b"-t", b"4"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"a   b\n");

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"expr", b"expr", &[b"abc123", b":", br"[a-z]*\([0-9]*\)"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b"123\n");

        let mut sys = MockSys::default();
        sys.files.insert(b"left".to_vec(), b"1 a\n2 b\n".to_vec());
        sys.files.insert(b"right".to_vec(), b"1 x\n3 y\n".to_vec());
        assert_eq!(dispatch(b"join", b"join", &[b"left", b"right"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1 a x\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"test", b"test", &[b"1", b"-lt", b"2"], &mut sys), Some(0));
        assert_eq!(dispatch(b"test", b"test", &[b"1", b"-eq", b"bad"], &mut sys), Some(2));
        assert_eq!(dispatch(b"[", b"[", &[b"x", b"]"], &mut sys), Some(0));

        let mut sys = MockSys::default();
        sys.stdin = b"abc\n".to_vec();
        assert_eq!(dispatch(b"cksum", b"cksum", &[], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1112837078 4\n");

        let mut sys = MockSys::default();
        assert_eq!(dispatch(b"numfmt", b"numfmt", &[b"--to=si", b"1000"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"1.0k\n");

        let mut sys = MockSys::default();
        sys.stdin = b"1\n2\n3\n".to_vec();
        assert_eq!(dispatch(b"tail", b"tail", &[b"-n", b"2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"2\n3\n");

        let mut sys = MockSys::default();
        sys.stdin = b"a:b:c\n".to_vec();
        assert_eq!(dispatch(b"cut", b"cut", &[b"-d", b":", b"-f", b"2"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"b\n");

        let mut sys = MockSys::default();
        sys.stdin = b"alpha beta\n".to_vec();
        assert_eq!(dispatch(b"tr", b"tr", &[b"a-z", b"A-Z"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"ALPHA BETA\n");

        #[cfg(feature = "fam-sys-util")]
        {
            let mut sys = MockSys::default();
            sys.stdin = b"abc\ndef\n".to_vec();
            assert_eq!(dispatch(b"rev", b"rev", &[], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"cba\nfed\n");

            let mut sys = MockSys::default();
            assert_eq!(
                dispatch(
                    b"uuidgen",
                    b"uuidgen",
                    &[b"--sha1", b"--namespace", b"@dns", b"--name", b"rustbox"],
                    &mut sys
                ),
                Some(0)
            );
            assert_eq!(sys.stdout, b"f1ffa7a3-7100-5393-b1e2-3607516ac302\n");

            let mut sys = MockSys::default();
            assert_eq!(
                dispatch(
                    b"uuidparse",
                    b"uuidparse",
                    &[b"--noheadings", b"--output", b"UUID,VARIANT,TYPE", b"550e8400-e29b-41d4-a716-446655440000"],
                    &mut sys
                ),
                Some(0)
            );
            assert_eq!(
                sys.stdout,
                b"550e8400-e29b-41d4-a716-446655440000  DCE       random\n"
            );

            let mut sys = MockSys::default();
            assert_eq!(dispatch(b"flock", b"flock", &[b"--version"], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"flock from util-linux 2.42.4\n");

            let mut sys = MockSys::default();
            sys.stdin = b"one two\nthree four\n".to_vec();
            assert_eq!(dispatch(b"column", b"column", &[], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"one two\t\tthree four\n");
            let mut sys = MockSys::default();
            sys.stdin = b"one two\nthree four\n".to_vec();
            assert_eq!(dispatch(b"column", b"column", &[b"-t"], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"one    two\nthree  four\n");
            let mut sys = MockSys::default();
            sys.stdin = b"one two three four five\n".to_vec();
            assert_eq!(dispatch(b"column", b"column", &[b"-c", b"12"], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"one two three four five\n");
        }

        let mut sys = MockSys::default();
        assert_eq!(
            dispatch(b"getopt", b"getopt", &[b"-o", b"ab:", b"--", b"-a", b"-b", b"value", b"tail"], &mut sys),
            Some(0)
        );
        assert_eq!(sys.stdout, b" -a -b 'value' -- 'tail'\n");

        #[cfg(feature = "fam-storage")]
        {
            let mut sys = MockSys::default();
            assert_eq!(dispatch(b"findfs", b"findfs", &[b"not-a-tag"], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"not-a-tag\n");

            let mut sys = MockSys::default();
            assert_eq!(dispatch(b"blockdev", b"blockdev", &[b"--version"], &mut sys), Some(0));
            assert_eq!(sys.stdout, b"blockdev from util-linux 2.42.4\n");

            for name in [
                b"fstrim".as_slice(),
                b"losetup".as_slice(),
                b"wipefs".as_slice(),
                b"findmnt".as_slice(),
                b"lsblk".as_slice(),
                b"fdisk".as_slice(),
                b"sfdisk".as_slice(),
                b"swapon".as_slice(),
                b"swapoff".as_slice(),
                b"fsfreeze".as_slice(),
            ] {
                let mut sys = MockSys::default();
                assert_eq!(dispatch(name, name, &[b"--version"], &mut sys), Some(0));
                assert!(sys.stdout.ends_with(b" from util-linux 2.42.4\n"));
            }

            let mut sys = MockSys::default();
            assert_eq!(dispatch(b"mkswap", b"mkswap", &[b"--version"], &mut sys), Some(0));
            assert_eq!(
                sys.stdout,
                b"mkswap from util-linux 2.42.4 (features: extends-check, nocow, fallocate, blkid-check, uuid)\n"
            );

            let mut sys = MockSys::default();
            assert_eq!(dispatch(b"blkid", b"blkid", &[b"--version"], &mut sys), Some(0));
            assert_eq!(
                sys.stdout,
                b"blkid from util-linux 2.42.4  (libblkid 2.42.4, 21-Sep-2026)\n"
            );
        }

        #[cfg(feature = "fam-namespaces-admin")]
        {
            for name in [
                b"chrt".as_slice(),
                b"prlimit".as_slice(),
                b"lsmem".as_slice(),
                b"nsenter".as_slice(),
                b"setpriv".as_slice(),
            ] {
                let mut sys = MockSys::default();
                assert_eq!(dispatch(name, name, &[b"--version"], &mut sys), Some(0));
                assert!(sys.stdout.ends_with(b" from util-linux 2.42.4\n"));
            }
        }

        let mut sys = MockSys::default();
        sys.stdin = b"a\nb".to_vec();
        assert_eq!(dispatch(b"nl", b"nl", &[b"-ba"], &mut sys), Some(0));
        assert_eq!(sys.stdout, b"     1\ta\n     2\tb\n");

        #[cfg(feature = "fam-kernel-build")]
        {
            let mut sys = MockSys::default();
            assert_eq!(
                dispatch(b"gawk", b"gawk", &[b"BEGIN{print and(compl(15), 255)}"], &mut sys),
                Some(0)
            );
            assert_eq!(sys.stdout, b"240\n");
        }

        let mut sys = MockSys::default();
        sys.umask = 0o777;
        sys.files.insert(b"src".to_vec(), b"SOURCE".to_vec());
        assert_eq!(dispatch(b"install", b"install", &[b"-D", b"src", b"new/dst"], &mut sys), Some(0));
        assert!(sys.chmod_calls.contains(&(b"new".to_vec(), 0o755)));
        assert!(sys.chmod_calls.contains(&(b"new/dst".to_vec(), 0o755)));

        let mut sys = MockSys::default();
        sys.dirs.push(b"dir".to_vec());
        sys.stats.insert(
            b"dir".to_vec(),
            rustbox_sys::FileStat { mode: 0o040750, size: 0, nlink: 2, uid: 0, gid: 0, dev: 1, ino: 1, rdev: 0, blksize: 4096, blocks_512: 0, atime_sec: 0, atime_nsec: 0, mtime_sec: 0, mtime_nsec: 0, ctime_sec: 0, ctime_nsec: 0, btime_sec: None, btime_nsec: 0 },
        );
        assert_eq!(dispatch(b"install", b"install", &[b"-d", b"-m", b"g+w", b"dir"], &mut sys), Some(0));
        assert!(sys.chmod_calls.contains(&(b"dir".to_vec(), 0o770)));
    }
}
