//! Run with the installed bin directory and a GNU Coreutils 9.12 bin directory.
#![forbid(unsafe_code)]
use std::os::unix::ffi::OsStrExt;
use std::{
    env, fs,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(
    bin: &Path,
    group: Option<&str>,
    name: &str,
    args: &[&str],
    input: &[u8],
    cwd: &Path,
) -> Output {
    let mut cmd = Command::new(bin.join(group.unwrap_or(name)));
    if group.is_some() {
        cmd.arg(name);
    }
    let mut child = cmd
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TERM", "xterm-256color")
        .env("SHELL", "/bin/tcsh")
        .env("PWD", cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}
fn private_namespace_tests(bin: &Path) {
    let bin = fs::canonicalize(bin).unwrap();
    assert_ne!(
        fs::metadata("/proc/self/ns/uts").unwrap().ino(),
        fs::metadata("/proc/1/ns/uts").unwrap().ino()
    );
    let tmp = Scratch(env::temp_dir().join(format!("rb-root-check-{}", std::process::id())));
    fs::create_dir(&tmp.0).unwrap();
    fs::copy(env::current_exe().unwrap(), tmp.0.join("probe")).unwrap();
    fs::write(tmp.0.join("inside"), b"private-root").unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::write(tmp.0.join("secret"), b"root").unwrap();
    fs::set_permissions(tmp.0.join("secret"), fs::Permissions::from_mode(0o600)).unwrap();
    for route in [None, Some("rustbox-env")] {
        let r = run(
            &bin,
            route,
            "chroot",
            &[".", "/probe", "--jail-child"],
            b"",
            &tmp.0,
        );
        assert!(r.status.success(), "{r:?}");
        assert_eq!(r.stdout, b"private-root");
        let r = run(
            &bin,
            route,
            "chroot",
            &[
                "--userspec=65534:65534",
                "--groups=",
                ".",
                "/probe",
                "--jail-unprivileged",
            ],
            b"",
            &tmp.0,
        );
        assert!(r.status.success(), "{r:?}");
        assert!(
            !run(
                &bin,
                route,
                "chroot",
                &["--skip-chdir", ".", "/probe"],
                b"",
                &tmp.0
            )
            .status
            .success()
        );
        let r = run(&bin, route, "hostname", &["rustbox-uts-test"], b"", &tmp.0);
        assert!(r.status.success(), "{r:?}");
        assert_eq!(
            run(&bin, route, "hostname", &[], b"", &tmp.0).stdout,
            b"rustbox-uts-test\n"
        );
    }
    for route in [None, Some("rustbox-fs")] {
        let r = run(
            &bin,
            route,
            "mknod",
            &["-m", "620", "null", "c", "1", "3"],
            b"",
            &tmp.0,
        );
        assert!(r.status.success(), "{r:?}");
        let st = fs::metadata(tmp.0.join("null")).unwrap();
        assert!(st.file_type().is_char_device());
        assert_eq!((st.rdev(), st.mode() & 0o777), (259, 0o620));
        fs::remove_file(tmp.0.join("null")).unwrap();
    }
    println!("Private UTS hostname, pinned chroot, credential changes and device creation passed");
}
// Invoke under unshare --net --uts --mount --fork. The guest resolver and its
// physical network are never used. A private /etc also exercises file precedence.
fn dns_namespace_tests(bin: &Path) {
    use std::io::Read;
    use std::net::{TcpListener, UdpSocket};
    use std::time::Duration;
    let bin = fs::canonicalize(bin).unwrap();
    for ns in ["net","uts","mnt"] {
        assert_ne!(fs::metadata(format!("/proc/self/ns/{ns}")).unwrap().ino(),
            fs::metadata(format!("/proc/1/ns/{ns}")).unwrap().ino());
    }
    assert!(Command::new("mount").args(["--make-rprivate","/"]).status().unwrap().success());
    assert!(Command::new("ip").args(["link","set","lo","up"]).status().unwrap().success());
    let tmp = Scratch(env::temp_dir().join(format!("rustbox-hostid-{}",std::process::id())));
    fs::create_dir(&tmp.0).unwrap();
    let etc = tmp.0.join("etc"); fs::create_dir(&etc).unwrap();
    fs::write(etc.join("hosts"),b"192.0.2.7 box\n").unwrap();
    fs::write(etc.join("resolv.conf"),b"search test.invalid\nnameserver 127.0.0.1\n").unwrap();
    fs::write(etc.join("hostid"),[1,2,3,4,5]).unwrap();
    assert!(Command::new("mount").arg("--bind").arg(&etc).arg("/etc").status().unwrap().success());
    assert!(run(&bin,None,"hostname",&["box"],b"",&tmp.0).status.success());
    let id = |want: &[u8]| {
        let out = run(&bin,None,"hostid",&[],b"",&tmp.0);
        assert!(out.status.success(),"{out:?}"); assert_eq!(out.stdout,want);
    };
    id(b"04030201\n");
    fs::write(etc.join("hostid"),[1,2]).unwrap();
    id(b"00c00702\n");
    fs::write(etc.join("hosts"),b"").unwrap();
    for tcp in [false,true] {
        let udp = UdpSocket::bind("127.0.0.1:53").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let listener = TcpListener::bind("127.0.0.1:53").unwrap();
        let server = std::thread::spawn(move || {
            let mut packet=[0;512];
            let (n,peer)=udp.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[12..n],b"\x03box\x04test\x07invalid\0\0\x01\0\x01");
            let mut response=packet[..n].to_vec(); response[2]=0x81; response[3]=0x80; response[7]=1;
            response.extend_from_slice(&[0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,9]);
            if tcp {
                packet[2]=0x83; packet[3]=0x80; udp.send_to(&packet[..n],peer).unwrap();
                listener.set_nonblocking(true).unwrap();
                let start=std::time::Instant::now();
                let mut conn=loop {
                    match listener.accept() {
                        Ok((c,_))=>break c,
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock && start.elapsed()<Duration::from_secs(5)=>std::thread::sleep(Duration::from_millis(5)),
                        Err(e)=>panic!("TCP fallback: {e}")
                    }
                };
                conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut length=[0;2]; conn.read_exact(&mut length).unwrap();
                let mut query=vec![0;usize::from(u16::from_be_bytes(length))]; conn.read_exact(&mut query).unwrap();
                assert_eq!(&query[12..],&response[12..n]); assert_eq!(query[..2],response[..2]);
                conn.write_all(&(response.len() as u16).to_be_bytes()).unwrap(); conn.write_all(&response).unwrap();
            } else { udp.send_to(&response,peer).unwrap(); }
        });
        id(b"00cb0971\n"); server.join().unwrap();
    }
    // Replace only this namespace's runtime directory. Both account files
    // and terminal entries come from our fixture, independent of logind.
    let runtime = tmp.0.join("run");
    fs::create_dir(&runtime).unwrap();
    assert!(Command::new("mount").arg("--bind").arg(&runtime).arg("/run").status().unwrap().success());
    let home = tmp.0.join("home"); fs::create_dir(&home).unwrap();
    fs::write(etc.join("passwd"),format!("probe:x:123:123:& User,,,:{}:/bin/sh\n",home.display())).unwrap();
    fs::write(home.join(".plan"), b"plan line\n").unwrap();
    fs::write(home.join(".project"), b"project line\n").unwrap();
    let mut rec=vec![0; if cfg!(target_arch="aarch64"){400}else{384}];
    rec[..2].copy_from_slice(&7i16.to_le_bytes());
    rec[4..8].copy_from_slice(&std::process::id().to_le_bytes());
    rec[8..11].copy_from_slice(b"tty"); rec[44..49].copy_from_slice(b"probe");
    rec[76..84].copy_from_slice(b"remote:0"); fs::write(runtime.join("utmp"),rec).unwrap();
    for route in [None,Some("rustbox-env")] {
        let p=run(&bin,route,"pinky",&["-l","probe"],b"",&tmp.0);
        assert!(p.status.success()); let p=String::from_utf8(p.stdout).unwrap();
        assert!(p.contains("In real life:  Probe User\n") && p.ends_with("Project: project line\nPlan:\nplan line\n\n"),"{p}");
        for tool in ["pinky","who"] {
            let udp=UdpSocket::bind("127.0.0.1:53").unwrap();
            udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let server=std::thread::spawn(move||{
                let mut packet=[0;512];let (n,peer)=udp.recv_from(&mut packet).unwrap();
                assert_eq!(&packet[12..n],b"\x06remote\x04test\x07invalid\0\0\x01\0\x01");
                let mut answer=packet[..n].to_vec();
                answer[2]=0x81;answer[3]=0x80;answer[7]=2;
                answer.extend_from_slice(&[0xc0,12,0,5,0,1,0,0,0,1,0,8]);
                let cname=answer.len() as u8;answer.extend_from_slice(b"\x05canon\xc0\x13");
                answer.extend_from_slice(&[0xc0,cname,0,1,0,1,0,0,0,1,0,4,192,0,2,1]);
                udp.send_to(&answer,peer).unwrap();
            });
            let output=run(&bin,route,tool,&["--lookup"],b"",&tmp.0);
            server.join().unwrap();assert!(output.status.success(),"{output:?}");
            assert!(String::from_utf8(output.stdout).unwrap().contains("canon.test.invalid:0"));
        }
    }
    fs::remove_file(home.join(".plan")).unwrap();
    fs::write(tmp.0.join("outside"),b"escaped-home").unwrap();
    symlink("../outside",home.join(".plan")).unwrap();
    let out=run(&bin,None,"pinky",&["-l","probe"],b"",&tmp.0);
    assert!(out.status.success());
    assert!(!String::from_utf8(out.stdout).unwrap().contains("escaped-home"));
    println!("hostid file, hosts, own-host DNS search and truncated UDP to TCP passed");
}
fn main() {
    match env::args().nth(1).as_deref() {
        Some("--private-ns") => {
            return private_namespace_tests(Path::new(&env::args_os().nth(2).unwrap()));
        }
        Some("--jail-unprivileged") => {
            assert_eq!(fs::read("/secret").unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(fs::read("/inside").unwrap(), b"private-root");
            return;
        }
        Some("--dns-ns") => return dns_namespace_tests(Path::new(&env::args_os().nth(2).unwrap())),
        Some("--jail-child") => {
            assert!(!Path::new("/proc").exists());
            assert_eq!(env::current_dir().unwrap(), Path::new("/"));
            std::io::stdout()
                .write_all(&fs::read("/inside").unwrap())
                .unwrap();
            return;
        }
        Some("--nohup-child") => {
            use std::os::fd::AsFd;
            let mut input = fs::File::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
            let mut byte = [0];
            assert_eq!(
                std::io::Read::read(&mut input, &mut byte)
                    .unwrap_err()
                    .raw_os_error(),
                Some(9)
            );
            println!("child stdout");
            eprintln!("child stderr");
            return;
        }
        _ => (),
    }
    let paths: Vec<_> = env::args_os()
        .skip(1)
        .map(|s| fs::canonicalize(s).unwrap())
        .collect();
    let [bin, reference] = paths.as_slice() else {
        panic!("expected installed and reference bin directories")
    };
    let tmp = Scratch(env::temp_dir().join(format!("rb-extra-{}", std::process::id())));
    fs::create_dir(&tmp.0).unwrap();
    fs::write(tmp.0.join("a"), b"abc\nxyz\n").unwrap();
    symlink("a", tmp.0.join("s")).unwrap();
    fs::write(tmp.0.join("config"), b"COLORTERM no\nTERM *256*\n*.rs 34\n").unwrap();
    let record_size = if cfg!(target_arch = "aarch64") {
        400
    } else {
        384
    };
    let mut utmp = Vec::new();
    for (kind, name) in [
        (7i16, b"bob".as_slice()),
        (7, b"ann "),
        (8, b"gone"),
        (7, b"ann"),
    ] {
        let mut record = vec![0; record_size];
        record[..2].copy_from_slice(&kind.to_le_bytes());
        record[4..8].copy_from_slice(&i32::MAX.to_le_bytes()); // Explicit databases include stale PIDs.
        record[44..44 + name.len()].copy_from_slice(name);
        utmp.extend(record);
    }
    utmp.extend([0; 13]);
    let mut boot=vec![0;record_size];boot[..2].copy_from_slice(&2i16.to_le_bytes());
    if cfg!(target_arch="aarch64"){boot[344..352].copy_from_slice(&1700000000i64.to_le_bytes());}
    else {boot[340..344].copy_from_slice(&1700000000u32.to_le_bytes());}
    fs::write(tmp.0.join("boot-session"),boot).unwrap();
    fs::write(tmp.0.join("sessions"), &utmp).unwrap();
    fs::write(tmp.0.join("-"), &utmp).unwrap();
    fs::create_dir_all(tmp.0.join("tree/sub")).unwrap();
    fs::write(tmp.0.join("tree/a"), b"1234567").unwrap();
    fs::write(tmp.0.join("tree/sub/b"), b"xyz").unwrap();
    fs::hard_link(tmp.0.join("tree/a"), tmp.0.join("tree/alias")).unwrap();
    symlink("a", tmp.0.join("tree/sym")).unwrap();
    fs::write(tmp.0.join("skip"), b"sub\n").unwrap();
    fs::write(tmp.0.join("rng"), (0..=255u8).cycle().take(65536).collect::<Vec<_>>()).unwrap();
    let mut count = 0;
    for args in [
        vec!["-", "2"], vec!["-", "2","{1}"], vec!["-z","-", "/^A/", "{*}"],
        vec!["--suppress-matched","-","/^A/","{*}"], vec!["-","%b%","+4"],
        vec!["-","/^A/+1","/d/-1"],vec!["-","/^A/","/^A/","{*}"],
        vec!["-b","part-%#06x.txt","-","2","{1}"],vec!["-sn3","-","2"],
        vec!["-k","-","/absent/"],vec!["-","2","/absent/"],vec!["-","99"],vec!["-","0"],
        vec!["-","/b/-1","/e/-2"],vec!["--suppress-matched","-","2","4"],
    ]{
        let files=|p:&Path|{let mut v=fs::read_dir(p).unwrap().map(|e|{
            let e=e.unwrap();(e.file_name(),fs::read(e.path()).unwrap())}).collect::<Vec<_>>();v.sort();v};
        let check=|bins:&Path,group:Option<&str>,case:&str|{
            let d=tmp.0.join(case);fs::create_dir(&d).unwrap();
            let o=run(bins,group,"csplit",&args,b"A1\nb\nA2\nd\ne\nA3\nf\0x",&d);
            let result=(o.status.code(),o.stdout,files(&d));fs::remove_dir_all(&d).unwrap();result
        };
        let expected=check(reference,None,"gnu-split");
        for group in [None,Some("rustbox-text")] {
            assert_eq!(check(bin,group,"rb-split"),expected,"csplit {args:?}");count+=1;
        }
    }

    for (group, name, args, input) in [
        ("rustbox-text", "fmt", vec![], b"a short line\nand a second\n".as_slice()),
        ("rustbox-text", "factor", vec!["0", "1", "00012", "+97"], b""),
        ("rustbox-text", "factor", vec!["--exponents","65536","18446744073709551615"], b""),
        ("rustbox-text", "factor", vec!["-h","340282366920938463463374607431768211456"], b""),
        ("rustbox-text", "factor", vec!["18446744073709551557","18446744073709551629"], b""),
        ("rustbox-text", "factor", vec!["2", "bad", "  21"], b""),
        ("rustbox-text", "factor", vec![], b"1  2\t3\n4 0 bad 6"),
        ("rustbox-text", "fmt", vec!["-w12"], b"one two three four five six seven\n"),
        ("rustbox-text", "fmt", vec!["-12"], b"one two three four five six seven\n"),
        ("rustbox-text", "fmt", vec!["-u"], b"Multiple    gaps.    Next sentence.\n"),
        ("rustbox-text", "fmt", vec!["-c"], b"   crown margin\nbody of paragraph\n"),
        ("rustbox-text", "fmt", vec!["-t"], b"label\n    hanging indent here\n"),
        ("rustbox-text", "fmt", vec!["-s"], b"line one\nline two\n"),
        ("rustbox-text", "fmt", vec!["-p", ">"], b"> a quoted\n> reply\nother"),
        ("rustbox-text", "fmt", vec!["-w0"], b"one two three\n"),
        ("rustbox-text", "fmt", vec!["-w2501"], b"bad width\n"),
        ("rustbox-text", "fmt", vec!["-g30", "-w20"], b"bad goal\n"),
        ("rustbox-text", "fmt", vec!["a", "missing", "a"], b""),
        ("rustbox-text", "tac", vec![], b"a\nb\nc".as_slice()),
        (
            "rustbox-text",
            "tac",
            vec!["-b", "-s", "<>"],
            b"<>one<>two<>three",
        ),
        (
            "rustbox-text",
            "tac",
            vec!["-r", "-s", "[[:digit:]]"],
            b"b1c3d",
        ),
        ("rustbox-text", "tac", vec!["-s", ""], b"a\0b\0"),
        ("rustbox-text", "tac", vec!["a", "missing", "a"], b""),
        ("rustbox-text", "nl", vec!["-ba", "-nrz", "-w3"], b"a\n\nz"),
        ("rustbox-text", "nl", vec!["-bp^x", "a"], b""),
        (
            "rustbox-text",
            "nl",
            vec![],
            b"\\:\\:\\:\nheading\n\\:\\:\nbody\n\\:\nend\n",
        ),
        (
            "rustbox-text",
            "numfmt",
            vec!["--from=iec", "1K", "3M"],
            b"",
        ),
        (
            "rustbox-text",
            "numfmt",
            vec!["--to=si", "--field=2"],
            b"a 3000\nb 2400000\n",
        ),
        (
            "rustbox-text",
            "numfmt",
            vec!["-z", "--to=iec"],
            b"1024\02048\0",
        ),
        ("rustbox-text", "numfmt", vec!["--from=iec", "invalid"], b""),
        ("rustbox-fs", "dircolors", vec!["-b", "-"], b"\x0bDIR\x0b32\x0b\n"),
        ("rustbox-fs", "dircolors", vec!["-b", "config"], b""),
        ("rustbox-fs","dircolors",vec!["-p"],b""),
        ("rustbox-fs","dircolors",vec![],b""),
        ("rustbox-fs","dircolors",vec!["-b"],b""),
        ("rustbox-fs","dircolors",vec!["--print-ls-colors"],b""),
        ("rustbox-fs","dircolors",vec!["-b","-"],b".c 31\nTERM other\nDIR 0\nCOLORTERM empty\nTERM xterm*\nDIR 35\nTERM other\nFILE 30\n"),
        ("rustbox-fs","dircolors",vec!["--print-ls-colors","-"],b"*=:'\xff 31;1\n"),
        ("rustbox-fs","dircolors",vec!["-c","-"],b"*=:'\xff 31;1\n*.x\\: 33\n*.x^: 33\n"),
        ("rustbox-fs","dircolors",vec!["-c","-"],b"UNKNOWN 42\nTERM *\nUNKNOWN 42\n"),
        ("rustbox-fs","dircolors",vec!["-c","-p"],b""),
        ("rustbox-fs","dircolors",vec!["-p","--print-ls-colors"],b""),
        ("rustbox-fs","dircolors",vec!["-p","a"],b""),
        ("rustbox-fs","dircolors",vec!["-b","missing"],b""),
        ("rustbox-fs", "sync", vec!["a"], b""),
        ("rustbox-fs", "sync", vec!["-d", "a"], b""),
        ("rustbox-fs", "sync", vec!["-f", "."], b""),
        ("rustbox-fs", "sync", vec!["-d", "-f", "a"], b""),
        ("rustbox-fs", "sync", vec!["missing"], b""),
        ("rustbox-fs", "pwd", vec!["-L"], b""),
        ("rustbox-fs", "pwd", vec!["-P"], b""),
        (
            "rustbox-fs",
            "pathchk",
            vec!["--portability", "ok/abc"],
            b"",
        ),
        ("rustbox-fs", "pathchk", vec!["-p", "name has spaces"], b""),
        ("rustbox-fs", "pathchk", vec!["a", "missing"], b""),
        ("rustbox-env", "timeout", vec!["0", "/bin/sh", "-c", "exit 7"], b""),
        ("rustbox-env", "timeout", vec!["2", "/bin/echo", "ok"], b""),
        ("rustbox-env", "timeout", vec!["-f", ".03", "/bin/sleep", "3"], b""),
        ("rustbox-env", "timeout", vec!["-p", ".03", "/bin/sleep", "3"], b""),
        ("rustbox-env", "timeout", vec!["-s", "KILL", "-f", ".03", "/bin/sleep", "3"], b""),
        ("rustbox-env", "timeout", vec!["-f", "-k.05", ".1", "/bin/sh","-c","trap '' TERM; exec /bin/sleep 3"], b""),
        ("rustbox-env", "timeout", vec!["1", "no-such-timeout-child"], b""),
        ("rustbox-env", "timeout", vec!["bad", "/bin/true"], b""),
        ("rustbox-env","pinky",vec!["no-such-login"],b""),
        ("rustbox-env","pinky",vec!["-sfi","no-such-login"],b""),
        ("rustbox-env","pinky",vec!["-q","no-such-login"],b""),
        ("rustbox-env","pinky",vec!["-lbhp","root","no-such-rootbox-account"],b""),
        ("rustbox-env","pinky",vec!["-lph","root"],b""),
        ("rustbox-env","pinky",vec!["-l"],b""),
        ("rustbox-env","who",vec!["sessions"],b""),
        ("rustbox-env","who",vec!["-b","boot-session"],b""),
        ("rustbox-env","who",vec!["am","i"],b""),
        ("rustbox-env","who",vec!["-q","sessions"],b""),
        ("rustbox-env","who",vec!["-aH","sessions"],b""),
        ("rustbox-env","who",vec!["-uT","sessions"],b""),
        ("rustbox-env","who",vec!["-H","sessions"],b""),
        ("rustbox-env","who",vec!["-d","sessions"],b""),
        ("rustbox-env","who",vec!["-lpr","sessions"],b""),
        ("rustbox-env","who",vec!["-m","sessions"],b""),
        ("rustbox-env", "hostid", vec![], b""),
        ("rustbox-env", "hostid", vec!["extra"], b""),
        ("rustbox-text","shuf",vec!["--random-source=rng","-e","a","b","c","d","e"],b""),
        ("rustbox-text","shuf",vec!["--random-source=rng","-i","7-25","-n8"],b""),
        ("rustbox-text","shuf",vec!["--random-source=rng","-i","20-99999999999","-n7"],b""),
        ("rustbox-text","shuf",vec!["--random-source=rng","-ern9","a","b"],b""),
        ("rustbox-text","shuf",vec!["--random-source=/dev/zero","-z"],b"a\0b\0c"),
        ("rustbox-text","shuf",vec!["--random-source=rng","-n2"],b"a\nb\nc\nd\ne\n"),
        ("rustbox-text","shuf",vec!["--random-source=rng","-n1","a"],b""),
        ("rustbox-text","shuf",vec!["-n0","missing"],b""),
        ("rustbox-text","shuf",vec!["-r","-i","1-0"],b""),
        ("rustbox-text","shuf",vec!["-i","2-0"],b""),
        ("rustbox-env", "nice", vec![], b""),
        ("rustbox-env", "nice", vec!["-n", "3", "/usr/bin/nice"], b""),
        ("rustbox-env", "nice", vec!["-3", "/usr/bin/nice"], b""),
        ("rustbox-env", "nice", vec!["-n", "no"], b""),
        ("rustbox-env", "nice", vec!["missing-command"], b""),
        ("rustbox-env", "nohup", vec![], b""),
        ("rustbox-env", "nohup", vec!["/bin/sh", "-c", "kill -HUP $$; exit 23"], b""),
        ("rustbox-env", "nohup", vec!["/bin/cat"], b"pipe input\n"),
        ("rustbox-env", "nohup", vec!["missing-command"], b""),
        ("rustbox-env", "logname", vec![], b""),
        ("rustbox-env", "logname", vec!["extra"], b""),
        ("rustbox-env", "users", vec!["sessions"], b""),
        ("rustbox-env", "users", vec!["-"], b""),
        ("rustbox-env", "users", vec!["missing"], b""),
        ("rustbox-env", "users", vec!["/dev/null"], b""),
        ("rustbox-env", "users", vec!["a", "b"], b""),
        ("rustbox-fs", "du", vec!["-b", "tree"], b""),
        ("rustbox-fs", "du", vec!["-a0", "tree"], b""),
        ("rustbox-fs", "du", vec!["-bcS", "tree"], b""),
        ("rustbox-fs", "du", vec!["--inodes", "tree"], b""),
        ("rustbox-fs", "du", vec!["-abl", "tree"], b""),
        ("rustbox-fs", "du", vec!["--max-depth=0", "tree"], b""),
        ("rustbox-fs", "du", vec!["-b", "-X", "skip", "tree"], b""),
        ("rustbox-fs", "du", vec!["-b", "--threshold=4", "tree"], b""),
        ("rustbox-fs", "du", vec!["-b", "--time", "--time-style=+%s", "tree/sub/b"], b""),
        ("rustbox-fs", "du", vec!["-b", "--files0-from=-"], b"tree/a\0tree/sub/b\0"),
        ("rustbox-fs", "du", vec!["-b", "a", "missing", "a"], b""),
        ("rustbox-fs", "df", vec!["--output=source,fstype,target", "."], b""),
        ("rustbox-fs", "df", vec!["--output=size,itotal", "/"], b""),
        ("rustbox-fs", "df", vec!["--output=file,target", "a", "s", "/dev/null"], b""),
        ("rustbox-fs", "df", vec!["--output=source,target"], b""),
        ("rustbox-fs", "df", vec!["--output=source,target", "-t", "missing-fstype"], b""),
        ("rustbox-fs", "df", vec!["--output=size", "-i"], b""),
        ("rustbox-fs", "df", vec!["missing"], b""),
        ("rustbox-fs", "mknod", vec!["pipe", "p", "0", "1"], b""),
        ("rustbox-fs", "mknod", vec!["bad", "z", "0", "1"], b""),
        ("rustbox-fs", "mknod", vec!["bad", "c", "x", "1"], b""),
        ("rustbox-env", "tty", vec![], b""),
        ("rustbox-env", "tty", vec!["-s"], b""),
    ] {
        let expected = run(reference, None, name, &args, input, &tmp.0);
        for route in [None, Some(group)] {
            let actual = run(bin, route, name, &args, input, &tmp.0);
            assert_eq!(
                (actual.status.code(), &actual.stdout),
                (expected.status.code(), &expected.stdout),
                "{name} {args:?} {}",
                String::from_utf8_lossy(&actual.stderr)
            );
            count += 1;
        }
    }
    for route in [None, Some("rustbox-fs")] {
        let fifo = tmp.0.join("pipe");
        let output = run(bin, route, "mkfifo", &["-m", "612", "pipe"], b"", &tmp.0);
        assert!(output.status.success(), "{output:?}");
        let stat = fs::metadata(&fifo).unwrap();
        assert!(stat.file_type().is_fifo());
        assert_eq!(stat.mode() & 0o777, 0o612);
        assert!(
            !run(bin, route, "mkfifo", &["pipe"], b"", &tmp.0)
                .status
                .success()
        );
        fs::remove_file(fifo).unwrap();
        let output = run(
            bin,
            route,
            "mknod",
            &["-m", "640", "pipe", "p"],
            b"",
            &tmp.0,
        );
        assert!(output.status.success(), "{output:?}");
        let pipe = tmp.0.join("pipe");
        let st = fs::metadata(&pipe).unwrap();
        assert!(st.file_type().is_fifo());
        assert_eq!(st.mode() & 0o777, 0o640);
        fs::remove_file(pipe).unwrap();
        for source in ["a", "s"] {
            let r = run(bin, route, "link", &[source, "hard"], b"", &tmp.0);
            assert!(r.status.success(), "{r:?}");
            assert_eq!(
                fs::symlink_metadata(tmp.0.join(source)).unwrap().ino(),
                fs::symlink_metadata(tmp.0.join("hard")).unwrap().ino()
            );
            assert!(
                !run(bin, route, "link", &[source, "hard"], b"", &tmp.0)
                    .status
                    .success()
            );
            assert!(
                run(bin, route, "unlink", &["hard"], b"", &tmp.0)
                    .status
                    .success()
            );
            assert!(fs::symlink_metadata(tmp.0.join("hard")).is_err());
            assert!(fs::symlink_metadata(tmp.0.join(source)).is_ok());
        }
        assert!(
            !run(bin, route, "unlink", &["."], b"", &tmp.0)
                .status
                .success()
        );
    }
    fs::write(tmp.0.join("art.rs"), b"").unwrap();
    let mut outputs = Vec::new();
    for root in [reference, bin] {
        let colors = run(
            root,
            None,
            "dircolors",
            &["-b", "-"],
            b".rs 38;5;47\n",
            &tmp.0,
        );
        assert!(colors.status.success());
        let value = colors
            .stdout
            .strip_prefix(b"LS_COLORS='")
            .unwrap()
            .strip_suffix(b"';\nexport LS_COLORS\n")
            .unwrap();
        let listing = Command::new(root.join("ls"))
            .args(["--color=always", "art.rs"])
            .current_dir(&tmp.0)
            .env_clear()
            .env("LC_ALL", "C")
            .env("LS_COLORS", std::ffi::OsStr::from_bytes(value))
            .output()
            .unwrap();
        assert!(listing.status.success());
        assert!(listing.stdout.windows(7).any(|w| w == b"38;5;47"));
        outputs.push(listing.stdout);
    }
    assert_eq!(outputs[0], outputs[1]);
    for route in [None, Some("rustbox-env")] {
        assert!(
            !run(
                bin,
                route,
                "chroot",
                &["--skip-chdir", "tree", "/bin/true"],
                b"",
                &tmp.0
            )
            .status
            .success()
        );
        assert_eq!(
            run(bin, route, "chroot", &["--unknown"], b"", &tmp.0)
                .status
                .code(),
            Some(125)
        );
    }
    symlink(bin.join("nohup"), tmp.0.join("nohup")).unwrap();
    symlink(env::current_exe().unwrap(), tmp.0.join("probe")).unwrap();
    for _ in 0..2 {
        let terminal = Command::new("script")
            .args(["-qec", "exec ./nohup ./probe --nohup-child", "/dev/null"])
            .current_dir(&tmp.0)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(terminal.status.success(), "{terminal:?}");
    }
    let log = tmp.0.join("nohup.out");
    assert_eq!(
        fs::read(&log).unwrap(),
        b"child stdout\nchild stderr\nchild stdout\nchild stderr\n"
    );
    assert_eq!(fs::metadata(log).unwrap().mode() & 0o777, 0o600);
    for route in [None,Some("rustbox-text")] {
        let f=tmp.0.join("inplace");
        fs::write(&f,b"red\ngreen\nblue\n").unwrap();
        let r=run(bin,route,"shuf",&["--random-source=/dev/zero","-o","inplace","inplace"],b"",&tmp.0);
        assert!(r.status.success(),"{r:?}");
        assert_eq!(fs::read(f).unwrap(), b"red\ngreen\nblue\n");
    }
    let pid = std::process::id().to_string();
    for route in [None, Some("rustbox-env")] {
        let uptime = run(bin,route,"uptime",&[],b"",&tmp.0);
        assert!(uptime.status.success(),"{uptime:?}");
        let text = String::from_utf8(uptime.stdout).unwrap();
        assert!(text.contains("  up ") && text.contains("load average: "));
        let bad = run(bin,route,"uptime",&["sessions"],b"",&tmp.0);
        assert_eq!(bad.status.code(),Some(1));
        assert!(String::from_utf8(bad.stdout).unwrap().contains("3 users"));
        let mut boot=vec![0;record_size];
        boot[..2].copy_from_slice(&2i16.to_le_bytes());
        if cfg!(target_arch="aarch64") {boot[344..352].copy_from_slice(&86400i64.to_le_bytes());}
        else {boot[340..344].copy_from_slice(&86400u32.to_le_bytes());}
        boot.extend_from_slice(&utmp);
        fs::write(tmp.0.join("boot-log"),boot).unwrap();
        let good = run(bin,route,"uptime",&["boot-log"],b"",&tmp.0);
        assert!(good.status.success() && String::from_utf8(good.stdout).unwrap().contains("3 users"));
        let hostname = run(bin, route, "hostname", &[], b"", &tmp.0);
        assert!(hostname.status.success());
        assert_eq!(
            hostname.stdout,
            fs::read("/proc/sys/kernel/hostname").unwrap()
        );
        assert!(
            !run(bin, route, "hostname", &["a", "b"], b"", &tmp.0)
                .status
                .success()
        );
        let sessions = run(bin, route, "users", &["sessions"], b"", &tmp.0);
        assert_eq!(sessions.stdout, b"ann ann bob\n");
        assert_eq!(
            run(bin, route, "kill", &["-l", "TERM"], b"", &tmp.0).stdout,
            b"15\n"
        );
        assert!(
            run(bin, route, "kill", &["-s", "0", &pid], b"", &tmp.0)
                .status
                .success()
        );
        assert!(
            !run(bin, route, "kill", &["-s", "bogus", &pid], b"", &tmp.0)
                .status
                .success()
        );
    }
    println!(
        "{count} GNU comparisons passed, plus link/unlink inode checks and kill checks on both invocation forms"
    );
}
