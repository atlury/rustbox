//! Runs only inside the disposable boot fixture.
use std::{
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::fs::MetadataExt,
    process::{Command, Stdio},
};
const NAMES: [&str; 5] = ["mnt", "uts", "ipc", "net", "cgroup"];
fn ids(pid: &str) -> io::Result<Vec<u64>> {
    NAMES
        .iter()
        .map(|ns| Ok(fs::metadata(format!("/proc/{pid}/ns/{ns}"))?.ino()))
        .collect()
}
pub fn report(wait: bool) -> io::Result<()> {
    println!("{:?}", ids("self")?);
    io::stdout().flush()?;
    if wait {
        io::stdin().read_exact(&mut [0u8])?;
    }
    Ok(())
}
pub fn exercise() -> io::Result<()> {
    let parent = ids("self")?;
    let mut child = Command::new("/bin/unshare")
        .args(["-muinC", "/bin/probe", "hold-namespaces"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let pid = child.id().to_string();
    let mut line = String::new();
    io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut line)?;
    let target = ids(&pid)?;
    assert_eq!(line.trim(), format!("{target:?}"));
    assert!(target.iter().zip(&parent).all(|(a, b)| a != b));
    let run = |name: &str, args: &[&str], status: i32| -> io::Result<String> {
        let out = Command::new(format!("/bin/{name}")).args(args).output()?;
        assert_eq!(
            out.status.code(),
            Some(status),
            "{args:?} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let mut console = fs::OpenOptions::new().write(true).open("/dev/console")?;
    writeln!(console, "RBNS parent {parent:?}")?;
    writeln!(console, "RBNS child {target:?}")?;
    for mask in 1..32 {
        let mut select = String::from("-");
        let mut expected = parent.clone();
        for (i, c) in "muinC".chars().enumerate() {
            if mask & (1 << i) != 0 {
                select.push(c);
                expected[i] = target[i];
            }
        }
        let observed = run(
            "nsenter",
            &["-t", &pid, &select, "/bin/probe", "namespaces"],
            0,
        )?;
        assert_eq!(observed, format!("{expected:?}"), "{select}");
        writeln!(console, "RBNS join {select} {observed}")?;
        let made = run("unshare", &[&select, "/bin/probe", "namespaces"], 0)?;
        writeln!(console, "RBNS create {select} {made}")?;
        let actual = made
            .trim_matches(['[', ']'])
            .split(", ")
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(actual.len(), parent.len());
        for (i, id) in actual.into_iter().enumerate() {
            assert_eq!(id != parent[i], mask & (1 << i) != 0);
        }
    }
    let path = "/mnt/rb-namespaces";
    fs::create_dir(path)?;
    run(
        "nsenter",
        &[
            "-t",
            &pid,
            "--mount",
            "/bin/mount",
            "-t",
            "tmpfs",
            "tmpfs",
            path,
        ],
        0,
    )?;
    run(
        "nsenter",
        &["--target", &pid, "-m", "/bin/mountpoint", "-q", path],
        0,
    )?;
    run("mountpoint", &["-q", path], 32)?;
    run("nsenter", &["-m", "-t", &pid, "/bin/umount", path], 0)?;
    fs::remove_dir(path)?;
    child.stdin.take().unwrap().write_all(b"x")?;
    assert!(child.wait()?.success());
    run("nsenter", &["-t", &pid, "-u", "/bin/true"], 1)?;
    run("nsenter", &["-n", "/bin/true"], 1)?;
    run("unshare", &["--uts", "/bin/missing"], 127)?;
    run("unshare", &["--ipc", "/bin/false"], 1)?;
    assert_eq!(ids("self")?, parent);
    Ok(())
}
