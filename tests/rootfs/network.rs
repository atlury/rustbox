//! Called only in a private QEMU network namespace with no NIC attached.
use std::{
    fs,
    io::{self, Read, Write},
    net::{IpAddr, TcpListener, UdpSocket},
    process::Command,
    thread,
    time::Duration,
};

fn ip(args: &[&str], pass: bool) -> io::Result<String> {
    let out = Command::new("/bin/ip").args(args).output()?;
    assert_eq!(
        out.status.code(),
        Some(if pass { 0 } else { 1 }),
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn gateway() -> io::Result<()> {
    let dev = "dummy0";
    assert!(fs::metadata("/sys/class/net/dummy0").is_ok());
    ip(&["link", "set", dev, "up"], true)?;
    for (af, local, gw, dst, table, prefix, hop) in [
        (
            "-4",
            "192.0.2.18/24",
            "192.0.2.1",
            "203.0.113.0/24",
            "route",
            "007100CB",
            "010200C0",
        ),
        (
            "-6",
            "2001:db8:4::18/64",
            "2001:db8:4::1",
            "2001:db8:5::/64",
            "ipv6_route",
            "20010db8000500000000000000000000",
            "20010db8000400000000000000000001",
        ),
    ] {
        let addr = |op| ip(&[af, "addr", op, local, "dev", dev], true);
        let route = |op, pass| ip(&[af, "route", op, dst, "via", gw, "dev", dev], pass);
        let check = |present| -> io::Result<()> {
            let listing = ip(&[af, "route", "show", "dev", dev], true)?;
            assert_eq!(
                listing
                    .lines()
                    .any(|l| l == format!("{dst} via {gw} dev {dev}")),
                present,
                "{listing}"
            );
            let rows = fs::read_to_string(format!("/proc/net/{table}"))?;
            let found = rows.lines().any(|row| {
                let has = |s: &str| row.split_whitespace().any(|v| v.eq_ignore_ascii_case(s));
                has(dev) && has(prefix) && has(hop)
            });
            assert_eq!(found, present, "{rows}");
            Ok(())
        };
        addr("add")?;
        check(false)?;
        route("add", true)?;
        route("add", false)?;
        check(true)?;
        route("del", true)?;
        check(false)?;
        addr("del")?;
    }
    ip(&["link", "set", dev, "down"], true)?;
    assert!(Command::new("/bin/rmmod").arg("dummy").status()?.success());
    assert!(!std::path::Path::new("/sys/class/net/dummy0").exists());
    writeln!(
        fs::OpenOptions::new().write(true).open("/dev/console")?,
        "RUSTBOX_GATEWAY_PASS dummy0 IPv4 IPv6"
    )
}

// Both endpoints are local to this isolated guest. Check payload and source
// address in both directions, independently of the netlink and procfs views.
fn exchange(addr: IpAddr) -> io::Result<()> {
    let primary = if addr.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    };
    let a = UdpSocket::bind(primary)?;
    let b = UdpSocket::bind((addr, 0))?;
    for (tx, rx, data) in [(&a, &b, b"rustbox\0"), (&b, &a, b"reply\0\r\n")] {
        rx.set_read_timeout(Some(Duration::from_secs(2)))?;
        assert_eq!(tx.send_to(data, rx.local_addr()?)?, data.len());
        let mut buf = [0; 32];
        let (n, peer) = rx.recv_from(&mut buf)?;
        assert_eq!(peer, tx.local_addr()?);
        assert_eq!(&buf[..n], data);
    }
    Ok(())
}

pub fn exercise() -> io::Result<()> {
    if std::path::Path::new("/expect-modules").exists() {
        gateway()?;
    }
    let lo = "/sys/class/net/lo/flags";
    let up = || -> io::Result<bool> {
        Ok(
            u32::from_str_radix(fs::read_to_string(lo)?.trim().trim_start_matches("0x"), 16)
                .unwrap()
                & 1
                != 0,
        )
    };
    assert!(!up()?);
    ip(&["link", "set", "dev", "lo", "up"], true)?;
    assert!(up()?);
    assert!(ip(&["link", "show", "lo"], true)?.contains("state UP"));
    assert!(ip(&["-4", "addr", "show", "dev", "lo"], true)?.contains("127.0.0.1/8"));
    for (version, addr, dst) in [
        ("-4", "192.0.2.19/32", "198.51.100.0/24"),
        ("-6", "2001:db8::19/128", "2001:db8:2::/64"),
    ] {
        let local = addr.split_once('/').unwrap().0.parse::<IpAddr>().unwrap();
        let absent = || {
            assert_eq!(
                UdpSocket::bind((local, 0)).unwrap_err().kind(),
                io::ErrorKind::AddrNotAvailable
            )
        };
        absent();
        let show = |obj| ip(&[version, obj, "show", "dev", "lo"], true);
        for (obj, value) in [("addr", addr), ("route", dst)] {
            let update = |verb, pass| ip(&[version, obj, verb, value, "dev", "lo"], pass);
            assert!(!show(obj)?.contains(value));
            update("add", true)?;
            update("add", false)?;
            assert!(show(obj)?.contains(value));
            if obj == "addr" {
                exchange(local)?;
            } else {
                let (file, prefix) = if version == "-4" {
                    ("route", "006433C6")
                } else {
                    ("ipv6_route", "20010db8000200000000000000000000")
                };
                assert!(fs::read_to_string(format!("/proc/net/{file}"))?.contains(prefix));
            }
            update("del", true)?;
            assert!(!show(obj)?.contains(value));
            absent();
        }
    }
    writeln!(
        fs::OpenOptions::new().write(true).open("/dev/console")?,
        "RUSTBOX_DELIVERY_PASS loopback UDP IPv4 IPv6 bind exchange unbind"
    )?;
    ip(&["addr", "add", "127.0.0.1/33", "dev", "lo"], false)?;
    ip(&["route", "add", "192.0.2.1/24", "dev", "lo"], false)?;
    let dns = UdpSocket::bind(("127.0.0.1", 53))?;
    dns.set_read_timeout(Some(Duration::from_secs(6)))?;
    let server = TcpListener::bind(("127.0.0.1", 0))?;
    let port = server.local_addr()?.port();
    let show = |opts: &str| -> io::Result<String> {
        let o = Command::new("/bin/ss").arg(opts).output()?;
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        Ok(String::from_utf8(o.stdout).unwrap())
    };
    let v6 = UdpSocket::bind(("::1", 0))?;
    let rows = show("-Hlnut")?;
    for (proto, addr) in [
        ("tcp LISTEN", server.local_addr()?),
        ("udp UNCONN", dns.local_addr()?),
        ("udp UNCONN", v6.local_addr()?),
    ] {
        assert!(rows.contains(&format!("{proto} {addr} ")), "{rows}");
    }
    assert!(!show("-Hlnu4")?.contains("[::1]"));
    assert!(!show("-Hlnt6")?.contains("127.0.0.1"));
    let connection = std::net::TcpStream::connect(server.local_addr()?)?;
    let (accepted, _) = server.accept()?;
    let established = format!(
        "tcp ESTAB {} {}",
        connection.local_addr()?,
        connection.peer_addr()?
    );
    assert!(show("-Hnt4")?.contains(&established));
    assert!(!show("-Hntl")?.contains(&established));
    drop((accepted, connection, v6));
    let worker = thread::spawn(move || -> io::Result<()> {
        for kind in [1u8, 28] {
            let mut q = [0; 512];
            let (n, client) = dns.recv_from(&mut q)?;
            assert_eq!(&q[12..n - 4], b"\x07fixture\x04test\0");
            assert_eq!(&q[n - 4..n], &[0, kind, 0, 1]);
            let mut r = q[..n].to_vec();
            r[2] = 0x85;
            r[3] = 0x80;
            if kind == 1 {
                r[7] = 1;
                r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
            }
            dns.send_to(&r, client)?;
        }
        let (mut c, _) = server.accept()?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut next = [0];
            c.read_exact(&mut next)?;
            request.push(next[0]);
            assert!(request.len() <= 4096);
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("GET /source HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: fixture.test:{port}\r\n")));
        c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrustbox")
    });
    let url = format!("http://fixture.test:{port}/source");
    let out = Command::new("/bin/curl").args(["-fsS", &url]).output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"rustbox");
    worker.join().unwrap()?;
    ip(&["link", "set", "lo", "down"], true)?;
    assert!(!up()?);
    Ok(())
}
