//! Called only in a private QEMU network namespace with no NIC attached.
use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpListener, UdpSocket},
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

pub fn exercise() -> io::Result<()> {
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
        let show = |obj| ip(&[version, obj, "show", "dev", "lo"], true);
        for (obj, value) in [("addr", addr), ("route", dst)] {
            let update = |verb, pass| ip(&[version, obj, verb, value, "dev", "lo"], pass);
            assert!(!show(obj)?.contains(value));
            update("add", true)?;
            update("add", false)?;
            assert!(show(obj)?.contains(value));
            if obj == "addr" {
                let bind = value
                    .split_once('/')
                    .unwrap()
                    .0
                    .parse::<std::net::IpAddr>()
                    .unwrap();
                let _socket = UdpSocket::bind((bind, 0))?;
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
        }
    }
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
