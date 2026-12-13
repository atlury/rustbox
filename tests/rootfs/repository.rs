//! Two signed synthetic files served on guest loopback. No external NIC.
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

const ADDR: &str = "127.0.0.1:18280";

// One server lifetime per operation. Keep returning short responses until
// the first upgrade exits so a transparent retry cannot hide the failure.
pub fn transfer<T>(version: u8, interrupt: bool, op: impl FnOnce() -> T) -> io::Result<T> {
    let repo = format!("/packages/{version}");
    let package = format!("rb-test-{version}.0-r0.apk");
    let index = fs::read(format!("{repo}/APKINDEX.tar.gz"))?;
    let payload = fs::read(format!("{repo}/{package}"))?;
    let base = format!("/{version}");
    fs::write("/etc/apk/repositories", format!("http://{ADDR}{base}\n"))?;
    let listener = TcpListener::bind(ADDR)?;
    listener.set_nonblocking(true)?;
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let done = &done;
        let task = scope.spawn(move || -> io::Result<_> {
            let mut counts = [0; 3];
            while !done.load(Ordering::Acquire) {
                let mut conn = match listener.accept() {
                    Ok((c, _)) => c,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                conn.set_read_timeout(Some(Duration::from_secs(3)))?;
                let mut lines = BufReader::new((&conn).take(8192)).lines();
                let request = lines.next().unwrap()?;
                for line in lines {
                    if line?.is_empty() {
                        break;
                    }
                }
                let target = request
                    .strip_prefix("GET ")
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap();
                let name = target.strip_prefix(&format!("{base}/")).unwrap();
                let name = name
                    .strip_prefix(&format!("{}/", std::env::consts::ARCH))
                    .unwrap_or(name);
                if version == 2 && name == "rb-test-1.0-r0-2.0-r0.delta" {
                    conn.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )?;
                    continue;
                }
                let (data, kind) = if name == "APKINDEX.tar.gz" {
                    (&index, 0)
                } else if name == package {
                    (&payload, if interrupt { 1 } else { 2 })
                } else {
                    return Err(io::Error::other(format!("unexpected request {request}")));
                };
                counts[kind] += 1;
                let n = if kind == 1 {
                    data.len() / 2
                } else {
                    data.len()
                };
                write!(
                    conn,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                )?;
                conn.write_all(&data[..n])?;
            }
            Ok(counts)
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(op));
        done.store(true, Ordering::Release);
        let [indexes, short, complete] = task.join().unwrap()?;
        let line = format!("\nRBHTTP {version} {indexes} {short} {complete}\n");
        fs::OpenOptions::new()
            .write(true)
            .open("/dev/console")?
            .write_all(line.as_bytes())?;
        result.map_err(|_| io::Error::other("repository client panicked"))
    })
}
