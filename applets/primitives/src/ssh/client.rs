//! One authenticated SSH2 exec channel. No forwarding, shell fallback or TOFU.
use super::*;
use alloc::vec;
use core::net::IpAddr;
use rustbox_fetch::{
    ed25519::Signature,
    tls13::{AesGcmPrecomputed, x25519, x25519_base},
};
use rustbox_sys::primitives::WebStream;

const BANNER: &[u8] = b"SSH-2.0-Rustbox";
const KEX: &[u8] = b"curve25519-sha256";
const AES: &[u8] = b"aes128-gcm@openssh.com";
const MAC: &[u8] = b"hmac-sha2-256";
const ALGS: [&[u8]; 8] = [KEX, ED, AES, AES, MAC, MAC, b"none", b"none"];
const WINDOW: u32 = 1 << 20;

struct Cipher {
    gcm: alloc::boxed::Box<AesGcmPrecomputed>,
    iv: [u8; 12],
}
impl Drop for Cipher {
    fn drop(&mut self) {
        wipe_bytes(&mut self.iv)
    }
}
impl Cipher {
    fn new(key: &mut [u8; 16], iv: [u8; 12]) -> Self {
        let gcm = alloc::boxed::Box::new(AesGcmPrecomputed::new(key));
        wipe_bytes(key);
        Self { gcm, iv }
    }
    fn next(&mut self) -> Result<[u8; 12]> {
        let iv = self.iv;
        let n = u64::from_be_bytes(iv[4..].try_into().unwrap())
            .checked_add(1)
            .ok_or("SSH key exhausted")?;
        self.iv[4..].copy_from_slice(&n.to_be_bytes());
        Ok(iv)
    }
}
struct Transport<'a> {
    conn: WebStream,
    sys: &'a Sys,
    tx: Option<Cipher>,
    rx: Option<Cipher>,
    remaining: usize,
}
impl Transport<'_> {
    fn read(&mut self, mut buf: &mut [u8]) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(buf.len())
            .ok_or("SSH transfer limit")?;
        while !buf.is_empty() {
            let n = self.conn.read(buf).map_err(|_| "SSH read failed")?;
            if n == 0 {
                return Err("unexpected SSH EOF".into());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
    fn write(&mut self, buf: &[u8]) -> Result<()> {
        self.conn
            .write_all(buf)
            .map_err(|_| "SSH write failed".into())
    }
    fn send(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() > 32768 {
            return Err("SSH command too large".into());
        }
        let (block, prefix) = if self.tx.is_some() { (16, 1) } else { (8, 5) };
        let pad = 4 + (block - (payload.len() + prefix + 4) % block) % block;
        let n = 1 + payload.len() + pad;
        let aad = (n as u32).to_be_bytes();
        let mut body = Vec::with_capacity(n + 16);
        body.resize(n, 0);
        body[0] = pad as u8;
        body[1..=payload.len()].copy_from_slice(payload);
        self.sys
            .random_bytes(&mut body[1 + payload.len()..])
            .map_err(|_| "no randomness")?;
        if let Some(tx) = &mut self.tx {
            let nonce = tx.next()?;
            let tag = tx.gcm.seal_in_place(&nonce, &aad, &mut body);
            body.extend_from_slice(&tag);
        }
        self.write(&aad)?;
        self.write(&body)
    }
    fn packet(&mut self) -> Result<Vec<u8>> {
        let mut aad = [0; 4];
        self.read(&mut aad)?;
        let n = u32::from_be_bytes(aad) as usize;
        if !(6..=65536).contains(&n)
            || if self.rx.is_some() {
                n % 16 != 0
            } else {
                (n + 4) % 8 != 0
            }
        {
            return Err("invalid SSH packet size".into());
        }
        let mut buf = vec![0; n];
        self.read(&mut buf)?;
        if self.rx.is_some() {
            let mut tag = [0; 16];
            self.read(&mut tag)?;
            let rx = self.rx.as_mut().unwrap();
            let nonce = rx.next()?;
            rx.gcm
                .open_in_place(&nonce, &aad, &mut buf, &tag)
                .map_err(|_| "SSH packet authentication failed")?;
        }
        let pad = usize::from(buf[0]);
        if pad < 4 || pad + 1 >= n {
            return Err("invalid SSH padding".into());
        }
        buf.truncate(n - pad);
        buf.remove(0);
        Ok(buf)
    }
    fn expect(&mut self, kind: u8) -> Result<Vec<u8>> {
        let p = self.packet()?;
        if p[0] != kind {
            return Err(format!("SSH expected {kind}, received {}", p[0]));
        }
        Ok(p)
    }
    fn handshake(&mut self, host: &PublicKey) -> Result<[u8; 32]> {
        self.write(BANNER)?;
        self.write(b"\r\n")?;
        let mut version = Vec::new();
        for _ in 0..255 {
            let mut c = [0];
            self.read(&mut c)?;
            version.push(c[0]);
            if c[0] == 10 {
                break;
            }
        }
        let version = version
            .strip_suffix(b"\r\n")
            .filter(|v| v.starts_with(b"SSH-2.0-"))
            .ok_or("invalid SSH identification")?;
        let mut init = vec![20; 17];
        self.sys
            .random_bytes(&mut init[1..])
            .map_err(|_| "no randomness")?;
        fields(&mut init, &ALGS);
        init.extend([0; 13]);
        self.send(&init)?;
        let peer = self.expect(20)?;
        let mut p = peer.get(17..).ok_or("short SSH negotiation")?;
        for (i, alg) in ALGS.iter().enumerate() {
            let list = string(&mut p)?;
            // AEAD provides integrity independently of the MAC lists.
            if !matches!(i, 4 | 5) && !list.split(|&c| c == b',').any(|s| s == *alg) {
                return Err(format!("SSH peer lacks {}", String::from_utf8_lossy(alg)));
            }
        }
        string(&mut p)?;
        string(&mut p)?;
        if p != [0; 5] {
            return Err("unsupported SSH negotiation".into());
        }
        let mut scalar = [0; 32];
        self.sys
            .random_bytes(&mut scalar)
            .map_err(|_| "no randomness")?;
        let pubkey = x25519_base(scalar);
        let mut msg = vec![30];
        put(&mut msg, &pubkey);
        self.send(&msg)?;
        let reply = self.expect(31)?;
        let mut data = &reply[1..];
        let key = string(&mut data)?;
        if key != blob(host) {
            return Err("SSH host key mismatch".into());
        }
        let remote: [u8; 32] = string(&mut data)?
            .try_into()
            .map_err(|_| "bad exchange key")?;
        let mut sig = string(&mut data)?;
        if !data.is_empty() || string(&mut sig)? != ED {
            return Err("bad SSH signature type".into());
        }
        let signature =
            Signature::from_slice(string(&mut sig)?).map_err(|_| "bad signature size")?;
        if !sig.is_empty() {
            return Err("invalid signature record".into());
        }
        let mut shared = x25519(scalar, remote);
        wipe_bytes(&mut scalar);
        let first = shared
            .iter()
            .position(|&b| b != 0)
            .ok_or("invalid shared secret")?;
        let mut mpint = Sensitive(Vec::with_capacity(37));
        let sign = usize::from(shared[first] >= 128);
        mpint.0.extend(((32 - first + sign) as u32).to_be_bytes());
        if sign != 0 {
            mpint.0.push(0)
        }
        mpint.0.extend(&shared[first..]);
        wipe_bytes(&mut shared);
        let mut transcript = Vec::new();
        fields(
            &mut transcript,
            &[BANNER, version, &init, &peer, key, &pubkey, &remote],
        );
        let h = Sha256::new()
            .update(&transcript)
            .update(&mpint.0)
            .finalize();
        host.verify(h, &signature)
            .map_err(|_| "bad SSH host signature")?;
        let derive = |label: u8| {
            Sha256::new()
                .update(&mpint.0)
                .update(&h)
                .update(&[label])
                .update(&h)
                .finalize()
        };
        let cipher = |label: u8| {
            let iv: [u8; 12] = derive(label)[..12].try_into().unwrap();
            let mut key: [u8; 16] = derive(label + 2)[..16].try_into().unwrap();
            Cipher::new(&mut key, iv)
        };
        self.send(&[21])?;
        if self.expect(21)? != [21] {
            return Err("invalid SSH newkeys".into());
        }
        self.tx = Some(cipher(b'A'));
        self.rx = Some(cipher(b'B'));
        Ok(h)
    }

    fn authenticate(&mut self, session: &[u8], user: &[u8], id: &KeyPair) -> Result<()> {
        let mut request = vec![5];
        put(&mut request, b"ssh-userauth");
        self.send(&request)?;
        request[0] = 6;
        if self.expect(6)? != request {
            return Err("wrong SSH service".into());
        }
        let mut auth = vec![50];
        fields(&mut auth, &[user, b"ssh-connection", b"publickey"]);
        auth.push(1);
        fields(&mut auth, &[ED, &blob(&id.pk)]);
        let mut signed = Vec::new();
        put(&mut signed, session);
        signed.extend(&auth);
        let signature = id.sk.sign(&signed, None);
        let mut field = Vec::new();
        fields(&mut field, &[ED, &signature[..]]);
        put(&mut auth, &field);
        self.send(&auth)?;
        loop {
            let response = self.packet()?;
            match response[0] {
                52 if response.len() == 1 => return Ok(()),
                53 => continue,
                _ => return Err("SSH authentication failed".into()),
            }
        }
    }
    fn event(&mut self) -> Result<Vec<u8>> {
        loop {
            let p = self.packet()?;
            match p[0] {
                2 | 4 => continue,
                80 => {
                    let mut request = &p[1..];
                    string(&mut request)?;
                    if take(&mut request, 1)? != [0] {
                        self.send(&[82])?;
                    }
                }
                _ => return Ok(p),
            }
        }
    }
    fn exec(&mut self, cmd: &[u8]) -> Result<u32> {
        let mut open = vec![90];
        put(&mut open, b"session");
        for n in [0, WINDOW, 32768] {
            open.extend(n.to_be_bytes())
        }
        self.send(&open)?;
        let p = self.event()?;
        if p.len() != 17 || p[..5] != [91, 0, 0, 0, 0] {
            return Err("SSH session refused".into());
        }
        let channel = |kind: u8| [&[kind][..], &p[5..9]].concat();
        let mut req = channel(98);
        put(&mut req, b"exec");
        req.push(1);
        put(&mut req, cmd);
        self.send(&req)?;
        let mut status = None;
        let mut accepted = false;
        let mut window = WINDOW;
        loop {
            let msg = self.event()?;
            let mut data = &msg[1..];
            if word(&mut data)? != 0 {
                return Err("unexpected SSH channel".into());
            }
            match msg[0] {
                99 if !accepted => {
                    accepted = true;
                    self.send(&channel(96))?;
                }
                93 if data.len() == 4 => (),
                94 | 95 if accepted => {
                    let fd = if msg[0] == 94 {
                        1
                    } else if word(&mut data)? == 1 {
                        2
                    } else {
                        return Err("invalid extended data".into());
                    };
                    let bytes = string(&mut data)?;
                    if !data.is_empty() || bytes.len() > 32768 || bytes.len() > window as usize {
                        return Err("SSH channel length".into());
                    }
                    write_fd(fd, bytes)?;
                    window -= bytes.len() as u32;
                    if window < WINDOW / 2 {
                        let mut adjust = channel(93);
                        adjust.extend((WINDOW - window).to_be_bytes());
                        self.send(&adjust)?;
                        window = WINDOW;
                    }
                }
                96 => (),
                97 if accepted => {
                    self.send(&channel(97))?;
                    return status.ok_or("SSH missing exit status".into());
                }
                98 if accepted => {
                    let kind = string(&mut data)?;
                    let reply = take(&mut data, 1)? != [0];
                    if kind == b"exit-status" && status.is_none() && data.len() == 4 {
                        status = Some(word(&mut data)?);
                        if reply {
                            self.send(&channel(99))?;
                        }
                    } else if reply {
                        self.send(&channel(100))?;
                    }
                }
                _ => return Err(format!("unexpected SSH channel event {}", msg[0])),
            }
        }
    }
}

fn pinned(file: &[u8], host: &str, port: u16) -> Result<PublicKey> {
    let entries = key_input(file, false)?;
    let name = if port == 22 {
        String::from(host)
    } else {
        format!("[{host}]:{port}")
    };
    let mut found = None;
    for line in entries.split(|&c| c == 10) {
        let mut tokens = line
            .split(|c| c.is_ascii_whitespace())
            .filter(|s| !s.is_empty());
        let Some(names) = tokens.next() else { continue };
        if names.starts_with(b"#") {
            continue;
        }
        if names.starts_with(b"@") || names.contains(&b'*') || names.contains(&b'!') {
            return Err("expected plain pinned host entries".into());
        }
        if !names.split(|&c| c == b',').any(|s| s == name.as_bytes()) || tokens.next() != Some(ED) {
            continue;
        }
        let pk = parse_public(
            &decode_base64_exact(tokens.next().ok_or("missing host key")?).ok_or("bad host key")?,
        )?;
        if found.replace(pk).is_some() {
            return Err("ambiguous host key".into());
        }
    }
    found.ok_or("no pinned Ed25519 key for this destination".into())
}

pub fn connect(mut args: &[&[u8]]) -> Result<()> {
    const HELP: &[u8] =
        b"ssh -i IDENTITY -o UserKnownHostsFile=FILE [-p PORT] USER@ADDRESS COMMAND [ARG...]\n";
    let (mut key, mut hosts, mut port) = (None, None, 22u16);
    while let Some((&a, rest)) = args.split_first() {
        match (a, rest) {
            (b"--help", _) => return write_fd(1, HELP),
            (b"-T" | b"-n", _) => args = rest,
            (b"-i", [s, tail @ ..]) if key.is_none() => {
                key = Some(*s);
                args = tail
            }
            (b"-p", [s, tail @ ..]) => {
                port = core::str::from_utf8(s)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .filter(|&n| n != 0)
                    .ok_or("bad port")?;
                args = tail
            }
            (b"-o", [b"BatchMode=yes" | b"StrictHostKeyChecking=yes", tail @ ..]) => args = tail,
            (b"-o", [s, tail @ ..]) if hosts.is_none() => {
                hosts = Some(
                    s.strip_prefix(b"UserKnownHostsFile=")
                        .ok_or("unsupported SSH option")?,
                );
                args = tail
            }
            _ if a.starts_with(b"-") => return Err("unsupported SSH option".into()),
            _ => break,
        }
    }
    let (dest, command) = args.split_first().ok_or("expected USER@ADDRESS")?;
    let (user, host) = core::str::from_utf8(dest)
        .ok()
        .and_then(|s| s.split_once('@'))
        .ok_or("expected USER@ADDRESS")?;
    if !rustbox_init_core::accounts::valid_name(user) || command.is_empty() {
        return Err("expected user and command".into());
    }
    let addr = if host == "localhost" {
        IpAddr::from([127, 0, 0, 1])
    } else {
        host.parse().map_err(|_| "expected numeric IP address")?
    };
    let pk = pinned(
        hosts.ok_or("expected -o UserKnownHostsFile=FILE")?,
        host,
        port,
    )?;
    let (id, _) = identity(key.ok_or("expected -i IDENTITY")?)?;
    let cmd = command.join(&b' ');
    if cmd.is_empty() || cmd.len() > 32000 {
        return Err("invalid command length".into());
    }
    let sys = Sys::confine(Access::Env)?;
    let conn = WebStream::tcp(addr, port, 30)?;
    let mut t = Transport {
        conn,
        sys: &sys,
        tx: None,
        rx: None,
        remaining: 64 << 20,
    };
    let session = t.handshake(&pk)?;
    t.authenticate(&session, user.as_bytes(), &id)?;
    drop(id);
    let status = t.exec(&cmd)?;
    drop(t);
    rustbox_sys::stream::exit(status.min(255) as i32)
}
