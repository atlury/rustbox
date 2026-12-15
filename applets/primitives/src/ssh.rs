//! OpenSSH Ed25519 key files and the SSH length-prefixed wire format.
use alloc::{format, string::String, vec::Vec};
use rustbox_fetch::ed25519::{KeyPair, PublicKey, Seed};
use rustbox_core::{
    base_encoding::{decode_base64_exact, encode_base64_std},
    digest::Sha256,
};
use rustbox_sys::{
    primitives::{Access, Sys},
    rewrite::{key_input, key_pair},
    wipe_bytes, write_fd,
};

const ED: &[u8] = b"ssh-ed25519";
const MAGIC: &[u8] = b"openssh-key-v1\0";
const BEGIN: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----\n";
const END: &[u8] = b"-----END OPENSSH PRIVATE KEY-----";
type Result<T> = core::result::Result<T, String>;

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b);
}
fn fields(out: &mut Vec<u8>, data: &[&[u8]]) {
    for b in data {
        put(out, b)
    }
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, tail) = input.split_at_checked(n).ok_or("short SSH field")?;
    *input = tail;
    Ok(head)
}
fn word(input: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_be_bytes(take(input, 4)?.try_into().unwrap()))
}
fn string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = word(input)?;
    take(input, n as usize)
}
fn blob(k: &PublicKey) -> Vec<u8> {
    let mut out = Vec::new();
    fields(&mut out, &[ED, &k[..]]);
    out
}
fn parse_public(mut data: &[u8]) -> Result<PublicKey> {
    if string(&mut data)? != ED {
        return Err("expected Ed25519".into());
    }
    let pk = PublicKey::from_slice(string(&mut data)?).map_err(|_| "invalid key length")?;
    if !data.is_empty() || pk.validate().is_err() {
        return Err("invalid public key".into());
    }
    Ok(pk)
}
fn line(pk: &PublicKey, comment: &[u8]) -> Vec<u8> {
    let mut v = b"ssh-ed25519 ".to_vec();
    v.extend(encode_base64_std(&blob(pk)));
    if !comment.is_empty() {
        v.push(b' ');
        v.extend(comment)
    }
    v.push(10);
    v
}
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0)
    }
}

fn generate(sys: &Sys, comment: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut seed = Seed::new([0; 32]);
    let mut check = [0; 4];
    sys.random_bytes(&mut check)
        .and_then(|_| sys.random_bytes(&mut seed[..]))
        .map_err(|_| "no randomness")?;
    let keys = KeyPair::try_from_seed(&seed);
    seed.wipe_mut();
    let keys = keys.map_err(|_| "invalid random seed")?;
    let mut block = Sensitive(Vec::with_capacity(160 + comment.len()));
    block.0.extend(check);
    block.0.extend(check);
    fields(&mut block.0, &[ED, &keys.pk[..], &keys.sk[..], comment]);
    for i in 1..=7 {
        if block.0.len() % 8 == 0 {
            break;
        }
        block.0.push(i)
    }
    let mut key = Sensitive(Vec::with_capacity(160 + block.0.len()));
    key.0.extend(MAGIC);
    fields(&mut key.0, &[b"none", b"none", b""]);
    key.0.extend(1u32.to_be_bytes());
    fields(&mut key.0, &[&blob(&keys.pk), &block.0]);
    let enc = Sensitive(encode_base64_std(&key.0));
    let mut out = Vec::with_capacity(128 + enc.0.len() + enc.0.len() / 70);
    out.extend(BEGIN);
    for chunk in enc.0.chunks(70) {
        out.extend(chunk);
        out.push(10)
    }
    out.extend(END);
    out.push(10);
    Ok((out, line(&keys.pk, comment)))
}

fn identity(file: &[u8]) -> Result<(KeyPair, Vec<u8>)> {
    let bytes = Sensitive(key_input(file, true)?);
    let armored = bytes
        .0
        .trim_ascii_end()
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or("expected an OpenSSH private key")?;
    let enc = Sensitive(
        armored
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect(),
    );
    let raw = Sensitive(decode_base64_exact(&enc.0).ok_or("invalid key encoding")?);
    let mut d = raw.0.strip_prefix(MAGIC).ok_or("invalid key format")?;
    if string(&mut d)? != b"none"
        || string(&mut d)? != b"none"
        || !string(&mut d)?.is_empty()
        || word(&mut d)? != 1
    {
        return Err("only unencrypted single-key identities supported".into());
    }
    let pk = parse_public(string(&mut d)?)?;
    let mut p = string(&mut d)?;
    if !d.is_empty()
        || p.len() % 8 != 0
        || word(&mut p)? != word(&mut p)?
        || string(&mut p)? != ED
        || string(&mut p)? != &pk[..]
    {
        return Err("inconsistent identity".into());
    }
    let keys = KeyPair::from_slice(string(&mut p)?).map_err(|_| "invalid identity length")?;
    let comment = string(&mut p)?;
    if comment.iter().any(u8::is_ascii_control) {
        return Err("invalid identity comment".into());
    }
    if p.len() > 7
        || !p.iter().copied().eq(1..=p.len() as u8)
        || keys.pk != pk
        || keys.validate().is_err()
    {
        return Err("invalid Ed25519 identity".into());
    }
    Ok((keys, comment.to_vec()))
}

pub fn keygen(mut args: &[&[u8]]) -> Result<()> {
    let sys = Sys::confine(Access::Env)?;
    if args == [b"-A".as_slice()] {
        return key_pair(b"/etc/ssh/ssh_host_ed25519_key", true, || {
            generate(&sys, b"")
        });
    }
    let (mut file, mut comment, mut mode, mut empty) = (None, b"".as_slice(), 0, false);
    while let Some((&a, rest)) = args.split_first() {
        args = rest;
        const HELP: &[u8] =
            b"ssh-keygen -A | -t ed25519 -N '' [-C COMMENT] -f FILE | -y -f FILE | -l -f PUBLIC\n";
        match (a, args) {
            (b"--help", _) => return write_fd(1, HELP),
            (b"-q", _) => (),
            (b"-l" | b"-y", _) if mode == 0 => mode = a[1],
            (b"-f", [name, tail @ ..]) if file.is_none() => {
                file = Some(*name);
                args = tail
            }
            (b"-C", [s, tail @ ..]) if s.len() <= 1024 && !s.iter().any(u8::is_ascii_control) => {
                comment = s;
                args = tail
            }
            (b"-t", [b"ed25519", tail @ ..]) => args = tail,
            (b"-N", [b"", tail @ ..]) => {
                empty = true;
                args = tail
            }
            _ => return Err("unsupported keygen argument".into()),
        }
    }
    let name = file.ok_or("expected -f FILE")?;
    match mode {
        b'y' => {
            let (id, comment) = identity(name)?;
            write_fd(1, &line(&id.pk, &comment))
        }
        b'l' => {
            let public = key_input(name, false)?;
            let public = public.trim_ascii();
            let mut parts = public.splitn(3, |b| b.is_ascii_whitespace());
            if public.contains(&10) || parts.next() != Some(ED) {
                return Err("expected Ed25519 public key".into());
            }
            let key = decode_base64_exact(parts.next().ok_or("missing public key")?)
                .ok_or("invalid key encoding")?;
            parse_public(&key)?;
            let digest = encode_base64_std(&Sha256::new().update(&key).finalize());
            let hash = core::str::from_utf8(&digest).unwrap().trim_end_matches('=');
            let comment = parts.next().unwrap_or(b"no comment");
            if comment.iter().any(u8::is_ascii_control) {
                return Err("invalid key comment".into());
            }
            write_fd(
                1,
                format!(
                    "256 SHA256:{hash} {} (ED25519)\n",
                    String::from_utf8_lossy(comment)
                )
                .as_bytes(),
            )
        }
        _ if empty => key_pair(name, false, || generate(&sys, comment)),
        _ => Err("specify -N '' explicitly for an unencrypted key".into()),
    }
}

mod client;
pub use client::connect;
