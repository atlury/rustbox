// SPDX-License-Identifier: GPL-3.0-or-later
//! Detached binary signatures, RFC 9580 §§4–6. Trust only a locally supplied
//! v4 primary with one self-certified user ID. Reject extra packets (including
//! revocations and subkeys). No key discovery, trust database or implicit keys.
use super::*;
use rustbox_core::{
    base_encoding::{decode_base64_exact, encode_base64_std, encode_hex_upper},
    digest::{Sha256, Sha384, Sha512, sha1},
};
use rustbox_fetch::{
    ed25519::{PublicKey, Signature},
    tls13::{HashAlg, rsa_verify_pkcs1_digest},
};
use rustbox_sys::primitives::read_limited;

const BAD: &str = "invalid or unsupported OpenPGP packet";
const FAIL: &str = "bad OpenPGP signature";

fn load(f: &stream::Operand, label: &str) -> Result<Vec<u8>> {
    let data = read_limited(f.open()?, 1 << 20)
        .map_err(|_| "unable to read OpenPGP packet (1 MiB limit)")?;
    if !data.starts_with(b"-") {
        return Ok(data);
    }
    let mut lines = data
        .trim_ascii()
        .split(|b| *b == 10)
        .map(|l| l.trim_ascii_end());
    if lines.next() != Some(format!("-----BEGIN PGP {label}-----").as_bytes()) {
        return Err(BAD.into());
    }
    loop {
        let l = lines.next().ok_or(BAD)?;
        if l.is_empty() {
            break;
        }
        if !l.contains(&b':') {
            return Err(BAD.into());
        }
    }
    let mut body = Vec::new();
    let mut crc = false;
    let end = format!("-----END PGP {label}-----");
    for l in lines.by_ref() {
        if l == end.as_bytes() {
            if lines.next().is_some() {
                return Err(BAD.into());
            }
            let decoded = decode_base64_exact(&body).ok_or(BAD)?;
            if encode_base64_std(&decoded) == body {
                return Ok(decoded);
            }
            break;
        }
        if crc {
            break;
        }
        if let Some(sum) = l.strip_prefix(b"=") {
            // RFC 9580 §6.1 makes CRC24 advisory. Always check the signature.
            if sum.len() != 4 || decode_base64_exact(sum).is_none() {
                break;
            }
            crc = true;
        } else {
            body.extend_from_slice(l)
        }
    }
    Err(BAD.into())
}

fn take<'a>(p: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (v, rest) = p.split_at_checked(n).ok_or(BAD)?;
    *p = rest;
    Ok(v)
}
fn number(p: &mut &[u8], n: usize) -> Result<usize> {
    Ok(take(p, n)?.iter().fold(0, |x, b| x << 8 | usize::from(*b)))
}
fn length(p: &mut &[u8], sub: bool) -> Result<usize> {
    match number(p, 1)? {
        n @ 0..=191 => Ok(n),
        255 => number(p, 4),
        n if n < 224 || sub => Ok(((n - 192) << 8) + 192 + number(p, 1)?),
        _ => Err(BAD.into()),
    }
}
fn packet<'a>(p: &mut &'a [u8], tag: usize) -> Result<&'a [u8]> {
    let h = number(p, 1)?;
    let n = if h == 0xc0 | tag {
        length(p, false)?
    } else if h >> 2 == 0x20 | tag && h & 3 != 3 {
        number(p, 1 << (h & 3))?
    } else {
        return Err(BAD.into());
    };
    take(p, n)
}
fn mpi<'a>(p: &mut &'a [u8]) -> Result<&'a [u8]> {
    let bits = number(p, 2)?;
    let v = take(p, bits.div_ceil(8))?;
    if v.is_empty() || v.len() * 8 - bits != v[0].leading_zeros() as usize {
        return Err(BAD.into());
    }
    Ok(v)
}
fn padded(p: &mut &[u8], dst: &mut [u8]) -> Result {
    let src = mpi(p)?;
    let offset = dst.len().checked_sub(src.len()).ok_or(BAD)?;
    dst[offset..].copy_from_slice(src);
    Ok(())
}

struct Key<'a> {
    created: usize,
    alg: usize,
    material: &'a [u8],
    fingerprint: Vec<u8>,
}

impl Key<'_> {
    fn verify(
        &self,
        mut sig: &[u8],
        cert: &[u8],
        data: Option<stream::Reader>,
        now: usize,
    ) -> Result {
        let is_cert = data.is_none();
        let whole = sig;
        let kind = if is_cert { 0x13 } else { 0 };
        if number(&mut sig, 2)? != 0x400 | kind || number(&mut sig, 1)? != self.alg {
            return Err(BAD.into());
        }
        let alg = match number(&mut sig, 1)? {
            8 => HashAlg::Sha256,
            9 => HashAlg::Sha384,
            10 => HashAlg::Sha512,
            _ => return Err("expected a SHA-2 signature".into()),
        };
        let n = number(&mut sig, 2)?;
        let mut fields = take(&mut sig, n)?;
        let signed = &whole[..whole.len() - sig.len()];
        let mut issued = None;
        let mut lifetime = None;
        let mut validity = None;
        let mut flags = false;
        let mut issuer = false;
        while !fields.is_empty() {
            let len = length(&mut fields, true)?;
            let mut val = take(&mut fields, len)?;
            let code = number(&mut val, 1)?;
            match code & 127 {
                2 if issued.is_none() && val.len() == 4 => issued = Some(number(&mut val, 4)?),
                3 if lifetime.is_none() && val.len() == 4 => lifetime = Some(number(&mut val, 4)?),
                9 if is_cert && validity.is_none() && val.len() == 4 => {
                    validity = Some(number(&mut val, 4)?)
                }
                27 if is_cert && !flags && val.len() == 1 && val[0] & 2 != 0 => flags = true,
                33 if !issuer && val.strip_prefix(&[4]) == Some(&self.fingerprint[..]) => {
                    issuer = true
                }
                11 | 21 | 22 | 23 | 30 | 34 if is_cert && code < 128 => (),
                _ => return Err(BAD.into()),
            }
        }
        let issued = issued.ok_or(BAD)?;
        if !issuer
            || is_cert && !flags
            || issued < self.created
            || issued > now
            || lifetime.is_some_and(|t| t > 0 && issued + t <= now)
            || validity.is_some_and(|t| t > 0 && self.created + t <= now)
        {
            return Err("invalid signing key or signature validity period".into());
        }
        let n = number(&mut sig, 2)?;
        let hints = take(&mut sig, n)?;
        if !hints.is_empty() && hints.strip_prefix(&[9, 16]) != Some(&self.fingerprint[12..]) {
            return Err(BAD.into());
        }
        let prefix = take(&mut sig, 2)?;
        macro_rules! hash {
            ($ty:ty) => {{
                let mut h = <$ty>::new();
                if let Some(f) = data {
                    let mut buf = [0; 16384];
                    loop {
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        h.update_mut(&buf[..n])
                    }
                } else {
                    h.update_mut(cert)
                }
                h.update_mut(signed);
                h.update_mut(&[4, 255]);
                h.update_mut(&(signed.len() as u32).to_be_bytes());
                h.finalize().to_vec()
            }};
        }
        let digest = match alg {
            HashAlg::Sha256 => hash!(Sha256),
            HashAlg::Sha384 => hash!(Sha384),
            HashAlg::Sha512 => hash!(Sha512),
        };
        if prefix != &digest[..2] {
            return Err(FAIL.into());
        }
        let mut k = self.material;
        match self.alg {
            1 | 3 => {
                let n = mpi(&mut k)?;
                let e = mpi(&mut k)?;
                let mut bytes = vec![0; n.len()];
                padded(&mut sig, &mut bytes)?;
                rsa_verify_pkcs1_digest(n, e, alg, &digest, &bytes).map_err(|_| FAIL)?;
            }
            22 => {
                if take(&mut k, 10)? != b"\x09\x2b\x06\x01\x04\x01\xda\x47\x0f\x01" {
                    return Err(BAD.into());
                }
                let pk = PublicKey::from_slice(mpi(&mut k)?.strip_prefix(b"@").ok_or(BAD)?)
                    .map_err(|_| BAD)?;
                pk.validate().map_err(|_| BAD)?;
                let mut bytes = [0; 64];
                padded(&mut sig, &mut bytes[..32])?;
                padded(&mut sig, &mut bytes[32..])?;
                pk.verify(&digest, &Signature::from_slice(&bytes).map_err(|_| BAD)?)
                    .map_err(|_| FAIL)?;
            }
            _ => return Err("expected RSA or Ed25519Legacy".into()),
        }
        if !k.is_empty() || !sig.is_empty() {
            return Err(BAD.into());
        }
        Ok(())
    }
}

pub(super) fn run(args: &[&[u8]]) -> Result {
    let p = options(args, &[(b'k', b"keyring")], false, b"k")?;
    if args.len() == 1 && p.info(b"gpgv --keyring TRUSTED-PUBLIC-KEY SIG DATA\n")? {
        return Ok(());
    }
    let key = value(&p, b'k').ok_or("explicit --keyring required")?;
    let [sig, data] = p.operands.as_slice() else {
        return Err("expected SIG DATA".into());
    };
    if p.flags != b"k" || key == b"-" || *sig == b"-" && *data == b"-" {
        return Err("invalid keyring or stdin use".into());
    }
    let now = rustbox_sys::unix_time()? as usize;
    let f = stream::confine(&[key, sig, data])?;
    let ring = load(&f[0], "PUBLIC KEY BLOCK")?;
    let mut ring = ring.as_slice();
    let mut body = packet(&mut ring, 6)?;
    let uid = packet(&mut ring, 13)?;
    let binding = packet(&mut ring, 2)?;
    if !ring.is_empty() || uid.is_empty() || body.len() > 65535 {
        return Err("expected one certified primary key".into());
    }
    let mut cert = vec![0x99];
    cert.extend((body.len() as u16).to_be_bytes());
    cert.extend(body);
    let mut rest = cert.as_slice();
    // SHA-1 is used only for the v4 fingerprint. It never authenticates a packet.
    let (fingerprint, _) = sha1(&mut |buf| {
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        rest = &rest[n..];
        Ok(n)
    })
    .map_err(|_| BAD)?;
    cert.push(0xb4);
    cert.extend((uid.len() as u32).to_be_bytes());
    cert.extend(uid);
    if number(&mut body, 1)? != 4 {
        return Err(BAD.into());
    }
    let k = Key {
        created: number(&mut body, 4)?,
        alg: number(&mut body, 1)?,
        material: body,
        fingerprint,
    };
    k.verify(binding, &cert, None, now)?;
    let bytes = load(&f[1], "SIGNATURE")?;
    let mut input = bytes.as_slice();
    let detached = packet(&mut input, 2)?;
    if !input.is_empty() {
        return Err("expected one detached signature".into());
    }
    k.verify(detached, &[], Some(f[2].open()?), now)?;
    write_fd(
        2,
        &[
            b"gpgv: Good signature from ".as_slice(),
            &encode_hex_upper(&k.fingerprint),
            b"\n",
        ]
        .concat(),
    )
}
