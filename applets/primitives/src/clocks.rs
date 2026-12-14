use alloc::{format, string::String};
use rustbox_sys::{
    primitives::{WebStream, clocks::*},
    write_fd,
};

const NTP_EPOCH_DELTA: u64 = 2_208_988_800;

fn ntp_wire_us(b: &[u8]) -> i128 {
    let sec = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let frac = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let full = if sec >= 0x8000_0000 {
        u64::from(sec)
    } else {
        u64::from(sec) + (1u64 << 32)
    };
    let unix_s = i128::from(full) - i128::from(NTP_EPOCH_DELTA);
    let us = i128::from((u64::from(frac) * 1_000_000) >> 32);
    unix_s * 1_000_000 + us
}

pub fn run(name: &[u8], args: &[&[u8]]) -> Result<(), String> {
    if name == b"hwclock" {
        let p = super::options(
            args,
            &[
                (b'r', b"show"),
                (b's', b"hctosys"),
                (b'w', b"systohc"),
                (b'u', b"utc"),
            ],
            false,
            b"",
        )?;
        if p.info(b"hwclock [-u] [-r|-s|-w]\n")? {
            return Ok(());
        }
        if !p.operands.is_empty() || p.flags.iter().filter(|&&b| b != b'u').count() > 1 {
            return Err("invalid clock operation".into());
        }
        let t = rtc(p.flags.contains(&b'w'))?;
        if p.flags.contains(&b's') {
            return set_time(t, 0);
        }
        if p.flags.contains(&b'w') {
            return Ok(());
        }
        let [y, m, d, h, i, s] = utc(t)?;
        return write_fd(
            1,
            format!("{y:04}-{m:02}-{d:02} {h:02}:{i:02}:{s:02} +0000\n").as_bytes(),
        );
    }
    let p = super::options(args, &[(b'S', b"step"), (b'p', b"port")], false, b"p")?;
    if p.info(b"ntpdig [-S] [-p PORT] ADDRESS\n")? {
        return Ok(());
    }
    let [address] = p.operands.as_slice() else {
        return Err("expected one numeric peer".into());
    };
    let port = if let Some((_, v)) = p.values.last() {
        core::str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|n| *n != 0)
            .ok_or("invalid port")?
    } else {
        123
    };
    let ip = core::str::from_utf8(address)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or("expected numeric address")?;
    let step = p.flags.contains(&b'S');
    let mut conn = WebStream::ntp(ip, port, step)?;

    let (t1_s, t1_ns) = realtime()?;
    if t1_s < 0 {
        return Err("unsynchronized clock".into());
    }
    let mut req = [0u8; 48];
    req[0] = 0x23; // LI=0, VN=4, Mode=3 (Client)
    let tx_s = (t1_s as u64).wrapping_add(NTP_EPOCH_DELTA) as u32;
    let tx_f = (((t1_ns as u64) << 32) / 1_000_000_000) as u32;
    req[40..44].copy_from_slice(&tx_s.to_be_bytes());
    req[44..48].copy_from_slice(&tx_f.to_be_bytes());

    conn.write_all(&req).map_err(|_| "no valid SNTP reply")?;
    let mut resp = [0u8; 49];
    let n = conn.read(&mut resp).map_err(|_| "no valid SNTP reply")?;
    let (t4_s, t4_ns) = realtime()?;
    if n != 48 || resp[24..32] != req[40..48] || resp[40..48] == [0; 8] {
        return Err("no valid SNTP reply".into());
    }
    let li = resp[0] >> 6;
    let vn = (resp[0] >> 3) & 7;
    let mode = resp[0] & 7;
    let stratum = resp[1];
    if mode != 4 || !(1..=4).contains(&vn) {
        return Err("no valid SNTP reply".into());
    }
    if t4_s < 0 || !(1..=15).contains(&stratum) || li == 3 {
        return Err("unsynchronized clock".into());
    }

    let t1 = ntp_wire_us(&req[40..48]);
    let t2 = ntp_wire_us(&resp[32..40]);
    let t3 = ntp_wire_us(&resp[40..48]);
    let t4 = i128::from(t4_s) * 1_000_000 + i128::from(t4_ns / 1000);
    let off = (((t2 - t1) + (t3 - t4)) / 2) as i64;
    let delay = ((t4 - t1) - (t3 - t2)).max(0) as u64;

    if step {
        let (sec, ns) = realtime()?;
        let ns = ns + off.rem_euclid(1_000_000) * 1000;
        set_time(
            sec + off.div_euclid(1_000_000) + ns / 1_000_000_000,
            ns % 1_000_000_000,
        )?;
    }
    write_fd(
        1,
        format!("{ip} stratum {stratum} offset {off} us delay {delay} us\n").as_bytes(),
    )
}
