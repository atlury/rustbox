// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

pub const SIGNUM_BOUND: i32 = 64;
pub const SIGTERM: i32 = 15;
pub const SIGINT: i32 = 2;
pub const SIGPIPE: i32 = 13;

#[derive(Clone, Copy)]
struct SigEntry {
    num: i32,
    name: &'static str,
    desc: &'static str,
}

const SIGNALS: &[SigEntry] = &[
    SigEntry { num: 0, name: "EXIT", desc: "Unknown signal 0" },
    SigEntry { num: 1, name: "HUP", desc: "Hangup" },
    SigEntry { num: 2, name: "INT", desc: "Interrupt" },
    SigEntry { num: 3, name: "QUIT", desc: "Quit" },
    SigEntry { num: 4, name: "ILL", desc: "Illegal instruction" },
    SigEntry { num: 5, name: "TRAP", desc: "Trace/breakpoint trap" },
    SigEntry { num: 6, name: "ABRT", desc: "Aborted" },
    SigEntry { num: 7, name: "BUS", desc: "Bus error" },
    SigEntry { num: 8, name: "FPE", desc: "Floating point exception" },
    SigEntry { num: 9, name: "KILL", desc: "Killed" },
    SigEntry { num: 10, name: "USR1", desc: "User defined signal 1" },
    SigEntry { num: 11, name: "SEGV", desc: "Segmentation fault" },
    SigEntry { num: 12, name: "USR2", desc: "User defined signal 2" },
    SigEntry { num: 13, name: "PIPE", desc: "Broken pipe" },
    SigEntry { num: 14, name: "ALRM", desc: "Alarm clock" },
    SigEntry { num: 15, name: "TERM", desc: "Terminated" },
    SigEntry { num: 16, name: "STKFLT", desc: "Stack fault" },
    SigEntry { num: 17, name: "CHLD", desc: "Child exited" },
    SigEntry { num: 18, name: "CONT", desc: "Continued" },
    SigEntry { num: 19, name: "STOP", desc: "Stopped (signal)" },
    SigEntry { num: 20, name: "TSTP", desc: "Stopped" },
    SigEntry { num: 21, name: "TTIN", desc: "Stopped (tty input)" },
    SigEntry { num: 22, name: "TTOU", desc: "Stopped (tty output)" },
    SigEntry { num: 23, name: "URG", desc: "Urgent I/O condition" },
    SigEntry { num: 24, name: "XCPU", desc: "CPU time limit exceeded" },
    SigEntry { num: 25, name: "XFSZ", desc: "File size limit exceeded" },
    SigEntry { num: 26, name: "VTALRM", desc: "Virtual timer expired" },
    SigEntry { num: 27, name: "PROF", desc: "Profiling timer expired" },
    SigEntry { num: 28, name: "WINCH", desc: "Window changed" },
    SigEntry { num: 29, name: "POLL", desc: "I/O possible" },
    SigEntry { num: 30, name: "PWR", desc: "Power failure" },
    SigEntry { num: 31, name: "SYS", desc: "Bad system call" },
];

const SIG_ALIASES: &[(&[u8], i32)] = &[
    (b"IOT", 6),
    (b"CLD", 17),
    (b"IO", 29),
];

const RTMIN: i32 = 34;
const RTMAX: i32 = 64;

/// Convert signal number to canonical GNU `sig2str` name (`EXIT`, `HUP`, `RTMIN+1`, `RTMAX`).
pub fn sig2str(signum: i32) -> Option<Vec<u8>> {
    for entry in SIGNALS {
        if entry.num == signum {
            return Some(entry.name.as_bytes().to_vec());
        }
    }
    if !(RTMIN..=RTMAX).contains(&signum) {
        return None;
    }
    let mid = RTMIN + (RTMAX - RTMIN) / 2;
    let out = if signum <= mid {
        let delta = signum - RTMIN;
        if delta == 0 {
            Vec::from(&b"RTMIN"[..])
        } else {
            format!("RTMIN+{delta}").into_bytes()
        }
    } else {
        let delta = RTMAX - signum;
        if delta == 0 {
            Vec::from(&b"RTMAX"[..])
        } else {
            format!("RTMAX-{delta}").into_bytes()
        }
    };
    Some(out)
}

/// Canonical Linux glibc `strsignal` English description for signal number `0..=64`.
pub fn strsignal(signum: i32) -> Option<Vec<u8>> {
    for entry in SIGNALS {
        if entry.num == signum {
            return Some(entry.desc.as_bytes().to_vec());
        }
    }
    if (RTMIN..=RTMAX).contains(&signum) {
        return Some(format!("Real-time signal {}", signum - RTMIN).into_bytes());
    }
    None
}

fn str2signum(upper: &[u8]) -> Option<i32> {
    if upper.is_empty() {
        return None;
    }
    if upper[0].is_ascii_digit() {
        let mut n = 0i32;
        for &b in upper {
            if !b.is_ascii_digit() {
                return None;
            }
            n = n.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
        }
        return if n <= SIGNUM_BOUND { Some(n) } else { None };
    }
    for entry in SIGNALS {
        if entry.name.as_bytes() == upper {
            return Some(entry.num);
        }
    }
    for &(alias, num) in SIG_ALIASES {
        if alias == upper {
            return Some(num);
        }
    }
    if let Some(rest) = upper.strip_prefix(b"RTMIN") {
        let n = parse_signed_rt_offset(rest)?;
        if 0 <= n && n <= RTMAX - RTMIN {
            return Some(RTMIN + n);
        }
        return None;
    }
    if let Some(rest) = upper.strip_prefix(b"RTMAX") {
        let n = parse_signed_rt_offset(rest)?;
        if RTMIN - RTMAX <= n && n <= 0 {
            return Some(RTMAX + n);
        }
        return None;
    }
    None
}

fn parse_signed_rt_offset(rest: &[u8]) -> Option<i32> {
    if rest.is_empty() {
        return Some(0);
    }
    let (neg, digits) = if let Some(d) = rest.strip_prefix(b"+") {
        (false, d)
    } else if let Some(d) = rest.strip_prefix(b"-") {
        (true, d)
    } else {
        return None;
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0i32;
    for &b in digits {
        val = val.checked_mul(10)?.checked_add(i32::from(b - b'0'))?;
    }
    Some(if neg { -val } else { val })
}

/// Parse a signal operand matching GNU `src/operand2sig.c`.
pub fn operand2sig(operand: &[u8]) -> Option<i32> {
    if operand.is_empty() {
        return None;
    }
    let signum = if operand[0].is_ascii_digit() {
        let mut val = 0i64;
        for &b in operand {
            if !b.is_ascii_digit() {
                return None;
            }
            val = val.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
        }
        let i = i32::try_from(val).ok()?;
        let masked = i & if i >= 0xff { 0xff } else { 0x7f };
        masked
    } else {
        let mut upper = Vec::with_capacity(operand.len());
        for &b in operand {
            upper.push(b.to_ascii_uppercase());
        }
        if let Some(n) = str2signum(&upper) {
            n
        } else if let Some(stripped) = upper.strip_prefix(b"SIG") {
            str2signum(stripped)?
        } else {
            return None;
        }
    };
    if !(0..=SIGNUM_BOUND).contains(&signum) {
        None
    } else {
        Some(signum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_names_and_numbers_like_gnu_kill() {
        assert_eq!(operand2sig(b"9"), Some(9));
        assert_eq!(operand2sig(b"137"), Some(9));
        assert_eq!(operand2sig(b"TERM"), Some(15));
        assert_eq!(operand2sig(b"sigterm"), Some(15));
        assert_eq!(operand2sig(b"RTMIN+1"), Some(35));
        assert_eq!(sig2str(35).as_deref(), Some(&b"RTMIN+1"[..]));
        assert_eq!(sig2str(64).as_deref(), Some(&b"RTMAX"[..]));
        assert_eq!(strsignal(9).as_deref(), Some(&b"Killed"[..]));
    }
}
