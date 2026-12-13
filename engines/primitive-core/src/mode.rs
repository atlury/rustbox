// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;
pub const S_IRUSR: u32 = 0o0400;
pub const S_IWUSR: u32 = 0o0200;
pub const S_IXUSR: u32 = 0o0100;
pub const S_IRWXU: u32 = 0o0700;
pub const S_IRGRP: u32 = 0o0040;
pub const S_IWGRP: u32 = 0o0020;
pub const S_IXGRP: u32 = 0o0010;
pub const S_IRWXG: u32 = 0o0070;
pub const S_IROTH: u32 = 0o0004;
pub const S_IWOTH: u32 = 0o0002;
pub const S_IXOTH: u32 = 0o0001;
pub const S_IRWXO: u32 = 0o0007;
pub const S_IRWXUGO: u32 = 0o0777;
pub const CHMOD_MODE_BITS: u32 = 0o7777;
pub const MODE_RW_UGO: u32 = 0o0666;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeOp {
    Set,
    Add,
    Remove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeFlag {
    Ordinary,
    XIfAnyX,
    CopyExisting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeChange {
    pub op: ModeOp,
    pub flag: ModeFlag,
    pub affected: u32,
    pub value: u32,
    pub mentioned: u32,
}

fn is_octal(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

/// Compile a POSIX symbolic or octal mode specification per gnulib `mode_compile`.
pub fn mode_compile(mode_str: &[u8]) -> Option<Vec<ModeChange>> {
    if mode_str.is_empty() {
        return None;
    }

    if is_octal(mode_str[0]) {
        let mut octal_mode: u32 = 0;
        for &b in mode_str {
            if !is_octal(b) {
                return None;
            }
            octal_mode = octal_mode * 8 + u32::from(b - b'0');
            if octal_mode > CHMOD_MODE_BITS {
                return None;
            }
        }
        let mentioned = if mode_str.len() < 5 {
            (octal_mode & (S_ISUID | S_ISGID)) | S_ISVTX | S_IRWXUGO
        } else {
            CHMOD_MODE_BITS
        };
        return Some(alloc::vec![ModeChange {
            op: ModeOp::Set,
            flag: ModeFlag::Ordinary,
            affected: CHMOD_MODE_BITS,
            value: octal_mode,
            mentioned,
        }]);
    }

    let mut mc = Vec::new();
    let mut i = 0usize;

    loop {
        let mut affected: u32 = 0;
        loop {
            let b = *mode_str.get(i)?;
            match b {
                b'u' => affected |= S_ISUID | S_IRWXU,
                b'g' => affected |= S_ISGID | S_IRWXG,
                b'o' => affected |= S_ISVTX | S_IRWXO,
                b'a' => affected |= CHMOD_MODE_BITS,
                b'=' | b'+' | b'-' => break,
                _ => return None,
            }
            i += 1;
        }

        loop {
            let op = match mode_str.get(i).copied() {
                Some(b'=') => ModeOp::Set,
                Some(b'+') => ModeOp::Add,
                Some(b'-') => ModeOp::Remove,
                _ => break,
            };
            i += 1;

            let mut value: u32 = 0;
            let mut mentioned: u32 = 0;
            let mut flag = ModeFlag::CopyExisting;

            match mode_str.get(i).copied() {
                Some(b) if is_octal(b) => {
                    let mut octal_mode: u32 = 0;
                    while let Some(&d) = mode_str.get(i) {
                        if !is_octal(d) {
                            break;
                        }
                        octal_mode = octal_mode * 8 + u32::from(d - b'0');
                        if octal_mode > CHMOD_MODE_BITS {
                            return None;
                        }
                        i += 1;
                    }
                    let next = mode_str.get(i).copied();
                    if affected != 0 || (next.is_some() && next != Some(b',')) {
                        return None;
                    }
                    affected = CHMOD_MODE_BITS;
                    mentioned = CHMOD_MODE_BITS;
                    value = octal_mode;
                    flag = ModeFlag::Ordinary;
                }
                Some(b'u') => {
                    value = S_IRWXU;
                    i += 1;
                }
                Some(b'g') => {
                    value = S_IRWXG;
                    i += 1;
                }
                Some(b'o') => {
                    value = S_IRWXO;
                    i += 1;
                }
                _ => {
                    flag = ModeFlag::Ordinary;
                    while let Some(&b) = mode_str.get(i) {
                        match b {
                            b'r' => value |= S_IRUSR | S_IRGRP | S_IROTH,
                            b'w' => value |= S_IWUSR | S_IWGRP | S_IWOTH,
                            b'x' => value |= S_IXUSR | S_IXGRP | S_IXOTH,
                            b'X' => flag = ModeFlag::XIfAnyX,
                            b's' => value |= S_ISUID | S_ISGID,
                            b't' => value |= S_ISVTX,
                            _ => break,
                        }
                        i += 1;
                    }
                }
            }

            if mentioned == 0 {
                mentioned = if affected != 0 {
                    affected & value
                } else {
                    value
                };
            }
            mc.push(ModeChange {
                op,
                flag,
                affected,
                value,
                mentioned,
            });

            if !matches!(mode_str.get(i).copied(), Some(b'=') | Some(b'+') | Some(b'-')) {
                break;
            }
        }

        match mode_str.get(i).copied() {
            Some(b',') => {
                i += 1;
            }
            None => return Some(mc),
            _ => return None,
        }
    }
}

/// Apply compiled `ModeChange` operations to `oldmode`, matching gnulib `mode_adjust`.
pub fn mode_adjust(oldmode: u32, dir: bool, umask_value: u32, changes: &[ModeChange]) -> u32 {
    let mut newmode = oldmode & CHMOD_MODE_BITS;

    for change in changes {
        let affected = change.affected;
        let omit_change = if dir { S_ISUID | S_ISGID } else { 0 } & !change.mentioned;
        let mut value = change.value;

        match change.flag {
            ModeFlag::Ordinary => {}
            ModeFlag::CopyExisting => {
                value &= newmode;
                if (value & (S_IRUSR | S_IRGRP | S_IROTH)) != 0 {
                    value |= S_IRUSR | S_IRGRP | S_IROTH;
                }
                if (value & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0 {
                    value |= S_IWUSR | S_IWGRP | S_IWOTH;
                }
                if (value & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 {
                    value |= S_IXUSR | S_IXGRP | S_IXOTH;
                }
            }
            ModeFlag::XIfAnyX => {
                if (newmode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0 || dir {
                    value |= S_IXUSR | S_IXGRP | S_IXOTH;
                }
            }
        }

        value &= (if affected != 0 { affected } else { !umask_value }) & !omit_change;

        match change.op {
            ModeOp::Set => {
                let preserved = (if affected != 0 { !affected } else { 0 }) | omit_change;
                newmode = ((newmode & preserved) | value) & CHMOD_MODE_BITS;
            }
            ModeOp::Add => {
                newmode = (newmode | value) & CHMOD_MODE_BITS;
            }
            ModeOp::Remove => {
                newmode = (newmode & !value) & CHMOD_MODE_BITS;
            }
        }
    }

    newmode
}

/// Parse an unsigned 32-bit device major/minor number using C base-0 rules (`0x`, `0`, decimal).
pub fn parse_device_number(bytes: &[u8]) -> Option<u32> {
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let rest = &bytes[i..];
    if rest.is_empty() || rest[0] == b'-' {
        return None;
    }
    let rest = rest.strip_prefix(b"+").unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }

    let (radix, digits) = if let Some(hex) = rest.strip_prefix(b"0x").or_else(|| rest.strip_prefix(b"0X")) {
        if hex.is_empty() {
            return None;
        }
        (16u32, hex)
    } else if rest[0] == b'0' && rest.len() > 1 {
        (8u32, &rest[1..])
    } else {
        (10u32, rest)
    };

    let mut acc = 0u32;
    for &b in digits {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a' + 10),
            b'A'..=b'F' => u32::from(b - b'A' + 10),
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        acc = acc.checked_mul(radix)?.checked_add(d)?;
    }
    Some(acc)
}

/// Encode a Linux `(major, minor)` pair using glibc's `gnu_dev_makedev` layout.
pub const fn linux_makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0x0000_0fff) << 8)
        | ((maj & 0xffff_f000) << 32)
        | (min & 0x0000_00ff)
        | ((min & 0xffff_ff00) << 12)
}

pub const fn linux_major(dev: u64) -> u32 {
    (((dev & 0x0000_0000_000f_ff00) >> 8) | ((dev & 0xffff_f000_0000_0000) >> 32)) as u32
}

pub const fn linux_minor(dev: u64) -> u32 {
    ((dev & 0x0000_0000_0000_00ff) | ((dev & 0x0000_0fff_fff0_0000) >> 12)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_adjusts_octal_and_symbolic_modes() {
        let c1 = mode_compile(b"734").unwrap();
        assert_eq!(mode_adjust(MODE_RW_UGO, false, 0o022, &c1), 0o734);

        let c2 = mode_compile(b"ug+rw,o+r").unwrap();
        assert_eq!(mode_adjust(MODE_RW_UGO, false, 0o022, &c2), 0o666);
        assert_eq!(mode_adjust(0, false, 0o022, &c2), 0o664);

        let c3 = mode_compile(b"a=rx,u+w").unwrap();
        assert_eq!(mode_adjust(0, false, 0o022, &c3), 0o755);

        let c4 = mode_compile(b"u=g+x").unwrap();
        assert_eq!(mode_adjust(0o040, false, 0o022, &c4), 0o540);

        let c5 = mode_compile(b"+x").unwrap();
        assert_eq!(mode_adjust(0o644, false, 0o022, &c5), 0o755);

        assert!(mode_compile(b"").is_none());
        assert!(mode_compile(b"invalid").is_none());
        assert!(mode_compile(b"888").is_none());
        assert!(mode_compile(b"77777").is_none());
        assert!(mode_compile(b"u=755").is_none());
        assert!(mode_compile(b"u+r,").is_none());
    }

    #[test]
    fn parses_device_numbers_and_roundtrips_makedev() {
        assert_eq!(parse_device_number(b"0"), Some(0));
        assert_eq!(parse_device_number(b"010"), Some(8));
        assert_eq!(parse_device_number(b"0x10"), Some(16));
        assert_eq!(parse_device_number(b" +42"), Some(42));
        assert_eq!(parse_device_number(b"4294967295"), Some(u32::MAX));
        assert_eq!(parse_device_number(b"4294967296"), None);
        assert_eq!(parse_device_number(b"-1"), None);
        assert_eq!(parse_device_number(b"08"), None);
        assert_eq!(parse_device_number(b"0x"), None);
        assert_eq!(parse_device_number(b"1a"), None);
        assert_eq!(parse_device_number(b""), None);

        for (maj, min) in [(1, 3), (7, 0), (0x1234_5678, 0x9abc_def0), (u32::MAX, u32::MAX)] {
            let dev = linux_makedev(maj, min);
            assert_eq!(linux_major(dev), maj);
            assert_eq!(linux_minor(dev), min);
        }
    }
}
