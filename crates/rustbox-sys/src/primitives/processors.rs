// Linux musl's processor counts can both be restricted by affinity.
// Sample the installed set before confinement. Zero means unavailable
// and is only an error for --all.
pub(super) fn installed() -> usize {
    let input = super::stream::Operand::explicit(b"/sys/devices/system/cpu/present");
    let Ok(reader) = input.open() else { return 0 };
    let Ok(bytes) = super::read_limited(reader, 65536) else {
        return 0;
    };
    count(&bytes)
}

// Sysfs emits a newline-terminated, ascending list of disjoint ranges.
// A missing final newline may mean truncation. Never use a partial count.
fn count(bytes: &[u8]) -> usize {
    let mut complete = false;
    let mut total = 0usize;
    let mut next = 0usize;
    let mut first = None;
    let mut value = 0usize;
    let mut digit = false;
    for &byte in bytes {
        if complete {
            return 0;
        }
        match byte {
            b'0'..=b'9' => {
                value = value
                    .saturating_mul(10)
                    .saturating_add(usize::from(byte - b'0'));
                if value > i32::MAX as usize {
                    return 0;
                }
                digit = true;
                continue;
            }
            b'-' if digit && first.is_none() => first = Some(value),
            b',' | b'\n' if digit => {
                complete = byte == b'\n';
                let start = first.unwrap_or(value);
                if start < next || start > value {
                    return 0;
                }
                next = value + 1;
                total += next - start;
                first = None;
            }
            _ => return 0,
        }
        value = 0;
        digit = false;
    }
    if complete { total } else { 0 }
}

// Only ENOENT at the initial lookup denotes an absent optional controller
// or procfs. Once pinned, a failed observation is never "unlimited".
fn cpu_input(path: &[u8], limit: usize) -> Result<alloc::vec::Vec<u8>, i32> {
    let pin = match super::stream::pin_file(path) {
        Ok(pin) => pin,
        Err(e) => return Err(e),
    };
    let Ok(st) = crate::stat(pin.0) else {
        return Err(libc::EIO);
    };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(libc::EINVAL);
    }
    let Ok(reader) = super::stream::reopen(&pin) else {
        return Err(libc::EIO);
    };
    super::read_limited(reader, limit)
}

fn positive(bytes: &[u8]) -> usize {
    let mut value = 0usize;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return 0;
        }
        let digit = (byte - b'0') as usize;
        if value > (usize::MAX - digit) / 10 {
            return 0;
        }
        value = value * 10 + digit;
    }
    value
}

// cpu.max contains exactly "max PERIOD\n" or "QUOTA PERIOD\n".
// Round up a fractional CPU, without overflowing at the largest quota.
fn cpu_limit(bytes: &[u8]) -> usize {
    if bytes.last() != Some(&b'\n') {
        return 0;
    }
    let mut i = 0;
    while i < bytes.len() && bytes[i] != b' ' {
        i += 1;
    }
    if i == bytes.len() {
        return 0;
    }
    let period = positive(&bytes[i + 1..bytes.len() - 1]);
    if period == 0 {
        return 0;
    }
    if &bytes[..i] == b"max" {
        return usize::MAX;
    }
    let quota = positive(&bytes[..i]);
    if quota == 0 {
        0
    } else {
        1 + (quota - 1) / period
    }
}

// Linux unified hierarchy at the standard mount. Require membership
// relative to that mount, without ambiguous or escaping components.
fn hierarchy(path: &[u8], mut cpus: usize) -> usize {
    if !path.starts_with(b"/") || path.len() >= libc::PATH_MAX as usize {
        return 0;
    }
    let mut base = alloc::vec::Vec::from(&b"/sys/fs/cgroup"[..]);
    let root = base.len();
    if path.len() > 1 {
        let mut start = 1;
        for end in 1..=path.len() {
            if end == path.len() || path[end] == b'/' {
                if matches!(&path[start..end], b"" | b"." | b"..") {
                    return 0;
                }
                start = end + 1;
            }
        }
        base.extend_from_slice(path);
    }
    loop {
        let len = base.len();
        base.extend_from_slice(b"/cpu.max");
        match cpu_input(&base, 4096) {
            Ok(bytes) => cpus = cpus.min(cpu_limit(&bytes)),
            Err(libc::ENOENT) => {}
            Err(_) => return 0,
        }
        if len == root || cpus == 0 {
            return cpus;
        }
        base.truncate(len);
        while base.len() > root {
            if base.pop() == Some(b'/') {
                break;
            }
        }
    }
}

// A worker pool can fall back to one thread. A reported count must
// come from a successful observation, even when OpenMP sets a minimum.
pub(super) fn affinity_count() -> Result<usize, alloc::string::String> {
    let mut count = 0;
    for word in super::scheduler::affinity(0)? {
        count += word.count_ones() as usize;
    }
    Ok(count)
}

pub(super) fn quota_count() -> usize {
    let Ok(cpus) = affinity_count() else { return 0 };
    let membership = match cpu_input(b"/proc/self/cgroup", 65536) {
        Ok(bytes) => bytes,
        Err(libc::ENOENT) => return cpus,
        Err(_) => return 0,
    };
    let mut start = 0;
    let mut unified = None;
    for end in 0..membership.len() {
        if membership[end] == b'\n' {
            let line = &membership[start..end];
            if line.starts_with(b"0::") {
                if unified.is_some() {
                    return 0;
                }
                unified = Some(&line[3..]);
            }
            start = end + 1;
        }
    }
    if start != membership.len() {
        return 0;
    }
    match unified {
        Some(path) => hierarchy(path, cpus),
        None => cpus,
    }
}
