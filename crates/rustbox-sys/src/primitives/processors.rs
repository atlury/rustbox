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
