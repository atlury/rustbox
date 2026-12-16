"""Emit a standalone Rust regression test from both private PID 1 formatters."""
from pathlib import Path
import re

for file, name in [("commit", "human_bytes"), ("main","format_bytes")]:
    src = Path("applets/rust-init/src", file + ".rs").read_text()
    print(re.search(r"^fn " + name + r"\(bytes: u64\).*?^}", src, re.M | re.S)[0])

print(r'''
fn main() {
    let mut count = 0;
    for (unit, render, suffix) in [
        (1u64 << 20, human_bytes as fn(u64) -> String, " MB"),
        (1u64 << 30, format_bytes, "G"),
    ] {
        let threshold = (u64::MAX - unit/2) / 10;
        for base in [unit, threshold, u64::MAX - unit] {
            for i in 0..=20 {
                for n in [base + i*(unit/20), base.saturating_sub(i)] {
                    if n < unit { continue }
                    // Round only the remainder. A carry changes the whole part.
                    let tenths = ((n % unit)*10 + unit/2) / unit;
                    let whole = n/unit + tenths/10;
                    assert_eq!(render(n), format!("{whole}.{}{suffix}", tenths%10), "{n}");
                    count += 1;
                }
            }
        }
        for whole in [1, threshold/unit, u64::MAX/unit] {
            for tenth in 0..10 {
                let midpoint = whole*unit + (2*tenth+1)*unit/20;
                for n in [midpoint-1, midpoint, midpoint+1] {
                    let t = ((n%unit)*10 + unit/2)/unit;
                    assert_eq!(render(n), format!("{}.{}{suffix}", n/unit+t/10, t%10));
                    count += 1;
                }
            }
        }
        assert_eq!(render(u64::MAX), format!("{}.0{suffix}", u64::MAX/unit+1));
        count += 1;
    }
    println!("{count} size checks passed");
}
''')
