"""Emit tests for the private rust-init parsers. No command is executed."""
from pathlib import Path
import re

for file, names in (("cgroup", "parse_size parse_fixed_u64 parse_cpu_limit"),
                    ("timer", "parse_calendar_spec"), ("helpers", "priority"),
                    ("main", "validate_cli_args")):
    source = Path("applets/rust-init/src", file + ".rs").read_text()
    for name in names.split():
        print(re.search(r"^fn " + name + r"\(.*?^}", source, re.M | re.S)[0])

print(r'''
fn main() {
    // Each accepted time uniquely denotes one minute in the day.
    for hour in 0..=25 {
        for minute in 0..=61 {
            for prefix in ["", "local:", "utc:"] {
                let spec = format!("{prefix}{hour:02}:{minute:02}");
                assert_eq!(parse_calendar_spec(&spec),
                    (hour * 60 + minute < 1440 && minute < 60).then_some((prefix == "local:", hour, minute)));
            }
        }
    }
    for i in 0..=255 {
        assert_eq!(priority(&i.to_string()), (i < 192).then_some(i));
    }
    for (i, level) in ["emerg","alert","crit","err","warning","notice","info","debug"].iter().enumerate() {
        for j in 0..=8 {
            assert_eq!(priority(&format!("local{j}.{level}")), (j < 8).then_some(128+j*8+i as u8));
        }
    }
    for (suffix, shift) in [("k",10),("M",20),("g",30)] {
        let max = u64::MAX >> shift;
        assert_eq!(parse_size(&format!("{max}{suffix}")).unwrap(), max << shift);
        assert!(parse_size(&format!("{}{suffix}",max+1)).is_err());
    }
    for i in 0..=10000 {
        let pct = format!("{}.{:02}%",i/100,i%100);
        let cores = format!("{}.{:04}",i/10000,i%10000);
        for input in [pct, cores] {
            assert_eq!(parse_cpu_limit(&input).unwrap(), (i*10,100000));
        }
    }
    for verb in ["start","stop","restart","snapshot","enable","disable"] {
        for tail in ["", "-v", "service"] {
            let mut args = vec![verb.to_owned(), tail.to_owned()];
            assert_eq!(validate_cli_args(&args).is_ok(), tail == "service");
            args.push("extra".to_owned());
            assert!(validate_cli_args(&args).is_err());
        }
    }
    println!("service parser checks passed");
}
''')
