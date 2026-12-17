#![forbid(unsafe_code)]
use rustbox_init_core::*;

#[test]
fn logger_closure_matches_all_small_graphs() {
    // Independent reachability oracle for each choice of three producers,
    // four destinations (including no logger), three ranks and active flags.
    let mut trace = Vec::with_capacity(64 * 27 * 8 * 3);
    for edges in 0..64 {
        for levels in 0..27 {
            for mask in 0..8 {
                let mut services: Vec<_> = (0..3)
                    .map(|i| ServiceConfig {
                        name: i.to_string(),
                        runlevel: ["sysinit", "boot", "default"][levels / 3usize.pow(i) % 3].into(),
                        log_service: Some(((edges >> (2 * i)) & 3).to_string()),
                        disabled_by_default: mask & (1 << i) != 0,
                        ..Default::default()
                    })
                    .collect();
                let initial: Vec<_> = services
                    .iter()
                    .map(|s| runlevel_rank(&s.runlevel))
                    .collect();
                let mut expected = initial.clone();
                for (start, &rank) in initial.iter().enumerate() {
                    let mut i = start;
                    for _ in 0..3 {
                        if services[i].disabled_by_default {
                            break;
                        }
                        i = (edges >> (2 * i)) & 3;
                        if i == 3 || services[i].disabled_by_default {
                            break;
                        }
                        expected[i] = expected[i].min(rank);
                    }
                }
                promote_logger_runlevels(&mut services);
                trace.extend(services.iter().map(|s| runlevel_rank(&s.runlevel)));
                assert!(
                    services
                        .iter()
                        .zip(expected)
                        .all(|(s, r)| runlevel_rank(&s.runlevel) == r),
                    "edges={edges}, levels={levels}, mask={mask}"
                );
            }
        }
    }
    if let Some(path) = std::env::var_os("LOGGER_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn long_chain_and_default_logger() {
    let mut chain: Vec<_> = (0..128)
        .map(|i| ServiceConfig {
            name: i.to_string(),
            log_service: Some((i + 1).to_string()),
            ..Default::default()
        })
        .collect();
    chain[0].runlevel = "sysinit".into();
    chain[127].log_service = None;
    chain.push(ServiceConfig {
        name: "LOG".into(),
        ..Default::default()
    });
    chain.reverse();
    promote_logger_runlevels(&mut chain);
    assert!(chain.iter().all(|s| s.runlevel == "sysinit"));
}

#[test]
fn sections_and_environment_replacement() {
    let cfg = parse_config(
        "[[service]]\nname=init\nenv.B=2\nenv.A=old\nenv.A=1\n[[timer]]\nname=alarm\n[system]\nhostname=box",
        |_| panic!(),
    );
    assert_eq!(cfg.hostname, "box");
    assert_eq!(cfg.timers[0].name, "alarm");
    assert_eq!(
        cfg.services[0].env,
        [("A".into(), "1".into()), ("B".into(), "2".into())]
    );
}

#[test]
fn timer_boundaries() {
    use Wakeup::*;
    use std::time::Duration as D;
    let mut timer = TimerEntry::default();
    assert_eq!(timer.wakeup(D::ZERO, None), Dormant);
    timer.interval = Some(D::from_secs(1));
    assert_eq!(timer.wakeup(D::ZERO, None), InMillis(0));
    assert_eq!(
        timer.wakeup(D::ZERO, Some(D::from_nanos(999_999_999))),
        InMillis(1)
    );
    assert_eq!(timer.wakeup(D::ZERO, Some(D::from_secs(1))), InMillis(0));
    timer.on_boot = Some(D::MAX);
    assert_eq!(timer.wakeup(D::ZERO, None), InMillis(u64::MAX));
    assert_eq!(timer.wakeup(D::MAX, None), InMillis(0));
    assert_eq!(timer.wakeup(D::MAX, Some(D::ZERO)), Dormant);
    assert_eq!(parse_duration("18446744073709551615d"), None);
}

#[test]
fn timer_observations() {
    use std::fmt::Write;
    use std::time::Duration;
    let times = [
        Duration::ZERO,
        Duration::from_nanos(1),
        Duration::from_nanos(999999),
        Duration::from_millis(1),
        Duration::from_nanos(1000001),
        Duration::from_secs(1),
        Duration::from_millis(u64::MAX - 1),
        Duration::from_millis(u64::MAX),
        Duration::from_millis(u64::MAX) + Duration::from_nanos(1),
        Duration::MAX,
    ];
    let mut trace = String::new();
    for deadline in times {
        let boot = TimerEntry {
            on_boot: Some(deadline),
            ..Default::default()
        };
        let periodic = TimerEntry {
            interval: Some(deadline),
            ..Default::default()
        };
        for elapsed in times {
            let Wakeup::InMillis(ms) = boot.wakeup(elapsed, None) else {
                panic!()
            };
            assert_eq!(
                periodic.wakeup(Duration::ZERO, Some(elapsed)),
                Wakeup::InMillis(ms)
            );
            assert_eq!(ms == 0, deadline <= elapsed);
            writeln!(trace, "{} {} {ms}", deadline.as_nanos(), elapsed.as_nanos()).unwrap();
        }
    }
    if let Some(path) = std::env::var_os("TIMER_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn retry_boundaries() {
    use std::fmt::Write;
    let values = [0, 1, 2, 3, 60, u64::MAX / 2, 1 << 63, u64::MAX - 1, u64::MAX];
    let mut trace = String::new();
    for prev in values {
        for cap in values {
            let delay = retry_seconds(prev, cap);
            assert_eq!(delay as u128, (2 * (prev.max(1) as u128)).min(cap.max(1) as u128));
            writeln!(trace, "{prev} {cap} {delay}").unwrap();
        }
    }
    if let Some(path) = std::env::var_os("RETRY_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn notifications_report_each_request_and_bound_status() {
    let mut state = Notification::default();
    assert_eq!(state.receive("READY=10\nMAINPID=-1"), (false, None));
    assert_eq!(state.receive("READY=1\r\nMAINPID=7\nMAINPID=oops"), (true, Some(7)));
    assert_eq!(state.receive("READY=1\nMAINPID=9\nMAINPID=11"), (true, Some(11)));
    assert_eq!(state.receive("STATUS=waiting"), (false, None));
    state.receive(&format!("STATUS={}", "λ".repeat(257)));
    assert_eq!(state.status.unwrap(), "λ".repeat(256));
}

#[cfg(target_os = "linux")]
#[test]
fn ordered_mount_flags() {
    use std::fmt::Write;
    let words = [
        "ro", "rw", "suid", "nosuid", "dev", "nodev", "exec", "noexec", "user", "nouser", "auto",
        "noauto", "nofail", "fail", "defaults",
    ];
    let mut trace = String::new();
    for a in words {
        for b in words {
            for c in words {
                let mut opts = fstab::Options::default();
                opts.extend(format!("{a},{b}").as_bytes());
                opts.extend(c.as_bytes());
                assert!(opts.data.is_empty());
                let mask = opts.flags | ((opts.user as u64) << 4)
                    | ((opts.noauto as u64) << 5) | ((opts.nofail as u64) << 6);
                writeln!(trace, "{a} {b} {c} {mask}").unwrap();
            }
        }
    }
    if let Some(path) = std::env::var_os("FSTAB_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn oneshot_timeout_is_per_service() {
    use std::time::Duration;
    for (val, seconds) in [
        ("1", Some(1)), ("20m", Some(1200)), ("1h", Some(3600)), ("1d", Some(86400)),
        ("0", None), ("-1", None), ("never", None), ("4294967296", None),
        ("18446744073709551615h", None),
    ] {
        let mut warnings = 0;
        let cfg = parse_config(
            &format!("[[service]]\nname=build\nexec=/build\noneshot_timeout={val}\n[[service]]\nname=check\nexec=/check\n"),
            |_| warnings += 1,
        );
        assert_eq!(cfg.services[0].oneshot_timeout, seconds.map(Duration::from_secs));
        assert_eq!(cfg.services[1].oneshot_timeout, None);
        assert_eq!(warnings, usize::from(seconds.is_none()));
    }
}

#[test]
fn ordered_units() {
    // Each position is absent, a, or b. Include two package files with
    // potentially identical names, then apply the administrator's file.
    let mut trace = String::new();
    for code in 0..81 {
        for mask in 0..4 {
            let enabled: Vec<_> = ["a", "b"]
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, s)| s.to_string())
                .collect();
            let mut cfg = Config::default();
            let mut chosen = Vec::new();
            for pos in 0..4 {
                let digit = code / 3usize.pow(pos) % 3;
                if digit == 0 {
                    continue;
                }
                let name = ["a", "b"][digit - 1].to_string();
                let exec = format!("{name}{pos}");
                let mut file = Config::default();
                file.services.push(ServiceConfig {
                    name: name.clone(),
                    exec: exec.clone(),
                    ..Default::default()
                });
                file.timers.push(TimerEntry {
                    name: name.clone(),
                    exec: exec.clone(),
                    ..Default::default()
                });
                if pos == 0 {
                    cfg = file;
                } else {
                    cfg.apply_units(file, &enabled);
                }
                if pos == 0 || enabled.contains(&name) {
                    chosen.push((name, exec));
                }
            }
            let services: Vec<_> = cfg.services.iter().map(|s| (&s.name, &s.exec)).collect();
            assert!(
                cfg.timers
                    .iter()
                    .map(|t| (&t.name, &t.exec))
                    .eq(services.iter().copied())
            );
            let mut names = Vec::new();
            for (name, _) in &chosen {
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            assert!(services.iter().map(|s| s.0).eq(names));
            for (name, exec) in services {
                assert_eq!(exec, &chosen.iter().rfind(|(n, _)| n == name).unwrap().1);
                trace.push_str(exec);
            }
            trace.push('\n');
        }
    }
    if let Some(path) = std::env::var_os("UNIT_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}
