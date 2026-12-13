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
