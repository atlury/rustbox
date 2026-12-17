// Standalone Linux test linked against the release rustbox_init_core rlib.
use rustbox_init_core::{*, accounts::Accounts, cron::CronMask, fstab::Options};

fn logger_graphs() {
    let levels = ["sysinit", "boot", "default"];
    for mut code in 0..27*64*8 {
        let mut svcs = Vec::new();
        let mut reach = [[false; 3]; 3];
        for i in 0..3 {
            let (level, dest, active) = (code % 3, code / 3 % 4, code / 12 % 2 == 0);
            code /= 24;
            svcs.push(ServiceConfig {
                name: i.to_string(), log_service: Some(dest.to_string()),
                runlevel: levels[level].into(), disabled_by_default: !active,
                ..Default::default()
            });
            reach[i][i] = true;
            if active && dest < 3 { reach[i][dest] = true; }
        }
        for k in 0..3 {
            for i in 0..3 {
                for j in 0..3 { reach[i][j] |= reach[i][k] && reach[k][j]; }
            }
        }
        let ranks: Vec<_> = (0..3).map(|j| {
            (0..3).filter(|&i| i == j || (!svcs[j].disabled_by_default && reach[i][j]))
                .map(|i| levels.iter().position(|&r| svcs[i].runlevel == r).unwrap()).min().unwrap()
        }).collect();
        promote_logger_runlevels(&mut svcs);
        for i in 0..3 { assert_eq!(svcs[i].runlevel, levels[ranks[i]]); }
        let copy = svcs.clone();
        promote_logger_runlevels(&mut svcs);
        assert_eq!(svcs, copy);
    }
}

fn schedules() {
    // UTC, minute zero on 1970-01-01 was a Thursday.
    for day in ["*", "1,15", "20-24"] {
        for weekday in ["*", "0", "7", "1-5"] {
            let cron = CronMask::parse_five_fields(["3-56/7", "1,21", day, "*", weekday]).unwrap();
            let mut next = None;
            for minute in (0..31*1440u64).rev() {
                let (d, w, h, m) = (minute/1440+1, (minute/1440+4)%7, minute/60%24, minute%60);
                if let Some(t) = next {
                    assert_eq!(cron.next_after(minute*60 + minute%60), Some(t));
                }
                let dom = match day { "*" => true, "1,15" => d == 1 || d == 15, _ => (20..=24).contains(&d) };
                let dow = match weekday { "*" => true, "1-5" => (1..=5).contains(&w), _ => w == 0 };
                let ok = (if day == "*" || weekday == "*" { dom && dow } else { dom || dow })
                    && (h == 1 || h == 21) && m%7 == 3 && m <= 56;
                assert_eq!(cron.matches(1970,1,d as u8,h as u8,m as u8,w as u8),ok);
                if ok { next = Some(minute*60); }
            }
        }
    }
    for bad in ["", "3,,4", "*/0", "2-1", "60", "0-60", "256"] {
        assert!(CronMask::parse_five_fields([bad,"*","*","*","*"]).is_err());
    }
}

fn mounts() {
    for n in 0..=255u8 {
        assert_eq!(fstab::decode(format!("a\\{n:03o}z").as_bytes()), [b'a',n,b'z']);
    }
    let words = ["ro","rw","sync","async","noauto","auto","nofail","fail"];
    for mut i in 0..8usize.pow(5) {
        let mut items = Vec::new();
        for _ in 0..5 { items.push(words[i%8]); i /= 8; }
        let mut opts = Options::default();
        opts.extend(items.join(",").as_bytes());
        for (pair, got) in words.chunks(2).zip([opts.readonly(), opts.flags & 16 != 0, opts.noauto, opts.nofail]) {
            assert_eq!(got, items.iter().rev().find(|s| pair.contains(s)) == Some(&pair[0]));
        }
    }
    let e = fstab::entries(b"# comment\n\nLABEL=foo /x\\040y ext4 defaults 0 2\n").next().unwrap().unwrap();
    assert_eq!(e.target, b"/x y");
    assert_eq!(fstab::source_path(b"LABEL=foo").unwrap(), b"/dev/disk/by-label/foo");
    let mut opts = Options::default();
    opts.extend(b"bind,ro");
    assert!(opts.validate().is_err());
    opts.extend(b"remount");
    assert!(opts.validate().is_ok());
}

fn main() {
    schedules();
    mounts();
    logger_graphs();
    let decl = "g staff 105\nu worker -\nm worker staff";
    let plan = Accounts::default().plan(decl).unwrap();
    assert_eq!(plan.free_login_id().unwrap(),1000);
    assert_eq!(accounts::user_groups(&plan.group,"worker",100),[100,105]);
    let before = format!("{plan:?}");
    assert_eq!(before,format!("{:?}",plan.plan(decl).unwrap()));
    let mut warn = 0;
    let mut cfg = parse_config("[commit]\nbackup_limit=x\n[[service]]\nname=s\nrestart_delay=x\nrestart_max_delay=x\n[[service]]\nname=.bad", |_| warn += 1);
    assert_eq!((warn,cfg.services.len(),cfg.commit_backup_limit),(4,1,3));
    assert_eq!((cfg.services[0].restart_delay,cfg.services[0].restart_max_delay),(1,60));
    cfg.apply_units(parse_config("[[service]]\nname=s\nexec=replace\n[[timer]]\nname=unused", |_| panic!()), &["s".into()]);
    assert_eq!(cfg.services[0].exec, "replace");
    assert!(cfg.timers.is_empty());
    assert_eq!(parse_exec_argv("a '' 'b c'").unwrap(), ["a","","b c"]);
    assert!(parse_exec_argv("'").is_err());
    for n in 0..=32 {
        assert_eq!(parse_down_signal(&n.to_string()), (1..=31).contains(&n).then_some(n));
    }
    for (mul,suffix) in [(1,"s"),(60,"m"),(3600,"h"),(86400,"d")] {
        for n in [0,1,u64::MAX/mul,u64::MAX/mul+u64::from(mul>1),u64::MAX] {
            assert_eq!(parse_duration(&format!("{n}{suffix}")).map(|d| d.as_secs()), n.checked_mul(mul).filter(|&x| x>0));
        }
    }
    // Only status persists across datagrams. Select the last valid PID
    // and status independently of the parser's forward traversal.
    let fields = ["", "READY=1", "READY=10", "MAINPID=22", "MAINPID=bad",
                  "MAINPID= 33 ", "STATUS=busy", "STATUS="];
    let mut state = Notification::default();
    let mut status = None;
    for code in 0..4096 {
        let words = [0,3,6,9].map(|shift| fields[(code >> shift) & 7]);
        let pid = words.iter().rev().find_map(|w| match *w {
            "MAINPID=22" => Some(22), "MAINPID= 33 " => Some(33), _ => None,
        });
        status = words.iter().rev().find_map(|w| w.strip_prefix("STATUS=")).or(status);
        let msg = words.join(if code % 2 == 0 { "\r\n" } else { "\n" });
        assert_eq!(state.receive(&msg), (words.contains(&"READY=1"), pid));
        assert_eq!(state.status.as_deref(), status);
    }
    println!("INIT_CONFIG_OK");
}
