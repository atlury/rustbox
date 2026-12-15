use rustbox_init_core::accounts::Accounts;

const RULES: &str = r#"
m worker shared
g shared 100
u worker - "Build service" /var/lib/worker /bin/false
m worker shared
u other 104 "" - -
"#;

#[test]
fn order_defaults_and_retry() {
    let full = Accounts::default().plan(RULES).unwrap();
    assert_eq!(
        full.passwd,
        "worker:x:101:101:Build service:/var/lib/worker:/bin/false\nother:x:104:104::/:/sbin/nologin\n"
    );
    assert_eq!(
        full.group,
        "shared:x:100:worker\nworker:x:101:\nother:x:104:\n"
    );
    assert_eq!(full.gshadow, "shared:!::worker\nworker:!::\nother:!::\n");
    assert_eq!(
        full.shadow,
        "worker:!:0:0:99999:7:::\nother:!:0:0:99999:7:::\n"
    );
    // Replay an interruption after each rename, including a complete prior boot.
    for n in 0..=4 {
        let mut disk = Accounts::default();
        if n > 0 {
            disk.gshadow = full.gshadow.clone();
        }
        if n > 1 {
            disk.group = full.group.clone();
        }
        if n > 2 {
            disk.shadow = full.shadow.clone();
        }
        if n > 3 {
            disk.passwd = full.passwd.clone();
        }
        assert_eq!(disk.plan(RULES).unwrap(), full);
    }
}

#[test]
fn independent_uid_and_existing_primary() {
    let mut db = Accounts::default();
    db.group = "service:x:700:".into();
    db.passwd = "other:x:99999:44::/:/bin/false".into();
    let db = db.plan("u service 220\nu fresh -").unwrap();
    assert_eq!(
        db.passwd,
        "other:x:99999:44::/:/bin/false\nservice:x:220:700::/:/sbin/nologin\nfresh:x:100:100::/:/sbin/nologin\n"
    );
}

#[test]
fn no_reuse_on_exhaustion() {
    let mut db = Accounts::default();
    for n in 100..=999 {
        db.group.push_str(&format!("g{n}:x:{n}:\n"));
    }
    assert!(db.plan("u new -").is_err());
}

#[test]
fn invalid_batches() {
    for line in [
        "u -",
        "g 100",
        "u user ab",
        "u user 0",
        "g staff 4294967295",
        "u new 100 a:b",
        "u bad - '' ../dir",
        "u bad - 'unclosed",
        "m ghost team",
        "g first 300\ng second 300",
        "u a 101\nu b 101",
        "u a 101\nu a 102",
        "g a 100\nu b 100",
        "m a",
        "unknown a",
    ] {
        assert!(Accounts::default().plan(line).is_err(), "{line}");
    }
    for row in ["broken", "bad:x:q:", "a:x:1:\na:x:2:"] {
        let mut db = Accounts::default();
        db.group = row.into();
        assert!(db.plan("u other").is_err());
    }
}

#[test]
fn reject_orphan_members_and_keep_primary_ids_reserved() {
    let mut db = Accounts::default();
    db.gshadow = "build:!::other\n".into();
    assert!(db.plan("g build 101").is_err());
    let mut db = Accounts::default();
    db.passwd = "first:x:500:100::/:/bin/false\n".into();
    let db = db.plan("u new -").unwrap();
    assert_eq!(db.group, "new:x:101:\n");
}

#[test]
fn allocation_trace() {
    let mut trace = String::new();
    for mask in 0..256u32 {
        let mut db = Accounts::default();
        for bit in 0..8 {
            if mask & (1 << bit) == 0 {
                continue;
            }
            let n = 100 + bit;
            // Exercise all three sources of reservations independently.
            match bit % 3 {
                0 => db.group.push_str(&format!("g{n}:x:{n}:\n")),
                1 => db
                    .passwd
                    .push_str(&format!("u{n}:x:{n}:42::/:/bin/false\n")),
                _ => db
                    .passwd
                    .push_str(&format!("u{n}:x:{}:{n}::/:/bin/false\n", n + 900)),
            }
        }
        let db = db.plan("u worker -").unwrap();
        let row = db.passwd.lines().last().unwrap();
        let fields: Vec<_> = row.split(':').collect();
        assert_eq!(fields[0], "worker");
        let uid = fields[2].parse::<u32>().unwrap();
        assert_eq!(uid, 100 + mask.trailing_ones());
        assert_eq!(fields[2], fields[3]);
        assert!(db.group.ends_with(&format!("worker:x:{uid}:\n")));
        trace.push_str(&format!("{mask} {uid}\n"));
    }
    if let Some(path) = std::env::var_os("ACCOUNT_TRACE") {
        std::fs::write(path, trace).unwrap();
    }
}

#[test]
fn lookup_passwd_and_supplemental_groups() {
    let pw = "# comment\nroot:x:0:0:root:/root:/bin/sh\nalice:x:1001:1001:Alice:/home/alice:/bin/sh\n";
    let gr = "wheel:x:10:root,alice\nalice:x:1001:\naudio:x:29:bob,alice,carol\n";
    let row = rustbox_init_core::accounts::lookup_passwd(pw, "alice").unwrap();
    assert_eq!((row.uid, row.gid, row.dir, row.shell), (1001, 1001, &b"/home/alice"[..], &b"/bin/sh"[..]));
    assert!(rustbox_init_core::accounts::lookup_passwd(pw, "missing").is_none());
    assert_eq!(rustbox_init_core::accounts::user_groups(gr, "alice", 1001), vec![1001, 10, 29]);
}
