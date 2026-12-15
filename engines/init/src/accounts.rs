//! Plan service identities in memory. The caller publishes only a complete plan.
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Accounts {
    pub passwd: String,
    pub group: String,
    pub shadow: String,
    pub gshadow: String,
}

pub fn valid_name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && matches!(s.as_bytes()[0], b'a'..=b'z' | b'A'..=b'Z' | b'_')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn record<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find(|row| row.split(':').next() == Some(key))
}

fn id(text: &str, key: &str) -> Option<u32> {
    record(text, key)?.split(':').nth(2)?.parse().ok()
}

fn set_insert<T: Ord>(v: &mut Vec<T>, x: T) -> bool {
    match v.binary_search(&x) {
        Ok(_) => false,
        Err(i) => {
            v.insert(i, x);
            true
        }
    }
}

fn ids(text: &str, field: usize) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for row in text.lines().filter(|s| !s.is_empty() && !s.starts_with('#')) {
        let v = row
            .split(':')
            .nth(field)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| String::from("malformed account ID"))?;
        set_insert(&mut out, v);
    }
    Ok(out)
}

fn member(text: &mut String, group: &str, user: &str) -> Result<(), String> {
    let row = record(text, group).ok_or("unknown group")?;
    let members = row.rsplit(':').next().unwrap_or("");
    if !members.split(',').any(|m| m == user) {
        let need_comma = !members.is_empty();
        let offset = (row.as_ptr() as usize - text.as_ptr() as usize) + row.len();
        if need_comma {
            text.insert(offset, ',');
            text.insert_str(offset + 1, user);
        } else {
            text.insert_str(offset, user);
        }
    }
    Ok(())
}

impl Accounts {
    pub fn free_login_id(&self) -> Result<u32, String> {
        let mut used = ids(&self.passwd, 2)?;
        for id in ids(&self.passwd, 3)?.into_iter().chain(ids(&self.group, 2)?) {
            set_insert(&mut used, id);
        }
        (1000..=60000)
            .find(|id| used.binary_search(id).is_err())
            .ok_or("no free login ID".into())
    }

    pub fn plan(mut self, declarations: &str) -> Result<Self, String> {
        // A malformed input database must not be mistaken for a free slot.
        for (text, fields) in [
            (&self.passwd, 7),
            (&self.group, 4),
            (&self.shadow, 9),
            (&self.gshadow, 4),
        ] {
            let mut seen = Vec::new();
            if text.contains(['\r', '\0']) {
                return Err("invalid database byte".into());
            }
            for row in text
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                if row.split(':').count() != fields
                    || row.starts_with(':')
                    || !set_insert(&mut seen, row.split(':').next().unwrap_or(""))
                {
                    return Err("malformed account record".into());
                }
            }
        }
        let mut users = ids(&self.passwd, 2)?;
        let mut groups = ids(&self.group, 2)?;
        for id in ids(&self.passwd, 3)? {
            set_insert(&mut groups, id);
        }
        let mut resumed = Vec::new();
        let mut pending = Vec::new();
        for line in declarations
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let fields = crate::parse_exec_argv(line)?;
            if fields.len() < 2
                || !valid_name(&fields[1])
                || fields
                    .iter()
                    .any(|s| s.contains(':') || s.chars().any(char::is_control))
            {
                return Err("invalid service account field".into());
            }
            let key = &fields[1];
            let user = match fields[0].as_str() {
                "u" if fields.len() <= 6 => true,
                "g" if fields.len() <= 3 => false,
                "m" if fields.len() == 3 && valid_name(&fields[2]) => {
                    pending.push(fields);
                    continue;
                }
                _ => return Err("unsupported service account declaration".into()),
            };
            let field = |i: usize| fields.get(i).map(String::as_str).filter(|s| *s != "-");
            let requested = field(2)
                .map(|s| s.parse::<u32>())
                .transpose()
                .map_err(|_| "invalid service ID")?;
            if matches!(requested, Some(0 | u32::MAX)) {
                return Err("reserved service ID".into());
            }
            let comment = field(3).unwrap_or("");
            let home = field(4).unwrap_or("/");
            let shell = field(5).unwrap_or("/sbin/nologin");
            for path in [home, shell] {
                if !path.starts_with('/') || path.split('/').any(|part| part == "..") {
                    return Err("invalid service path".into());
                }
            }
            let table = if user { &self.passwd } else { &self.group };
            if record(table, key).is_some() {
                let actual = id(table, key).ok_or("malformed service ID")?;
                if requested.is_some_and(|v| v != actual) {
                    return Err("conflicting service ID".into());
                }
                continue;
            }
            let primary = id(&self.group, key);
            if matches!(primary, Some(0 | u32::MAX)) {
                return Err("reserved primary group".into());
            }
            let available = |n| {
                (!user || users.binary_search(&n).is_err())
                    && (primary.is_some() || groups.binary_search(&n).is_err())
            };
            let n = if let Some(n) = requested {
                if !available(n) {
                    return Err("service ID already assigned".into());
                }
                n
            } else {
                primary
                    .filter(|n| (100..=999).contains(n) && available(*n))
                    .or_else(|| (100..=999).find(|&v| available(v)))
                    .ok_or("no free system ID")?
            };
            if primary.is_none() {
                set_insert(&mut groups, n);
                let locked = format!("{key}:!::");
                match record(&self.gshadow, key) {
                    None => append(&mut self.gshadow, &locked),
                    Some(row) if row.starts_with(&locked) => resumed.push(key.clone()),
                    _ => return Err("conflicting group shadow record".into()),
                }
                append(&mut self.group, &format!("{key}:x:{n}:"));
            }
            if user {
                let locked = format!("{key}:!:0:0:99999:7:::");
                match record(&self.shadow, key) {
                    None => append(&mut self.shadow, &locked),
                    Some(row) if row == locked => (),
                    _ => return Err("conflicting user shadow record".into()),
                }
                set_insert(&mut users, n);
                let gid = primary.unwrap_or(n);
                append(
                    &mut self.passwd,
                    &format!("{key}:x:{n}:{gid}:{comment}:{home}:{shell}"),
                );
            }
        }
        for fields in pending {
            let (u, g) = (&fields[1], &fields[2]);
            if id(&self.passwd, u).is_none() || id(&self.group, g).is_none() {
                return Err("unknown service account or group".into());
            }
            member(&mut self.group, g, u)?;
            if record(&self.gshadow, g).is_some() {
                member(&mut self.gshadow, g, u)?;
            }
        }
        // A staged group shadow from a prior boot must agree with the planned members.
        for key in resumed {
            let members = |text| record(text, &key).and_then(|r| r.rsplit(':').next());
            if members(&self.group) != members(&self.gshadow) {
                return Err("conflicting group membership".into());
            }
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountRow<'a> {
    pub name: &'a [u8],
    pub uid: u32,
    pub gid: u32,
    pub dir: &'a [u8],
    pub shell: &'a [u8],
}

pub fn lookup_passwd<'a>(passwd: &'a str, user: &str) -> Option<AccountRow<'a>> {
    let row = passwd
        .lines()
        .find(|l| !l.is_empty() && !l.starts_with('#') && l.split(':').next() == Some(user))?;
    let mut f = row.split(':');
    let name = f.next()?.as_bytes();
    let _pw = f.next()?;
    let uid = f.next()?.parse().ok()?;
    let gid = f.next()?.parse().ok()?;
    let _gecos = f.next().unwrap_or("");
    let dir = f.next().unwrap_or("").as_bytes();
    let shell = f.next().unwrap_or("").as_bytes();
    Some(AccountRow { name, uid, gid, dir, shell })
}

pub fn user_groups(group_text: &str, user: &str, primary_gid: u32) -> Vec<u32> {
    let mut gids = alloc::vec![primary_gid];
    for row in group_text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut f = row.split(':');
        let (Some(_), Some(_), Some(gid_s)) = (f.next(), f.next(), f.next()) else { continue };
        let Ok(gid) = gid_s.parse::<u32>() else { continue };
        let members = f.next().unwrap_or("");
        if gid != primary_gid && members.split(',').any(|m| m == user) && !gids.contains(&gid) {
            gids.push(gid);
        }
    }
    gids
}

fn append(text: &mut String, row: &str) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    let _ = writeln!(text, "{row}");
}
