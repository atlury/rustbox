//! Linux fstab fields and left-to-right mount option semantics.
use alloc::vec::Vec;

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_DIRSYNC: u64 = 128;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
const MS_LAZYTIME: u64 = 1 << 25;

pub fn decode(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, tail)) = rest.split_first() {
        rest = tail;
        if first == b'\\'
            && let [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                suffix @ ..,
            ] = tail
        {
            out.push((a - b'0') * 64 + (b - b'0') * 8 + (c - b'0'));
            rest = suffix;
        } else {
            out.push(first);
        }
    }
    out
}

#[derive(Default)]
pub struct Options {
    pub flags: u64,
    pub data: Vec<u8>,
    pub noauto: bool,
    pub nofail: bool,
    pub user: bool,
}

impl Options {
    pub fn extend(&mut self, options: &[u8]) {
        for item in options.split(|&c| c == b',') {
            let (set, clear) = match item {
                b"" | b"defaults" | b"_netdev" => continue,
                b"ro" => (MS_RDONLY, 0),
                b"rw" => (0, MS_RDONLY),
                b"nosuid" => (MS_NOSUID, 0),
                b"suid" => (0, MS_NOSUID),
                b"nodev" => (MS_NODEV, 0),
                b"dev" => (0, MS_NODEV),
                b"noexec" => (MS_NOEXEC, 0),
                b"exec" => (0, MS_NOEXEC),
                b"sync" => (MS_SYNCHRONOUS, 0),
                b"async" => (0, MS_SYNCHRONOUS),
                b"dirsync" => (MS_DIRSYNC, 0),
                b"noatime" => (MS_NOATIME, MS_STRICTATIME | MS_RELATIME),
                b"relatime" => (MS_RELATIME, MS_NOATIME | MS_STRICTATIME),
                b"strictatime" => (MS_STRICTATIME, MS_NOATIME | MS_RELATIME),
                b"atime" => (0, MS_NOATIME),
                b"nodiratime" => (MS_NODIRATIME, 0),
                b"diratime" => (0, MS_NODIRATIME),
                b"lazytime" => (MS_LAZYTIME, 0),
                b"nolazytime" => (0, MS_LAZYTIME),
                b"remount" => (MS_REMOUNT, 0),
                b"bind" => (MS_BIND, 0),
                b"rbind" => (MS_BIND | MS_REC, 0),
                b"noauto" | b"auto" => {
                    self.noauto = item == b"noauto";
                    continue;
                }
                b"nofail" | b"fail" => {
                    self.nofail = item == b"nofail";
                    continue;
                }
                b"user" | b"users" => {
                    self.user = true;
                    (MS_NOSUID | MS_NODEV | MS_NOEXEC, 0)
                }
                b"nouser" | b"nousers" => {
                    self.user = false;
                    continue;
                }
                b"owner" | b"group" => (MS_NOSUID | MS_NODEV, 0),
                b"noowner" | b"nogroup" => continue,
                _ => {
                    if !self.data.is_empty() {
                        self.data.push(b',');
                    }
                    self.data.extend(decode(item));
                    continue;
                }
            };
            self.flags = (self.flags & !clear) | set;
        }
    }
    pub fn readonly(&self) -> bool { self.flags & MS_RDONLY != 0 }
    pub fn bind(&self) -> bool {
        self.flags & MS_BIND != 0
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.bind()
            && self.flags & MS_REMOUNT == 0
            && (self.flags & !(MS_BIND | MS_REC) != 0 || !self.data.is_empty())
        {
            return Err("bind flags require a separate remount");
        }
        Ok(())
    }
}

pub fn source_path(source: &[u8]) -> Result<Vec<u8>, &'static str> {
    if let Some(i) = source.iter().position(|&b| b == b'=') {
        let dir = match &source[..i] {
            b"UUID" => b"by-uuid".as_slice(),
            b"LABEL" => b"by-label",
            b"PARTUUID" => b"by-partuuid",
            b"PARTLABEL" => b"by-partlabel",
            _ => return Ok(source.to_vec()),
        };
        let name = &source[i + 1..];
        if matches!(name, b"" | b"." | b"..") || name.contains(&b'/') {
            return Err("invalid device identifier");
        }
        return Ok([b"/dev/disk/", dir, b"/", name].concat());
    }
    Ok(source.to_vec())
}

pub struct Entry {
    pub source: Vec<u8>,
    pub target: Vec<u8>,
    pub kind: Vec<u8>,
    pub options: Options,
    pub pass: u32,
}

impl Entry {
    pub fn automatic(&self) -> bool {
        !self.options.noauto && self.kind != b"swap" && self.target != b"none"
    }
}

pub fn entries(data: &[u8]) -> impl Iterator<Item = Result<Entry, &'static str>> {
    data.split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|s| !s.is_empty() && !s.starts_with(b"#"))
        .map(|line| {
            let mut fields = line
                .split(u8::is_ascii_whitespace)
                .filter(|s| !s.is_empty())
                .take_while(|s| !s.starts_with(b"#"));
            let mut field = || fields.next().ok_or("incomplete fstab entry");
            let source = decode(field()?);
            let target = decode(field()?);
            let kind = decode(field()?);
            let mut options = Options::default();
            options.extend(field()?);
            let pass = fields
                .nth(1)
                .map(|s| {
                    core::str::from_utf8(s)
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .ok_or("invalid fstab pass number")
                })
                .transpose()?
                .unwrap_or(0);
            Ok(Entry {
                source,
                target,
                kind,
                options,
                pass,
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_options() {
        let mut o = Options::default();
        o.extend(b"suid,user,nouser,ro,rw,exec,dev,noauto,auto,size=4M,mode=755");
        assert_eq!(o.flags, MS_NOSUID);
        assert!(!o.user && !o.noauto);
        assert_eq!(o.data, b"size=4M,mode=755");
        o.extend(b"user,nosuid,suid");
        assert!(o.user);
        assert_eq!(o.flags, MS_NODEV | MS_NOEXEC);
    }
    #[test]
    fn parse_table() {
        let text = b"# storage\ntmpfs /a\\040b tmpfs noauto 0 0\n/dev/x /m ext4 rw 0 2 # ok\n";
        let mut it = entries(text);
        let m = it.next().unwrap().unwrap();
        assert_eq!(m.target, b"/a b");
        assert!(!m.automatic());
        assert_eq!(it.next().unwrap().unwrap().pass, 2);
        assert!(it.next().is_none());
        assert_eq!(decode(br"\377\134"), &[255, 92]);
        assert!(entries(b"a b").next().unwrap().is_err());
    }
}
