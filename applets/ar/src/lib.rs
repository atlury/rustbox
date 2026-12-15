#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

use alloc::{string::String, vec::Vec};
use rustbox_core::{
    archive::{self, Archive, Member, SymbolIndex, MAX_BYTES as LIMIT},
    symbols::archive_index_symbols,
};
use rustbox_sys::{ArchiveSession, archive_session, write_fd};

#[inline]
fn hash_name(bytes: &[u8]) -> usize {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    (h ^ (h >> 32)) as usize
}

fn sorted_set<'a>(items: &[&'a [u8]]) -> Option<Vec<&'a [u8]>> {
    (items.len() > 8).then(|| {
        let mut set = items.to_vec();
        set.sort_unstable();
        set.dedup();
        set
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Operation {
    Replace,
    Append,
    Extract,
    Move,
    List,
}

struct Options {
    operation: Operation,
    index: Option<bool>,
    thin: bool,
    full_names: bool,
    before: bool,
    deterministic: bool,
}

fn options(raw: &[u8]) -> Result<Options, String> {
    let raw = raw.strip_prefix(b"-").unwrap_or(raw);
    let mut operation = None;
    let mut index = None;
    let mut thin = false;
    let mut full_names = false;
    let mut before = false;
    let mut deterministic = false;
    for &flag in raw {
        let candidate = match flag {
            b'r' => Some(Operation::Replace),
            b'q' => Some(Operation::Append),
            b'x' => Some(Operation::Extract),
            b'm' => Some(Operation::Move),
            b't' => Some(Operation::List),
            b's' => {
                index = Some(true);
                None
            }
            b'S' => {
                index = Some(false);
                None
            }
            b'T' => {
                thin = true;
                None
            }
            b'P' => {
                full_names = true;
                None
            }
            b'i' => {
                before = true;
                None
            }
            b'D' => {
                deterministic = true;
                None
            }
            b'c' | b'u' => None,
            _ => return Err("ar: unsupported option".into()),
        };
        if let Some(candidate) = candidate {
            if operation.is_some_and(|current| current != candidate) {
                return Err("ar: expected one operation".into());
            }
            operation = Some(candidate);
        }
    }
    // The archive writer always emits deterministic headers, so there is
    // no stored modification time to compare. Match GNU ar's default mode.
    if raw.contains(&b'u') {
        if operation != Some(Operation::Replace) || thin {
            return Err("ar: u requires regular archive replacement".into());
        }
        if deterministic {
            return Err("ar: u is incompatible with D".into());
        }
        write_fd(2, b"ar: `u' modifier ignored since `D' is the default (see `U')\n")?;
    }
    Ok(Options {
        operation: operation.ok_or("ar: missing operation")?,
        index,
        thin,
        full_names,
        before,
        deterministic,
    })
}

fn parsed_existing(session: &ArchiveSession) -> Result<Archive, String> {
    match session.existing(LIMIT)? {
        Some(file) => archive::parse(&file.bytes),
        None => Ok(Archive {
            indexed: false,
            members: Vec::new(),
        }),
    }
}

fn display_name(archive: &[u8], member: &[u8]) -> Vec<u8> {
    if member.starts_with(b"/") {
        return member.to_vec();
    }
    let end = archive
        .iter()
        .rposition(|&b| b == b'/')
        .map_or(0, |i| i + 1);
    let mut path = archive[..end].to_vec();
    path.extend_from_slice(member);
    path
}

fn incoming(session: &ArchiveSession, path: &[u8], thin: bool) -> Result<Vec<Member>, String> {
    if !thin {
        let name = path.rsplit(|&b| b == b'/').next().unwrap_or_default();
        let file = session.read_operand(path, LIMIT)?;
        return Ok(alloc::vec![Member {
            name: name.to_vec(),
            size: file.size,
            contents: Some(file.bytes)
        }]);
    }
    let (name, file) = session.read(path, LIMIT)?;
    if file.bytes.starts_with(b"!<thin>\n") {
        let mut archive = archive::parse(&file.bytes)?;
        for member in &mut archive.members {
            member.name = session.nested_name(&name, &member.name)?;
        }
        return Ok(archive.members);
    }
    if file.bytes == b"!<arch>\n" {
        return Ok(Vec::new());
    }
    if file.bytes.starts_with(b"!<arch>\n") {
        return Err("ar: regular archive input is outside the Kbuild profile".into());
    }
    Ok(alloc::vec![Member {
        name,
        size: file.size,
        contents: None,
    }])
}

fn build_index(session: &ArchiveSession, members: &[Member]) -> Result<SymbolIndex, String> {
    let mut result = SymbolIndex::default();
    for (member, item) in members.iter().enumerate() {
        let file;
        let contents = match &item.contents {
            Some(contents) => contents.as_slice(),
            None => {
                file = session.read_member(&item.name, LIMIT)?;
                &file.bytes
            }
        };
        let ordinal = u32::try_from(member).map_err(|_| "ar: symbol index exceeds memory budget")?;
        if archive_index_symbols(contents, ordinal, &mut result)?
            && result.names.len() > 128 * 1024 * 1024
        {
            return Err("ar: symbol names exceed 128 MiB".into());
        }
    }
    Ok(result)
}

fn write_archive(
    session: ArchiveSession,
    members: Vec<Member>,
    indexed: bool,
) -> Result<(), String> {
    let symbols = if indexed {
        build_index(&session, &members)?
    } else {
        SymbolIndex::default()
    };
    session.write(archive::write(members, &symbols, indexed)?)
}

fn replace(args: &[&[u8]], options: &Options, root: Option<&[u8]>) -> Result<(), String> {
    if options.thin && options.operation == Operation::Append {
        return Err("ar: quick append requires a regular archive".into());
    }
    if options.thin && (!options.full_names || !options.deterministic || options.index.is_none()) {
        return Err("ar: replacement requires the deterministic Kbuild thin profile".into());
    }
    if !options.thin && (options.full_names || options.before) {
        return Err("ar: unsupported regular archive modifiers".into());
    }
    let (&output, operands) = args.split_first().ok_or("ar: missing archive")?;
    let session = archive_session(output, root)?;
    let mut archive = parsed_existing(&session)?;
    if archive
        .members
        .first()
        .is_some_and(|m| m.contents.is_none() != options.thin)
    {
        return Err("ar: archive type mismatch".into());
    }
    // GNU ar matches each original occurrence at most once. Repeated new
    // operands therefore remain repeated members in their command order.
    // Quick append never replaces an existing member. Limit the search to
    // original members even for r, keeping new archives linear in input size.
    let original = if options.operation == Operation::Append { 0 } else { archive.members.len() };
    let cap = if original == 0 {
        0
    } else {
        (original.saturating_mul(2)).next_power_of_two().max(16)
    };
    let mask = cap.wrapping_sub(1);
    let mut buckets = alloc::vec![(u32::MAX, u32::MAX); cap];
    let mut tails = alloc::vec![u32::MAX; cap];
    let mut next_same = alloc::vec![u32::MAX; original];
    for idx in 0..original {
        let idx32 = u32::try_from(idx).map_err(|_| "ar: archive member table exceeds memory budget")?;
        let name = archive.members[idx].name.as_slice();
        let mut slot = hash_name(name) & mask;
        loop {
            let (rep, _) = buckets[slot];
            if rep == u32::MAX {
                buckets[slot] = (idx32, idx32);
                tails[slot] = idx32;
                break;
            }
            if archive.members[rep as usize].name == name {
                next_same[tails[slot] as usize] = idx32;
                tails[slot] = idx32;
                break;
            }
            slot = (slot + 1) & mask;
        }
    }
    let mut remaining = LIMIT;
    for &operand in operands {
        for member in incoming(&session, operand, options.thin)? {
            if let Some(bytes) = &member.contents {
                remaining = remaining.checked_sub(bytes.len()).ok_or("ar: members exceed 1 GiB")?;
            }
            let mut found = None;
            if cap != 0 {
                let name = member.name.as_slice();
                let mut slot = hash_name(name) & mask;
                loop {
                    let (rep, head) = buckets[slot];
                    if rep == u32::MAX {
                        break;
                    }
                    if archive.members[rep as usize].name == name {
                        if head != u32::MAX {
                            buckets[slot].1 = next_same[head as usize];
                            found = Some(head as usize);
                        }
                        break;
                    }
                    slot = (slot + 1) & mask;
                }
            }
            if let Some(position) = found {
                archive.members[position] = member;
            } else {
                archive.members.push(member);
            }
        }
    }
    let indexed = options.index.unwrap_or(true);
    write_archive(session, archive.members, indexed)
}

fn move_before(args: &[&[u8]], options: &Options, root: Option<&[u8]>) -> Result<(), String> {
    if !options.thin || !options.full_names || !options.before {
        return Err("ar: move requires mPiT".into());
    }
    let (&position, tail) = args.split_first().ok_or("ar: missing position member")?;
    let (&output, operands) = tail.split_first().ok_or("ar: missing archive")?;
    let session = archive_session(output, root)?;
    let archive = parsed_existing(&session)?;
    // A listing through an absolute archive path also spells relative members absolutely.
    let prefix = &output[..output.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1)];
    let locate = |operand: &[u8], selected: &[bool]| -> Result<Option<usize>, String> {
        let find = |name: &[u8]| {
            archive
                .members
                .iter()
                .enumerate()
                .position(|(i, member)| !selected[i] && member.name == name)
        };
        if operand.starts_with(b"/")
            && let Some(i) = find(operand)
        {
            return Ok(Some(i));
        }
        if let Some(i) = operand.strip_prefix(prefix).and_then(find) {
            return Ok(Some(i));
        }
        Ok(find(&session.operand_name(operand)?))
    };
    let mut selected = alloc::vec![false; archive.members.len()];
    let anchor = locate(position, &selected)?.ok_or("ar: position member was not found")?;
    let mut order = Vec::new();
    for &name in operands {
        let index = locate(name, &selected)?.ok_or("ar: member to move was not found")?;
        selected[index] = true;
        order.push(index);
    }
    let anchor_moved = selected[anchor];
    let at = if anchor_moved {
        archive.members.len() - selected.iter().filter(|&&moved| moved).count()
    } else {
        selected[..anchor].iter().filter(|&&moved| !moved).count()
    };
    let mut moved = Vec::new();
    for index in order {
        moved.push(archive.members[index].clone());
    }
    if anchor_moved {
        moved.reverse();
    }
    let mut remaining = archive
        .members
        .into_iter()
        .enumerate()
        .filter_map(|(index, member)| (!selected[index]).then_some(member))
        .collect::<Vec<_>>();
    remaining.splice(at..at, moved);
    let indexed = options.index.unwrap_or(true);
    write_archive(session, remaining, indexed)
}

/// Extract ordinary archive members in a fresh build directory. Validate
/// every name and the entire archive before creating the first output.
fn extract(args: &[&[u8]]) -> Result<(), String> {
    use rustbox_sys::primitives::{Pieces, read_limited};
    let (&input, selected) = args.split_first().ok_or("ar: missing archive")?;
    let (reader, directory) = Pieces::contexts(input, b"", true)?;
    let bytes = read_limited(reader, LIMIT).map_err(|_| "ar: cannot read archive within 1 GiB")?;
    if !bytes.starts_with(b"!<arch>\n") {
        return Err("ar: extraction requires a regular GNU archive".into());
    }
    let sel_set = sorted_set(selected);
    let mut names = Vec::new();
    let mut files = Vec::new();
    archive::walk(&bytes, &mut |_, name, _, contents| {
        if matches!(name, b"" | b"." | b"..")
            || name.len() > 255
            || name.contains(&0)
            || name.contains(&b'/')
        {
            return Err("ar: extraction requires distinct leaf names".into());
        }
        names.push(name);
        let hit = if selected.is_empty() {
            true
        } else if let Some(ref set) = sel_set {
            set.binary_search(&name).is_ok()
        } else {
            selected.contains(&name)
        };
        if hit {
            files.push((name, contents.ok_or("ar: missing member data")?));
        }
        Ok(())
    })?;
    names.sort_unstable();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return Err("ar: extraction requires distinct leaf names".into());
    }
    if selected.iter().any(|name| names.binary_search(name).is_err()) {
        return Err("ar: member not found".into());
    }
    for (name, data) in files {
        let file = directory.create_new(name)?;
        let id = file.identity()?;
        if let Err(e) = file.write(data).and_then(|_| file.finish()) {
            directory.remove(name, id)?;
            return Err(e);
        }
    }
    Ok(())
}

fn list(args: &[&[u8]], root: Option<&[u8]>) -> Result<(), String> {
    let (&input, selected) = args.split_first().ok_or("ar: missing archive")?;
    let data = if let Some(root) = root {
        rustbox_sys::rooted_input(input, root, LIMIT)?
    } else {
        rustbox_sys::elf_input(input)?
    };
    let sel_set = sorted_set(selected);
    let mut output = Vec::new();
    archive::walk(&data, &mut |_, name, _, contents| {
        let display;
        let name = if contents.is_some() {
            name
        } else {
            if root.is_none() && name.split(|&b| b == b'/').any(|p| p == b"..") {
                return Err("ar: parent paths are forbidden in thin archives".into());
            }
            display = display_name(input, name);
            &display
        };
        let hit = if selected.is_empty() {
            true
        } else if let Some(ref set) = sel_set {
            set.binary_search(&name).is_ok()
        } else {
            selected.contains(&name)
        };
        if hit {
            output.extend_from_slice(name);
            output.push(b'\n');
        }
        Ok(())
    })?;
    write_fd(1, &output)
}

pub fn run(args: &[&[u8]]) -> Result<(), String> {
    let (root, args) = match args {
        [b"--build-root", root, rest @ ..] => (Some(*root), rest),
        _ => (None, args),
    };
    let (&flags, rest) = args.split_first().ok_or("ar: missing options")?;
    let options = options(flags)?;
    if options.operation == Operation::Extract && (root.is_some() || flags.strip_prefix(b"-").unwrap_or(flags) != b"x") {
        return Err("ar: extraction requires plain x".into());
    }
    match options.operation {
        Operation::Replace | Operation::Append => replace(rest, &options, root),
        Operation::Move => move_before(rest, &options, root),
        Operation::List => list(rest, root),
        Operation::Extract => extract(rest),
    }
}

pub fn ranlib(args: &[&[u8]]) -> Result<(), String> {
    let mut touch = false;
    let mut deterministic = true;
    let mut files = Vec::new();
    let mut options = true;
    for &arg in args {
        match arg {
            b"--" if options => options = false,
            [b'-', flags @ ..] if options && !flags.is_empty() => {
                for &flag in flags {
                    match flag {
                        b'D' => deterministic = true,
                        b'U' => deterministic = false,
                        b't' => touch = true,
                        _ => return Err("ranlib: unsupported option".into()),
                    }
                }
            }
            [b'-', ..] if options => return Err("ranlib: unsupported option".into()),
            _ => files.push(arg),
        }
    }
    if files.is_empty() {
        return Err("ranlib: expected an archive".into());
    }
    let stamp = if deterministic {
        0
    } else {
        rustbox_sys::unix_time()?
    };
    rustbox_sys::rewrite::each(&files, |file| {
        rustbox_sys::rewrite::file(file, file, true, |data, members| {
            if !data.starts_with(b"!<arch>\n") && !data.starts_with(b"!<thin>\n") {
                return Err("expected GNU archive".into());
            }
            let mut bytes = if touch {
                data.to_vec()
            } else {
                archive::reindex(data, |name| members.read(name))?
            };
            if touch || (!deterministic && bytes.get(8..10) == Some(b"/ ")) {
                archive::stamp_index(&mut bytes, stamp)?;
            }
            Ok((bytes, false))
        })
    })
}
