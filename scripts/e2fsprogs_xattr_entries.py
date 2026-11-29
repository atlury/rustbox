"""Move the two pinned E2fsprogs attribute header walks to checked offsets."""
# SPDX-License-Identifier: LGPL-2.0-only
from hashlib import sha256
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest
from e2fsprogs_acl_bytes import UPSTREAM
from prune_private_inlines import POINTER

HELPER = ROOT / "compat/e2fsprogs/xattr_entries.rs"
FUNCTION = b'unsafe extern "C" fn read_xattrs_from_buffer('
ORIGINAL = "26efa0f51275e98744560ca064cc8081d714dd9fa8e69242bd30f9d6517b45c9"
CANONICAL = {"ext_attr.c": "8b875e69b1d277df0997159fb31130982e5e3fed517b9b6154544b1812276356",
             "ext2_ext_attr.h": "b08df2d4a184243e5554e0a30ebbe24ab11a5fffee22e71bcea3aa8ea60c3ee7"}


def rewrite(body):
    # The public C library passes value_start at the inode attribute start or
    # block header. Its allocation, error paths and hash callbacks stay intact.
    if sha256(body).hexdigest() != ORIGINAL:
        raise ValueError("unrecognized translated E2fsprogs xattr reader")
    def replace_span(data, start, end, replacement):
        a = data.index(start)
        b = data.index(end, a)
        return data[:a] + replacement + data[b:]

    body = replace_span(body, b"    let mut entry:", b"    let mut prefix:", b"")
    body = body.replace(b"    let mut remain: ::core::ffi::c_uint = 0;\n", b"")
    body = replace_span(body, b"    let mut values_size:", b"        if (*handle).count", b"""    const _: [(); 16] = [(); ::core::mem::size_of::<ext2_ext_attr_entry>()];
    let start = entries.cast::<::core::ffi::c_char>().offset_from(value_start) as i64;
    let values_size = (i64::from(storage_size) + start) as ::core::ffi::c_uint;
    let bytes = entries.cast::<u8>();
    let end = match xattr_entries_end(storage_size as usize, |offset| {
        // The C caller provides a storage_size-byte region. Only read a header
        // when at least 16 bytes remain, without inspecting names or padding.
        unsafe { bytes.add(offset).cast::<[u8; 4]>().read_unaligned() }
    }) {
        Some(end) => end,
        None => return EXT2_ET_EA_BAD_NAME_LEN,
    };
    let first_value = start + end as i64 + 4;
    let mut offset = 0;
    let mut remain = storage_size;
    while remain >= 16 && offset < end {
        let entry = unsafe { bytes.add(offset).cast::<ext2_ext_attr_entry>() };
        let width = xattr_entry_width(unsafe { (*entry).e_name_len });
""")
    body = replace_span(body, b"        remain = (remain as", b"        prefix = find_ea_prefix(",
                        b"        remain = remain.wrapping_sub(width as ::core::ffi::c_uint);\n")
    body = replace_span(body, b"                && value_start\n", b"            {\n",
                        b"                && i64::from((*entry).e_value_offs) < first_value\n")
    return replace_span(body, b"        entry = (entry as", b"    }\n    return 0",
                        b"        offset += width;\n")


def substitute(crate, sources):
    if any(digest(UPSTREAM / name) != pin for name, pin in CANONICAL.items()):
        raise ValueError("unexpected E2fsprogs xattr source or header")
    changes, gains = {}, {}
    for name, checksum in sources.items():
        if Path(name).name != "ext_attr.rs":
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError("changed E2fsprogs compiler input")
        if data.count(FUNCTION) != 1:
            continue
        a = data.index(FUNCTION)
        b = data.index(b"\n}", a) + 2
        original = data[a:b]
        if sha256(original).hexdigest() != ORIGINAL:
            continue
        if b"fn xattr_entries_end(" in data or b"fn xattr_entry_width(" in data:
            raise ValueError("xattr helper already present")
        body = rewrite(original)
        padding = original.count(b"\n") - body.count(b"\n")
        if padding < 0:
            raise ValueError("xattr walker would move neighboring source locations")
        new = data[:a] + body + b"\n" * padding + data[b:] + b"\n" + HELPER.read_bytes()
        gain = len(POINTER.findall(data)) - len(POINTER.findall(new))
        if gain <= 0:
            raise ValueError("expected fewer raw pointer types in the xattr walker")
        changes[name], gains[name] = new, gain
    return changes, dict(gains=gains, original_function_sha256=ORIGINAL, canonical_sha256=CANONICAL,
                         helper_sha256=digest(HELPER), raw_pointer_types_removed=sum(gains.values()))
