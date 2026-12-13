"""Compile the archived record writers in isolation and emit interoperability fixtures."""
from pathlib import Path
import subprocess, tempfile

root = Path(__file__).resolve().parents[2] / "backup/crates"
tar = (root / "rustbox-applets/src/tar.rs").read_text()
cpio = (root / "rustbox-applets/src/cpio.rs").read_text()
core = (root / "rustbox-core/src/archive_net_awk.rs").read_text()

def item(src, name):
    start = src.index(name)
    return src[start:src.index("\n}", start)+2] + "\n"

code = "use ustar_pad_blocks as padded_payload_bytes;\n"
code += item(core, "pub const fn ustar_pad_blocks")
for src, kind, names in [
    (tar, "Tar", "write_tar_octal_or_b256 write_tar_i64 stamp_tar_checksum encode_pax_record split_ustar_prefix emit_raw_block_entry encode_tar_entry"),
    (cpio, "Cpio", "pad4 major_num minor_num make_dev push_hex8 push_oct encode_cpio_record"),
]:
    code += "#[derive(Clone, Copy, PartialEq, Eq)]\n" + item(src, "enum "+kind+"Format")
    code += item(src, "struct "+kind+"Entry")
    code += "".join(item(src, "fn "+name+"(") for name in names.split())
code += r"""
fn main() {
    for (file,format) in [("old-gnu",TarFormat::Gnu), ("old-pax",TarFormat::Pax)] {
        let mut out = Vec::new();
        let mut e = TarEntry { name:vec![b'a';150],linkname:vec![],mode:0o644,uid:0,gid:0,
            uname:vec![],gname:vec![],size:3,mtime:0,typeflag:b'0',devmajor:0,devminor:0,data:b"abc".to_vec() };
        encode_tar_entry(&mut out,&e,format).unwrap();
        e.name=b"after".to_vec();
        encode_tar_entry(&mut out,&e,format).unwrap();
        out.extend_from_slice(&[0;1024]);
        std::fs::write(file,out).unwrap();
    }
    let mut out = Vec::new();
    for (ino,name) in [b"raw-\xff".as_slice(), b"after", b"TRAILER!!!"].iter().enumerate() {
        let e = CpioEntry {dev:0,ino:ino as u64+1,mode:0o100644,uid:0,gid:0,nlink:1,rdev_maj:0,
            rdev_min:0,mtime:0,name:name.to_vec(),data:if ino<2 {b"abc".to_vec()} else {vec![]},
            from_format:CpioFormat::Newc};
        encode_cpio_record(&mut out,&e,CpioFormat::Newc);
    }
    out.resize(out.len().next_multiple_of(512),0);
    std::fs::write("old-newc",out).unwrap();
}
"""
with tempfile.TemporaryDirectory() as work:
    exe = Path(work, "writers")
    subprocess.run(["rustc", "--edition=2024", "-Funsafe_code", "-Adead_code", "-", "-o", exe],
                   input=code.encode(), check=True)
    subprocess.run([exe], check=True)
names = b"a"*150 + b"\nafter\n"
for file in ["old-gnu", "old-pax"]:
    assert subprocess.check_output(["tar", "-tf", file]) == names
    assert subprocess.check_output(["tar", "-xOf", file]) == b"abcabc"
assert subprocess.check_output(["cpio", "-it"], input=Path("old-newc").read_bytes()) == b"raw-\xff\nafter\n"
print("Archived GNU, PAX and byte-preserving newc writers passed")
