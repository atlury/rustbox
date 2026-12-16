"""Block digests, file metadata, byte records and archive streams."""
from math import isqrt
from abi import graph
from values import bodies
import re
from graph_group import certify, check_layouts


def constants(text):
    # Integer arithmetic avoids floating-point error in the low bits.
    primes = [n for n in range(2, 410) if all(n % p for p in range(2, isqrt(n)+1))]

    def cube(p):
        n = p << 192
        v = 0
        for shift in reversed(range(67)):
            x = v + (1 << shift)
            if x**3 <= n:
                v = x
        if not v**3 <= n < (v+1)**3:
            raise ValueError("cube root")
        return v % (1 << 64)

    k = [cube(p) for p in primes[:80]]
    h = [isqrt(p << 128) % (1 << 64) for p in primes[:16]]
    expected = dict(K512=k, K256=[v >> 32 for v in k[:64]], H512=h[:8], H384=h[8:],
                    H256=[v >> 32 for v in h[:8]], H224=[v % (1 << 32) for v in h[8:]])
    for key, values in expected.items():
        body, = re.findall(r"^const " + key + r": \[u\d+; \d+\] = \{(.*?)^\}", text, re.M | re.S)
        if [int(x) for x in re.findall(r"const (\d+)_u\d+", body)] != values:
            raise ValueError(key)


def metadata(rows):
    for key, name in (("blockSize", "BLOCK_SIZE"), ("fsBlockSize", "FSBLOCKSIZE"),
                      ("fsSize", "FSSIZE"), ("fsLast", "FSLASTBLOCK")):
        body = rows[key]
        actual, = re.findall(r'const b"([A-Z_]+)"', body)
        cached, = re.findall(r"TagBuilder::assign\(move _1, move _4, move _5, const (\w+)\)", body)
        if (actual, cached) != (name, "true" if key == "blockSize" else "false"):
            raise ValueError(key)
    # First fixed-size read of each header, with byte offsets from the image base.
    for key, addr, size in (("btrfs", 65536, 4096), ("squashfs", 0, 48), ("erofs", 1024, 128),
                            ("ext", 1024, 1024), ("f2fs", 1024, 1148), ("ntfs", 0, 84),
                            ("xfs", 0, 264), ("vfat", 0, 512), ("exfat", 0, 512),
                            ("bitlocker", 0, 512), ("iso", 32769, 5)):
        read = re.search(r"(_\d+) = \[const 0_u8; (\d+)\]; (_\d+) = &mut \1; "
                         r"(_\d+) = copy \3 as &mut \[u8\] \(PointerCoercion\(Unsize, Implicit\)\); "
                         r"_\d+ = blkid_superblocks::read_buf::<[^;]+?>\((?:copy|move) _\d+, "
                         r"const (\d+)_u64, (?:copy|move) \4\)", rows[key])
        if not read or (int(read[5]), int(read[2])) != (addr, size):
            raise ValueError(key)


def validate(arch, files, out):
    crates = ("rustbox_primitive_core",)
    path, = [p for p in files if p.name.startswith("rustbox_primitive_core-")]
    constants(path.read_text())
    check_layouts(arch, out, crates, {
        "digest::Sha256Core": "named state buf len total_bytes",
        "digest::Sha512Core": "named state buf len total_bytes",
        "digest::Sha224": "named inner",
        "digest::Sha256": "named inner",
        "digest::Sha384": "named inner",
        "digest::Sha512": "named inner",
        "mode::ModeChange": "named op flag affected value mentioned",
        "acl_xattr::PosixAclEntry": "named tag perm id",
        "dns::ResolvConf": "named nameservers search ndots",
        "dns::Record": "named owner ttl answer",
        "randint::RandintState": "named randnum randmax",
        "blkid_superblocks::ProbedSuperblock": "named usage fs_type magic_offset magic_bytes label uuid block_size tolerant tags",
        "blkid_superblocks::TagBuilder": "named tags label uuid block_size",
    })
    names = ("blocks md5 md5Step sha1 sha1Step sha256 sha512 update256 finish256 update512 finish512 xxh "
             "round merge sha3 absorb squeeze blake mix blakeBlock sm3 sm3Step modeCompile modeAdjust device "
             "permission decodeAcl encodeAcl aclMask modeAcl quoteAttr quotePath unquote value ipv4 groups "
             "zone ipv6 split hosts resolver encodeName decodeName response genmax permutation crc32c lvmUuid "
             "mergeLabel safePrint uuid utf8 assign blockSize fsBlockSize fsSize fsLast probe probeRead all "
             "btrfs squashfs erofs raid raid1 raid2 raidRead lvm luks luksHeader bitlocker vfat fatFirst "
             "fatNext swap xfs ext iso isoLabel zfs zfsLabel ntfs exfat f2fs fill copy").split()
    scope = ("acl_xattr archive blake2b blkid_superblocks crc32c_exclude decode_dns_name encode_dns_name "
             "is_bitlocker merge_utf16be_ascii mode_compile parse_ipv6 parse_v6_groups probe_btrfs "
             "probe_erofs probe_exfat probe_ext_family probe_f2fs probe_iso9660 probe_lvm2 probe_ntfs "
             "probe_squashfs_pair probe_swap probe_vfat probe_xfs probe_zfs read_superblocks sha3 "
             "ul_encode_to_utf8 unquote_attr_text").split()
    hits = certify(arch, out, files, "coredata", "CoreData", "CoreDataConstants", crates, 73, names, scope=scope)
    keys = {sig: n for (_, _, sig), (_, n) in hits.items()}
    metadata({keys[s]: graph(b) for _, s, b in bodies(path.read_text()) if s in keys})
    return hits
