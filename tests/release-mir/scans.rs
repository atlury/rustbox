// Independent scalar observations against the release rlibs on Linux.
#![forbid(unsafe_code)]
use rustbox_primitive_core::acl_xattr::*;
use rustbox_sedes::bytes::*;

fn main() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let mut effective = 0;
            let mut union = 0;
            for bit in [1, 2, 4] {
                if a & bit != 0 && b & bit != 0 {
                    effective += bit
                }
                if a & bit != 0 || b & bit != 0 {
                    union += bit
                }
            }
            assert_eq!(acl_effective_perm(a, b), effective);
            assert_eq!(acl_merge_mask(a, b), union);
            let t = u16::from_le_bytes([a, b]);
            let p = t.reverse_bits();
            let u = u32::from_le_bytes([!a, b, a, !b]);
            let record = u64::from_le_bytes([a, b, (p % 8) as u8, 0, !a, b, a, !b]);
            assert_eq!(acl_pack_entry(t, p, u), record);
            assert_eq!(
                (
                    acl_unpack_tag(record),
                    acl_unpack_perm(record),
                    acl_unpack_id(record)
                ),
                (t, p % 8, u)
            );
        }
    }
    for mask in 0..256 {
        for len in 0..=33 {
            let mut data = [127; 48];
            for i in 0..len {
                data[i + 1] = if mask & (1 << (i % 8)) != 0 { 128 } else { 129 };
            }
            let s = &data[1..len + 1];
            for a in [0, 127, 128, 129, 255] {
                assert_eq!(count_byte(a, s), s.iter().filter(|&&x| x == a).count());
                assert_eq!(memchr(a, s), s.iter().position(|&x| x == a));
                assert_eq!(memrchr(a, s), s.iter().rposition(|&x| x == a));
                for b in [128, a, 255] {
                    assert_eq!(memchr2(a, b, s), s.iter().position(|x| [a, b].contains(x)));
                    assert_eq!(
                        memchr3(a, b, 129, s),
                        s.iter().position(|x| [a, b, 129].contains(x))
                    );
                }
            }
        }
    }
    println!("SCANS_PASS");
}
