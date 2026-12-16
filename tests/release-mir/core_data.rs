// Link against the Linux release rustbox_primitive_core library.
use rustbox_primitive_core::{acl_xattr::*, archive, blkid_superblocks::*, digest::*, dns, mode, randint::*};

fn hashes() {
    let mut input: &[u8] = include_bytes!("vectors");
    for _ in 0..34 {
        let (len, rest) = input.split_at(4);
        let n = u32::from_le_bytes(len.try_into().unwrap()) as usize;
        let data: Vec<_> = (0..n).map(|i| (i*197+23) as u8).collect();
        for step in [3, 65536] {
            input = rest;
            let mut check = |got: &[u8]| {
                let (expected, next) = input.split_at(got.len());
                assert_eq!(got,expected);
                input = next;
            };
            let reader = || {
                let mut pos = 0;
                let bytes = data.as_slice();
                move |dst: &mut [u8]| {
                    let k = step.min(dst.len()).min(n-pos);
                    dst[..k].copy_from_slice(&bytes[pos..pos+k]);
                    pos += k;
                    Ok(k)
                }
            };
            for f in [md5,sha1] {
                let (digest,count) = f(&mut reader()).unwrap();
                assert_eq!(count,n as u64);
                check(&digest);
            }
            macro_rules! sha2 {
                ($($t:ty),+) => {$({
                    let mut ctx = <$t>::new();
                    for chunk in data.chunks(step) {ctx.update_mut(chunk);}
                    check(&ctx.finalize());
                })+};
            }
            sha2!(Sha224,Sha256,Sha384,Sha512);
            for bits in [224,256,384,512] { check(&sha3(&mut reader(),bits).unwrap().0); }
            for width in [1,32,64] { check(&blake2b(&mut reader(),width).unwrap().0); }
            check(&sm3(&mut reader()).unwrap().0);
        }
    }
    assert!(input.is_empty());
    assert_eq!(xxh64(b"",0),0xef46db3751d8e999);
    assert_eq!(xxh64(b"abc",0),0x44bc2cf5ad770999);
}

fn disks() {
    let mut buf = vec![0; 131072];
    for (name,off,magic,field,flag) in [
        ("ext2",1080,&b"\x53\xef"[..],0,0), ("ext3",1080,b"\x53\xef",1116,4),
        ("ext4",1080,b"\x53\xef",1120,64), ("squashfs",0,b"hsqs",28,4),
        ("f2fs",1024,b"\x10\x20\xf5\xf2",1028,1), ("erofs",1024,b"\xe2\xe1\xf5\xe0",1036,12)
    ] {
        buf.fill(0);
        buf[field] = flag;
        buf[off..off+magic.len()].copy_from_slice(magic);
        for present in [true,false] {
            let matches = probe_all_superblocks(buf.len() as u64, true, |offset,out| {
                let rem = buf.get(offset as usize..).unwrap_or_default();
                let n = rem.len().min(out.len());
                out[..n].copy_from_slice(&rem[..n]);
                n
            });
            assert_eq!(matches.len(),usize::from(present),"{name}");
            if present { assert_eq!(matches[0].fs_type,name.as_bytes()); }
            buf[off] ^= 1;
        }
    }
}

fn main() {
    hashes();
    disks();
    for n in 0..4096 {
        let changes = mode::mode_compile(format!("{n:04o}").as_bytes()).unwrap();
        assert_eq!(mode::mode_adjust(0o7777-n,false,0,&changes),n);
        let acl = minimal_acl_from_mode(n);
        let packed = encode_posix_acl_xattr(&acl);
        assert_eq!(decode_posix_acl_xattr(&packed).unwrap(),acl);
        assert_eq!(mode_with_acl(n,&acl),n);
    }
    for b in 0..=255u8 {
        assert_eq!(unquote_attr_text(&quote_attr_text(&[b])),[b]);
        let v4 = std::net::Ipv4Addr::new(192,0,2,b);
        assert_eq!(dns::parse_ipv4(v4.to_string().as_bytes()),Some(v4.octets()));
        let v6 = std::net::Ipv6Addr::new(0x2001,0xdb8,0,0,0,b.into(),0,1);
        assert_eq!(dns::parse_ipv6(v6.to_string().as_bytes()),Some(v6.octets()));
    }
    for n in [1,10,257,131072] {
        for h in 0..=n.min(20) {
            let mut b = 137u8;
            let mut perm = randperm_new(&mut RandintState::default(),h,n,|dst| {
                for v in dst {*v=b; b=b.wrapping_add(31);}
                Ok(())
            }).unwrap();
            assert_eq!(perm.len(),h);
            perm.sort_unstable();
            perm.dedup();
            assert_eq!(perm.len(),h);
            assert!(perm.iter().all(|&v| v<n));
        }
    }
    for n in [0,1,16383,16384,16385,32769] {
        let mut bytes = vec![];
        archive::copy(&mut |dst| {dst.fill(42); Ok(dst.len().min(77))},
                      &mut |s|{bytes.extend_from_slice(s);Ok(())},Some(n)).unwrap();
        assert_eq!(bytes,vec![42;n as usize]);
    }
    println!("CORE_DATA_OK");
}
