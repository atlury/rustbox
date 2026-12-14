//! Compare two decoder revisions using all two-byte tails of selected x86
//! prefixes, all A64 system encodings and a deterministic sample of A64 words.
#![forbid(unsafe_code)]
use binbun_x86::{Mode, decode};
use std::io::Write;
fn x86() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut seed = 0x963908e3a895b91du64;
    for mode in [
        Mode::Bits64,
        Mode::Bits32,
        Mode::Bits16,
        Mode::Real16,
        Mode::Real32,
    ] {
        for prefix in [
            &[][..],
            &[15],
            &[15, 56],
            &[15, 58],
            &[0xc4],
            &[0xc5],
            &[0x62],
            &[0xd5],
        ] {
            for n in 0..65536u32 {
                let mut code = [0u8; 15];
                for b in &mut code {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *b = seed as u8;
                }
                code[..prefix.len()].copy_from_slice(prefix);
                code[prefix.len()..prefix.len() + 2].copy_from_slice(&(n as u16).to_le_bytes());
                match decode(&code, mode) {
                    Ok(i) => writeln!(out, "{} {}", i.len(), i.intel(n as u64)),
                    Err(e) => writeln!(out, "{e:?}"),
                }
                .unwrap();
            }
        }
    }
}
use fARM64::{
    Decoder, DecoderOptions, Instruction,
    format::{Formatter, GnuFormatter},
};

fn arm() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let fmt = GnuFormatter::new();
    let mut insn = Instruction::default();
    let mut text = String::new();
    for n in 0..1u32 << 22 {
        let bits = if n < 1 << 21 {
            0xd5000000 | n
        } else {
            n.wrapping_mul(2654435761)
        };
        let b = bits.to_le_bytes();
        Decoder::new(&b, 0x1000, DecoderOptions::NONE).decode_into(&mut insn);
        text.clear();
        if !insn.is_invalid() {
            fmt.format(&insn, &mut text);
        }
        writeln!(out, "{text}").unwrap();
    }
}
fn main() {
    x86();
    arm();
}
