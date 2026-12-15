//! Streaming zero-alloc A64 [`Decoder`].
use crate::instruction::Instruction;
use crate::INSN_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DecoderOptions;

impl DecoderOptions {
    pub const NONE: DecoderOptions = DecoderOptions;
}

#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    ip: u64,
}

impl<'a> Decoder<'a> {
    #[inline]
    pub fn new(data: &'a [u8], ip: u64, _options: DecoderOptions) -> Decoder<'a> {
        Decoder { data, pos: 0, ip }
    }

    pub fn decode_into(&mut self, out: &mut Instruction) {
        let Some(window) = self.data.get(self.pos..).and_then(|r| r.get(..INSN_LEN)) else {
            *out = Instruction::default();
            return;
        };
        let word = u32::from_le_bytes([window[0], window[1], window[2], window[3]]);
        crate::decode::decode_into(word, self.ip, out);
        self.pos += INSN_LEN;
        self.ip = self.ip.wrapping_add(INSN_LEN as u64);
    }
}
