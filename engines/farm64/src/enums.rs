#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Condition {
    Eq = 0b0000,
    Ne = 0b0001,
    Cs = 0b0010,
    Cc = 0b0011,
    Mi = 0b0100,
    Pl = 0b0101,
    Vs = 0b0110,
    Vc = 0b0111,
    Hi = 0b1000,
    Ls = 0b1001,
    Ge = 0b1010,
    Lt = 0b1011,
    Gt = 0b1100,
    Le = 0b1101,
    Al = 0b1110,
    Nv = 0b1111,
}
impl Condition {
    #[inline]
    pub const fn from_bits(bits: u8) -> Condition {
        match bits & 0b1111 {
            0b0000 => Condition::Eq,
            0b0001 => Condition::Ne,
            0b0010 => Condition::Cs,
            0b0011 => Condition::Cc,
            0b0100 => Condition::Mi,
            0b0101 => Condition::Pl,
            0b0110 => Condition::Vs,
            0b0111 => Condition::Vc,
            0b1000 => Condition::Hi,
            0b1001 => Condition::Ls,
            0b1010 => Condition::Ge,
            0b1011 => Condition::Lt,
            0b1100 => Condition::Gt,
            0b1101 => Condition::Le,
            0b1110 => Condition::Al,
            _ => Condition::Nv,
        }
    }
    #[inline]
    pub const fn from_u4(bits: u8) -> Condition {
        Condition::from_bits(bits)
    }
    #[inline]
    pub const fn as_u4(self) -> u8 {
        self as u8
    }
    #[inline]
    pub const fn name(self) -> &'static str {
        crate::tables::names::condition_name(self)
    }
    #[inline]
    pub const fn invert(self) -> Condition {
        Condition::from_bits((self as u8) ^ 1)
    }
    #[inline]
    pub const fn inverted(self) -> Condition {
        self.invert()
    }
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShiftType {
    None = 0,
    Lsl,
    Lsr,
    Asr,
    Ror,
    Msl,
}
impl ShiftType {
    #[inline]
    pub const fn from_bits(bits: u8) -> ShiftType {
        match bits & 0b11 {
            0b00 => ShiftType::Lsl,
            0b01 => ShiftType::Lsr,
            0b10 => ShiftType::Asr,
            _ => ShiftType::Ror,
        }
    }
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            ShiftType::None => "",
            ShiftType::Lsl => "lsl",
            ShiftType::Lsr => "lsr",
            ShiftType::Asr => "asr",
            ShiftType::Ror => "ror",
            ShiftType::Msl => "msl",
        }
    }
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendType {
    Uxtb = 0b000,
    Uxth = 0b001,
    Uxtw = 0b010,
    Uxtx = 0b011,
    Sxtb = 0b100,
    Sxth = 0b101,
    Sxtw = 0b110,
    Sxtx = 0b111,
}
impl ExtendType {
    #[inline]
    pub const fn from_bits(bits: u8) -> ExtendType {
        match bits & 0b111 {
            0b000 => ExtendType::Uxtb,
            0b001 => ExtendType::Uxth,
            0b010 => ExtendType::Uxtw,
            0b011 => ExtendType::Uxtx,
            0b100 => ExtendType::Sxtb,
            0b101 => ExtendType::Sxth,
            0b110 => ExtendType::Sxtw,
            _ => ExtendType::Sxtx,
        }
    }
    #[inline]
    pub const fn as_bits(self) -> u8 {
        self as u8
    }
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            ExtendType::Uxtb => "uxtb",
            ExtendType::Uxth => "uxth",
            ExtendType::Uxtw => "uxtw",
            ExtendType::Uxtx => "uxtx",
            ExtendType::Sxtb => "sxtb",
            ExtendType::Sxth => "sxth",
            ExtendType::Sxtw => "sxtw",
            ExtendType::Sxtx => "sxtx",
        }
    }
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorArrangement {
    None = 0,
    V8B,
    V16B,
    V4H,
    V8H,
    V2S,
    V4S,
    V1D,
    V2D,
    V2H,
    V4B,
    V2B,
    V1Q,
    Sb,
    Sh,
    Ss,
    Sd,
    Sq,
}
impl VectorArrangement {
    #[inline]
    pub const fn element_bits(self) -> u16 {
        match self {
            VectorArrangement::None => 0,
            VectorArrangement::V8B
            | VectorArrangement::V16B
            | VectorArrangement::V4B
            | VectorArrangement::V2B
            | VectorArrangement::Sb => 8,
            VectorArrangement::V4H
            | VectorArrangement::V8H
            | VectorArrangement::V2H
            | VectorArrangement::Sh => 16,
            VectorArrangement::V2S | VectorArrangement::V4S | VectorArrangement::Ss => 32,
            VectorArrangement::V1D | VectorArrangement::V2D | VectorArrangement::Sd => 64,
            VectorArrangement::V1Q | VectorArrangement::Sq => 128,
        }
    }
    #[inline]
    pub const fn element_count(self) -> u8 {
        match self {
            VectorArrangement::V8B => 8,
            VectorArrangement::V16B => 16,
            VectorArrangement::V4B => 4,
            VectorArrangement::V2B => 2,
            VectorArrangement::V4H => 4,
            VectorArrangement::V8H => 8,
            VectorArrangement::V2S => 2,
            VectorArrangement::V4S => 4,
            VectorArrangement::V1D => 1,
            VectorArrangement::V2D => 2,
            VectorArrangement::V2H => 2,
            VectorArrangement::V1Q => 1,
            VectorArrangement::None
            | VectorArrangement::Sb
            | VectorArrangement::Sh
            | VectorArrangement::Ss
            | VectorArrangement::Sd
            | VectorArrangement::Sq => 0,
        }
    }
    #[inline]
    pub const fn is_scalable(self) -> bool {
        matches!(
            self,
            VectorArrangement::Sb
                | VectorArrangement::Sh
                | VectorArrangement::Ss
                | VectorArrangement::Sd
                | VectorArrangement::Sq
        )
    }
    #[inline]
    pub const fn suffix(self, full: bool) -> &'static str {
        if let VectorArrangement::V4B = self {
            return ".4b";
        }
        if let VectorArrangement::V2B = self {
            return ".2b";
        }
        if let VectorArrangement::V2H = self {
            return ".2h";
        }
        if !full {
            return match self.element_bits() {
                8 => ".b",
                16 => ".h",
                32 => ".s",
                64 => ".d",
                128 => ".q",
                _ => "",
            };
        }
        match self {
            VectorArrangement::None => "",
            VectorArrangement::V8B => ".8b",
            VectorArrangement::V16B => ".16b",
            VectorArrangement::V4H => ".4h",
            VectorArrangement::V8H => ".8h",
            VectorArrangement::V2S => ".2s",
            VectorArrangement::V4S => ".4s",
            VectorArrangement::V1D => ".1d",
            VectorArrangement::V2D => ".2d",
            VectorArrangement::V2H => ".2h",
            VectorArrangement::V4B => ".4b",
            VectorArrangement::V2B => ".2b",
            VectorArrangement::V1Q => ".1q",
            VectorArrangement::Sb => ".b",
            VectorArrangement::Sh => ".h",
            VectorArrangement::Ss => ".s",
            VectorArrangement::Sd => ".d",
            VectorArrangement::Sq => ".q",
        }
    }
}
