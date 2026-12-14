use crate::enums::{Condition, ExtendType, ShiftType, VectorArrangement};
use crate::register::Register;
use crate::sysop::SysToken;
use crate::sysreg::SystemReg;
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemIndexMode {
    Offset,
    PreIndex,
    PreNoOffset,
    PostImm,
    PostReg,
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PredQual {
    None,
    Zeroing,
    Merging,
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SveMemMode {
    ScalarImmMulVl,
    ScalarImm,
    ScalarImmDec,
    VecImm,
    VecScalar,
    ScalarVec,
    VecVec,
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SliceIndicator {
    None,
    Horizontal,
    Vertical,
}
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum Operand {
    None,
    Reg {
        reg: Register,
        arr: Option<VectorArrangement>,
        lane: Option<u8>,
        shift: Option<(ShiftType, u8)>,
        extend: Option<ExtendType>,
        pred: Option<PredQual>,
    },
    ImmUnsigned(u64),
    ImmSigned(i64),
    ImmLogical(u64),
    ImmShiftedMove {
        imm: u16,
        lsl: u8,
    },
    ImmShiftedMsl {
        imm: u16,
        msl: u8,
    },
    FpImm(f32),
    ShiftAmount(u8),
    Label(u64),
    Cond(Condition),
    SysReg(SystemReg),
    SysOp(SysToken),
    MemImm {
        base: Register,
        imm: i64,
        mode: MemIndexMode,
    },
    MemExt {
        base: Register,
        index: Register,
        extend: ExtendType,
        shift: u8,
    },
    MultiReg {
        regs: [Register; 4],
        count: u8,
        arr: Option<VectorArrangement>,
        lane: Option<u8>,
    },
    IndexedElement {
        reg: Register,
        arr: Option<VectorArrangement>,
        index: Register,
        imm: i64,
    },
    SmeTile {
        tile: u16,
        slice: SliceIndicator,
    },
    ImplSpec([u8; 5]),
    SvePattern(u8),
    SveMul(u8),
    ImmSignedDec(i64),
    SveMem {
        base: Register,
        offset: Register,
        arr: Option<VectorArrangement>,
        extend: ExtendType,
        imm: i32,
        amount: u8,
        mode: SveMemMode,
    },
    SmeTileSlice {
        reg: Register,
        slice: SliceIndicator,
        arr: Option<VectorArrangement>,
        sel: Register,
        imm: i16,
        has_imm: bool,
    },
    RegBang(Register),
    RegPair {
        first: Register,
        second: Register,
    },
    SmeZaSlice {
        arr: Option<VectorArrangement>,
        sel: Register,
        off: u8,
        span: u8,
        vg: u8,
        tile: u8,
        slice: SliceIndicator,
    },
    SveVecGroup {
        first: Register,
        count: u8,
        arr: Option<VectorArrangement>,
        range: bool,
        stride: u8,
        lane: Option<u8>,
    },
    PredCounter {
        reg: Register,
        zeroing: bool,
        arr: Option<crate::enums::VectorArrangement>,
        index: Option<u8>,
    },
    VlMul(u8),
    SmeZaMask {
        mask: u8,
        zt0: bool,
    },
    SmeZt0Index {
        index: u8,
        mul_vl: bool,
    },
}
impl Operand {
    #[inline]
    pub const fn kind(self) -> OpKind {
        match self {
            Operand::None => OpKind::None,
            Operand::Reg { .. } => OpKind::Register,
            Operand::ImmUnsigned(_) => OpKind::ImmUnsigned,
            Operand::ImmSigned(_) => OpKind::ImmSigned,
            Operand::ImmLogical(_) => OpKind::ImmLogical,
            Operand::ImmShiftedMove { .. } => OpKind::ImmShiftedMove,
            Operand::ImmShiftedMsl { .. } => OpKind::ImmShiftedMsl,
            Operand::FpImm(_) => OpKind::FpImm,
            Operand::ShiftAmount(_) => OpKind::ShiftAmount,
            Operand::Label(_) => OpKind::Label,
            Operand::Cond(_) => OpKind::Cond,
            Operand::SysReg(_) => OpKind::SysReg,
            Operand::SysOp(_) => OpKind::SysOp,
            Operand::MemImm { .. } => OpKind::MemImm,
            Operand::MemExt { .. } => OpKind::MemExt,
            Operand::MultiReg { .. } => OpKind::MultiReg,
            Operand::IndexedElement { .. } => OpKind::IndexedElement,
            Operand::SmeTile { .. } => OpKind::SmeTile,
            Operand::ImplSpec(_) => OpKind::ImplSpec,
            Operand::SvePattern(_) => OpKind::SvePattern,
            Operand::SveMul(_) => OpKind::SveMul,
            Operand::ImmSignedDec(_) => OpKind::ImmSignedDec,
            Operand::SveMem { .. } => OpKind::SveMem,
            Operand::SmeTileSlice { .. } => OpKind::SmeTileSlice,
            Operand::RegBang(_) => OpKind::RegBang,
            Operand::RegPair { .. } => OpKind::RegPair,
            Operand::SmeZaSlice { .. } => OpKind::SmeZaSlice,
            Operand::SveVecGroup { .. } => OpKind::SveVecGroup,
            Operand::PredCounter { .. } => OpKind::PredCounter,
            Operand::VlMul(_) => OpKind::VlMul,
            Operand::SmeZaMask { .. } => OpKind::SmeZaMask,
            Operand::SmeZt0Index { .. } => OpKind::SmeZt0Index,
        }
    }
}
impl Default for Operand {
    #[inline]
    fn default() -> Self {
        Operand::None
    }
}
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpKind {
    None,
    Register,
    ImmUnsigned,
    ImmSigned,
    ImmLogical,
    ImmShiftedMove,
    ImmShiftedMsl,
    FpImm,
    ShiftAmount,
    Label,
    Cond,
    SysReg,
    SysOp,
    MemImm,
    MemExt,
    MultiReg,
    IndexedElement,
    SmeTile,
    ImplSpec,
    SvePattern,
    SveMul,
    ImmSignedDec,
    SveMem,
    SmeTileSlice,
    RegBang,
    RegPair,
    SmeZaSlice,
    SveVecGroup,
    PredCounter,
    VlMul,
    SmeZaMask,
    SmeZt0Index,
}
