//! Typed registers with stack/zero resolution baked in.
//!
//! Register-31 is **never** exposed raw: it is resolved at operand-build time to
//! the stack-pointer variant (`SP`/`WSP`) or the zero-register variant
//! (`XZR`/`WZR`) according to the encoding's per-operand role, via the `const fn`
//! [`gp_register`] as the ARM ARM specifies per encoding. Names come from a
//! `const` `&'static str` table — zero allocation.

/// Every typed AArch64 register the disassembler can produce.
///
/// `#[repr(u16)]` so the discriminant is a stable, compact key into the
/// `const` name table. Reg-31 is materialised as `Sp`/`Wsp`/`Xzr`/`Wzr` — there
/// is no raw "x31"/"w31".
///
/// The variant list is the full A64 register file, in a fixed, append-only
/// order: `None`, the 32-bit GP views (`W0..W30`, `Wzr`, `Wsp`), the 64-bit GP
/// views (`X0..X30`, `Xzr`, `Sp`), the scalar FP/SIMD views (`B`/`H`/`S`/`D`/`Q`
/// `0..31`), the 128-bit vector views (`V0..V31`), the SVE scalable vector
/// (`Z0..Z31`) and predicate (`P0..P15`) registers, and the prefetch
/// pseudo-register slots (`Pf0..Pf31`). The contiguous, ordered discriminants
/// let the helper methods below use compact range patterns.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Register {
    /// Absence of a register (operand slot has no register component).
    None = 0,

    // --- 32-bit general purpose: W0..W30, then 32-bit ZR/SP ---
    W0,
    W1,
    W2,
    W3,
    W4,
    W5,
    W6,
    W7,
    W8,
    W9,
    W10,
    W11,
    W12,
    W13,
    W14,
    W15,
    W16,
    W17,
    W18,
    W19,
    W20,
    W21,
    W22,
    W23,
    W24,
    W25,
    W26,
    W27,
    W28,
    W29,
    W30,
    Wzr,
    Wsp,

    // --- 64-bit general purpose: X0..X30, then 64-bit ZR/SP ---
    X0,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
    Xzr,
    Sp,

    // --- Scalar FP / SIMD views (one register file, multiple widths) ---
    // B = 8-bit, H = 16-bit, S = 32-bit, D = 64-bit, Q = 128-bit.
    B0,
    B1,
    B2,
    B3,
    B4,
    B5,
    B6,
    B7,
    B8,
    B9,
    B10,
    B11,
    B12,
    B13,
    B14,
    B15,
    B16,
    B17,
    B18,
    B19,
    B20,
    B21,
    B22,
    B23,
    B24,
    B25,
    B26,
    B27,
    B28,
    B29,
    B30,
    B31,
    H0,
    H1,
    H2,
    H3,
    H4,
    H5,
    H6,
    H7,
    H8,
    H9,
    H10,
    H11,
    H12,
    H13,
    H14,
    H15,
    H16,
    H17,
    H18,
    H19,
    H20,
    H21,
    H22,
    H23,
    H24,
    H25,
    H26,
    H27,
    H28,
    H29,
    H30,
    H31,
    S0,
    S1,
    S2,
    S3,
    S4,
    S5,
    S6,
    S7,
    S8,
    S9,
    S10,
    S11,
    S12,
    S13,
    S14,
    S15,
    S16,
    S17,
    S18,
    S19,
    S20,
    S21,
    S22,
    S23,
    S24,
    S25,
    S26,
    S27,
    S28,
    S29,
    S30,
    S31,
    D0,
    D1,
    D2,
    D3,
    D4,
    D5,
    D6,
    D7,
    D8,
    D9,
    D10,
    D11,
    D12,
    D13,
    D14,
    D15,
    D16,
    D17,
    D18,
    D19,
    D20,
    D21,
    D22,
    D23,
    D24,
    D25,
    D26,
    D27,
    D28,
    D29,
    D30,
    D31,
    Q0,
    Q1,
    Q2,
    Q3,
    Q4,
    Q5,
    Q6,
    Q7,
    Q8,
    Q9,
    Q10,
    Q11,
    Q12,
    Q13,
    Q14,
    Q15,
    Q16,
    Q17,
    Q18,
    Q19,
    Q20,
    Q21,
    Q22,
    Q23,
    Q24,
    Q25,
    Q26,
    Q27,
    Q28,
    Q29,
    Q30,
    Q31,

    // --- 128-bit SIMD vector views (arrangement carried on operand) ---
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,

    // --- SVE scalable vector registers (VL-dependent width) ---
    Z0,
    Z1,
    Z2,
    Z3,
    Z4,
    Z5,
    Z6,
    Z7,
    Z8,
    Z9,
    Z10,
    Z11,
    Z12,
    Z13,
    Z14,
    Z15,
    Z16,
    Z17,
    Z18,
    Z19,
    Z20,
    Z21,
    Z22,
    Z23,
    Z24,
    Z25,
    Z26,
    Z27,
    Z28,
    Z29,
    Z30,
    Z31,

    // --- SVE predicate registers ---
    P0,
    P1,
    P2,
    P3,
    P4,
    P5,
    P6,
    P7,
    P8,
    P9,
    P10,
    P11,
    P12,
    P13,
    P14,
    P15,

    // --- Prefetch pseudo-register slots (`PRFM`/`PRFUM` targets) ---
    Pf0,
    Pf1,
    Pf2,
    Pf3,
    Pf4,
    Pf5,
    Pf6,
    Pf7,
    Pf8,
    Pf9,
    Pf10,
    Pf11,
    Pf12,
    Pf13,
    Pf14,
    Pf15,
    Pf16,
    Pf17,
    Pf18,
    Pf19,
    Pf20,
    Pf21,
    Pf22,
    Pf23,
    Pf24,
    Pf25,
    Pf26,
    Pf27,
    Pf28,
    Pf29,
    Pf30,
    Pf31,

    // --- SME2 lookup-table register (FEAT_LUT): the single ZT0 table ---
    Zt0,

    // --- Architectural state that instructions touch *implicitly*, modelled as
    // pseudo-registers so [`crate::info::InstructionInfo::used_registers`] can
    // report it uniformly alongside the real register file. These are never
    // produced by the decoder as explicit operands and never render in
    // disassembly text. ---
    /// The NZCV condition flags, as a single pseudo-register.
    ///
    /// Reported by the access analysis for every flag-setting and
    /// flag-consuming form (`ADDS`, `CMP`, `B.<cond>`, `CSEL`, `ADC`, ...).
    /// The [`crate::info::InstructionInfo::flags_read`] /
    /// [`crate::info::InstructionInfo::flags_written`] booleans are the same
    /// information in scalar form.
    Nzcv,
    /// The SVE first-fault register `FFR`.
    ///
    /// Read by the non-faulting loads (`LDNF1*`), read-modified by the
    /// first-faulting loads (`LDFF1*`), and read/written by `RDFFR`/`RDFFRS`/
    /// `WRFFR`/`SETFFR`.
    Ffr,
    /// The SME `ZA` array (the whole tile storage), as a single pseudo-register.
    ///
    /// Reported for every operand that names a ZA tile, tile slice, or ZA-array
    /// vector group, and for `ZERO`'s tile mask.
    Za,
    /// The program counter, as an implicit *input*.
    ///
    /// Reported only where `PC` is a genuine data input to the computation:
    /// `ADR`/`ADRP`, the PC-relative literal loads, and the FEAT_PAuth_LR
    /// PC-modifier `PAC*SPPC`/`RETA*SPPC` forms. Ordinary sequential fetch and
    /// branch-target formation are *not* reported, since every instruction
    /// would then read `PC`.
    Pc,
}

/// Coarse class of a [`Register`], used by operand programs and the formatter to
/// choose suffixes and SP-vs-ZR policy.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegClass {
    /// No register.
    None,
    /// General purpose (W/X, plus SP/ZR resolutions).
    Gp,
    /// Scalar FP (B/H/S/D/Q).
    ScalarFp,
    /// 128-bit SIMD vector (V).
    Vector,
    /// SVE scalable vector (Z).
    Sve,
    /// SVE predicate (P).
    Predicate,
    /// Prefetch pseudo-register.
    Prefetch,
    /// SME2 lookup-table register (`ZT0`).
    ZtLut,
    /// Implicit-state pseudo-register (`NZCV`, `FFR`, `ZA`, `PC`) — never an
    /// explicit operand, only reported by the [`crate::info`] access analysis.
    Special,
}

/// Bit-width of a general-purpose register operand.
///
/// Drives [`gp_register`] selection between the 32-bit (W) and 64-bit (X) views.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegWidth {
    /// 32-bit (`W`) view.
    W32 = 0,
    /// 64-bit (`X`) view.
    X64 = 1,
}

impl Register {
    /// The architectural register number (`0..=31`, or `0..=15` for predicates).
    /// `SP`/`WSP` and `XZR`/`WZR` both report `31`.
    #[inline]
    pub const fn number(self) -> u8 {
        REG_NUM[self as usize]
    }

    /// The canonical lowercase mnemonic for this register, as a `&'static str`
    /// from the flat `const` name pool. Zero allocation.
    #[inline]
    pub const fn name(self) -> &'static str {
        crate::tables::names::register_name(self)
    }
}

#[rustfmt::skip]
static REG_NUM: [u8; 344] = [
    0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    23, 24, 25, 26, 27, 28, 29, 30, 31, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
    14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 31, 0, 1, 2, 3, 4,
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4,
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 0, 1, 2, 3, 4,
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4,
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    29, 30, 31, 0, 0, 0, 0, 0,
];
#[rustfmt::skip]
static GP_W_SP: [Register; 32] = [
    Register::W0, Register::W1, Register::W2, Register::W3, Register::W4, Register::W5, Register::W6, Register::W7,
    Register::W8, Register::W9, Register::W10, Register::W11, Register::W12, Register::W13, Register::W14, Register::W15,
    Register::W16, Register::W17, Register::W18, Register::W19, Register::W20, Register::W21, Register::W22, Register::W23,
    Register::W24, Register::W25, Register::W26, Register::W27, Register::W28, Register::W29, Register::W30, Register::Wsp,
];
#[rustfmt::skip]
static GP_W_ZR: [Register; 32] = [
    Register::W0, Register::W1, Register::W2, Register::W3, Register::W4, Register::W5, Register::W6, Register::W7,
    Register::W8, Register::W9, Register::W10, Register::W11, Register::W12, Register::W13, Register::W14, Register::W15,
    Register::W16, Register::W17, Register::W18, Register::W19, Register::W20, Register::W21, Register::W22, Register::W23,
    Register::W24, Register::W25, Register::W26, Register::W27, Register::W28, Register::W29, Register::W30, Register::Wzr,
];
#[rustfmt::skip]
static GP_X_SP: [Register; 32] = [
    Register::X0, Register::X1, Register::X2, Register::X3, Register::X4, Register::X5, Register::X6, Register::X7,
    Register::X8, Register::X9, Register::X10, Register::X11, Register::X12, Register::X13, Register::X14, Register::X15,
    Register::X16, Register::X17, Register::X18, Register::X19, Register::X20, Register::X21, Register::X22, Register::X23,
    Register::X24, Register::X25, Register::X26, Register::X27, Register::X28, Register::X29, Register::X30, Register::Sp,
];
#[rustfmt::skip]
static GP_X_ZR: [Register; 32] = [
    Register::X0, Register::X1, Register::X2, Register::X3, Register::X4, Register::X5, Register::X6, Register::X7,
    Register::X8, Register::X9, Register::X10, Register::X11, Register::X12, Register::X13, Register::X14, Register::X15,
    Register::X16, Register::X17, Register::X18, Register::X19, Register::X20, Register::X21, Register::X22, Register::X23,
    Register::X24, Register::X25, Register::X26, Register::X27, Register::X28, Register::X29, Register::X30, Register::Xzr,
];
#[rustfmt::skip]
static SVE_Z: [Register; 32] = [
    Register::Z0, Register::Z1, Register::Z2, Register::Z3, Register::Z4, Register::Z5, Register::Z6, Register::Z7,
    Register::Z8, Register::Z9, Register::Z10, Register::Z11, Register::Z12, Register::Z13, Register::Z14, Register::Z15,
    Register::Z16, Register::Z17, Register::Z18, Register::Z19, Register::Z20, Register::Z21, Register::Z22, Register::Z23,
    Register::Z24, Register::Z25, Register::Z26, Register::Z27, Register::Z28, Register::Z29, Register::Z30, Register::Z31,
];
#[rustfmt::skip]
static SIMD_V: [Register; 32] = [
    Register::V0, Register::V1, Register::V2, Register::V3, Register::V4, Register::V5, Register::V6, Register::V7,
    Register::V8, Register::V9, Register::V10, Register::V11, Register::V12, Register::V13, Register::V14, Register::V15,
    Register::V16, Register::V17, Register::V18, Register::V19, Register::V20, Register::V21, Register::V22, Register::V23,
    Register::V24, Register::V25, Register::V26, Register::V27, Register::V28, Register::V29, Register::V30, Register::V31,
];
/// Resolve a general-purpose register-number to a typed [`Register`], applying
/// the SP-vs-ZR rule for number 31.
#[inline]
pub const fn gp_register(use_sp: bool, width: RegWidth, n: u8) -> Register {
    let i = (n & 31) as usize;
    match (width, use_sp) {
        (RegWidth::W32, true) => GP_W_SP[i],
        (RegWidth::W32, false) => GP_W_ZR[i],
        (RegWidth::X64, true) => GP_X_SP[i],
        (RegWidth::X64, false) => GP_X_ZR[i],
    }
}

/// Map a 5-bit SVE register number `0..=31` to the scalable-vector `Z{n}`.
#[inline]
pub const fn sve_register(n: u8) -> Register {
    SVE_Z[(n & 31) as usize]
}

/// Map a 5-bit SIMD register number `0..=31` to the 128-bit vector `V{n}`.
#[inline]
pub(crate) const fn v_numbered(n: u8) -> Register {
    SIMD_V[(n & 31) as usize]
}
