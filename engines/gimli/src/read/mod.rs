use core::error;
use core::fmt::{self, Debug};
use core::result;
#[cfg(feature = "std")]
use std::io;

use crate::common::SectionId;
use crate::constants;

mod reader;
pub use self::reader::*;
mod endian_slice;
pub use self::endian_slice::*;
mod abbrev;
pub use self::abbrev::*;
mod str;
pub use self::str::*;
mod unit;
pub use self::unit::*;
mod line;
pub use self::line::*;

/// An offset into the current compilation or type unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Hash)]
pub struct UnitOffset<T = usize>(pub T);

/// An error that occurred when parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An I/O error occurred while reading.
    Io,
    /// Found a PC relative pointer, but the section base is undefined.
    PcRelativePointerButSectionBaseIsUndefined,
    /// Found a `.text` relative pointer, but the `.text` base is undefined.
    TextRelativePointerButTextBaseIsUndefined,
    /// Found a data relative pointer, but the data base is undefined.
    DataRelativePointerButDataBaseIsUndefined,
    /// Found a function relative pointer in a context that does not have a
    /// function base.
    FuncRelativePointerInBadContext,
    /// Cannot parse a pointer with a `DW_EH_PE_omit` encoding.
    CannotParseOmitPointerEncoding,
    /// An error parsing an unsigned LEB128 value.
    BadUnsignedLeb128,
    /// An error parsing a signed LEB128 value.
    BadSignedLeb128,
    /// An abbreviation declared that its tag is zero, but zero is reserved for
    /// null records.
    AbbreviationTagZero,
    /// An attribute specification declared that its name is zero, but zero is
    /// reserved for null records.
    AttributeNameZero,
    /// An attribute specification declared that its form is zero, but zero is
    /// reserved for null records.
    AttributeFormZero,
    /// The abbreviation's has-children byte was not one of
    /// `DW_CHILDREN_{yes,no}`.
    InvalidAbbreviationChildren(constants::DwChildren),
    /// Found an unknown `DW_FORM_*` type.
    UnknownForm(constants::DwForm),
    /// Found an abbreviation code that has already been used.
    DuplicateAbbreviationCode(u64),
    /// Found an unknown reserved length value.
    UnknownReservedLength(u32),
    /// Found an unknown DWARF version.
    UnknownVersion(u64),
    /// Found an entry with an invalid abbreviation code.
    InvalidAbbreviationCode(u64),
    /// Hit the end of input before it was expected.
    UnexpectedEof(ReaderOffsetId),
    /// Found an unknown location-lists format.
    UnknownLocListsEntry(constants::DwLle),
    /// Found an unknown range-lists format.
    UnknownRangeListsEntry(constants::DwRle),
    /// The specified address size is not supported.
    UnsupportedAddressSize(u8),
    /// The specified offset size is not supported.
    UnsupportedOffsetSize(u8),
    /// The minimum instruction length must not be zero.
    MinimumInstructionLengthZero,
    /// The maximum operations per instruction must not be zero.
    MaximumOperationsPerInstructionZero,
    /// The line range must not be zero.
    LineRangeZero,
    /// The opcode base must not be zero.
    OpcodeBaseZero,
    /// Found an invalid UTF-8 string.
    BadUtf8,
    /// Expected to find the CIE ID, but found something else.
    NotCieId(u64),
    /// Expected to find a pointer to a CIE, but found the CIE ID instead.
    NotCiePointer(u64),
    /// Invalid branch target for a DW_OP_bra or DW_OP_skip.
    BadBranchTarget(u64),
    /// DW_OP_push_object_address used but no address passed in.
    InvalidPushObjectAddress,
    /// Not enough items on the stack when evaluating an expression.
    NotEnoughStackItems,
    /// Too many iterations to compute the expression.
    TooManyIterations,
    /// An unrecognized operation was found while parsing a DWARF
    /// expression.
    InvalidExpression(constants::DwOp),
    /// An unsupported operation was found while evaluating a DWARF expression.
    UnsupportedEvaluation,
    /// The expression had a piece followed by an expression
    /// terminator without a piece.
    InvalidPiece,
    /// An expression-terminating operation was followed by something
    /// other than the end of the expression or a piece operation.
    InvalidExpressionTerminator(u64),
    /// Division or modulus by zero when evaluating an expression.
    DivisionByZero,
    /// An expression operation used mismatching types.
    TypeMismatch,
    /// An expression operation required an integral type but saw a
    /// floating point type.
    IntegralTypeRequired,
    /// An expression operation used types that are not supported.
    UnsupportedTypeOperation,
    /// The shift value in an expression must be a non-negative integer.
    InvalidShiftExpression,
    /// The size of a deref expression must not be larger than the size of an address.
    InvalidDerefSize(u8),
    /// The byte size of a `DW_OP_piece` is too large to convert to a bit size.
    InvalidPieceSize(u64),
    /// An unknown DW_CFA_* instruction.
    UnknownCallFrameInstruction(constants::DwCfa),
    /// A `DW_CFA_set_loc` instruction moved the address backward.
    InvalidCfiSetLoc(u64),
    /// An address calculation overflowed.
    ///
    /// This is returned in cases where the address is expected to be
    /// larger than a previous address, but the calculation overflowed.
    AddressOverflow,
    /// Encountered a call frame instruction in a context in which it is not
    /// valid.
    CfiInstructionInInvalidContext,
    /// When evaluating call frame instructions, found a `DW_CFA_restore_state`
    /// stack pop instruction, but the stack was empty, and had nothing to pop.
    PopWithEmptyStack,
    /// Do not have unwind info for the given address.
    NoUnwindInfoForAddress,
    /// An offset value was larger than the maximum supported value.
    UnsupportedOffset,
    /// The given pointer encoding is either unknown or invalid.
    UnknownPointerEncoding(constants::DwEhPe),
    /// Did not find an entry at the given offset.
    NoEntryAtGivenOffset(u64),
    /// The given offset is out of bounds.
    OffsetOutOfBounds(u64),
    /// Found an unknown CFI augmentation.
    UnknownAugmentation,
    /// We do not support the given pointer encoding yet.
    UnsupportedPointerEncoding(constants::DwEhPe),
    /// We do not support dereferencing indirect pointers.
    UnsupportedIndirectPointer,
    /// Registers larger than `u16` are not supported.
    UnsupportedRegister(u64),
    /// The CFI program defined more register rules than we have storage for.
    TooManyRegisterRules,
    /// Attempted to push onto the CFI or evaluation stack, but it was already
    /// at full capacity.
    StackFull,
    /// The `DW_UT_*` value for this unit is not supported yet.
    UnknownUnitType(constants::DwUt),
    /// Nonzero segment selector sizes aren't supported yet.
    UnsupportedSegmentSize(u8),
    /// A compilation unit or type unit is missing its top level DIE.
    MissingUnitDie,
    /// A split DWARF section does not contain the split compilation unit.
    MissingSplitUnit,
    /// A DIE attribute used an unsupported form.
    UnsupportedAttributeForm(constants::DwForm),
    /// Missing DW_LNCT_path in file entry format.
    MissingFileEntryFormatPath,
    /// Expected an attribute value to be a string form.
    ExpectedStringAttributeValue,
    /// An attribute with an indirect form cannot use `DW_FORM_implicit_const`.
    InvalidImplicitConst,
    /// Invalid section count in `.dwp` index.
    UnsupportedIndexSectionCount(u32),
    /// Invalid slot count in `.dwp` index.
    InvalidIndexSlotCount(u32),
    /// Invalid row index in `.dwp` index.
    InvalidIndexRow(u32),
    /// Unknown section type in `.dwp` index.
    UnknownIndexSection(constants::DwSect),
    /// Unknown section type in version 2 `.dwp` index.
    UnknownIndexSectionV2(constants::DwSectV2),
    /// Invalid macinfo type in `.debug_macinfo`.
    InvalidMacinfoType(constants::DwMacinfo),
    /// Invalid macro type in `.debug_macro`.
    InvalidMacroType(constants::DwMacro),
    /// The optional `opcode_operands_table` in `.debug_macro` is currently not supported.
    UnsupportedOpcodeOperandsTable,
    /// Invalid index in a `.debug_names` attribute value.
    InvalidNameAttributeIndex(u64),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> ::core::result::Result<(), fmt::Error> {
        match *self {
            Error::Io => write!(f, "I/O error"),
            Error::PcRelativePointerButSectionBaseIsUndefined => {
                write!(f, "undefined section base for DW_EH_PE_pcrel pointer")
            }
            Error::TextRelativePointerButTextBaseIsUndefined => {
                write!(f, "undefined text base for DW_EH_PE_textrel pointer")
            }
            Error::DataRelativePointerButDataBaseIsUndefined => {
                write!(f, "undefined data base for DW_EH_PE_datarel pointer")
            }
            Error::FuncRelativePointerInBadContext => {
                write!(f, "invalid context for DW_EH_PE_funcrel pointer")
            }
            Error::CannotParseOmitPointerEncoding => {
                write!(f, "invalid encoding for required pointer: DW_EH_PE_omit")
            }
            Error::BadUnsignedLeb128 => write!(f, "unsigned LEB128 overflow"),
            Error::BadSignedLeb128 => write!(f, "signed LEB128 overflow"),
            Error::AbbreviationTagZero => {
                write!(f, "invalid abbreviation tag: zero")
            }
            Error::AttributeNameZero => {
                write!(f, "invalid attribute name: zero")
            }
            Error::AttributeFormZero => {
                write!(f, "invalid attribute form: zero")
            }
            Error::InvalidAbbreviationChildren(val) => {
                write!(f, "invalid abbreviation children: 0x{:x}", val.0)
            }
            Error::UnknownForm(val) => write!(f, "unknown attribute form: 0x{:x}", val.0),
            Error::DuplicateAbbreviationCode(val) => {
                write!(f, "duplicate abbreviation code: {val}")
            }
            Error::UnknownReservedLength(val) => write!(f, "unknown reserved length: 0x{val:x}"),
            Error::UnknownVersion(version) => write!(f, "unknown DWARF version: {version}"),
            Error::InvalidAbbreviationCode(val) => {
                write!(f, "invalid abbreviation code: {val}")
            }
            Error::UnexpectedEof(_) => write!(f, "unexpected end of input"),
            Error::UnknownLocListsEntry(val) => {
                write!(f, "unknown location lists entry: 0x{:x}", val.0)
            }
            Error::UnknownRangeListsEntry(val) => {
                write!(f, "unknown range lists entry: 0x{:x}", val.0)
            }
            Error::UnsupportedAddressSize(val) => {
                write!(f, "unsupported address size: {val}")
            }
            Error::UnsupportedOffsetSize(val) => {
                write!(f, "unsupported offset size: {val}")
            }
            Error::MinimumInstructionLengthZero => {
                write!(f, "invalid minimum line instruction length: zero")
            }
            Error::MaximumOperationsPerInstructionZero => {
                write!(f, "invalid maximum operations per line instruction: zero")
            }
            Error::LineRangeZero => write!(f, "invalid line range: zero"),
            Error::OpcodeBaseZero => write!(f, "invalid line opcode base: zero"),
            Error::BadUtf8 => write!(f, "invalid UTF-8"),
            Error::NotCieId(val) => write!(f, "invalid CIE at offset 0x{val:x}: missing CIE ID"),
            Error::NotCiePointer(val) => {
                write!(f, "invalid FDE at offset 0x{val:x}: missing CIE pointer")
            }
            Error::BadBranchTarget(_) => write!(f, "invalid expression branch target"),
            Error::InvalidPushObjectAddress => {
                write!(f, "undefined object address for DW_OP_push_object_address")
            }
            Error::NotEnoughStackItems => {
                write!(f, "expression stack underflow")
            }
            Error::TooManyIterations => {
                write!(f, "exceeded maximum expression iterations")
            }
            Error::InvalidExpression(val) => write!(f, "unknown expression opcode: 0x{:x}", val.0),
            Error::UnsupportedEvaluation => {
                write!(f, "unsupported evaluation operation")
            }
            Error::InvalidPiece => {
                write!(f, "invalid expression: piece followed by non-piece")
            }
            Error::InvalidExpressionTerminator(_) => {
                write!(f, "invalid expression terminator")
            }
            Error::DivisionByZero => {
                write!(f, "division by zero")
            }
            Error::TypeMismatch => write!(f, "invalid operand type: mismatch"),
            Error::IntegralTypeRequired => {
                write!(f, "invalid operand type: integral required")
            }
            Error::UnsupportedTypeOperation => {
                write!(f, "unsupported operand type")
            }
            Error::InvalidShiftExpression => {
                write!(f, "invalid shift amount")
            }
            Error::InvalidDerefSize(val) => {
                write!(f, "invalid deref size: {val}")
            }
            Error::InvalidPieceSize(val) => {
                write!(f, "invalid piece size: {val}")
            }
            Error::UnknownCallFrameInstruction(val) => {
                write!(f, "unknown call frame instruction: 0x{:x}", val.0)
            }
            Error::InvalidCfiSetLoc(val) => {
                write!(f, "invalid DW_CFA_set_loc: address 0x{val:x} goes backward")
            }
            Error::AddressOverflow => write!(f, "address overflow"),
            Error::CfiInstructionInInvalidContext => {
                write!(f, "invalid context for call frame instruction")
            }
            Error::PopWithEmptyStack => {
                write!(f, "invalid DW_CFA_restore_state: empty stack")
            }
            Error::NoUnwindInfoForAddress => {
                write!(f, "no unwind info for address")
            }
            Error::UnsupportedOffset => {
                write!(f, "offset overflow")
            }
            Error::UnknownPointerEncoding(val) => {
                write!(f, "unknown pointer encoding: 0x{:x}", val.0)
            }
            Error::NoEntryAtGivenOffset(val) => write!(f, "no entry at offset: 0x{val:x}"),
            Error::OffsetOutOfBounds(val) => write!(f, "invalid offset: 0x{val:x}"),
            Error::UnknownAugmentation => write!(f, "unknown CFI augmentation"),
            Error::UnsupportedPointerEncoding(val) => {
                write!(f, "unsupported pointer encoding: 0x{:x}", val.0)
            }
            Error::UnsupportedIndirectPointer => {
                write!(f, "unsupported indirect pointer")
            }
            Error::UnsupportedRegister(val) => {
                write!(f, "unsupported register: 0x{val:x}")
            }
            Error::TooManyRegisterRules => {
                write!(f, "too many CFI register rules")
            }
            Error::StackFull => {
                write!(f, "CFI stack overflow")
            }
            Error::UnknownUnitType(val) => {
                write!(f, "unknown unit type: 0x{:x}", val.0)
            }
            Error::UnsupportedSegmentSize(val) => write!(f, "unsupported segment size: {val}"),
            Error::MissingUnitDie => {
                write!(f, "missing unit DIE")
            }
            Error::MissingSplitUnit => {
                write!(f, "missing split compilation unit")
            }
            Error::UnsupportedAttributeForm(val) => {
                write!(f, "unsupported attribute form: 0x{:x}", val.0)
            }
            Error::MissingFileEntryFormatPath => {
                write!(f, "missing file entry format path")
            }
            Error::ExpectedStringAttributeValue => {
                write!(f, "invalid attribute form for string")
            }
            Error::InvalidImplicitConst => {
                write!(f, "invalid indirect attribute form: DW_FORM_implicit_const")
            }
            Error::UnsupportedIndexSectionCount(val) => {
                write!(f, "unsupported DWP section count: {val}")
            }
            Error::InvalidIndexSlotCount(val) => write!(f, "invalid DWP slot count: 0x{:x}", val),
            Error::InvalidIndexRow(val) => write!(f, "invalid DWP row index: 0x{:x}", val),
            Error::UnknownIndexSection(val) => write!(f, "unknown DWP section type: 0x{:x}", val.0),
            Error::UnknownIndexSectionV2(val) => {
                write!(f, "unknown DWP v2 section type: 0x{:x}", val.0)
            }
            Error::InvalidMacinfoType(val) => write!(f, "unknown macinfo type: 0x{:x}", val.0),
            Error::InvalidMacroType(val) => write!(f, "unknown macro type: 0x{:x}", val.0),
            Error::UnsupportedOpcodeOperandsTable => {
                write!(f, "unsupported macro opcode operands table")
            }
            Error::InvalidNameAttributeIndex(val) => {
                write!(f, "invalid index in name attribute: 0x{val:x}")
            }
        }
    }
}

impl error::Error for Error {}

#[cfg(feature = "std")]
impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// The result of a parse.
pub type Result<T> = result::Result<T, Error>;

/// A convenience trait for loading DWARF sections from object files.  To be
/// used like:
///
/// ```
/// use gimli::{DebugInfo, EndianSlice, LittleEndian, Reader, Section};
///
/// let buf = [0x00, 0x01, 0x02, 0x03];
/// let reader = EndianSlice::new(&buf, LittleEndian);
/// let loader = |name| -> Result<_, ()> { Ok(reader) };
///
/// let debug_info: DebugInfo<_> = Section::load(loader).unwrap();
/// ```
pub trait Section<R>: From<R> {
    /// Returns the section id for this type.
    fn id() -> SectionId;

    /// Returns the ELF section name for this type.
    fn section_name() -> &'static str {
        Self::id().name()
    }

    /// Returns the ELF section name (if any) for this type when used in a dwo
    /// file.
    fn dwo_section_name() -> Option<&'static str> {
        Self::id().dwo_name()
    }

    /// Returns the XCOFF section name (if any) for this type when used in a XCOFF
    /// file.
    fn xcoff_section_name() -> Option<&'static str> {
        Self::id().xcoff_name()
    }

    /// Try to load the section using the given loader function.
    fn load<F, E>(f: F) -> core::result::Result<Self, E>
    where
        F: FnOnce(SectionId) -> core::result::Result<R, E>,
    {
        f(Self::id()).map(From::from)
    }

    /// Returns the `Reader` for this section.
    fn reader(&self) -> &R
    where
        R: Reader;

    /// Returns the subrange of the section that is the contribution of
    /// a unit in a `.dwp` file.
    fn dwp_range(&self, offset: u32, size: u32) -> Result<Self>
    where
        R: Reader,
    {
        let mut data = self.reader().clone();
        data.skip(R::Offset::from_u32(offset))?;
        data.truncate(R::Offset::from_u32(size))?;
        Ok(data.into())
    }

    /// Returns the `Reader` for this section.
    fn lookup_offset_id(&self, id: ReaderOffsetId) -> Option<(SectionId, R::Offset)>
    where
        R: Reader,
    {
        self.reader()
            .lookup_offset_id(id)
            .map(|offset| (Self::id(), offset))
    }
}


/// The bytecode for a DWARF expression or location description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Expression<R: Reader>(pub R);
