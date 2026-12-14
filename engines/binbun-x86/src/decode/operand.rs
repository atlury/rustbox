//! Pointer-free operand templates and operand width calculations.

use super::Instruction;
use crate::generated::operand::{
    CONVERSIONS, Conversion, ElementType, OperandName, OperandWidth, SEQUENCES, template,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Visibility {
    Explicit,
    Implicit,
    Suppressed,
}

/// Pointer-free 8-byte operand template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperandTemplate {
    pub name: OperandName,
    pub visibility: Visibility,
    pub width: OperandWidth,
    pub element_type: ElementType,
    pub conv_off: u8,
    pub conv_len: u8,
    pub writemask: bool,
}

impl OperandTemplate {
    #[inline]
    pub fn conversions(&self) -> &'static [Conversion] {
        let start = usize::from(self.conv_off);
        let end = start + usize::from(self.conv_len);
        CONVERSIONS.get(start..end).unwrap_or(&[])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ElementBase {
    Variable,
    Struct,
    Int,
    Uint,
    Int8,
    Uint8,
    Float16,
    Single,
    Double,
    Longdouble,
    Longbcd,
    Bfloat16,
    Bfloat8,
    Bfloat6,
    Bfloat4,
    Hfloat8,
    Hfloat6,
}

impl Instruction {
    pub(super) fn templates(
        &self,
    ) -> impl ExactSizeIterator<Item = &'static OperandTemplate> + 'static {
        let info = self.info();
        let (first, count) = (usize::from(info.operands), usize::from(info.operand_count()));
        SEQUENCES
            .get(first..first + count)
            .unwrap_or_default()
            .iter()
            .map(|&index| template(index))
    }

    pub fn operand_width(&self) -> u32 {
        8 << self.fields.eosz.min(3)
    }

    pub fn address_width(&self) -> u32 {
        match self.fields.easz {
            1 => 16,
            2 => 32,
            3 => 64,
            _ => 0,
        }
    }

    pub fn stack_address_width(&self) -> u32 {
        16 << self.fields.smode.min(2)
    }

    pub fn operand_bits(&self, position: usize) -> u32 {
        let s = &self.fields;
        let Some(t) = self.templates().nth(position) else {
            return 0;
        };
        if t.name.is_register() {
            return if t.width == OperandWidth::Invalid {
                0
            } else {
                self.code_bits(t.width)
            };
        }
        if t.name == OperandName::Agen {
            return self.address_width();
        }
        let bits = self.code_bits(t.width);
        if bits == 0 {
            u32::from(s.nelem) * u32::from(s.element_size)
        } else {
            bits
        }
    }

    fn code_bits(&self, width: OperandWidth) -> u32 {
        if width == OperandWidth::Ssz {
            self.stack_address_width()
        } else if width == OperandWidth::Asz {
            self.address_width()
        } else {
            let bits = width.bits();
            u32::from(
                bits.get(usize::from(self.fields.eosz))
                    .copied()
                    .unwrap_or(0),
            )
        }
    }
}

impl OperandName {
    pub const fn is_register(self) -> bool {
        matches!(
            self,
            Self::Reg0
                | Self::Reg1
                | Self::Reg2
                | Self::Reg3
                | Self::Reg4
                | Self::Reg5
                | Self::Reg6
                | Self::Reg7
                | Self::Reg8
                | Self::Reg9
                | Self::Base0
                | Self::Base1
        )
    }
}
