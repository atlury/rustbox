use crate::parse::{ParseError, ReadBytesExt};

pub trait EndianParse: Copy + core::fmt::Debug + PartialEq + Eq {
    fn from_ei_data(ei_data: u8) -> Result<Self, ParseError>;
    fn parse_u8_at(self, offset: &mut usize, data: &[u8]) -> Result<u8, ParseError> {
        let end = offset.checked_add(1).ok_or(ParseError::IntegerOverflow)?;
        let b = data.get_bytes(*offset..end)?[0];
        *offset = end;
        Ok(b)
    }
    fn parse_u16_at(self, offset: &mut usize, data: &[u8]) -> Result<u16, ParseError>;
    fn parse_u32_at(self, offset: &mut usize, data: &[u8]) -> Result<u32, ParseError>;
    fn parse_u64_at(self, offset: &mut usize, data: &[u8]) -> Result<u64, ParseError>;
    fn parse_i32_at(self, offset: &mut usize, data: &[u8]) -> Result<i32, ParseError> {
        Ok(self.parse_u32_at(offset, data)? as i32)
    }
    fn parse_i64_at(self, offset: &mut usize, data: &[u8]) -> Result<i64, ParseError> {
        Ok(self.parse_u64_at(offset, data)? as i64)
    }
    fn is_little(self) -> bool;
    fn is_big(self) -> bool {
        !self.is_little()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnyEndian {
    Little,
    Big,
}

impl EndianParse for AnyEndian {
    fn from_ei_data(ei_data: u8) -> Result<Self, ParseError> {
        match ei_data {
            crate::abi::ELFDATA2LSB => Ok(Self::Little),
            crate::abi::ELFDATA2MSB => Ok(Self::Big),
            _ => Err(ParseError::UnsupportedElfEndianness(ei_data)),
        }
    }
    fn parse_u16_at(self, offset: &mut usize, data: &[u8]) -> Result<u16, ParseError> {
        let end = offset.checked_add(2).ok_or(ParseError::IntegerOverflow)?;
        let b: [u8; 2] = data.get_bytes(*offset..end)?.try_into()?;
        *offset = end;
        Ok(match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        })
    }
    fn parse_u32_at(self, offset: &mut usize, data: &[u8]) -> Result<u32, ParseError> {
        let end = offset.checked_add(4).ok_or(ParseError::IntegerOverflow)?;
        let b: [u8; 4] = data.get_bytes(*offset..end)?.try_into()?;
        *offset = end;
        Ok(match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        })
    }
    fn parse_u64_at(self, offset: &mut usize, data: &[u8]) -> Result<u64, ParseError> {
        let end = offset.checked_add(8).ok_or(ParseError::IntegerOverflow)?;
        let b: [u8; 8] = data.get_bytes(*offset..end)?.try_into()?;
        *offset = end;
        Ok(match self {
            Self::Little => u64::from_le_bytes(b),
            Self::Big => u64::from_be_bytes(b),
        })
    }
    fn is_little(self) -> bool {
        matches!(self, Self::Little)
    }
}
