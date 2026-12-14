#![forbid(unsafe_code)]

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZstdError {
    Compress(CompressError),
    Decompress(DecompressError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressError {
    OutputTooSmall,
    InvalidLevel(i32),
    InvalidDictionary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecompressError {
    BadMagic,
    BadFrameHeader,
    BadBlockHeader,
    BadBlockType,
    CorruptLiterals,
    CorruptSequences,
    BlockTooLarge,
    InvalidOffset,
    FrameSizeMismatch,
    BadFseTable,
    BadHuffmanWeights,
    BadHuffmanStream,
    WindowTooLarge { requested: u64, max: u64 },
    OutputTooSmall,
    ChecksumMismatch { expected: u32, got: u32 },
    DictMismatch { expected: u32, got: u32 },
    DictRequired,
    InvalidDictionary,
    InputExhausted,
    ExtraBytes,
}

impl fmt::Display for ZstdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZstdError::Compress(e) => write!(f, "compress: {e}"),
            ZstdError::Decompress(e) => write!(f, "decompress: {e}"),
        }
    }
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompressError::OutputTooSmall => write!(f, "output buffer too small"),
            CompressError::InvalidLevel(l) => write!(f, "invalid compression level: {l}"),
            CompressError::InvalidDictionary => write!(f, "invalid dictionary"),
        }
    }
}

impl fmt::Display for DecompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecompressError::BadMagic => write!(f, "invalid frame magic number"),
            DecompressError::BadFrameHeader => write!(f, "malformed frame header"),
            DecompressError::BadBlockHeader => write!(f, "malformed block header"),
            DecompressError::BadBlockType => write!(f, "unknown block type"),
            DecompressError::CorruptLiterals => write!(f, "corrupt literals section"),
            DecompressError::CorruptSequences => write!(f, "corrupt sequences section"),
            DecompressError::BlockTooLarge => write!(f, "block size exceeds maximum"),
            DecompressError::InvalidOffset => write!(f, "invalid match offset"),
            DecompressError::FrameSizeMismatch => {
                write!(f, "decoded size does not match frame content size")
            }
            DecompressError::BadFseTable => write!(f, "invalid FSE table description"),
            DecompressError::BadHuffmanWeights => write!(f, "invalid Huffman weights"),
            DecompressError::BadHuffmanStream => write!(f, "corrupt Huffman stream"),
            DecompressError::WindowTooLarge { requested, max } => {
                write!(f, "window size {requested} exceeds max {max}")
            }
            DecompressError::OutputTooSmall => write!(f, "output buffer too small"),
            DecompressError::ChecksumMismatch { expected, got } => {
                write!(
                    f,
                    "checksum mismatch: expected {expected:#010x}, got {got:#010x}"
                )
            }
            DecompressError::DictMismatch { expected, got } => {
                write!(f, "dictionary ID mismatch: expected {expected}, got {got}")
            }
            DecompressError::DictRequired => write!(f, "dictionary required but not provided"),
            DecompressError::InvalidDictionary => write!(f, "invalid dictionary format"),
            DecompressError::InputExhausted => write!(f, "unexpected end of input"),
            DecompressError::ExtraBytes => write!(f, "extra bytes after frame"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ZstdError {}
#[cfg(feature = "std")]
impl std::error::Error for CompressError {}
#[cfg(feature = "std")]
impl std::error::Error for DecompressError {}

impl From<CompressError> for ZstdError {
    fn from(e: CompressError) -> Self {
        ZstdError::Compress(e)
    }
}

impl From<DecompressError> for ZstdError {
    fn from(e: DecompressError) -> Self {
        ZstdError::Decompress(e)
    }
}
