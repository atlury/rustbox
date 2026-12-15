use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Corrupt,
    UnexpectedEnd,
    OutputTooSmall,
    BadHeader,
    InvalidBlockType,
    InvalidHuffmanTree,
    InvalidDistance,
    ChecksumMismatch,
    TrailerMismatch,
    Unsupported,
    OutputLimitExceeded,
    NeedDictionary,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Corrupt => f.write_str("encoded stream is corrupt"),
            Error::UnexpectedEnd => f.write_str("unexpected end of input"),
            Error::OutputTooSmall => f.write_str("output buffer too small to make progress"),
            Error::BadHeader => f.write_str("container header is malformed"),
            Error::InvalidBlockType => f.write_str("invalid deflate block type"),
            Error::InvalidHuffmanTree => f.write_str("invalid Huffman code lengths"),
            Error::InvalidDistance => f.write_str("invalid LZ77 back-reference distance"),
            Error::ChecksumMismatch => f.write_str("checksum mismatch"),
            Error::TrailerMismatch => f.write_str("decoded length doesn't match trailer"),
            Error::Unsupported => f.write_str("unsupported compression option"),
            Error::OutputLimitExceeded => {
                f.write_str("decompressed output would exceed the configured limit")
            }
            Error::NeedDictionary => f.write_str("a preset dictionary is needed"),
        }
    }
}
