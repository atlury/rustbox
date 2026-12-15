[compcol-0.8.3](https://crates.io/crates/compcol/0.8.3) from crates.io. SHA-256 `bbbbf6bd3532a52d89b1247fce23780714c161dbd6adbaca6760517e1d61bafc`.

The checkout includes the Linux archive codecs, the zlib decoder, licenses and README. The local change to src/xz/mod.rs chains the upstream x86 or ARM64 BCJ encoder before LZMA2, writes the two-filter header and checksums the original bytes. The local manifest limits the feature graph to the selected modules. See tests/archive-codecs/Cargo.lock for the independent trial.

The local LZ4 frame configuration and block parser accept a decode-speed preference. In the optimal parser each match adds one byte to the estimated cost when enabled. Default cost and output framing are unchanged. The heuristic does not guarantee a speedup for any given input.

The zlib feature selects the decoder from upstream `src/zlib/full.rs` for ELF debug sections. Its local header check also rejects CINFO above 7. The Rustbox consumer checks the decoded size and compressed input boundary after the decoder validates the Adler-32 trailer.

The local manifest has no embed, deflate64, rar3, standalone checksum,
standalone lzma2 or std feature. The corresponding inactive branches and
redundant lint attributes were removed. Gzip and zlib retain their respective
checksums. The ignored BWT timing test uses the host test harness. Cargo
rejects unknown configuration names in this crate.

Rustbox shares canonical prefix offsets within each decoder table and
rejects oversubscribed bzip2 trees before filling the fast lookup table.
The local bzip2 encoder uses one heap insertion routine, stores node
indices in 16 bits and reuses parent slots for depths. It keeps the
17-bit encoder limit, tie order and frequency rescaling. The decoder
still accepts widths through 20. See the [Huffman checks](../../tests/release-mir/README.md#canonical-huffman-codes).

The bzip2 forward transform reuses the primitive period returned by
`sort_rotations_in`. This avoids a second prefix scan and a temporary
`u32` per input byte on periodic blocks. The scans ran consecutively,
so this saves allocation traffic without implying a lower peak.
See the [rotation checks](../../tests/release-mir/README.md#rotations-and-move-to-front).
