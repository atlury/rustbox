# DWARF reader for Rustbox

Source [gimli 0.34.0](https://crates.io/crates/gimli/0.34.0) from upstream
commit `86df12a630d43bc97b37eea4d2c7b218fa3ea2e3`. The published archive
has SHA-256 `1033caf0b349c518623b5396bfb2cf0bddf44f0306d543a250e5743297aafd10`.
Both upstream licenses are included.

This local subset keeps the endian slice reader, common types, constants,
LEB128 decoding, abbreviations, unit headers and entries, string tables, and
line program interpreter. The expression attribute is an opaque byte slice
using the upstream type from `read/op.rs`. The crate root, read module list
and manifest select these parts and forbid unsafe code. The reader requires
`alloc` and has no dependencies. No unwind engine, expression evaluator,
owning reader, writers, upstream test modules or development dependencies
are included. Run `tests/rootfs/wave-addr2line.sh` in a Linux developer
image with GCC, GNU binutils and the Rustbox command installed in `/rb`.
