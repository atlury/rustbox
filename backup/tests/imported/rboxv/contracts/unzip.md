# ZIP extraction contract

Status: initial executable integration; unreviewed and not fully complete.
Coverage is 134 registered of 522, 388 unregistered, 62 reviewed partial and
zero fully complete. Registration is not proof or acceptance of all behavior.

GNU gzip's [overview](https://www.gnu.org/s/gzip/manual/html_node/Overview.html)
refers multi-member ZIP extraction to `unzip`, but does not specify its CLI.
This documentation gap is filled by [Info-ZIP's documentation](https://infozip.sourceforge.net/UnZip.html)
and the installed upstream-authored unzip(1) manual, with
[PKWARE APPNOTE 6.3.10](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
as the byte-layout reference. No Info-ZIP implementation source is used as a
behavioral specification. The installed manual and native oracle are hash-bound
in [the receipt](../../evidence/unzip-progress.json). Documentation editions do
not pin glibc, GCC or binutils bootstrap target versions.

## Selected implementation

Lean implements listing (`-l/-v/-Z1`), testing (`-t`), stdout (`-p/-c`), comments
(`-z`) and extraction of stored and DEFLATE members. Selected include/exclude
globs, quiet modes, case conversion/matching, junk paths, text conversion,
overwrite prompts/rename, never-overwrite, update/freshen, directory output,
modes/symlinks and timestamps are connected to the dispatcher and installed
wrappers. UNZIP/UNZIPOPT supply simple space-separated defaults.

The format layer resolves central-directory and ZIP64 metadata using natural
number bounds. Payload decoding checks local-header consistency, supported
method/encryption, compressed boundaries, uncompressed size and CRC before
creating file output. Listing does not verify payload CRCs. Descriptor-mode
members use central sizes; their trailing descriptor records are not validated.
Input must resolve to a regular file. Archives and individual payloads are
buffered; decoded members have a 1 GiB output cap, without a whole-archive cap.

The command reuses Tar filesystem helpers and bounded output writes. Deferred
symlinks cannot serve as parents of earlier regular-file extraction. Existing
symlink parents are rejected. CRC failure leaves the selected existing file
unchanged. Once replacement starts, output-write failure removes the partial
file; this is not transactional restoration of an overwritten original.
Namespace stability between checks and effects remains an assumption.

## Reuse and checked proof scope

`vendor/lean-archive/ZIP-UPSTREAM.json` records 319 selected/adapted pure Lean
lines from kim-em/lean-archive revision
`35d0541910f7d046aacb183c019766aa94fd4336`, Apache-2.0. IO errors become
`Except String`, loops gain input-derived bounds, unused Repr is removed and
central metadata is retained. No native IO, compressor, writer, extractor or
IO-state proof is adopted. The reproducible selection and registry retain
source/adopted hashes, license and exact ranges.

Three selected upstream span arithmetic lemmas and three local helper laws
are checked and axiom-audited in `checks/Unzip.lean`, alongside four finite
examples. Three deliberately false controls fail. Standard `propext`,
`Classical.choice` and `Quot.sound` assumptions are explicit; no sorry or native
reduction axiom appears in these six audits. These results do not prove the ZIP
parser, payload/CRC integration, option semantics or filesystem execution.
The reused DEFLATE proof closure retains its separately recorded compiled
bit-vector certificate assumptions; it does not prove the new unzip command.

## Native evidence

The immutable receipt archives the initial and final comparisons, proof logs,
resource checks and unsuppressed runtime reports. Against installed Info-ZIP
UnZip 6.00, 109 selected cases give 103 matches: 97 status/stdout/filesystem
comparisons and six information/error status-only checks. Initial results were
94 matches; fixes address quiet comments, rounded ratios, forced-text CR/^Z
conversion and empty UNZIP fallback. Diagnostics are recorded, not byte-matched.
Filesystem comparisons include bytes, kinds, modes, timestamps and link targets;
`-D` fixtures omit times, and symlink times are not compared.

Six retained differences are duplicate include operands for both compression
methods (local status 0 versus 11), empty archive (0 versus 1), invalid magic
(2 versus 9), strict truncated-comment rejection (2 versus 0), and the output
channel/text of CRC failure (both status 2). Exact rows are preserved.

Twenty-two runtime checks cover corrupt/inconsistent headers and CRCs, absent
ZIP64 extras and overflowing offsets, output bounds, path and symlink-parent
rejection, deferred symlinks, nonregular input, 16 MiB testing/extraction,
EPIPE/ENOSPC, partial-file cleanup and 1,000 files under a 32-descriptor limit.
Maximum observed RSS was 196,840 KiB. Ten dispatcher/wrapper/help routes pass.
Rust policy, Kconfig and inventory checks pass; 82 existing C exports and all
previously tracked native/Rust implementation sources remain unchanged.

Both Valgrind runs retain the known non-clean Lean runtime baseline: seven
reported errors, six runtime descriptors and 304 possibly lost TLS bytes,
zero definite/indirect lost bytes and no invalid-access reports. These are
finite observations, not a native-safety proof or a clean-runtime claim.

## Remaining limits

Full Info-ZIP options, ZipInfo beyond `-Z1`, environment quoting, diagnostics,
empty/duplicate selection policy, other compression methods, encryption,
multivolume, self-extracting offset recovery, all extra fields and streaming
remain. Strict adopted central-directory policy rejects several names, flags,
versions and formats even during listing. UTF-8/Latin-1 fallback is not full
CP437/Unicode-extra-field or lossless raw-path handling. EOCD-like signatures
inside comments, signed extended timestamps beyond 2038, symlink timestamps,
full ownership/ACL/xattr restoration, umask/special-bit combinations and other
platform metadata need further work. Signals, races, allocation/resource bounds
and whole-command refinement remain outside the selected proofs.

The executable is Lean-hosted. Safe no_std Rust hosting remains unresolved;
Rust forbids unsafe, but generated C, the Lean compiler/runtime, existing native
helpers and the OS remain explicit trust boundaries.
