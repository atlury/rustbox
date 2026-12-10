# Sed in-place permissions and input ownership

An actual unprivileged run exposed three functional gaps in registered `sed`:

- Replacing a readable foreign-owned file in a writable directory failed when
  preserving its owner was not permitted. GNU completes that replacement.
- An unreadable input in an unwritable directory failed while creating the
  temporary output, before input acquisition. That fatal error prevented editing
  a later readable file. GNU reports the input error, continues, and returns 2.
- A successful replacement discarded the source's Linux POSIX access ACL.

The GNU manual's in-place invocation and read-only-file discussion distinguish
file read permissions from directory replacement permissions. Its exit-status
contract distinguishes recoverable input failures from fatal I/O failures.
The pinned manual is `doc/sed.texi` in the GNU sed 4.10 reference tree. The
configured `execute.c:closedown` and gnulib `qcopy-acl.c` provide implementation
detail where the manual does not specify metadata operations.

The Lean implementation now opens the regular input before creating a sibling
output. One `Input.State` owns that descriptor through metadata acquisition and
execution. Its normal EOF/engine cleanup and outer failure cleanup both use
the existing idempotent retirement operation. Metadata is taken from the opened
input, and its access ACL is copied into an owned byte array before execution
can retire the input descriptor. Unreadable input returns the recoverable result
without creating an output. Non-regular files still fail before opening them;
the applet does not wait for a FIFO writer just to reject in-place editing.

After successful processing, ownership preservation tries both original IDs,
then the original group alone if needed; ownership failure is tolerated. Mode
and ACL failures remain fatal and prevent publishing the replacement. All
metadata changes address the already-owned temporary output descriptor rather
than reopening its pathname. The fixed `system.posix_acl_access` query and write
reuse the existing buffered attribute boundary with at most 64 KiB. No new
native function, unsafe site, C adapter or runtime change is introduced.

The actual Autoform `RboxvSedExecute.closedown` model retains the ownership
fallback. That branch is partially adopted in typed Lean, alongside the paired
C source. The existing 57-function model was rechecked with its pinned Lean
4.30.0-rc1 toolchain. Its 146 holes and 1,409 dynamic risks remain explicit;
this is not a drop-in translation or an equivalence proof. Input ownership and
ACL composition are original integration with existing Lean helpers. The
application remains on Lean 4.36.0-rc2.

Validation uses real UID/GID 65534, no supplementary groups and no effective
capabilities. Owned executable copies relocate only interpreter/RPATH metadata,
with identical `.text` hashes and pinned libraries/source fixtures. The seven
unchanged GNU shell suites all pass for both implementations. The previously
root-skipped panic suite now checks unwritable directories and non-regular
files. Its terminal-only branch is not exercised without a terminal.

Thirty-six permission profiles match on status, output content and ownership;
twelve previous status failures are repaired. Twenty-nine profiles also match
all recorded modes. Separate cases verify continued processing after an
unreadable input, source ACL preservation, and the existing GNU-compatible
inherited-default-ACL behavior. Each implementation also replaces 128
foreign-owned read-only inputs under a 48-descriptor limit, preserving all 128
backups. The 43 legacy file-effect checks and nine byte-path rename failure
checks remain accepted. The legacy file suite uses its separately pinned host
GNU oracle; four diagnostic differences are retained, not counted as exact
matches. All 146 current-reference root shell statuses remain unchanged.

Seven special-mode comparisons remain different. Eight additional traced
controls show why: on an unprivileged small edit GNU calls `fchmod` before its
final buffered write, and the write clears set-ID bits. With empty output or a
65,536-byte aligned write, those bits remain. Rboxv restores mode after its data
writes and consistently preserves the source bits in these controls. This
timing-dependent compatibility difference is retained separately as SED-M11;
it is not silently changed or called an exact match. SED-M10 retains the other
file-diagnostic gaps, although temporary-creation and FIFO diagnostics are now
corrected.

Three instrumented unprivileged profiles cover foreign ownership, failed-input
continuation and ACL preservation. They retain the known seven startup reports,
six nonstandard descriptors and 304 possibly lost TLS bytes, with no observed
definite or indirect loss. No reports are suppressed. These observations are
not a general lifetime, concurrent-path-race or native-safety proof. The selected
ACL coverage is Linux POSIX access ACLs; NFSv4 and other filesystem permission
formats are not accepted by this evidence.

The [receipt](../../evidence/sed-inplace-permissions.json) preserves discovery,
corrected harnesses, failed build attempts, syscall traces and final results.
An initial direct-loader harness incorrectly made the loader the executable for
self-exec; a second lacked inherited transitive library lookup. Those results
are harness failures, not additional applet defects. The final suite records the
leader's actual exit independently of any abandoned FIFO writer and cleans up
only its owned process group. SED-020, SED-021 and SED-022 close in the selected
scopes. SED-019 and full applet acceptance remain open.
