# Parent paths and default permissions

GNU Coreutils 9.11's `cp` manual specifies `--parents`: append the source
pathname to an existing target directory and create missing intermediate
directories. Its preservation and no-preserve sections also guide metadata
handling. The locally cached `doc/coreutils.texi` is the reference; this does
not pin bootstrap target versions. The manual omits detailed parent restoration
and ACL ordering. For those gaps, configured GNU `src/cp.c`, `src/copy.c`,
the ACL helpers below and actual GNU executions are the implementation reference.

CP-006 closes the missing `--parents` capability in the checked Linux scope.
The Lean parser accepts the flag, requires an existing target directory and
rejects `-T`. Destination construction strips leading/trailing source slashes
while retaining lexical components, including `.` and `..`. Source traversal
still receives the original operand. Raw byte paths use the existing carrier
and owned relative-path operations. This option does not imply containment:
GNU-style `..` components can leave the named target directory.

When the complete destination parent path exists, its attributes are left
alone. Otherwise, missing components are created with source-derived modes,
the actual umask/default ACL and temporary owner access where needed. Selected
existing components are also recorded when preserving ownership, mode or times.
After the copy, the recorded parents are restored deepest first. Parent
permission preservation copies ACLs through the configured GNU policy; ordinary
user xattrs are not copied onto intermediate directories.

CP-007 repairs explicit `--no-preserve=mode` behavior. An inherited named-user
access ACL previously survived a requested default permission reset. Copying
xattrs could also replace an existing file's access ACL even though mode was
not being preserved. POSIX ACLs now follow the mode-preservation decision.
New objects receive a minimal three-entry access ACL after xattr copying,
using existing safe native requests. Existing destinations are not reset.
The directory set-group-ID and sticky-bit behavior follows GNU's creation and
early-chmod/ACL ordering. Unsupported ACL setting falls back to chmod for
ENOSYS/EOPNOTSUPP; those fallback filesystems are not exercised by this receipt.

## Conversion and adoption

Reuse the already compiled 269-definition/568-hole `RboxvCopy` model, including
`make_dir_parents_private` (26 holes) and `re_protect` (8 holes). Partially adapt
the fast/slow parent path, omitted permission calculation, restoration order
and default-mode decisions under GPL-3.0-or-later. Typed Lean supplies path
construction, owned metadata, optional records and actual effects.

The ACL dependency review additionally converts configured `lib/copy-acl.c`,
`lib/qcopy-acl.c`, `lib/qset-acl.c`, `lib/get-permissions.c` and
`lib/set-permissions.c`. Autoform revision
`2aea8bee73d176b659c1f77e70e8de6799abec76` produces 70 definitions with 62 holes;
the model compiles in its isolated Lean 4.30.0-rc1 project. `qcopy_acl` has
three holes, `qset_acl` one and `set_permissions` four. Even the zero-hole
`is_attr_permissions` preserves adjacent C string literals incorrectly as
`system.\" \"posix_acl_access`; that literal is corrected in the typed Lean code.
Pointer initialization, errno and external ACL/string calls remain dependencies.

The configured `qcopy_acl` uses chmod followed by ACL xattr copying; unlike the
generic ACL fallback, it does not delete inherited attributes absent from the
source. An initial three-input conversion omitted this wrapper and led to four
wrong ACL comparisons. The expanded model and actual GNU tests resolved that
mistake. The separate `qset_acl` path creates default access permissions;
its partial policy is adopted using a fixed initialized 28-byte Linux ACL value.
No handwritten C, native source, dependency or unsafe exception is added.

## Validation and limits

`evidence/cp-parents-audit.json` and its compressed observations retain:

- 432 final parent-path GNU comparisons, with 350 repaired profiles;
  ordinary/raw paths, lexical dots, absolute `/proc/self/cwd` paths,
  recursive operands, missing leaves/parents, blocking components, parent
  symlinks, ACLs and multiple operands across six option sets and three
  destination states.
- 96 explicit default-mode comparisons, with 56 repaired profiles; new/existing
  files and directories, source/inherited ACLs, set-group-ID parents and raw names.
- 17 target/option-placement/dispatch controls, including installed, BusyBox
  and nested routes.
- 16 unprivileged permission profiles, a 60-level raw path under a 24-descriptor
  limit, and two root returning GNU comparisons with candidate Valgrind runs.
- 120 prior raw copy/move comparisons, four separate self-copy guards and
  31 archive profiles, including three additional Valgrind runs.

The new matrices compare actual bytes, types, modes, owners, xattrs and effects.
The parent/runtime matrices classify modification times as original source,
old destination or changed; they do not claim full exact timestamp/atime equality.
Exact diagnostics, arbitrary depth, namespace races and broad filesystem support
remain outside the evidence. Preparation failure can leave already created
prefixes and temporary owner access, as GNU does. Failure after parent preparation
still runs restoration; neither path promises rollback.

Eight existing policy theorems are rechecked: seven axiom-free, one using
`propext`. There is no new whole-command or native refinement proof. Five
Valgrind runs retain the known seven reports, six nonstandard runtime descriptors,
304 possible TLS bytes and zero definite/indirect loss; they are not clean-runtime
acceptance. All 48 approved unsafe sources and 16 handwritten C files stay fixed.

The full `cp` workflow remains in progress. Update/interactive/backup/link modes,
sparse/reflink behavior, other metadata details, arbitrary libattr configuration,
NFSv4 ACLs, diagnostics and resource/concurrency coverage still need review and
gap filling. The reference `/etc/xattr.conf` is pinned; this increment implements
the POSIX ACL distinction, not its complete configurable pattern language.
SELinux/SMACK integration remains excluded by the user.
