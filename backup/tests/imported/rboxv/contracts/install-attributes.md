# Install numeric IDs and link ownership

GNU's `install invocation` specifies named or numeric owners/groups and the
attributes of installed files and directories. The configured GNU 9.11 source
resolves the numeric syntax and post-strip link behavior not detailed by that
manual: `get_ids` uses a base-zero, width-checked fallback; `change_attributes`
uses `lchownat` before `chmodat`. Directory installation follows directory links.
These implementation details supplement the manual; they are not presented as
portable guarantees for every install implementation.

## Lean repairs

**INSTALL-011:** interpret numeric fallback IDs in decimal, leading-zero octal,
`0x`/`0X` hexadecimal and `0b`/`0B` binary. Previously `-o 010` and `-g 010`
silently selected ID 10 instead of 8, while hexadecimal/binary IDs were rejected.
Accept leading ASCII whitespace and an optional plus; reject empty digits,
invalid digits, trailing material, negatives and overflow at every accumulation
step. Keep the 32-bit unchanged-ID sentinel in every accepted base and preserve
name lookup precedence. Existing forced-plus handling is retained.

**INSTALL-012:** file ownership does not follow the destination's final symlink.
A successful strip program can replace the copied file with a symlink; previously
install changed its referent's owner/group. Use the existing non-following
ownership API for file installs. Preserve following behavior for `install -d`.
Do not demand followed metadata before applying file ownership: even a dangling
link receives its requested ownership before the subsequent chmod fails.

GNU chmod still follows a post-strip link, and the Lean implementation does too.
The operation can therefore change a referent's mode. This repair does not claim
to pin a destination across a strip program or concurrent namespace mutations.
Ownership failure stops before chmod; retained backups and error status are
checked separately from successful ownership changes.

## Autoform adoption

Reuse the already compiled `RboxvInstall` model: 150 definitions and 238 holes.
The generated `get_ids` body has eight holes, including its numeric conversion
comparison and checked cast. Its name-lookup/fallback structure is useful, but
cannot supply an executable numeric parser. Typed Lean fills that gap.

The generated `change_attributes` body has four diagnostic-expression holes.
Its explicit `lchownat` followed by conditional `chmodat` branch guides the
integration correction. This is partial policy adoption under GNU's
GPL-3.0-or-later provenance, not a whole generated-body replacement. No new
conversion run, generated-body equivalence or completed applet is claimed.

## Evidence and limits

[`install-attributes-audit.json`](../../evidence/install-attributes-audit.json)
binds the public binary, baseline, GNU reference, sources, model inspection,
actual observations and regressions. The compressed observations preserve
status, diagnostic presence and full private namespace content/modes/ownership
for candidate, baseline and reference. Localized diagnostic wording and time
metadata are outside the new comparison's signature.

The public matrix covers numeric file/directory IDs, invalid-input effects,
strip-created file/directory/dangling/chained links, backups, set-ID modes,
raw filenames and ordinary-user failures. Existing byte/deep-path, worker,
request/mode and injected-native-failure suites are rerun. Their earlier GNU
timestamp false-success and debug-output differences remain explicit.

Twelve new finite kernel-checked numeric examples join the 48 existing option
and mode facts. Six additional compiled injected scenarios check file/directory
link policy, ownership-failure ordering, name precedence, numeric fallback and
sentinel handling. These are not a general parser correctness proof or a native
filesystem/refinement proof.

All 48 reviewed unsafe sources and 16 handwritten C sources remain unchanged.
No dependency or native interface is added. Full NSS/credential combinations,
partial directory scans, remaining copy/resource faults, concurrent namespace
mutation, ACL behavior across filesystems, exact diagnostics/debug reporting
and complete applet compatibility remain unverified. SELinux/SMACK and systemd
integration remain excluded by the user. `install` stays in progress.
