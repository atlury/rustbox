# Batch password updates

`chpasswd` parses and validates requests, hashes passwords, selects account fields
and sequences changes in Lean. It reuses the [pure password hash engines](cryptpw.md)
and [staged account-file writer](group-admin.md), with no new native export or
dependency. Registration does not establish full command/native acceptance.

## References and selected behavior

The [GNU user database](https://sourceware.org/glibc/manual/2.41/html_node/User-Database.html)
and [user fields](https://sourceware.org/glibc/manual/2.41/html_node/User-Data-Structure.html)
guide account data and the separation of public passwd records from shadow hashes.
GNU has no applicable chpasswd command manual. The gap is filled by the
[shadow chpasswd manual](https://man7.org/linux/man-pages/man8/chpasswd.8.html),
[shadow format](https://man7.org/linux/man-pages/man5/shadow.5.html),
[BusyBox command documentation](https://busybox.net/BusyBox.html) and frozen BusyBox 1.38.0 registration/config/help metadata.
Reference implementation bodies are not specifications and no code is copied.
The archived GNU edition is not a glibc bootstrap target pin.

Accepted options are `-e`/`--encrypted`, `-m`/`--md5`, `-c`/`--crypt-method` and
`-R`/`--root`. DES is the BusyBox-compatible default; MD5, SHA256 and SHA512 are
available using the existing pure Lean engines. Method names are case-insensitive.
Conflicting method selections fail before input or file access. Sole help/version
requests have no account effects. Production requires real UID zero; an absolute
`-R` path performs a real root change before input, entropy or account-file access.

Input is LF-delimited `user:password`, split at the first colon. Plaintext
password bytes after that colon are preserved, including non-UTF-8 bytes and CR;
NUL is rejected. In encrypted mode the field must be valid UTF-8 and contain no
colon, CR, LF or NUL, preventing account-record injection. Empty passwords are
accepted. Empty input performs no account-file access. Blank/malformed lines,
unknown users and overlarge input reject the entire batch. Each line is bounded
to 1 MiB and total input to 16 MiB. Diagnostics do not interpolate passwords.

Existing local passwd users are required. Duplicate requests use the last value.
An existing shadow entry receives the hash and current UTC epoch day in its age
field; passwd receives `x`. Other shadow aging policy fields remain unchanged.
If no shadow entry exists, the existing passwd password field receives the value,
including when the shadow file is absent. Files must be regular, valid UTF-8
records with valid numeric fields and unique account names. Comments, blank lines
and line termination are retained. No NSS/network accounts are resolved.

Fresh salts come from `/dev/urandom` inside the selected root. SHA uses 5000 rounds;
`login.defs`, PAM, `--sha-rounds`, alternate crypt formats and shadow-specific
prefix behavior are not implemented. DES's eight-byte/low-seven-bit behavior and
all [cryptographic/runtime limitations](cryptpw.md) remain explicit. No constant
time, secret erasure or whole-program memory-safety claim is made.

## Transaction and compatibility limits

A stable `.rboxv-passwd.lock` serializes cooperating rboxv password writers.
Validation of all accounts and generation of all hashes precede file replacement.
The reused writer stages new bytes, backups and compensation copies, synchronizes
them, and replaces changed passwd/shadow files. Owner/group/mode are preserved.
Ordinary rename errors attempt rollback; failed rollback retains a named private
recovery copy, as documented for the shared writer. Account directories must be
trusted against metadata/open races. ACLs, extended attributes and security
labels are not preserved. Other tools do not honor this flock protocol. Paired
updates are not atomic across crashes, signals or power failure; backups can
change even when the account operation fails.

The selected all-input validation follows shadow's documented non-PAM batch
behavior. Frozen BusyBox instead leaves earlier changes committed on a later
unknown user; it also accepts encrypted colons/CR that damage record structure.
Those differences are recorded and deliberately not reproduced. BusyBox success
messages are omitted; tests compare status, stdout and exact account-file bytes.
Full union diagnostic/options assessment remains unfinished.

## Evidence

`checks/Chpasswd.lean` checks 24 helper laws: eight axiom-free, one using `propext`,
and fifteen using Lean's standard three axioms. They cover lookup precedence,
epoch days, selected parse/input cases and shadow field edits/count preservation.
Two false controls fail. These laws do not prove the entire parser, cryptographic
algorithms or filesystem transaction.

`tests/chpasswd.py` uses owned fixtures and child-only chroots. It checks BusyBox
account-file comparisons, deterministic salts against libxcrypt, actual dispatcher
root changes, failure preservation, metadata/backups, injected stage/rename/hash
errors, 150 same-process updates under a 24-descriptor cap and 24 cooperating
writers. Three runtime profiles retain the known 7 reports / 6 nonstandard
descriptors / 304 possible TLS bytes, with zero definite or indirect loss. This
is a non-clean runtime baseline, not native acceptance.

Exact counts, hashes and provenance are in
[chpasswd-progress.json](../../evidence/chpasswd-progress.json) and the library
registry. Existing handwritten C debt remains 102 exports in 16 files, and safe
project Rust exports remain 21. Full dialect/proof/native review remains open;
reviewed partial coverage stays 62 and fully complete applets stays zero.
