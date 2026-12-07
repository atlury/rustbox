# Local password changes and administration

`passwd` uses Lean for requests, authentication, age checks, password hashing and
account updates. It reuses [chsh authentication](chsh.md), [crypt engines and
terminal handling](cryptpw.md), and [batch password writes](chpasswd.md). No new
native export, dependency or handwritten C is introduced. This is selected
implementation progress, not full union/proof/native acceptance.

## Sources and options

GNU libc's user/shadow separation and archived passphrase documentation guide the
data and crypt formats. There is no GNU passwd command manual. The
[shadow passwd manual](https://man7.org/linux/man-pages/man1/passwd.1.html),
[LSB passwd contract](https://refspecs.linuxfoundation.org/LSB_4.1.0/LSB-Core-generic/LSB-Core-generic/passwd.html)
and BusyBox registration/config/help metadata fill that gap. Frozen BusyBox 1.38.0
provides comparisons; no implementation source is the specification or copied.

The union profile accepts `[-a ALG] [-d|-l|-u] [USER]`: DES default, MD5, SHA256
and SHA512; deletion, locking and unlocking. Long algorithm/delete/lock/unlock
aliases and an absolute `-R`/`--root` extension are provided. `-a` means algorithm,
not shadow's unrelated all-users option. Omitted USER selects the local record
for the caller's real UID. Sole help/version requests have no account effects.
Conflicting administrative operations and invalid requests fail before input.

Root can change another local account and use administrative options. Other users
can change only accounts with their own UID. Real UID is read strictly from
procfs before any root change; only real UID zero may select `-R`. No privilege
installation or setuid binary is introduced by this work. Unsupported/missing
credentials and locked passwords fail ordinary authentication.

## Password and account policy

An ordinary user supplies the current password once unless the stored credential
is empty. The new password is entered twice; mismatch, EOF or NUL fails without
writing. Root bypasses old-password and minimum-policy checks. Other users must
provide at least six bytes, differ from the old password and exact user name,
and avoid a value consisting entirely of one byte. This is an explicit local
minimum policy, not complete BusyBox weakness checking, a dictionary check or PAM.

The existing pure Lean DES/MD5/SHA256/SHA512 implementations hash raw input bytes
with fresh salts from `/dev/urandom` inside the selected root. Their legacy format,
round count, resource, constant-time and erasure limits remain. TTY prompts suppress
echo and reuse scoped restoration on ordinary exits and the covered signals;
pipe input is supported. Secret bytes are not interpolated into diagnostics.

Ordinary changes check the local shadow minimum interval and account expiration.
A zero last-change day permits a forced change; minimum defaults to zero.
Positive account expiration blocks changes after that day. If both maximum age
and inactivity are nonnegative, changes after their combined interval are refused.
Empty/negative fields disable their corresponding checks; expiration zero is
interpreted as unset. Root bypasses these checks. Complete login/PAM/account policy
and all boundary conventions are not claimed.

Lock prefixes one `!` and rejects an already bang-prefixed field. Unlock removes
one leading `!`; a field consisting solely of `!` is rejected because that would
leave an empty password. Explicit `-d` is required for that result. Unlock does
not remove other lock markers or promise that another authentication mechanism is
enabled. Successful operations update the password-age day, matching the frozen
BusyBox profile, and preserve other shadow policy fields. Existing shadow entries
receive the hash and passwd receives `x`; absent shadow entries retain legacy
passwd placement.

## Writes, differences and remaining work

Authentication and prompts happen before acquiring the shared passwd lock. Under
the lock, passwd/shadow contents and shadow existence are compared to the original
snapshot; changes require retry. The shared writer prepares all replacements,
backups and compensation copies before committing. It preserves owner/group/mode,
comments, unrelated records and line termination. Ordinary failures attempt
compensation; recovery/cleanup, external-writer, namespace-race, metadata, crash
and signal limits remain as documented for the shared writer. Account files must
be regular UTF-8 records, capped at 16 MiB; password input is capped at 1 MiB/line.

BusyBox allows unlock-to-empty and gives a precedence to conflicting operation
flags; the candidate rejects both cases explicitly. Prompt/progress diagnostics
also differ. Site weakness policy, PAM/NSS/network accounts, other crypt formats,
shadow's full status/aging CLI, lossless raw account/path names and full dialect
assessment remain unfinished. No external passwd or crypt library is executed by
the candidate. Handwritten C debt remains 102 exports/16 files, project Rust
exports remain 21, and the existing Lean runtime is a trust boundary.

## Evidence

`checks/Passwd.lean` checks 23 selected helper laws for field transformations,
minimum/expiry arithmetic, local minimum policy and parsing. Arithmetic helpers
are separated from string-to-number decoding; these laws do not prove the entire
parser, authentication, crypto or account transaction. Two false controls fail.

Private fixtures compare administrative file effects to BusyBox and hashes to
libxcrypt. They exercise real/effective UID separation, old/new password failures,
age rules, snapshot changes, metadata/backups and injected staging/rename/hash
errors. Private PTYs check all three prompts and SIGTERM restoration before any
write. Host account files remain untouched. Three runtime profiles retain the
known non-clean runtime baseline, not native acceptance.

Exact counts, axioms and hashes are in
[passwd-progress.json](../../evidence/passwd-progress.json) and the library registry.
Registration reaches 292/522; 62 reviewed partial profiles and zero fully complete
applets remain. Bootstrap glibc/GCC/binutils target versions are still unpinned.
