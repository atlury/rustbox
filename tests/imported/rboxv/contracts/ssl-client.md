# Lean TLS client helper

`ssl_client [-n SNI] { -s FD [-r FD] | HOST[:PORT] | -e PROG ARGS }`
forwards binary stdin/stdout through a TLS client. It is registered and enabled
by `SSL_CLIENT`; registration is selected implementation coverage, not full
union compatibility. The [server counterpart](ssl-server.md) has its own
credential, protocol and lifecycle profile.

GNU GnuTLS explains TLS layering and caller identity policy but has no manual
for this BusyBox helper interface. The compiled, separately configured
BusyBox1.38.0 help/control, RFC9846/6066/8448 and Linux API manuals supply the
remaining references. No BusyBox/Toybox applet implementation is adopted or
used as a behavioral specification. The [existing engine](tls-engine.md)
retains its attributed Apache-2.0 Lean protocol/X.509 modules and conditional
proofs; all option, entropy, process, queue, forwarding and lifecycle logic
added here is original Lean.

## Command and trust policy

Options stop at the first operand. `-e` is a flag, including in combinations
such as `-enNAME`; the remaining program and arguments are passed literally,
including strings that look like TLS options. `-s` selects the encrypted writer;
`-r` selects its reader and defaults to `-s`. Decimal descriptors range from0
through INT_MAX; leading zeros work and leading plus/minus/space do not.
Transport selectors are exclusive. Empty requests and syntax failures fail before a helper
or connection is created. HOST supports positive numeric ports and bracketed
IPv6; its default port is443.

An explicit `-n` is sent as SNI, with empty `-n` suppressing SNI. In HOST mode,
an absent `-n` uses the original HOST operand, matching the observed BusyBox
control (including its port text). Callers requiring a DNS name independent of
the transport address should supply `-n`. FD/helper modes omit SNI by default.
Ordinary help/version routes follow the project's existing conventions.

The implemented protocol is **TLS1.3, ChaCha20-Poly1305/SHA256**, with X25519
and P-256 key shares and Ed25519, P-256 or RSA peer authentication. The helper
checks CertificateVerify and Finished. It deliberately supplies no CA/hostname
trust policy, matching the helper role; it must not be treated as an authenticated
HTTPS client. Application integrations must use the engine's explicit peer
trust policy. TLS1.2 and additional suites remain real compatibility gaps;
the BusyBox control offers TLS1.2 and is not a byte-identical protocol oracle.
No full TLS/X.509/security acceptance is claimed.

## Entropy and native channels

A thin safe no_std Rustix adapter obtains at most128 initialized local bytes
per request using nonblocking getrandom. Lean waits/retries EAGAIN/EINTR while
polling signals; fatal entropy errors publish no ClientHello. One128-byte
sample supplies disjoint random, X25519, P-256 and session-ID fields. Lean
rejection-samples invalid P-256 scalars from fresh32-byte samples with a finite
failure bound; it never reduces a sample modulo the group order.

Only scalar counts and owned anonymous memfd handles cross the new RNG ABI.
Output metadata, size and cleanup are checked; local Rust copies are zeroized.
Kernel CSPRNG quality and secret erasure of Lean/kernel/allocator/register
copies remain assumptions. Sample differences in tests are observations, not
proof of randomness, independent keys or collision freedom.

Inherited streams are captured through owned pidfd_getfd duplicates, without a
foreign raw-fd borrow or Lean object pointer in Rust. The original slot's procfs
CLOEXEC flag is checked when capturing an inherited descriptor, so a closed
CLI slot cannot silently select a newly created CLOEXEC runtime slot. Native
admission also checks scalar ranges and stream file types. Returned owned
handles are bounded to fd4094; caller source descriptions must remain stable.
NONBLOCK scopes restore their original bit, preserving other current status
flags, including through aliases. Concurrent outside flag/slot mutation is not
supported. Linux pidfd permissions, procfs and kernel/FFI/compiler behavior stay
explicit native dependencies; no new unsafe Rust exception is introduced.

## Duplex and process ownership

The single TLS-state owner polls transport and plaintext independently and
retains queued prefixes until each writer acknowledges completion. App input
chunks are at most16KiB; queues and pre-connection handshake input are bounded.
Stdin EOF appends close_notify after preceding data and closes the transport
write direction after it drains. Peer close stops client stdin, drains valid
plaintext and completes the reciprocal TLS close. Abrupt EOF is an error.

HOST reuses the existing UV stream. Inherited FD transport reuses owned
nonblocking descriptors and the disclosed historical byte IO adapters. Pipe/
regular-file descriptors have no socket shutdown; their original owner controls
physical EOF, while TLS close_notify still terminates the protocol direction.

Helper stdout uses a synchronized queue of at most16384 single-byte items;
the caller drains batches up to16KiB. The reader intentionally requests one
byte: the pinned Lean runtime's `Handle.read n` calls `fread`, which can wait
for all n bytes on an interactive pipe. A larger blocking read deadlocked the
first helper handshake; the compiled corrected path is independently tested.
Helper stdin has one pending acknowledged write. Both dedicated IO tasks are
waited after closing queues and canceling the owned helper session group.

A disposable self-worker starts in a fresh session, arms parent-death coupling
and executes the requested program through the **unchanged approved Rust
execve boundary**. Lean performs PATH search, argv/environment construction and
ENOEXEC shell fallback. RXEC packets are anonymous CLOEXEC memory objects.
No secret is placed in a temporary regular file. Normal completion, returning IO errors and handled signals trigger cleanup
that reaps the direct child and terminates remaining same-session descendants.
A program that deliberately escapes that session/transfers pipe ends remains
outside the existing process ownership contract. Nonreturning crypto-boundary
failure111, SIGKILL and native/runtime failure also bypass that returning cleanup;
parent-death coupling concerns the direct helper, not a proof of full descendant
cleanup in those cases. No atfork/native-safety proof.

Signal promises for non-ignored HUP/INT/QUIT/TERM are polled on the state owner.
Cleanup and watch restoration happen before re-delivering the original signal.
Tests distinguish normal data completion from SIGTERM during a stalled helper
or injected kernel entropy wait. Pure/native operations and runtime scheduling
are not proved immediately interruptible in every circumstance.

Hard-installed executable names require internal worker prefixes to be handled
before public argv0 selection. Public testing exposed the preexisting shell
worker failure here; shell exec/stage/async prefixes now use that same early
route. Actual external-command, pipeline and TLS helper sessions exercise
symbolic/hard/portable installations, including after the copied source is
removed. Alternate disabled builds and system-wide installation are not tested.

## Evidence and remaining limits

`evidence/ssl-client.json` binds private/public command observations, selected
instrumented runtime results, reference CLI controls, public installation,
source/artifact hashes, the RNG feature change, proof assumptions and regressions.
One local default-reader helper law is axiom-free. The earlier2188 engine theorem
constants retain their stated premises and do not prove this IO driver, RNG,
exec, descriptor protocol, cryptographic backend or whole command.

Broader protocol/suite, trust, DNS/service/raw-argv, resource/race and runtime
acceptance remain. Existing16 handwritten C files are migration debt; byte IO,
allowed generated Lean C and the C++/libuv runtime remain native trust. All five
approved unsafe Rust sources remain unchanged. No handwritten C is added.
