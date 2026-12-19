# Release MIR refinement

Use Rust 1.99.0 with both Linux musl targets, Python 3.9 or newer and Lean 4.36.0. From the repository root, choose a fresh output directory for each run.

```sh
python3 tests/release-mir/check.py target/decision-proofs
python3 tests/release-mir/check.py --full target/release-proofs
```

In a full run, `--jobs 5` allows five independent proof families to
run concurrently. The default is one. The checker merges results in
the same order, rejects overlap and waits for all results before
linking call traces. The same worker pool then checks the independent
Lean files for the ordered expression proofs. Results are collected in
file order and every file must pass. For each architecture the six
expression logs from the parallel replay matched the serial logs byte
for byte. Each worker may start a separate Lean process.
The serial and five-worker runs agreed on 223 artifacts per target,
including all MIR, declarations, proof inputs, inventories and release
binaries. Only the build directory prefix in the type index was normalized.

The focused command compiles the four packages used here. The full command runs the frozen release build with the strict compiler wrapper and requests MIR alongside the binaries. It writes one TSV per target with the package artifact, MIR line, membership in this check and function signature. Counts include compiler-generated bodies, closures, generic definitions and local dependency code. A zero in `checked_here` means this checker makes no claim about that body. The [archive](../archive-codecs/refine.py) and [M4](../m4-mir.py) checks are separate.

## What a checked body means

A successful `--full` run requires a local check for every emitted function.
The checker writes the inventory before rejecting a coverage gap. Find
rows with zero in the third column of `ARCH.tsv` to locate missing checks.
The last two columns identify the proof family and certificate. The
decision column also counts checks made by the focused command.

The [shared graph reader](graph_group.py) covers 3,339 bodies in 43
groups on each target. It compares a normalized compiler graph with a
stored graph and checks a separate Lean theorem by name. That association
detects compiler output changes. It does not derive the theorem from MIR.
For example, the account update lemma proves which list a Boolean choice
returns on failure. The guest separately checks that a duplicate user
leaves three real files unchanged. Neither covers every possible I/O error.

All 325 PID 1 bodies in those groups also have [compiled path
checks](#pid-1-graph-contracts). The remaining 3,014 belong to 38 other
groups, including [100 archive command bodies](#archive-command-paths)
with additional path checks. These figures describe the shared reader and can overlap with
other checks. [Operand availability](#operand-availability) covers all
43 groups and reports the 1,775 outside the PID 1 and Try subsets
separately.

Other readers check properties such as expression equivalence under
callee contracts. The inventory counts bodies with a check of any of
these kinds. It cannot measure the fraction of behaviors proved or
establish whole-command refinement.

## Composed release paths

The first composition pass runs [compose.py](compose.py) on 17 bodies per target.
It follows MIR branches with concrete discriminants, checks bounds
assertions and records selected results and calls. An unresolved switch,
unexpected call or loop on these paths fails the run. The reader
specializes calls to a finite set of outcomes. It checks agreement within
each group before emitting a table for Lean. For example, all combinations
with the same first failing sort operation must produce the same row.

[Fourteen theorems](Compose.lean.in) use those tables and the focused
init and filesystem proofs. Replay with `lean target/release-proofs/aarch64-compose.lean`
or the x86_64 equivalent. Seven changes to copies of MIR after graph
matching must cause the intended proofs to fail on both targets.

| Operation | Inputs checked per target | Observation and limit |
| --- | --- | --- |
| Destination | Two operands, default or `-T`, destination stat failed | Both paths return the second operand literally. A directory requirement on a regular file implies failed create and rename requests across all eligible slots, including Move. The state proof assumes failed actions leave state unchanged. The next pass checks dispatch and error propagation separately. |
| Wrapper startup | 18 paths through Execute and Niceness | First failed guard or entry to stdio. Neither path closes extra descriptors or changes resource limits. Credential comparisons are inputs. This assumes stdio preserves descriptors above 2 and leaves the later exec path open. |
| PID 1 | Eight manual restart combinations | Exit status zero or nonzero, manually stopped or active, oneshot or persistent. For active persistent services, the retained request is immediately due exactly when all blocking conditions pass, including socket services. This assumes normal cleanup and a subsequent retry check. |
| Zstandard | 44 decoder states | Eleven unit tags, empty or nonempty staging and a saved error or none. Finish returns the saved error first and otherwise accepts only an empty stage awaiting a new frame. |
| Archive publication | 128 combinations | A plain, missing output and first successful temporary creation. Failure of the body, close, timestamp or mode prevents rename. Failed publication attempts cleanup. The next pass follows the Zstandard terminal error through this callback. |
| Sort publication | 256 combinations | Eight operations through rename, with drop on all caller-owned temporary paths. For any finite sequence of atomic renames using private staging names, the last successful writer determines the target. Cleanup may itself fail. |
| Disk replacement | 384 combinations | At offset 512 for 512-byte and 16,384-byte buffers. Prior read, fit, write, sync and readback govern success. Short transfers use length minus one. Comparison results are inputs. A write followed by an error may have changed the image. |

The [two-writer model](../../proofs/SortPublish.tla) separates rename,
cleanup and acknowledgement. TLC visited 148 distinct states. A changed
model that left the target untouched on success violated LastWriter.
This model abstracts locking and excludes crashes.

The Python reader, opaque callees listed in the reader, library contracts,
Linux effects and mapping from MIR operands to abstract outcomes remain
trusted. The projection covers selected effects. It does not prove every
instruction, callee, scheduler interleaving or complete command.

### Dispatch, file errors, restarts and decoder failures

Four further checks add 26 theorems on each target. The checker changes
copies of MIR after matching the original graphs. Thirteen changes must
fail at specific Lean claims. Two further changes must alter the observed
handler or startup policy. Replay a proof with Lean 4.36.0 on the generated
`ARCH-ports.lean`, `ARCH-copy-status.lean`, `ARCH-restart.lean` or
`ARCH-archive-path.lean`. The adjacent `-negative.lean` files must fail.

* [Dispatch](port_paths.py) evaluates the seven compiled tables and
  follows the selectors from `primitives` to the expected handler. The
  pinned mapping covers 226 command names and five family names from
  the Makefile. It records the intended bindings after reviewing the
  existing tables. It cannot establish correctness of the handlers.
  Direct and outer multicall forms are checked, plus family forms for
  171 names. Fifteen argument classes distinguish no arguments, help,
  version, each first mismatch in a nine-byte argument, other singleton
  arguments, two and longer lists. A symbolic mismatch permits only
  comparisons justified by its class. The reader checks 28,860 cases
  including handler outcomes, denied access and output errors. Some
  combinations share a path. It also compares 11,610 startup choices
  for 220 commands and 36 concrete argument vectors for the other six.
  The [exit proof](PortPaths.lean.in) distinguishes a normal return to
  the CRT from immediate exit and follows `true` and `false` through
  their write results. It assumes successful process setup, returning
  drops, standard slice and result operations, formatting and the
  platform write contract. It checks status supplied to exit before
  the operating system reduces it to a byte.
  The local `commandSelection` proof replaces one ordered expression.
  It checks direct and grouped invocation, alias and ordinary names,
  filesystem and other families. The reader observes every reachable
  block in `command`, both missing-name errors and an unchanged argument
  tail. The Lean theorem applies the recovered alias decision to arbitrary
  names and tails. The classification of names by the reader is trusted.
  Previously, grouped ginstall reached the install handler with ordinary
  startup. The new guest case checks owner, group and size for each form.
* [File errors](copy_status.py) starts at the operand check in `cp`,
  `mv` and `install`. The [proof](CopyStatus.lean.in) and `fileExit`
  use fifteen grouped traces from 600 input combinations, including
  inactive fields. Setup, preparation and source lookup failures,
  ENOTDIR and ENOENT destination lookup, and selected failed creates
  or renames reach status 1. The check follows the one-source loop and
  observes source close on failed creation. It assumes parsed ordinary
  options, a regular 0644 source when lookup succeeds, and the earlier
  failed-action frame condition. The option parser between dispatch
  and this loop remains open. A failed exclusive create in `cp` or
  `install` is modeled on a private name with a separate failed-action assumption.
  The directory requirement applies to the eventual rename. See
  [staged replacement](#staged-replacement) for the publication branches.
* [Restart](restart_path.py) follows seven bodies through queue construction,
  launch and listener reset. [Lean](RestartPath.lean.in) checks attempted
  IDs in order for finite snapshots, including earlier failed attempts,
  manual and automatic eligibility, launch guards and backoff. The
  reader checks 512 admitted combinations. This trusts the sorted input,
  stable identities and configuration, and the supplied start outcomes.
  It leaves future polls and actual process creation open.
* [Archive](archive_path.py) follows 17 bodies including the shared
  staging path. [Lean](ArchivePath.lean.in) connects Zstandard finish
  failure to failed publication and status 1. Sixteen terminal read
  combinations cover bounded and direct paths, dictionary presence,
  finish and final write results. Four further checks cover existing
  regular and symlink destinations and cleanup outcomes. The input
  reached the modeled EOF state, the first temporary file was acquired
  and named output was selected. Earlier decoding, stdout and crash
  recovery remain outside the claim.

For [executable observations](compose_cases.py), install host zstd and
use the same offline guest inputs as the other case drivers.

```sh
python3 tests/release-mir/port_cases.py "$stage" "$packages" "$logs" .
python3 tests/release-mir/restart_cases.py "$stage" "$packages" "$logs"
python3 tests/release-mir/compose_cases.py "$stage" "$packages" "$logs" .
python3 tests/release-mir/volume_cases.py "$stage" "$packages" "$logs" .
```

Repeat with the compact installation staged at the same location. Each
guest ran [four invocation forms](port_cases.py) for Boolean status,
failed output to /dev/full, file preservation, successful writes and
explicit ownership via install and ginstall. Each guest also checked 72
rejected cp, mv and install invocations, inherited pipe
and resource-limit observations for four wrappers, sort output on failure
and success, four truncated Zstandard streams and one complete stream.
Volume tests compare the full GPT image with an independent byte fixture.
The [restart guest](restart_cases.py) boots the installed rust-init as PID 1.
A worker with an unmet optional condition and a required file inherits
the same socket on descriptor 3 after manual restart. The observer checks
the old and new PIDs disappear on restart and condition loss respectively.
After restoring the condition, the service stays idle for the two-second
observation and runs again on a local client connection. Only the test
image contains the Rust standard-library client. The [package probe](../rootfs/zpk.rs) checks a
failed partial local upgrade between two signed versions. The external
provider is outside the Rustbox release MIR inventory.

### Startup and PID 1

The [startup reader](startup.py) matches seven bodies against
[parameterized graphs](Startup.mir.in). It decodes the device literal,
checks that both CLI runtimes use the same descriptor loop and binds the
policy rows to the Startup declaration checked by the composition pass.
The [eight Lean proofs](Startup.lean.in) cover the following behavior.

* PID 1 skips argument conversion and CLI descriptor setup. Other callers
  return 2 for a missing argument vector, a failed descriptor setup or
  failed UTF-8 conversion. Successful conversion preserves argument order.
* A descriptor probe other than EBADF never requests a replacement.
  A closed stdout gets an unwritable, close-on-exec slot so a later file
  cannot occupy it. The first failed reservation stops dispatch.
* The 20 startup profiles agree with an independent table for inherited
  descriptors, capability masks and limits. Intersection cannot add a
  capability bit. Clamping preserves ordered soft and hard limits.
  Given sorted distinct valid pipe descriptors and successful range
  closes, the intervals cover exactly the other descriptors above 2.

The reader also walks 2,000 guard cases per architecture. Each profile
gets 36 pairs of credential results and 64 combinations of setup outcomes
with distinct nonzero user and group IDs. It checks call order and the
returned result. Some outcomes are injected at callee boundaries. Lean
rejects six translated changes to the PID, stdout flags, CPU limit,
ownership mask, first range and descriptor inheritance.

The [entry and boot proofs](Output.lean.in) connect startup to the
version response and to the first part of run_init. For either virtual
mount result the reader follows the actual successors through signal
setup. Lean checks the order of logging, mounts, descriptor repair,
directory and mode requests and signal setup. It identifies the first
surplus descriptor selected for close before any open failure.
The proof assumes a stable PID, valid CRT storage, single-threaded
descriptor setup and normally returning calls. It does not prove that
mounts, permissions or signal installation succeed. The graph reader,
operand translation, allocation, library and Linux contracts are trusted.

Each target has 823 applet, 152 init-core and 367 init ABI bodies with
local checks. Of these, 325 use the shared graph reader, including
run_init, whose initial segment also has the composed proof above.
The rest of the boot sequence, supervisor interleavings and shutdown
still lack a single proof connecting executable behavior to a PID 1
specification.

### PID 1 graph contracts

[The join](init_paths.py) matches each body in the five init graph groups
to exactly one path reader by artifact, source position in MIR, signature,
group and claim. It rejects missing, extra and duplicate mappings. See
`ARCH-init-paths.tsv` for the individual entries. Timer and event paths
share the same original group.

| Compiled properties per target | Bodies | Theorems | Rejected changes |
| --- | ---: | ---: | ---: |
| [Control requests, admission and prerequisites](admin_path.py) | 93 | 106 | 95 |
| [Boot, mounts and service setup](boot_path.py) | 89 | 111 | 93 |
| [Option masks, validation and parsing](config_path.py) | 30 | 37 | 26 |
| [Events, sockets, signals and restart decisions](event_path.py) | 59 | 69 | 13 |
| [Timer and reload decisions](timer_path.py) | 9 | 21 | 10 |
| [Platform calls, credentials, clocks and descriptors](platform_path.py) | 45 | 48 | 12 |
| Total | 325 | 392 | 249 |

The readers project selected branches, constants and calls from release
MIR. For example, the configuration reader follows byte comparisons for
37 fstab option spellings. The boot reader checks the accumulation of
automatic mount requests. Some administration proofs are narrower. They
check that a destination cannot be reached after removing required edges,
including paths through loops. They say nothing about whether execution
will reach the destination. The negative runs change the projected paths
and require Lean to reject the corresponding claims.

The [client proof](AdminPath.lean.in) composes the projected CLI branches
for start, stop and restart with the argument check, name validation and
control request. For all six Boolean inputs it checks the nested effects
and the choice of diagnostic exit or normal return. Only unavailability
allows a trigger write. A rejected request or failed write must produce
an error.

The reader extracts the server's response prefixes and the client's
prefix comparisons independently. For an arbitrary body, complete
frame delivery and a valid request, `completeReply` and `replyStatus`
connect the server's choice of frame to the CLI result. A busy error
allows fallback. Other complete errors must be rejected. Inputs include
the result of comparing the trimmed error text with busy and the result
of a trigger write. This assumes the string and I/O contracts. It does
not prove complete delivery, exactly-once handling or the final service
state. The negative checks change the server's rejection branch and
the client's handling of non-busy errors.

The [restart guest](restart_cases.py) exercises all three commands
against a live PID 1 and temporarily moves the socket inside the
disposable guest to test trigger writes. A local test peer checks the
request bytes for start and returns nine different replies. The guest
checks the process status and both output streams, including for an
empty reply, a bare OK, multiline output, busy, rejection and malformed
responses. All four installations passed.

The labels assigned to calls, argument interpretation, iterator steps and
the relation between Rust and MIR remain trusted. These local properties
do not give one specification of all service state changes, termination,
Linux effects or interactions between concurrently arriving events.

### Readiness and PID handoff

At `93c79996` the ARM64 guest left two services starting. A rejected
MAINPID consumed the first READY, so the next valid message had no
effect. An early newline canceled the deadline of a sleeping oneshot.
The parser now reports each datagram independently. The supervisor
latches readiness only for a starting daemon in its run phase. A
rejected handoff skips the accompanying READY. The poll loop reuses
its vector of service IDs and payloads across batches.

[The reader](notify_path.py) follows selected effects in 11 release
bodies with 447 blocks, plus the mark_ready stores checked by
[the expression reader](chains.py). [Lean](Notify.lean.in) checks
20 claims per target, including the order of PID index updates,
recovery after rejection, duplicate suppression and the deadline
guard. The batch proof covers any finite sequence for a live daemon
with in-range, unclaimed PID requests and supplied adoption results.
Interrupted reads preserve the pipe or trigger watch.
The last read requests at most the remaining space up to 4,096 bytes.
Fourteen changed branch targets each invalidate a concrete observation.
The mapping of tests and effects to MIR blocks, valid service IDs,
stable slots during dispatch, library calls, process metadata and
successful descriptor operations remain assumptions. Loop projections
cover one iteration. PID file operations are requests and can fail.

[InitNotify](../../proofs/InitNotify.tla) interleaves three messages
with the oneshot newline and timeout. TLC checked 30 states under weak
fairness. Accepting the rejected request, counting a duplicate, canceling
the deadline or suppressing subsequent readiness each broke a check.
This finite model assumes live services and ordered message delivery.

Run `python3 tests/release-mir/notify_cases.py STAGE PACKAGES LOGS` with
the same offline fixtures as the restart probe. Both installation profiles
on both architectures passed the rejection, recovery, timeout and pipe
boundary checks. An earlier shell writer failed once on ARM64 at the
boundary. The revised guest checks the exact write length and the observed
service state on both sides of the limit.

### Service launch and recovery

[The launch reader](launch_path.py) checks 13 compiled bodies with
771 blocks per target. Twelve previously had separate graph and lemma
checks. The remaining body is the shared launch handler. The reader follows
successors to construct Lean expressions for ordered effects. It merges
unobserved branches only when their projected effects agree. For example,
a failed TTY check must return an error before pipe creation or spawn.
A failed spawn after pipe creation must request both closes.

[The 25 local theorems](Launch.lean.in) cover validation, hooks, admission,
readiness descriptors, child registration, retry policy and exit routing.
Eighteen changed branch targets must each produce a false observation in Lean.
[Two further proofs](LaunchRecovery.lean.in) reuse the launch expressions
inside the restart check. For a persistent service with automatic retries
enabled, a rejected attempt contributes a new attempt at its position in
a finite snapshot exactly when all conditions hold and the capped delay
has elapsed. A socket service instead clears the listener's started flag
and requests the corresponding cooldown if the listener lookup succeeds.
Replay ARCH-launch.lean and ARCH-restart.lean from the full check.

The projection trusts the instruction labels, discriminants, stable slots
and configuration, returning callees and the specified Linux interfaces.
It observes requested operations, including closes and registration.
Their success and the full scheduler loop remain open. The
[finite model](../../proofs/InitLaunch.tla) covers one eligible service,
one possible failure, a queued client, manual or automatic activation,
eventual cooldown expiry and no external stop. TLC checked 87 states.
Three altered transitions violated safety and a stalled delay violated
progress.

In the ARM64 guest at `3a436f65` an invalid TTY produced 3,510 repeated error
messages in one captured boot. After successful setup it instead left
a service starting without a PID. The [guest test](restart_cases.py)
checks a terminal direct error, rejection before setup for a missing
account, retry count advancement and two setup attempts from a single
queued connection. Both profiles on both targets
passed. Only an eligible non-socket service with restart set to always
retries a rejected launch automatically. The on-failure policy applies
to a child that started and exited unsuccessfully.

### Service exit and log pipes

The exit projection checks the priority of condition rechecks, oneshot
completion, manual stop, manual restart, socket activation and automatic
restart. It feeds the returned restart decision into the notification
and listener checks for manual restart and condition recheck. Removal
and replacement first request cleanup of the old slot. Only replacement
requests registration of another service. The projection takes the
pending action from the checked callback and assumes a consistent PID
index and matching slot, logger and pipe vector lengths.

The pipe projection distinguishes a loop backedge from early return.
For any finite list, closeAll requests each nonnegative read end before
the corresponding write end. With stable logger and PID flags, a second
prune requests no further closes. An inactive live logger keeps the read
end while PID 1 closes and invalidates its writer. Removal now relies
on the scan inside cleanup_removed_by_id. Replacement still checks the
pipes after registering the new configuration.

[The log-pipe model](../../proofs/InitLogPipe.tla) explored 39 states for
one producer and one logger, up to two messages, successful closes, no
new attachments and weak fairness of cleanup, exit and drain. TLC rejected
a stale writer slot, premature reader close, early EOF and retained writer.
In each guest, a live reload removed the worker while retaining its
logger definition. The observer counted two references to the pipe in
PID 1 before reload and zero after EOF, checked the last worker message
and verified removal of both PID files and the socket. No proof yet
connects arbitrary concurrent descriptor reuse to Linux execution.

### Supervisor shutdown

[The reader](shutdown_path.py) follows actual release successors for five
bodies (205 blocks) and uses six surrounding service graphs from the
event and launch readers. [Thirteen Lean theorems](Shutdown.lean.in) check the resulting
tables. Replay the generated ARCH-shutdown.lean file with Lean 4.36.
The same reader changes copies of nine paths and requires nine failed
observations at the intended lines. The Python translation, mapping of
block effects and discriminants, iterator contracts, signal delivery,
clock and Linux calls remain trusted.

* The supervisor drains inotify before sampling the shutdown file. In
  the first revision an x86_64 guest stalled when a file appeared between
  sampling and draining. The new order leaves either a visible file or
  a pending wakeup. With a missing control socket, watch or signal pipe,
  PID 1 caps the requested poll delay at one second. The timing argument
  assumes a persistent file and working notifications on registered fds.
* The control check follows shutdown and reboot through the peer UID
  decision, flag write and attempted reply. Once the flag is set the
  server rejects the remaining batch. This allows work already admitted
  to finish. A reply attempt need not reach its client.
* Given occupied slots after stop_all marks them stopped and clears
  pending actions, any finite list of setup, run and finish exits reaches
  finalization without starting another phase. The finish case preserves
  the recorded run status. This assumes the PID index identified the
  correct service and finalization returns normally.
* The wait checks its deadline even after an unrelated child exit. A
  target exit or ECHILD wins over a simultaneous timeout. Only a timeout
  can request a kill of the helper. A second timeout skips umount. The
  umount cases distinguish missing tool, failed spawn, missing status,
  zero and nonzero status and timeout. The model covers requested sync,
  read-only remount and the restart, power-off, halt and park sequence if
  every call returns. It cannot force a blocking kernel operation to finish.

[TLC checks the trigger](../../proofs/InitWake.tla) and
[shutdown interleavings](../../proofs/InitShutdown.tla) under weak fairness
of supervisor progress. It explored 16 and 146 states respectively.
Reversing the drain and sample order violated NoLostWake. Dispatching
later work, signaling a reaped helper and starting umount before accounting
for the helper violated the other safety invariants in separate runs.

Run `python3 tests/release-mir/shutdown_cases.py STAGE PACKAGES LOGS`
with the same trees as restart_cases.py. Each installed profile on both
targets passed three offline QEMU boots. A CLI shutdown, paired reboot
and shutdown files, and SIGTERM exercise a successful, failed and stalled
umount fixture respectively. Each fixture checks the argument vector,
its parent and the disappearance of the supervised process. The driver
requires actual guest exit, ordered serial markers through the kernel
power or restart message and no kernel panic.
The test substitutes the unmount executable to control its result. These
boots do not test physical disks, firmware or an uninterruptible helper.

### From output requests to process status

[Twenty-one composition theorems](Output.lean.in) reuse the generated
dispatch, CRT, Linux adapter and file proofs. Replay them with
`lean "$out/aarch64-output.lean"` and the x86_64 equivalent.
[The reader](output_path.py) also binds the errno load, the forwarding
of both write_fd arguments, the rust-init version branch and the
normal return from the init CRT. The Linux reader checks that the
formatter reads and sets the same zero-initialized flag the CRT reads.
Changing the descriptor that records failure, retrying after failure
or skipping the first request must each make Lean reject a concrete
claim, even when the mutated graph still translates.

* The write loop is checked on arbitrary finite reply prefixes. Pairing
  each request with its reply recovers exactly the accepted bytes. A
  terminal error leaves a proper prefix. A pending write retains the
  exact unaccepted suffix and has seen fewer non-EINTR replies than the
  original byte length. For both extracted loops, the number of attempts
  is bounded by input length plus interruptions in the replies actually
  consumed. After arbitrary positive chunks and interruptions that leave
  a proper prefix, the first permanent error is returned unchanged with
  exactly one final request, regardless of later replies. For each extracted loop,
  `prefix_error` now also proves that the bytes accepted before the error
  are exactly the first n input bytes, where n is the sum of positive
  counts in the preceding replies. A changed retry on Linux errno
  11 instead of 4 incorrectly reaches success after a later one-byte write.
  An invalid outcome requires a count greater than
  the corresponding request. Infinite interruption need never terminate.
* The init formatter preserves bytes for any segmentation into fragments.
  After a failed stdout request it suppresses later stdout fragments.
  Normal return reports 1. Diagnostics preserve the prior flag. The
  writer never exits the process, so a failed progress message can
  return control to the caller. The version proof checks the exact bytes
  and status for a non-PID-1 invocation with a valid two-argument vector.
* For explicit `rust-init` help, stderr carries the entire requested result.
  The [reader](output_path.py) binds the literal to [usage.txt](../../applets/rust-init/src/usage.txt),
  reads the descriptor from the referenced static File and checks the exit
  argument. The [administration projection](admin_path.py) follows both
  successors of the write result. A complete write returns to the caller.
  Failure exits with status 1, including after a proper prefix. The
  no-argument caller already exits with status 1. Lean rejects redirecting
  the descriptor, changing the exit status and returning after failure.
  This assumes the checked Linux write loop, a clear stdout flag at entry,
  stable descriptors and returning calls. A reader that never drains a
  blocking pipe can keep the command waiting.
* The [init usage reader](init_usage.py) reuses six release graphs from
  `InitAdmin` and checks the basename closures and promoted literals.
  [Lean](InitUsage.lean.in) checks dispatch, setup selection, help and
  both validation paths for the [scoped calls](../qualification/README.md#help-and-version-replays).
  Each helper returns its write result to a caller that attempts a
  diagnostic and exits 1 on error. The six theorems per target use the
  write guarantees above. Eighteen altered paths per target must fail,
  including a wrong setup mode, acceptance of surplus arguments and
  changing any of the three helper error exits to 2. Setup and writes
  are modeled by their returned results.
* For the 12 executables using enter_with_policy, returning setup and
  handler errors request the diagnostic plus one newline on descriptor 2.
  With any finite stream of replies, a completed diagnostic attempt
  preserves status 1 even if the write itself failed. Explicit exits and
  panic handlers take separate paths. For true and false help and version
  output, the checker follows both stdout and any subsequent diagnostic.
  Formatting and the setup result are inputs to that proof.
* `servicedWrite` rules out an unfinished or invalid write when no reply
  exceeds its request and the stream supplies at least one non-EINTR
  reply per original byte. A finite trace may be padded after completion.
  `booleanDelivery` then requires the complete message and usual exit
  status, or a proper prefix and status 1. The diagnostic needs the same
  service assumption only on the error path. `booleanStreams` requires no
  diagnostic on success and the entire diagnostic or its exact proper
  prefix after failure. `returnedWrite` relates returning a write_fd result
  to the same status calculation, with the runtime supplying one newline.
  The reader checks the error formatter and its original i32 argument.
  `errorResult` checks the diagnostic-only path under the service
  assumption. All requests go to descriptor 2 and termination preserves
  exit code 1. `scheduledReplies` preserves each descriptor's own replies
  while a peer runs. `booleanIsolation` permits
  any interleaving of a peer's replies while preserving the local
  stdout and stderr replies. It proves the same accepted bytes and status
  for the selected caller. This assumes separate processes and independent
  sink behavior. It gives no atomicity guarantee for a shared file.

The model assumes serialized calls, a normal return from formatting,
standard library and allocation contracts, stable errno and Linux write
semantics. It counts bytes accepted by the kernel. Durability, other
writers, signal termination and command-specific computation of output
remain outside the claim.

Run [the guest checks](output_cases.py) on each staged profile with the
corresponding Cargo target directory as the last argument.

```sh
python3 tests/release-mir/output_cases.py "$stage" "$packages" "$logs" "$build"
```

Each guest exercises invalid invocations of every installed ELF with
working stderr and with stderr directed to /dev/full. The version checks
include all seven rust-init links. Closed descriptor checks include
version and status output, silent success, diagnostics, invalid UTF-8,
ordinary writes and the stdout seen by children of env and nice. A [test-only program](output.rs)
links the same init ABI and exercises 0, 1, 511, 512, 513 and 4,097 byte
writes. It replaces stdout with a writable file after the first print,
checks whether a later fragment reached that file and independently
records that cleanup ran. It checks diagnostic failure in a separate run.

The full and compact images on both targets each passed 17 offline
suites, including this output driver, the PID 1 restart test and the
fetch and account driver. The 68 runs count each suite once per image.
Only the output driver links the extra writer fixture. The fetch driver
uses a separate test build for its 14 library vectors.

## Control flow

The full run joins every emitted `fn` by artifact, line and signature to
[its graph](flow.py). Each line in `ARCH.graphs` describes one function.
The corresponding `ARCH-flow.tsv` row includes its MIR SHA-256, block count,
number of loop headers, entry rank and separate functional flag. The
reader accepts normal calls, drops, assertions, switches, jumps, returns,
unreachable blocks and calls without a return edge under the release
unwind policy. An unrecognized terminator or missing body fails the run.

Depth-first traversal marks the targets of back edges. Each other step
must strictly decrease the remaining rank. [Lean](Flow.lean) proves that
a trace from entry stays inside the graph and takes fewer than
`(header visits + 1) × blocks` local steps. The kernel checks the general
proofs and nine examples. The Lean interpreter evaluates the predicates on
every serialized graph. This trusts the reader, serialization and Lean
execution. Branches are nondeterministic. Calls can stop or return.
The bound gives no guarantee that a call returns, a loop eventually exits,
an assertion succeeds or an output is correct.

| Release control flow | ARM64 | x86_64 |
| --- | ---: | ---: |
| Function bodies | 14,345 | 14,345 |
| Blocks | 276,789 | 276,770 |
| Blocks in bodies with local checks | 276,789 | 276,770 |
| Acyclic bodies | 12,470 | 12,471 |
| Cyclic bodies | 1,875 | 1,874 |
| Acyclic without local checks | 0 | 0 |
| Cyclic without local checks | 0 | 0 |

The block subtotal counts whole bodies with at least one local claim.
It measures their size and says nothing about individual block execution.

The independent compiler run used a fresh target directory per build and
the strict wrapper with `RUSTC_BOOTSTRAP=1` and
`RUSTFLAGS="-C force-unwind-tables=no --emit=mir -Zvalidate-mir=yes"`.
Rust 1.99.0 validated MIR after transformations. On each target all
function hashes matched by crate with multiplicity and all 14 executable
hashes matched the current full installation.

Two newline predicates in `cmp` were replaced by calls to the checked
`count_byte` scanner. The byte-predicate minimum therefore changed from
371 to 369. The reader additionally requires two calls with byte 10 in
`cmp`. Checking those arguments does not establish the input ranges,
the diagnostic formatting or overall correctness of the caller.

### Operand availability

[The reader](availability.py) preserves StorageLive and StorageDead,
unlike the normalized compiler graphs. It records ordered uses, whole
moves and drops, storage invalidations and assignments. A projected place
requires its base local. Assignments evaluate operands before making the
destination available on the normal edge. When an ordinary branch could
take several edges, all are retained. Only direct Boolean switches whose
local is used exclusively by literal assignments and those switches are
split by value. This matters for a conditional destructor after a partial
setup or a move.

For each block and tracked Boolean combination, the reader intersects
the available locals over incoming paths. [Lean](Availability.lean)
checks the entry, each instruction sequence and closure of those facts
under all modeled successors. The proof permits a fact to forget a live
slot. It must never invent one. By induction over finite reachable paths,
every modeled read and whole move has a value available, including after
back edges. The kernel checks this general theorem. The interpreter checks
the emitted certificates. `ARCH-locals.graphs` encodes the initial mask
and each block's branch selector, targets, operations and incoming facts.
`ARCH-locals.tsv` joins these counts and the mutation coordinates to
the original inventory.

The full command runs a second strict build per target with
`-Zprint-type-sizes -Zvalidate-mir=yes` in an empty temporary directory.
It requires the same multiset of MIR function hashes per crate and the
same 14 executable byte strings. The initial values include arguments
and 118 omitted stores per target. The compiler reports size zero for
109 closure values and six Paths values. Three empty byte arrays have
length zero. The proof assumes these types are inhabited.

| Per target | ARM64 | x86_64 |
| --- | ---: | ---: |
| Functions | 14,345 | 14,345 |
| Block and flag combinations | 292,381 | 292,362 |
| Explicit non-consuming uses including value returns | 234,822 | 234,632 |
| Consuming uses including whole drops | 226,425 | 226,413 |
| Tracked Boolean slots in 287 functions | 475 | 475 |
| Blocks in the 1,775-body subset | 69,985 | 69,971 |
| Independently rejected mutations in that subset | 1,775 | 1,775 |

The original graph groups partition into 325 PID 1 bodies, 1,239 other
bodies with Try paths and 1,775 with neither. Of the latter, 1,771 have a
reachable operand use. The negative run invalidates that slot immediately
before the use and recomputes the incoming facts. The other four
(`byteError`, `paths`, `cold` and `debugFits`) must be bare unit-like
returns. Their mutations add a read of the unwritten return place.
Malformed certificates are errors even in the negative run.

This property concerns whole locals. It does not track ownership of
individual fields, pointee initialization, aliases, validity of memory
accesses, callee implementations or correctness of a computed value.
It cannot establish the separate named algorithmic claims on its own.

### Bounds, division and remainder assertions

[The assertion reader](assertions.py) follows every release MIR assert
terminator back to the definition of its condition. It requires a unique
producer across incoming edges, including back edges, and rejects direct
reassignment of its input locals along the way. It checks the bounds
operands against the diagnostic operands, and the divisor against the
division or remainder instruction. One reused remainder reaches a switch
instead of another arithmetic operation.

Lean checks four normalized predicates for arbitrary operands. A successful
index check leaves room for the indexed element and a possibly empty suffix.
A nonzero divisor is strictly positive or negative. For 32-bit and 64-bit
signed division or remainder, division by minus one requires the negated
dividend to fit the signed range. The reader rejects a different expression
under the same theorem name. Four negative checks admit the upper endpoint,
change the zero comparison or invert one of the signed checks. Each must
fail on a concrete boundary case.

| Release assert terminators | ARM64 | x86_64 |
| --- | ---: | ---: |
| Bounds | 3,832 | 3,825 |
| Zero divisor | 153 | 153 |
| Signed overflow | 13 | 13 |
| Total | 3,998 | 3,991 |
| Comparison defined in a different block | 401 | 396 |
| Distinct bodies | 1,070 | 1,069 |

At `f72cdecb`, the [getconf page calculation](GetconfPath.lean.in)
added a zero-divisor check on each target. The query rejects a
nonpositive page size before dividing the memory size in bytes.

At `32d951c4` the load parser gained one bounds check per architecture
when validating the delimiter after a number. The [session proof](UsersPath.lean.in)
checks that the byte is inspected exactly when the cursor is below the
input length. The changed comparisons and branch destinations must fail
at the end of input or with a byte remaining.

At `4f1c1a91` the four bounds assertions on the fixed line counter in
`cat` disappeared. Vector indexing uses library calls. The
[counter proof](CatPath.lean.in) checks that the scan, reset and increment
use the last digit of a nonempty prefix, and each carry shortens it.

The 1,775-body subset contributes 2,047 sites in 432 bodies on each
target. `ARCH-assertions.tsv` identifies each assertion, its producer
block and its theorem. These are properties of emitted checks, assuming
Rust comparison, layout and control-transfer semantics and stable operands
through aliases. They do not show that all calls satisfy their
preconditions, that no check can fail or that every operation needs or
has a runtime check.

### Result assignments and error returns

For 12,653 bodies per target, `Flow.result` checks that the return place
is live at every normal return and every explicit read, borrow, move or
projected update. Execution starts without a value. A whole assignment
makes it live. A move consumes it, including on a back edge. The reader
orders right-hand operands before the store. A call writes its destination
on the normal edge. The verifier rejects a read added before the first
assignment and a move inserted before return. Of these bodies, 12,636
have an explicit assignment. The remaining 17 have no normal return
instruction. The 1,689 unit or unit-like bodies are excluded.

Each graph starts with the result mode, followed by blocks recording
rank, loop header, possible arrival without a live result, ordered
operations (`r` requires a value, `m` consumes, `w` assigns, `-` means
none), normal return and successor indices. Each architecture has 504
non-consuming uses and 55 moves across the checked bodies. See
`result_mode` in `ARCH-flow.tsv`. This checks explicit MIR operations on
the return place under the reader's interpretation. It does not establish
the value's correctness, other locals' initialization or memory safety
through aliases.

[The error reader](residual.py) checks all 7,455 ARM64 and 7,453 x86_64
`Try::branch` sites. It matches the tested discriminant to the call
destination, identifies the conversion by its instructions and checks
both switch targets. The first success instruction projects from
Continue in 5,351 and 5,350 cases respectively. The remaining successful
values have unit-like types. The error path uses the same source local
or a checked constant. The `try_blocks` column lists the originating MIR
blocks because some paths share an error conversion.

The reader also checks every emitted `::from_residual(` call. The conversion must target
the return place directly and consume a Break payload or an explicit
constant Err or None. In 1,821 bodies on each target there are 7,441
conversions on ARM64 and 7,439 on x86_64. Of these, 200 use constant Err
and 599 use None on each target. The `uuidparse` descriptor check
propagates one additional error payload per target. At `85a9252b` the shared affinity
counter added one payload transfer on each target. The explicit bounds in
`parse_hms_offset` removed two None conversions. The separate
`who` count branch added one error payload transfer.
The `hostid` reader now forwards four
error payloads where it previously returned None. Its caller forwards a
fifth payload. The two None conversions in
`parse_f80` check the decimal field slice and the index of the separator
in its translated copy. The two extra payload transfers are in
the ARM64 Huffman decoder. `ARCH-residual.tsv` records each block and its
entry in the per-function union of cleanup paths in `ARCH-cleanup.graphs`.

[Residual.preserved](Residual.lean) checks strictly decreasing ranks and
preservation of an arbitrary converted value through cleanup. The reader
examines all normal successors without pruning switch arms and rejects
explicit uses of the return place. The `Residual.propagate` theorem connects the tag choices and source
locals to preservation and a cleanup length below the graph size. Swapping
the success and failure targets and inserting a result write before return
each fail independently. This assumes Rust's Try and conversion contracts, normal destructor
behavior and no aliased writes to the result. It proves neither which
input triggers an error nor its final process status. These checks overlap
the body inventory and do not add new bodies.

## Linking source lines

The optional host reader uses syn with span locations and the locked quote
crate. It adds no target dependencies. Run the [line inventory](../../engines/OPTIMIZATION.md#reproducing-the-inventory)
on a clean checkout. Use the same revision and toolchain for the full proof
run and a new build with MIR location comments.

```sh
for a in aarch64 x86_64
do
    RUSTC_BOOTSTRAP=1 RUSTC_WRAPPER="$PWD/tests/archive-codecs/strict.py" \
    RUSTFLAGS="-C force-unwind-tables=no --emit=mir -Zmir-include-spans=yes" \
        make release TARGET="$a-unknown-linux-musl" TARGET_DIR="$out/spans" || exit 1
done
python3 tests/release-mir/source.py "$out/report" target/release-proofs/build \
    "$out/spans" target/release-proofs "$out/source"
```

[The reader](source.py) pairs artifacts by crate and ordered signatures,
checks every unannotated body digest and consumes the original text of every
statement before accepting extra comments. A changed instruction, unmatched
artifact, missing return location, duplicate source row or incomplete
inventory stops the run. Location comments remain a rustc assumption.

* `rust.tsv.gz` covers every physical line in tracked Rust files under
  applets, crates, engines and platform. The role and item span come from
  [syntax](types/src/lines.rs). Nested items take precedence. Roles use one
  label per line and recognize direct test attributes, simple test gates,
  conjunctions requiring tests and integration test paths. They do not
  evaluate arbitrary configuration expressions.
* The two DWARF columns give executable owners from diagnostic builds.
  The four checked and open columns list per-target body IDs with a local
  operation beginning on that line. They exclude declarations, debug and
  storage markers, block delimiters, unconditional jumps and returns.
  One source line can have several IDs in both categories.
* `ARCH-sources.tsv` joins IDs to the ordinary proof inventory by artifact
  and MIR line. The source position is the return-place location supplied
  by rustc. `functions.tsv` groups those positions by enclosing function or
  method range, counting nested items and closures. A range is neither a
  call graph nor a proof of its callers or callees.
* `roles.csv` cross-tabulates the independent signals. A missing location
  does not establish dead code. An emitted instruction does not establish
  necessity or functional correctness.

## Scan and membership decisions

[The scan reader](scan.py) matches all blocks against [the patterns](Scan.mir.in).
It expands each checked load and its bounds edge, verifies the order of
bytes, and binds the shifts, index increments, initial count and last lane
to the [loop proofs](Scan.lean.in). Lean checks replication of a byte,
per-lane equality after XOR, and the zero mask. The loop model reads the
resulting Boolean flags in traversal order. It uses a bit list for each
mask, derives offsets from the initial zero run, and checks counting
against list count and searching against the first matching list index.
The reverse result uses the original length. A load permutation fails in
the reader. A nine-byte stride and a nonzero initial count each give a
concrete disagreement in Lean.

The translation trusts valid Rust slices, 64-bit little-endian layout,
the compiler's field and iterator representations, and the semantics of
chunking, OR of flag bits, zero counts, population count and slice reads.
[Two-Way search](#two-way-search) uses these scans to skip impossible starts.

[Membership checks](sets.py) compare all keys of 26 complete switches
against explicit accepted sets. They cover delimiters and whitespace,
format flags, errno decisions, partition types, ELF section types and
base ACL entries. The input is a scalar or the selected record field.
The three record field positions are checked against their declarations.
Three more proofs compare ACL tag tests with the user, group and mask
sets. The module-name proof shows that two bytes compare equal exactly
when identical or both drawn from hyphen and underscore.
Another 15 checks cover ASCII alphanumerics combined with literal byte sets.
The reader checks both branches and the polarity of the result. It assumes
the Rust semantics of ASCII classification and byte slice membership.
Lean checks the resulting sets against independent alphabets. Two witnesses
remove vertical tab from C whitespace and plus from AWK literal commands.
These contracts
specify the local classification policy and leave its use by the caller
outside the check.

[Byte predicates](byte_rules.py) check 87 more bodies in 18 crates. The reader
follows both sides of branches, resolves promoted ranges and splits aliases
from the byte value. Lean checks 63 distinct translations against byte sets
for all 256 inputs. These include permission digits, ASCII names, quoting,
tar numeric fields and text classes. Changing the continuation mask admits
0xc0 and changing the octal upper bound admits 8. Both changes have Lean
counterexamples. This assumes pure helper calls under the stated alphabets
and valid references. Predicates reading captured tables need separate inputs.

The [Linux observation test](scans.rs) uses the release libraries and a
scalar reference. With `a` set to either target architecture, compile
on the host and run the resulting executable on that Linux target.

```sh
deps="target/release-proofs/build/$a-unknown-linux-musl/release/deps"
rustc --edition 2024 --target "$a-unknown-linux-musl" -C linker=rust-lld \
  -C panic=abort -C lto=fat -O -L dependency="$deps" \
  --extern rustbox_sedes=$(echo "$deps"/librustbox_sedes-*.rlib) \
  --extern rustbox_primitive_core=$(echo "$deps"/librustbox_primitive_core-*.rlib) \
  tests/release-mir/scans.rs -o "$out/scans-$a"
```

## Adler-32 blocks

For each [release graph](Adler.mir.in), the [proof](Adler.lean.in)
compares a block of 32-byte rows and its tail with two sums updated
one byte at a time. It proves that reducing both accumulators between
blocks leaves the final residues unchanged. ARM64 uses the sum of
inclusive prefixes minus a column correction. Its per-column bound
uses the triangular sum for 4,096 rows. x86_64 packs even and odd
bytes separately. The proofs cover the masks, lane widths and carries,
the high 16 bits of the wrapping product, and both weights at each
word and lane index. The arithmetic assumes the vector loops visit
the given rows and columns in order. The graph-to-model correspondence
and iterator contracts remain trusted.

Lean rejected changes to all seven ARM64 parameters and all 19 x86_64
parameters. Each guest checked 10,040 split updates per mode with a
byte-at-a-time reference, comparing the intermediate and final checksums
after a reset. Inputs included zeros, maximum bytes, a counter and
pseudorandom bytes around row and block boundaries.

## File operations and scheduler calls

[The reader](system_io.py) links 24 [MIR graphs](SystemIO.mir.in)
to [Lean contracts](SystemIO.lean.in) for descriptor operations, extended
attributes, inode paths, filesystem IDs, offsets, elapsed time, masks,
page size and scheduler requests. It checks the typed call order, the NUL
allocation, the discard callbacks and the expanded libc field indices.
Numeric constants and attribute argument slots come from the emitted MIR.

The POSIX.1-2024 XSH snapshot supplies interface shapes. On Linux,
[close](https://man7.org/linux/man-pages/man2/close.2.html) and
[ftruncate](https://man7.org/linux/man-pages/man2/truncate.2.html) use errno
on failure. [posix_fadvise](https://man7.org/linux/man-pages/man2/posix_fadvise.2.html)
returns the error number directly. The mask restoration proof assumes no
interleaving mask changes. Time conversion requires nonnegative normalized
values and a representable result. The reader, Rust conversions, platform
layouts and callee contracts remain trusted.

On both targets Linux guests checked descriptor failures, advice, resizing,
mask restoration, page size against the auxiliary vector, priority settings,
attributes, copying and directory permissions. Each target rejected 77
block changes and 17 altered claims. A wrong shift was rejected with a
concrete high-word witness after a symbolic negative test timed out.

## Platform request records

[The reader](records.py) tracks typed arguments, defaults, singletons,
optional values and operation tags through 21 Linux request constructors.
It checks the field order, [default initializer](Empty.mir.in), eight
empty array promotions, metadata collection and release, and the callback
that orders the two sort descriptors. [Lean](Records.lean.in) checks the
actual record passed to an arbitrary continuation against each independent
interface rule, including every omitted field. Missing and explicitly empty
input lists remain distinct throughout. The continuation can include
effects and failures. Its implementation remains outside these claims.

The model assumes valid MIR, successful allocation, Rust slice and Option
semantics and the translation of the matched blocks. Each target rejected
183 instruction changes and 22 incorrect claims including swapped arguments,
omitted directories and changed defaults.

## Collection and service iterators

[The checker](iteration.py) matches 18 constructors in the two FxMap
implementations, FxSet, ByteMap, PID 1 and the primary partition table.
It links 17 previously checked callbacks by closure identity. FxSet.iter
delegates to the checked key iterator. The checks include borrow modes,
the release of the slot vector on consumption, and field selection.
[Lean](Iteration.lean) proves the prefix and remaining sequence after
any number of forward steps. It relates pairs to keys and values, verifies
the preservation of hashes, keys and the untouched suffix under modeled
value edits, and checks descriptor pairing and partition numbering.
Assumptions include valid arenas, Rust iterator, borrow and drop contracts
and the translation of each matched constructor. These proofs cover arena
order, including after removal, without asserting insertion order.

Each target rejected 90 block changes and nine altered Lean claims.
Linux guests passed 403 map and set cases per architecture using colliding
keys, replacement, removals, partial consumption and updates. The installed
sfdisk reported slots 1, 3 and 4 with an empty second slot.

Two Bison size trials used the same release settings. Replacing its private
map with the shared map added 688 bytes on ARM64 and 1,344 on x86_64.
Combining that change with a shared probe loop across all map operations
added 3,040 and 2,584 bytes respectively to full installations. Neither
trial changed the shipping code.

## Format and command selection

[The reader](name_selectors.py) checks 13 bodies including the prefix
guards for five compression signatures, the promoted legacy LZ4 word and
the last-dot predicate for ten filename suffixes. It follows all accepted
byte strings to [specific calls or return blocks](Selectors.mir.in) for tar
and cpio formats, kmod flags and names, Git modes, checksums, base encodings,
ls, locate, updatedb, console commands and UUID namespaces. It checks the
default branches, arguments and errors too.

[Lean](Selectors.lean.in) checks the tables and the lengths skipped on short
inputs. Among names accepted by the public dispatchers, exactly sha512sum
and basenc use the respective internal defaults. The translation trusts the
reader, standard slice operations, and the association between leaf blocks
and their effects. Handler and decoder internals remain separate obligations.

Per target, 406 individual block changes, four auxiliary changes and 16
altered claims were rejected. Linux QEMU passed 96 command checks including
signature bytes, archive round trips, Git modes, UUIDs and checksum output.
The public command checks sample the paths covered by the tables.

## Shared character classes

[The checker](classes.py) decodes the length and byte decisions for all
twelve C locale class names, including rejection of unknown names. It links
each accepted name to the predicate passed to the glob and regex consumers.
Seven predicates use Rust ASCII methods and five have exhaustive byte checks.
The six new contracts include the shared lookup, glob callback, insertion,
fill loop and both regex bitmap constructors. The loop model assumes Rust's
inclusive byte iterator and a deterministic predicate. [Lean](Classes.lean.in)
proves that insertion preserves other bits, filling preserves previous members
and the two constructors agree on every byte for a recognized class.

Each target rejected 105 graph mutations and seven altered Lean claims.
Linux QEMU passed 112 checks per architecture across tr, find, sed, grep,
awk and M4. The tr cases cover all 256 bytes. Line tests exclude NUL and
newline. M4 retained the GNU default behavior and matched C classes in
POSIX extended mode over printable ASCII. Sharing the resolver and bitmap
loop removed 52 production lines and saved 5,600 bytes on ARM64 and 6,928
on x86_64 in each profile. Most of the saving came from M4.

## Text and ELF dispatch

[The reader](dispatch.py) reconstructs nine byte comparison trees from
the two multicall entry points. It checks the exact length guard, byte
index, alternatives and fallback at each node. The [remaining blocks](Dispatch.mir.in)
fix the calls, arguments, errors and output bytes. Three promoted
constants select explicit ELF dispatch and the readelf exceptions.

[Lean](Dispatch.lean.in) checks the resulting maps against the 19 command
names and expected branch destinations, the one-argument flag rule,
the explicit command split, and first-error behavior for ELF version
output. Assumptions include a nonempty argv, basename splitting, the
tree reader and translation of the matched blocks. The called commands
and the contents of formatted help text have separate specifications.

Both Linux guests passed 85 checks, including aliases, explicit commands,
near misses, extra operands and failed writes. Each target rejected 335
individual block changes, three constant changes and nine altered claims.

## Flex and Bison scanner

[The checker](generator_scan.py) requires the three generator-source
graphs and the promoted opening brace. [Lean](Generator.lean.in)
relates skipping escaped bytes to backslash parity and checks the byte
bounds for terminated literals and comments. Action depth agrees with
counting opening and closing braces separately up to the first balance.
Complete literals and comments are opaque to this count. A comment opener
under trim returns an error or a nonempty in-range span, so the unwrap
has a value on success and the suffix strictly shrinks.

This uses a manual translation, valid UTF-8, Rust's whitespace and
first-match search contracts, and a stream of ordinary bytes, braces,
skipped spans and lexical errors for the action proof. It does not prove
that tokenization yields that stream for all source text. Linux guest
tests compared each function with a character-based scanner on 67,874
inputs per architecture and overflow mode. The checks rejected changes
to 100 function blocks, one constant block and eight Lean claims per target.

## Text command status and diagnostics

Fourteen further checks compose the AWK exit path, four findmnt
diagnostic bodies and eight jq and flock error callbacks with the
existing write and exit rules. Three supporting callbacks were
already counted. The reader resolves their closure sites and checks
the format bytes, arguments, status and control edges. Lean models
the encoded AWK message or its fallback, byte-preserving file names
and column membership. The claims take the engine result, encoding
result, errno text and comma-separated column list as inputs. The
eight callbacks ending in fail use the existing onError theorem.

On each architecture the reader rejected 73 changed arguments, 53
edges, 13 callees, 12 integer constants and 12 message changes across
these 17 bodies. Both full and compact Linux installations matched
status, empty stdout and exact stderr in 12 diagnostic cases, including
a missing file with a non-UTF-8 name. Ten explicit AWK exit values also
matched their low status byte with both streams empty.

[The checker](reports.py) matches the outer entry points for cmp, diff3,
patch and sdiff, the grep alias selector and the common finish routine.
It checks the grep and diff routes already counted by ordered expressions
as well. Three fatal error paths cover jq, sed and flock. The system
helpers read the current thread's errno, map write errors and call
`_exit` with the supplied status.

[Lean](Reports.lean.in) uses the [write loop](file_results.lean.in)
to compare every requested stderr slice against an offset into the
expected diagnostic. A returning write error still leads to the selected
exit code. A pending write does not. Successful status zero returns to
the caller. A separate check covers the low byte of a signed status and
another covers writes to disjoint errno slots. The proofs assume valid
thread-local storage, returning allocation and formatting, the matched
display templates, and the supplied engine result. The engine algorithms
and the surrounding multicall dispatch are separate obligations.

On each architecture, the installed binaries passed 43 cases, including
11 diagnostics with stderr open, closed and redirected to `/dev/full`.
The checker rejected 72 individual block changes and seven altered claims.

## Compression codebooks

[The table reader](codebooks.py) resolves seven initializers and uses
[the shared interpreter](fixed.py) to run both emitted versions of each
constructor. Each replay has a step limit and checks the branches, array
accesses, integer results and assertions it encounters. The two versions
must produce identical complete tables.

[Lean](Codebooks.lean.in) compares 320 reversed codes with the fixed
ranges in [RFC 1951 §3.2.6](https://www.rfc-editor.org/rfc/rfc1951#section-3.2.6),
192 packed length rows with the widths in
[RFC 8878 §3.1.1.3.2.1.1](https://www.rfc-editor.org/rfc/rfc8878#section-3.1.1.3.2.1.1),
and 160 decoder states with [Appendix A](https://www.rfc-editor.org/rfc/rfc8878#appendix-A).
Each numbered state appears once in order, starting at state zero.
Lean checks that every legal bit value yields an in-range successor.

The scope is the seven release inputs. They reach 174 of 184 blocks.
Zero-length DEFLATE symbols, failed assertions and invalid enum tags
remain outside the replay. Rust typing, MIR reading and execution in
Python, intrinsic contracts and the separately checked sequence entry
constructor are trusted. The inventory counts emitted functions. It
does not count every constant expression or generic instantiation.

Interrupting each reached block and altering seven specification terms
failed the corresponding checks on both targets. Linux guests compared
all 672 static and 672 runtime rows per overflow mode with a separate
reference using the numbered RFC tables.

## A64 system operations

[The checker](tokens.py) matches the runtime and constant-evaluation
graphs for six operations and checks both copies of the element width
helper already covered by ordered expressions. It matches the 2,643 bytes
of keyword data and uses the target compiler to compare all 374 index
entries and 375 boundaries with a separate sort and prefix sum.

[Lean](Tokens.lean.in) relates the byte scan to lexicographic comparison
and proves binary search terminates and finds exactly the equal entry
under monotone comparison and unique equality. It also checks the index
cutoff, two independent flag bits, field dispatch and all 18 vector
arrangements in both formats. Graph matching, declaration extraction,
constant evaluation and slice access at the checked boundaries are trusted.

Linux guest tests with overflow checks on and off covered all 65,536 IDs,
205,412 byte comparisons and 4,913 field queries per target and mode.
Each target rejected 252 graph changes and six altered formulas.

## Vector register lists

[The reader](vectors.py) checks twelve [complete graphs](Vectors.mir.in)
against the register banks, including the arrangement, lane, stride and
addressing fields. [Lean](Vectors.lean.in) proves that three bounded loops
fill consecutive slots modulo 32, leave trailing slots empty and perform
at most four writes. V lists have at least one entry. Z lists may be empty.
The other checks cover predicate pairs modulo 16, vector pairs modulo 32,
range notation, scalar sizes and stack versus zero register selection.
They assume wrapping u32 addition, the GP selector contract and standard
min and clamp semantics. These are operand checks, independent of dispatch.

Sharing thirteen SVE helpers removed 123 Rust lines and twenty duplicate
bodies per target, seventeen previously checked. Installed sizes stayed
unchanged. Each Linux guest matched all 23,552 SVE disassemblies against
the prior executable byte for byte and LLVM ignoring whitespace. Replacing
each of 52 blocks and changing thirteen Lean claims failed as expected.

## System register rendering

The [shared renderer](../../engines/farm64/src/sysreg.rs) gives direct
writes the same leading s as the buffer and disassembler paths. Short
buffers remain unchanged. The [reader](pools.py) checks the [graphs](SysReg.mir.in)
and follows the emitted slice to its 58 sorted key and offset pairs.
[Lean](SysReg.lean.in) compares the names to the previous directory,
checks adjacent index bounds, models both field writes in a 14-byte
array and proves the prefix copy preserves the tail. This assumes Rust
binary search, slice, UTF-8 and two-element iterator contracts. The
sorted directory establishes compatibility with the previous names
without claiming that every architectural register has a name.

Linux guests checked every u16 key, writer failure and buffer lengths
0 through 24 in both overflow modes. Both installed disassemblers matched
the previous output for 32,768 register reads. Each target rejected
changes to 72 blocks and six formulas. The key projection is counted
under value operations. Removing the unused override retired two call
traces. Only objdump changed size, saving 960 and 928 bytes on ARM64
and x86_64 respectively.

## A64 result selectors

The [reader](selectors_arm.py) follows each switch destination and
checks its assignment, optional tuple construction and return edge.
It rejects duplicate keys and verifies the enum discriminants.
[Lean](ArmSelect.lean.in) relates the resulting choices to independent
lookup tables for every key, including defaults. Masked inputs use
residues. Transfer forms are derived from lane and memory widths.
The other rules cover register banks, element sizes, mnemonic changes
and the operand kind associated with each variant. This assumes valid
enum tags and treats a fallback copy as preserving the input.

Each target detected substitutions across all 242 blocks and Lean
rejected one altered result per body. Linux probes exercised 65,537
numeric inputs, 1,705 mnemonic variants and all 32 operand kinds
in both overflow modes. The probes check mnemonic transformations
when the value changes. The table proofs also cover identity cases.

## Disassembler names

The [reader](pools.py) checks both [release graphs](Pools.mir.in)
for each name lookup, the shared slice helper and both constructors.
It reads emitted ASCII pools and offsets using the existing static
array reader. [Lean](Pools.lean.in) checks split order, index bounds
and equality to lowercase enum spellings with empty sentinels, AMX
prefix removal and the hs and lo aliases. This proves agreement with
the naming convention for 344 registers, 1,705 mnemonics and 16
conditions. It does not establish instruction decoding.

The formatter checks cover the ARM unit value, the empty x86 line
and the exact reservation range. A failed reservation preserves length
even if the 64-bit end wraps. This assumes Rust slice contracts and
release arithmetic. The two slice helper bodies retain their existing
call-order checks and are counted once.

Per target the reader rejected changes to 41 blocks and Lean rejected
six altered names and offsets. Linux guests checked every name at compile
time and runtime. The x86 line tests checked bounds, length and bytes
inside and outside 17,157 requests in release mode. The overflow-checked
run used the 16,902 requests whose end fits in usize.

## Enum table indexing

For the x86 decoder, the [reader](indexed.py) checks runtime and
constant-evaluation graphs of four direct lookups and the
[checked register conversion](Register.mir.in). It requires dense
discriminants and reads 943 rows from the emitted little-endian
allocations and the expanded declarations. It represents four u16
widths as one integer in low-to-high lane order.

[Lean](Indexed.lean.in) checks every row, the unsigned index adjustment
and the bounds test. Register numbers 1 through 364 round-trip through
the register table. All other u16 inputs return None. This assumes
valid Rust enum values and the declared layouts. Agreement with the
generated data leaves the choice of instruction metadata open.

Per target the reader rejected changes to all 30 blocks and Lean
rejected a changed entry in each of the five tables. Each Linux
guest checked 65,536 register inputs, 366 constant conversions,
364 register classes, 139 width vectors and 38 element definitions
per overflow mode. Widths use the source arrays as the reference.
Element sizes come from the names and register classes use group counts.

## Fixed tables and inverse

The [reader](fixed.py) checks the runtime and constant-evaluation
copies of four loops. It replays the Base58 and x86 table constructors
on every input, including both address modes. Every block must run,
every index must be in bounds and each run must return within the
step budget. The reader trusts Rust typing, models array copies by value
and assumes sufficient constant-evaluation fuel. [Lean](Fixed.lean.in)
checks the resulting 1,024 entries against character ranges, prefix
classes and displacement and SIB rules. This relies on the replay
interpreter and checks the constructors separately from table consumers.

For [both inverse graphs](Inverse.mir.in), Lean proves that each update
squares the error in 64-bit arithmetic. Starting with one correct bit
for an odd input, six updates give a negative inverse modulo 2^64.
The result excludes even inputs. The runtime Mont64 constructor uses
the same recurrence. For odd moduli greater than one, the context
proof checks the inverse, the radix and squared radix residues,
including the width of the intermediate product.

Per target, replacing each of the 104 blocks with an unreachable edge
failed verification. Lean rejected a changed digit, prefix, address
entry and inverse sign. Each Linux guest checked all table entries
and 262,144 inverse products in each overflow mode. The guest uses
a wider product for the reference and also checks 512 odd inputs at
compile time.

## Builtin and checksum names

The [reader](names.py) compares [nine graphs](Names.mir.in) and
eight constant initializers with the expanded declarations. Two
checksum callbacks already have separate checks. It verifies the
builtin spellings against the lowercase variant names with three
special forms, and the digest names, tags and widths against a fixed
list. [Lean](Names.lean.in) proves builtin name lookup recovers the
ordinal and the eight-byte scan agrees with lookup of the entire
delimiter-bounded tag, including the no-match case. It checks the
width bound and identifies the two variable-width entries.
The connection assumes slice iteration, first-match search, option
mapping and byte equality use their Rust contracts.

Per target, the reader rejected 221 changed register moves in table
initializers, 73 changed strings, 59 variants, 14 widths and deletion
of each of 34 blocks. Lean rejected five changed lookup and width claims.
On each guest in both overflow modes, extracted
functions checked all 45 builtins and 14 algorithms, 302 substitutions
of a non-ASCII byte and 20,224 single-byte insertions. These claims
cover lookup and metadata, leaving digest computation and processing
of the rest of a checksum line separate.

## Zstandard weights and sequences

Given a positive distance, the repeat selector returns the first
matching zero-based index under [RFC 8878 §3.1.1.5](https://www.rfc-editor.org/rfc/rfc8878.html#section-3.1.1.5),
including the shift for zero literals. This leaves history updates
to the caller. Other checks cover small negative levels, sparse
search strength, entropy selection, literal lengths, a bounded
output store, a masked FSE cell write and a histogram reduction
whose sum fits u32. The whole table and histogram builders remain
separate. For lengths through 131,072 passing both early Huffman
guards, Lean proves that the emitted cost model prefers pairs iff
eight times the compressed length reaches the literal count.
It checks score bounds and the reachable rows of the cost table.

Each architecture rejected deletion of 65 blocks and changes to
231 registers, 76 edges, 59 operations, 35 constants and nine fields.
Lean rejected nine altered claims. Both guests in each overflow mode
compared 25,344 repeat choices, 917,511 pairs of lengths, 517 input
histograms, 13 mask widths and 256 output positions. The probe linked
the release histogram and pair routines and extracted the private
functions, including the cell writer. It also checked literal counts,
sparse flags and small-input levels.

Four additional graphs cover the two length searches and the two
decoder lookups. The reader builds consecutive ranges from
[RFC 8878, Tables 16 and 17](https://www.rfc-editor.org/rfc/rfc8878.html#section-3.1.1.3.2.1.1),
checks all 178 base and width constants and verifies the base arrays
in both consumers. For valid lengths, Lean proves termination,
midpoint bounds, interval containment and exact reconstruction with
an offset that fits the stated width. The final right endpoint is a
proof bound. Decoder lookups assume codes below 36 and 53 respectively.

Each target rejected changes to all 178 constants, 162 register
references, 35 operations, 33 edges, 29 literals and eight array
references, plus deletion of each of 31 blocks. Five changes to the
shared Lean model failed verification. Each guest in each overflow
mode tested all 131,072 literal lengths and 131,072 match lengths
against independently enumerated ranges, both encoding paths and
all 89 decoder slots. The driver extracted the private Rust functions
and linked the release tables. The fast split functions are covered
by the execution comparison and their earlier call-order checks.

The [codec reader](codec_state.py) checks the [emitted operations](Sequences.mir.in),
field positions, three accuracy limits and the 32 bit-count variants in
initialization order. [Lean](Sequences.lean.in) reduces the weight workspace
decision for at most 256 symbols to log ≤ 6 and 5 × 2^log + 2 × symbols ≤ 344.
It checks the capacity, the release mask for every byte, widening valid
counts, entry conversion, zero initialization and single-slot updates.
A prefix copy preserves the destination tail. Whole-table clone copies it.
These claims assume valid lengths up to 512, bit counts below 32 for
lossless conversion and Rust indexing and copying contracts. The two
entry constructors already have call-order checks.

On each target the reader rejected a change to each of 61 function blocks
and the constant initializer. Lean rejected five changed formulas.
Each Linux run tested 65,792 workspace decisions, 512 writes and all 513
prefix lengths. Release tests exercised every byte as a bit count.
Assertion-enabled tests used valid counts. Caller bounds and the full
decoder remain separate obligations.

## Codec state and costs

For DEFLATE, Lean compares all four emitted base and extra-bit
arrays with the doubling intervals in [RFC 1951 §3.2.5](https://www.rfc-editor.org/rfc/rfc1951.html#section-3.2.5).
It checks the packed payloads and literal, end and invalid tags.
The contract stops before consuming extra bits, including the last
length interval where code 284 covers 227 through 257. Other claims
cover gzip's strategy flag, LZ77 ring placement and preservation for
in-range hash indices, and LZMA's strict three-quarter threshold
when the counter sums fit u32. For LZ4, given a bounded matching
pair in a slice, backward extension terminates, preserves the offset
and both ends, and stops at the anchor, reference start or a mismatch.

For these six bodies each target rejected 46 block deletions and
changes to 207 registers, 56 operations, 55 edges, 39 constants and
16 fields. Lean rejected seven altered claims. On both Linux guests,
with overflow checks on and off, extracted functions checked every
16-bit symbol and usize::MAX, 1,280 flags, 135,428 match extensions,
65,537 ring updates and 73,786 samples. The two stateful methods
used records containing only the accessed fields.

The [reader](codec_state.py) matches [232 release blocks](CodecState.mir.in)
across 60 runtime bodies and five constant-evaluation copies. Expanded declarations supply field indices. The checked
constants include the zlib dictionary phase and XZ stream flags.
The [Lean contracts](CodecState.lean.in) cover initialization, selected
fields after reset, error propagation, stop flags around block decoding,
dictionary suffixes, header bytes and length costs. The LZ4 costs
use the number of extension bytes implied by a four-bit length token.
The literal length must fit a Rust slice and the match length must be
at least four. The Adler update checks target-specific dispatch and
result placement. The arithmetic inside the selected routine is separate.

The [XZ file format](https://tukaani.org/xz/xz-file-format.txt) defines
the 16 check widths in section 2.1.1.2 and the dictionary sizes in
section 5.3.1. Lean checks every width, proves that the selector returns
the least sufficient dictionary code for every 32-bit request and
bounds its search by 40 iterations. The two local clamps use separate
limits for encoding and decoding. The checker requires both emitted
graphs for each function, the associated constant initializers and
agreement on captured values. Compile-time runs assume sufficient fuel.

For these eight bodies the reader rejected all 75 block deletions and
321 changes to fixed operands or edges per target. Sixteen further
changes affected the eight shared parameters. Lean rejected a change
to each parameter. Both Linux guests compared 124 boundary inputs,
two larger decoder limits, 16 check widths and 131,072 more requests
per build mode. These tests select sizes without allocating dictionaries
of those sizes.

For the earlier 51 bodies the matcher rejected 111 single-block deletions and 539 changes to
registers, fields and jump targets on each architecture. Changing each
of 108 captured values separately broke a Lean proof on both targets.
Calls, drops, allocation and slice operations assume their specified
effects. These local projections do not imply whole-stream correctness.

In each Linux guest with overflow and debug checks enabled and disabled,
the same six decoders processed independent raw DEFLATE, zlib, gzip,
XZ, bzip2 and LZ4 fixtures for 23 input lengths. The 552 successful
decodes per run used 8,192-, 31- and one-byte buffers and included
138 replays after a rejected stream and a reset.

## Streaming callbacks and adapters

[Archive checks](budget.py) match all 11 read blocks and 42 output blocks
of the two inner callbacks in `decode_limited`. The reader binds captures
by debug name, checks the exact transfers and calls, and extracts the three
thresholds. [Lean](Budget.lean.in) checks the saturating byte count and
uses [the unbounded budget](../../proofs/ArchiveSpec.lean) to check overflow,
item limits, expansion limits and the 2 MiB buffer boundary. Overflow leaves
the counter unchanged. Other rejected chunks advance the count. Neither
case calls the sink. A failed prefix write preserves the buffer and suppresses
the next write. The sink can change its own state even on failure.
A cap of 101 admits 1,048,601 bytes for 10,486 input bytes when the display
guard applies and the configured ratio is 200. The cap of 100 rejects it.

The check assumes the supplied guard, counts and callbacks, 64-bit lengths,
ordinary Rust library semantics and successful allocation. Selection of the
guard, the outer decoder loop and the final flush remain open.

[Twelve compcol adapters](codec_calls.py) preserve the call target,
arguments, state and error under the [streaming contract](Codec.lean.in).
Successful raw calls also check consumption, output progress and status.
The proofs treat the codec implementation as an arbitrary callee.

## Enum equality, register fields and help text

* [39 derived comparisons](enum_eq.py) reject unequal tags and compare
  corresponding fields on each declared variant. Lean checks the order
  is a permutation of all field indices. Short-circuiting and reordering
  rely on pure, terminating field comparisons.
* [35 fARM64 bodies](arm_fields.py) cover register banks, index masks,
  operand forms, width selection and parallel bit extraction. Lean compares indexing against
  arithmetic remainders. Two bodies are constant-evaluation copies.
  [32 more bodies](arm_gp.py) cover register 31 as stack pointer or zero,
  register width and memory indexing modes, and scalar and vector operand
  construction. One is a constant-evaluation copy. These checks assume valid
  scalar inputs and leave instruction dispatch open.
* [53 help builders](help_text.py) produce the byte expressions in the
  Rust source for arbitrary program names. The check assumes the specified
  append operations, shared helpers and successful allocations. It cannot
  establish the accuracy of the help text.

## Byte and option checks

[16 helper bodies](primitive_bytes.py) cover nine byte views, dispatch,
line append, program-name substitution, help assembly and three diagnostic
appenders. The reader checks the project issue URL and the exact position
of the command name against the compiled footer. The [loop proof](primitive_bytes.lean.in) covers every input
and bounds the cursor for valid slices. The proof assumes successful
allocation, valid borrows and the standard byte and vector operations.

[19 lookups](option_values.py) check the iterator and both callbacks against
the first matching value in capsh and the last matching value in 18 other
closures. The contract includes absence and repeated keys. The predicate
and projection callbacks receive no extra credit here. Each caller still
needs its own argument-parsing and option policy checks.

The full runner emits `ascii.rs` and checks the host Rust implementation
of nine ASCII classes against explicit byte sets for all 256 inputs.
Compile the same file for each Linux target and run it alongside the
[installed command checks](guest_values.py) in the qualification guests.

```sh
rustc --edition=2024 -Clinker=rust-lld -Copt-level=s -Cstrip=symbols \
  --target "$arch-unknown-linux-musl" target/release-proofs/ascii.rs -o bytecheck
# In the corresponding guest with both installations and GNU coreutils
/bytecheck
python3 /cases.py --gnu /full/usr/bin /compact/usr/bin
```

Here `/cases.py` is a copy of `guest_values.py`. The 24 cut cases vary the
order of two delimiters. The ten tail cases compare regular files with
stdin at five lengths. On both targets GNU 9.1 and both Rustbox profiles
passed all 34. All four Rustbox installations produced the same combined
SHA-256 for 53 help outputs. This checks names, line endings and unresolved
markers. It does not check the accuracy of every option description.

The same four installations passed 27 decimal boundary cases and eight
presorted merges with 1, 32, 33 and 65 inputs, with and without `-T`.
Use a writable `/tmp` in the guest. An initial initramfs preserved host
ownership 502:20 and mode 0755. The 33 and 65 input merges needed scratch
space and failed with EACCES. Changing ownership alone to root fixed both
for the root guest. The final runs used root ownership and mode 1777.

## System wrappers

[49 system wrappers](sys_calls.py) include 30 direct calls, ten tagged
requests and nine signed result conversions. The [model](sys_calls.lean.in)
checks that descriptor zero succeeds, negative results read the post-call
thread error and successful results retain the declared shape. It trusts
returning callees and their effects. Three negative controls change the
zero boundary, swap child and monitor arguments and change the seek origin.

[Another 47 bodies](sys_init.py) cover 40 init ABI and seven system
operations. The checks bind metadata to the target layout and cover file
types, arguments, descriptor flags and result conversion. They assume
returning calls and the declared effects of external functions. Negative
controls change the UID source, the file type and the close-on-exec flag.

[Scalar fields](bit_fields.py) cover 21 runtime and eight constant-evaluation
bodies for register fields and codec words. The proofs assume valid shift
positions for nonempty fields, 16-bit Adler accumulators and 16/8/8-bit
Huffman components. Calling code must establish these bounds.
[Classifier checks](primitive_switch.py) cover nine enum switches, ten
direct classifications and fifteen predicates. They check default branches
and use the target declarations, valid Rust values and the contracts of
ASCII routines and `is_xargs_blank`. Altered ELF and Base64 cases disagree.

The scalar reader checks Unicode separators, wc's two space predicates,
both Base32 alphabets, ACL tag ordering and an ARM scalar floating-point
opcode selector. The reader rejected 79 invalid targets and each of 63
single-block deletions per architecture. Lean rejected a changed rule
for each of the six classifiers. Both Linux guests in each overflow
mode exercised all 1,112,064 Unicode scalar values, 1,024 byte cases,
65,536 ACL tags and 320 selector pairs. The reference used Rust's
Unicode whitespace predicate with explicit locale exceptions, literal
alphabets, the ordered ACL tag list and opcode bit masks. The driver
linked the release ACL routine and extracted the other five functions.
These checks cover the selector policy, leaving the full instruction
decoder and the choice of locale to separate checks.

For A64 logical immediates both callers need only the rotated word.
The reader checks the full graph against a fixed template. Under the
highest-set-bit contract Lean checks the reserved encodings, shift bounds,
termination in at most five doublings and each output bit for arbitrary
rotation. The independent specification selects widths by intervals
and compares the rotated position within a lane to the encoded run length.
A separate theorem checks that high input bits cannot affect selection.

Replacing the old pair removed 13 bodies, nine previously checked, and
added one checked loop. The reader rejected 78 edits per target and Lean
disproved seven altered claims. Linux guests compared all 8,192 encodings
against the old code and a per-bit reference, with 36,864 cases per
overflow mode per target including extra high bits and 32-bit truncation.
Installed disassembly matched `4f8543eb` byte for byte on 229,376 words.
Full installations saved 576 ARM64 bytes and 608 x86_64 bytes.
The compact executables stayed identical.

## ARM64 instructions and fields

For [parallel bit extraction](Pext.lean.in), the reference scans
32 bits in increasing order and packs the selected bits consecutively.
Lean proves that the wrapping negation isolates the lowest set bit
under AND, that clearing it decreases the mask and that each iteration
consumes exactly one reference position. The accumulator fits below
the next bit and every executed shift is less than 32. The
[reader](arm_fields.py) checks the eight-block graph on both targets.

The reader rejected 34 changed register uses or assignments, nine
control edges, eight operations, five constants and eight single-block
deletions per target. Lean rejected six wrong results. Each Linux guest
compared the extracted Rust routine with a high-to-low scan on 720,896
cases per overflow mode. These include all input and mask byte pairs
in each byte position and 65,536 full-width words with seven masks each.

[The reader](arm_operand.py) checks 11 runtime and eight constant-evaluation
bodies in the full installation on each target. It matches the instruction
layout, initial value, length, invalidity test, reset and bounded append
graphs. For an initial count at most five, [Lean](arm_operand.lean.in)
proves the resulting count and visible operands, preservation of prior
slots and the no-op at capacity. Reset hides the old operands and leaves
their backing storage intact. The proof assumes ordinary Rust field and
array accesses. It does not prove that callers always supply a valid count.

The enum checks relate the emitted masks and switch results to low-bit
arithmetic for every byte. They include tag round trips and the involution
of the low condition bit, without making a claim about condition execution.
The number check uses the 344 register declarations, a separate rule for
special names and the emitted static array. Lean proves agreement and
bounds for every valid tag. Constant evaluation assumes adequate fuel.

On each target the reader rejected 88 added jumps. Ten changes to the
append, reset, mask, flip and number definitions failed their proofs.
Linux guests checked 344 register numbers, all byte inputs and initial
counts, and 65,536 eight-step sequences of pushes and resets per mode.
The guest builds used the engine sources with a test entry point.

## A64 dispatch and operands

The [reader](routes.py) follows all 397 blocks of 17 dispatchers and the
MOP4 predicate. It records the selected handler and the ordered sources
of its operands, including word slices, flags, address and output. At the
entry point it requires the initial reset even for unallocated words.
Independent priority tables give the expected decision for each mask.
The bit extraction helpers have separate checks.

[Lean](Routes.lean.in) proves that choosing a row requires every specified
bit to match. Restricting every occurrence of a bit to its input value
preserves evaluation, even when two fields overlap. The kernel checks
agreement for all inputs, including both possible results of the MOP4
predicate, whose value is checked separately. The proof assumes the MIR
reader, Rust types and returning callees. It establishes local routing.
It does not certify the instruction set or the handlers themselves.

For each target the reader rejected a malformed block at each of 397
positions. Lean rejected 109 changes to callees, register order, scalar
flags or predicate results. A separate Linux guest harness called the
Rust dispatchers and the handlers selected by the tables on the same
inputs. It compared the result and full instruction for 2,434,400 cases
per architecture in each of two modes with overflow checks and debug
assertions enabled or disabled. Both paths used the same handler code.

## Scalar FP decoder

[The reader](scalar.py) follows nine A64 scalar decoder graphs and four
helpers. It maps slices to control fields and symbolic operand slots.
[Lean](scalar.lean.in) checks the precision selector, the three register
banks and their bounds, and the mnemonic and ordered pushes for every
selector combination. An empty trace means the instruction is unchanged.
The rounding helper must also return whether it wrote a result. Its caller
supplies the rounding mode, opcode, width, precision and register fields.
The move helper assumes the width agrees with bit 31. The checks trust
Rust typing, the reader and returning helper contracts, including bit
extraction, float construction, register construction and output updates.
They cover local dispatch, leaving architectural completeness and the
outer choice of decoder open.

Compared with `9dd07842` the simplification removes 48 bodies, including
37 with ordered-expression proofs. The 13 newly checked bodies span 466
blocks. Per target, the reader rejected 30 altered MIR inputs and Lean
rejected 13 changed claims. Both Linux guests compared the old and new
entry points over 704,768 words in each overflow mode. Installed objdump
output matched byte for byte on an ELF file with 3,584 floating-point
moves assembled by LLVM and 65,536 seeded words. Only objdump changed,
saving 32 bytes on ARM64 and 96 bytes on x86_64.

The next six checks cover three vector decoders, five scalar register
banks, byte masks and floating-point immediates. The SIMD proof observes
the arguments passed to the logical-immediate emitter. SVE checks include
the predicate and destination slots. The reader matches the mask loop
and float construction to fixed graphs. Lean checks both results for
all 256 immediate values, including output bounds, and checks the loop
rank and shift bounds. The float specification computes a binary32 word
from a sign, an exponent from −3 to 4 and four fraction bits.

At `d62623c2` the private scalar half converter disagreed with Python
on all 2,046 nonzero subnormal inputs. No such value is reachable through
these immediates. Sharing one expansion removes both half converters.
Twelve bodies disappeared, including six previously checked bodies.
The reader rejected 24 MIR edits per target and Lean rejected seven
changes. Both guest modes recovered all 3,584 LLVM values in 14 forms,
and checked both helpers with and without high bits set. The installed
output comparison also included 32,768 SIMD words, for 101,888 words
per target. Full installations saved a further 1,072 bytes on ARM64
and 1,472 bytes on x86_64. Compact installations stayed identical.

### Load/store classification

The same reader follows all 73 blocks of `classify_reg` and checks the
addressing-mode discriminants. The kernel checks an independent table
for every combination of the two-bit size, one-bit vector flag, two-bit
operation and five addressing modes. It checks all six return fields
or a reserved encoding. The caller must supply fields of these widths.

The reader rejected unsupported instructions at all 118 positions.
Both targets generated identical negative claims. Lean disproved all
28 changes to field values, decisions and instruction names.

Linux guests matched the former classifier for all 118 accepted and 42
reserved combinations per overflow mode on each target. For one word
per combination the installed decoder matched LLVM after normalizing
spacing, reserved words and numeric shift notation (24 decimal versus
hexadecimal shifts). Installed output also matched `ac437b70` byte for
byte on 67,744 words per target. This covers the classifier. Address
calculation and final operand formatting still need separate proofs.

The dispatcher proof follows 111 blocks, checks original arguments,
and compares all 8,192 combinations of bits 31–21 and 11–10 with an
independent selection rule. The atomic emitter replaces a temporary
mnemonic and subsequent override with one selection. A [fixed graph](atomic.mir.in)
and the two emitted tables feed a separate check for every size, ordering,
opcode (0–8) and zero-register alternative. Lean checks the lookups and
operand sequence under the register and memory constructor contracts.
The intermediate atomic decoder still needs a proof of its own.

Changing any of the 156 table entries or five handler choices made Lean
reject the corresponding claim. Both Linux guests compared instruction
records with `69054799` on 32,768 dispatcher inputs and 294,912 atomic
words per overflow mode. Installed disassembly matched on 193,536 words.
LLVM agreed on the mnemonic and operands for all 288 representative
cases, including 72 where LLVM adds a comment. Keeping the dispatcher
out of line saved 1,376 ARM64 and 1,728 x86_64 bytes overall. Inlining
it with the same tables had increased ARM64 size.

## x86 decoder state

Four further checks cover the two VEX payload bytes, prefix selection
and error recording and lookup. The [graphs](x86_state.mir.in) also
recheck the already counted mode predicate. The reader resolves the
fields, verifies all fourteen consecutive discriminants and matches
their order in the promoted lookup table. Lean proves the error
round trip, rejection outside 1 through 14 and the equivalence of
the masks and shifts to byte division and remainder. The mode
predicate reads a field untouched by the preceding writes.

The reader rejected 217 changes per target, including 30 changes to
the table or promoted borrow and 14 to the discriminants. Lean rejected
nine altered claims. Each Linux guest per overflow mode checked all
256 error bytes, 3,584 error writes and all 65,536 payload byte pairs
in each of modes 0, 1, 2 and 255. These tests ran the private methods
in a separately compiled copy of the decoder.

The full installation includes the x86 decoder in `objdump` on both targets.
[Independent rules](x86_state.py) specify 38 updates to operand widths,
element counts, prefix flags and related fields. The reader checks the
shared and mutable projections to `State.fields` and resolves field indices
through the emitted declarations. It follows every switch arm and fallback
to return, rejecting cycles, unvisited blocks and unexpected operations.
Lean compares the resulting ordered writes against the rules for all
selector values. The [preservation proof](x86_state.lean.in) shows that a
field absent from the writes keeps its original value. This assumes
ordinary Rust field accesses and the recorded layout. The rules describe
local decoder state transitions. Instruction selection and agreement with
the complete x86 instruction set remain separate questions.

Three of these rules cover control-register widths, the implicit one
and signed immediates. Four additional ordered expression checks
follow the ModR/M selection and VSIB index calculation for the
two register ranges. They include calls before the switch and
reload the relevant bytes after the base call. The reader classifies
each use of the mutable state argument in seven base helpers, allowing
direct writes only to the error and displacement flags. The other
mutable projection returns the disjoint Fields record. This relies
on Rust reference semantics and the absence of interior mutability
in these records.

Lean proves the 16- and 32-register index formulas and the scale
and addition bounds for shifts up to three and bases up to 65,504.
It rejected 21 altered writes and 27 changed calls, stores or stale
reads per target. Both Linux guests ran the in-tree decoder with a
private test driver. Each overflow mode checked 127,608 transitions,
including all byte selectors for the three width rules, invalid scales
and all encoded combinations of base and index in the tested modes.

For the earlier 35 rules, Lean rejected 274 altered write sequences, including
missing, extra and reordered writes. The reader rejected 25 changed
selectors and a spurious jump in each of 198 blocks. Linux guests exercised
the original functions on all 256 selector bytes and four initial state
patterns. All 35,840 complete state comparisons passed in each of the two
overflow-check modes.

## Diagnostic templates

For 75 closures per target, [the reader](display.py) obtains literal bytes
and argument names from Rust `format!` expressions. Separately it
follows MIR borrows, field projections and Display or Debug arguments in order,
checks the length and slot counts and requires the result to reach the
return place, including 13 byte conversions and four
`ControlError::Unavailable` constructors. It checks the final drop of an
owned argument in 38 bodies. Five also require a borrowed path, a call
to `Path::display` and cleanup of the temporary after formatting. [Lean](display.lean.in) interprets the
encoded program through its exact terminator. The 60 distinct proofs hold
for arbitrary rendered byte lists indexed by argument and formatter. They assume
correct type and capture metadata, stable formatting per argument,
successful allocation and returning Display, Debug and Drop implementations.

On each target Lean rejected 221 distinct changes to literals, argument
names, ordering and termination. The reader rejected an extra jump in each
of 358 blocks and deletion of each required drop. Linux guests ran the
56 source templates with empty, Unicode, embedded NUL and long string
values against the MIR bytes in both overflow-check modes. Those 224 cases
per mode exercise formatting with substitute arguments. They do not run
the surrounding commands or verify the error types' Display methods.

For the 19 additional closures, each target rejected 19 wrong lengths,
14 changed drops, five changed path calls and four wrong constructors.
Lean rejected 19 changed literals, 19 formatter swaps and four changed
error variants. Each Linux guest compared 114 outputs per overflow mode
against expected prefixes and distinct Display and Debug substitutions.

## Gregorian month lengths

Five [time helper graphs](Calendar.mir.in) cover nonnegative year
normalization, relative date and time fields, the trailing zone
marker, date's locale-sensitive format pairs and sleep suffixes.
Lean maps two-digit years into 1969 through 2068 and checks which
fields and flags change. The relative quantity and sum must fit
signed 64 bits. The format callback receives a two-byte window.
The proofs leave caller bounds and the whole parser open.

The reader rejected deletion of each of 44 blocks and changes to
100 registers, 68 edges, 35 operations, 15 fields and 14 constants
per architecture. Lean rejected six altered claims. In each overflow
mode both guests checked years 0 through 9999, 224 relative changes,
257 sleep suffix choices, 768 zone markers and all 65,536 format
pairs. The driver linked the release sleep helper and extracted
the other four functions or closures.

For date's day-of-year loop the reader checks the ten-block graph,
including range construction, termination on None, widening and the
sum. Assuming ordinary u8 range iteration and the checked month
lengths, Lean bounds every partial sum by 31 times the iteration
count. For valid dates it proves agreement with a closed ordinal
formula and the range 1 through 366. Each guest compared the extracted
function with Python calendar month starts on 292,194 dates from
1600 through 2399 per overflow mode.

The [four month-length graphs](gregorian.py) include cron's constant-evaluation
copy. [Lean](calendar.lean.in) checks signed remainder tests against
divisibility, the century exception and the alternating month lengths
on either side of July. Invalid months return zero. Both graphs for
cron remain independent of the shared time library. Changing any one
of the 53 blocks failed the graph check on each target.

The Linux probes compared 292,194 dates from 1600 through 2399 with
Python calendar results, including days since the epoch, day of year
and ISO week and year. They checked all 65,536 packed ZIP date values
and all 65,536 time values separately. The earlier and shared helpers
agreed in both assertion modes on both targets. Each installed profile
also passed 80 date and 32 ZIP timestamp checks.

The [shared conversions](../../engines/init/src/civil.rs) use
[Hinnant’s March-based calendar](https://howardhinnant.github.io/date_algorithms.html).
The reader checks [both graphs](Civil.mir.in) in each crate.
[Lean](Civil.lean.in) compares encoding with a cumulative month table
and counts leap years by divisibility. It checks all 399 internal
year boundaries, proves monotonicity within an era and proves that
re-encoding a decoded day recovers the input. It proves the reverse
identity for dates bounded by the next month and the next March.
The signed bounds cover
epochs within 10^15 days and valid dates within 3 × 10^12 years of year
zero. This assumes Rust Euclidean division and remainder. Proving every
caller stays in range remains open.

Per target the reader rejected a change to each of the 36 blocks.
Lean rejected four changes to epoch, month and century arithmetic.
Each Linux guest compared both conversions with enumeration over
2,921,940 days starting in year −2030 and checked 730,520 cron wakeups
against the previous implementation in each overflow mode.
Sharing the conversions removed two private constant-evaluation copies
and saved 16 ARM64 bytes and 96 x86_64 bytes in rust-init.

## Byte string dictionaries

The [reader](trie.py) follows length and byte switches for 13 functions.
It requires distinct length cases, consecutive in-bounds byte reads,
the specified default and complete block coverage. Length cases may
appear in any order. [Lean](trie.lean.in) proves that walking the tree
agrees with looking up a key in its table, then checks that table against
165 spellings for dates, options, filesystem types and command names.
The key includes the length. All other inputs take the default result.
The proof trusts the graph reader and the association of result names
with Rust values. It covers these dictionaries, leaving the policy for
which spellings a command should support open.

For the two 32-byte case conversion loops, the [prefix proof](emission.lean.in)
checks that long inputs return an empty slice without writing. Shorter
inputs, including length 32, map exactly the supplied bytes and preserve
the remaining buffer. This assumes standard slice, zip and ASCII operations.
Four date dictionaries use the lowercase result.

Each target rejected 1,717 altered graphs and 165 altered Lean results.
Linux guest tests of the extracted functions passed 293,872 checks per
assertion mode, including all byte substitutions and one-byte extensions
of the recognized words and both conversions for lengths 0 through 34.

## Encoder output and scanner loops

[The reader](emission.py) matches all blocks, arguments, transitions and
exits of eleven loops and the LZMA distance slot helper. It checks the DEFLATE
field indices against the expanded declarations. [Lean](emission.lean.in)
proves canonical base-128 emission, minimal clamped window size, exact
reconstruction of the accumulator from the emitted bytes and remaining
state, and most-significant-bit-first output for counts up to 32.
The slot proof gives counts from 2 through 26 for slots at least 14
under the distance caller's arithmetic. The end marker passes 26.
The two callers remain outside these proofs.

The remaining checks cover five range-encoder shifts, ordered calls on
each element in bc, zrip and SSH field writing, and the byte and cursor
advance returned by sed's nonblank reader, including EOF. The loop
models use structural or decreasing natural arguments and assume returning
callees, standard iteration, Vec append, leading-zero semantics and a
finite reader with room for the EOF advance. The graph-to-model mapping
is trusted. These claims concern individual operations and traces.
They leave stream validity and the effects of the called routines open.

Linux guest probes on both targets compiled the production helpers
with overflow checks and debug assertions both enabled and disabled.
Each run passed 48 state transitions and 65,729 input cases for window
selection, distance slots, base-128 encoding, byte draining and direct
bits. Direct bits were compared with single-bit calls followed by five
explicit shifts. The nonblank scanner passed 16,448 cursor and result
checks per run. These probes exercise the extracted functions separately
from installed executables.

## Test argument cursor

The `test` applet advances past a unary operator before fetching
its operand. The checker binds both methods to the declared argument
slice and cursor fields. It requires a fresh read after the successful
call, checks propagation of the error and follows the explicit bounds
assertion. For an initial cursor at or before the end of a slice of
length below 2^63, Lean proves the two increments cannot wrap. A missing
operand calls the diagnostic with the advanced cursor. Otherwise the
result is the next argument and the final cursor skips both words.
The diagnostic is assumed to return without moving the cursor.

Each target rejected 33 instruction edits and two layout changes. Lean
rejected an incorrect boundary, a missed increment and a stale read.
In each overflow mode Linux guests checked 165,888 parser cases using
a recording diagnostic and 1,638,400 regex byte and LZ4 lane operations.
The full and compact installations ran `test`, `expr`, `tr`, `grep`,
`sed`, `diff3` and `m4` command cases.

## Path and whitespace loops

The [reader](trim.py) checks seven complete loop graphs. The [proof](trim.lean.in)
uses the remaining byte count as a decreasing measure. For suffixes it
reads the list in reverse. Each step consumes a byte only if the predicate
matches and the required minimum length remains. The index theorem
bounds the last byte against the original length.

* The copy helper and rmdir remove trailing slashes while preserving
  one byte of a nonempty all-slash path. The rm helper instead reduces
  any nonempty run of trailing slashes to one, including after a filename.
* The numeric test and disk label helpers strip ASCII whitespace.
  The two-sided label check assumes the prefix ends at the first NUL.
  HTTP trims only space and tab at either end.

These checks assume the standard slice, vector, comparison and byte
operations and a returning prefix reader. They cover only the helpers,
leaving path resolution and filesystem effects to separate checks.
The reader rejected 158 altered register references, 71 edge changes
and 40 changed literals per target. Both Linux guests ran the seven
extracted helpers on 111,633 inputs each with overflow checks on and off.

## Byte iterator loops

The [reader](byte_iter.py) checks the slice passed to the iterator,
the next call, both tags, byte load, effects, result and back edge
in seven loops. [Lean](byte_iter.lean.in) proves prefix preservation
and exact output lengths for hex, bounds for filename escaping,
indentation growth for positive tab stops, and the archive name hash
over concatenated input. The Huffman checks cover the first missing
symbol and the per-bucket count for weights modulo 13. They assume
returning library operations, sufficient output capacity, representable
indentation and fewer than 2³² weights. They make no claim about the
availability of a Huffman table for a given distribution.

Each reader rejected 249 changed register references, 80 changed
edges and 38 changed literals. In each overflow mode each Linux
guest checked 65,794 byte strings and 393,216 two-byte membership
decisions across six alphabets. The 255- and 256-symbol cases used
nonuniform frequencies after the uniform constructor returned None.
The tests linked the hex, filename and membership implementations
and extracted the private histogram, hash and indentation helpers.

## Byte decoders

The [decoder checks](digits.py) reuse the [byte predicate reader](byte_rules.py).
They translate each complete graph to a Lean function and compare its
256 results with an independent table. An absent digit or corrupt
dictionary property maps to zero. A successful value maps to one
plus the result, so zero remains a valid digit. The LZ4 attempt count
is compared directly. The release expressions use unsigned modular
arithmetic and the actual widths of casts and shifts.

Four hex decoders share a theorem. The hex, standard Base32 and
standard Base64 oracles use the [RFC 4648 alphabets](https://www.rfc-editor.org/rfc/rfc4648.html)
with both hex cases and uppercase Base32. The LZ4 budget doubles
between levels 3 and 12 and is clamped outside that range. The
LZMA2 check covers the two dictionary sizes per exponent, the maximum
size at 40 and rejection above 40. It agrees with liblzma for all
256 property bytes. Lean rejected 36 altered constants on each target.

Both Linux guests checked all 2,048 cases with overflow checks enabled
and disabled, linking the public nibble and sextet decoders and
extracting the other six helpers. Full-stream validation, padding
and allocation behavior are separate questions.

## Radix accumulators

The [reader](radix.py) shares the [iterator checks](byte_iter.py).
It checks four complete graphs, including the JSON cursor write
after a successful four-digit prefix. [Lean](radix.lean.in)
proves the hex digit range, the equivalence of 16-bit shift and OR
to positional evaluation for up to four digits, DNS length limits,
and the JSON remainder in the digit model. For nonempty decimal
input, saturation at 65,535 followed by narrowing to a byte agrees
with unbounded evaluation followed by narrowing. These proofs
assume the indicated byte classification, slice, iterator, option
and conversion operations. Cursor pointer identity is tested separately.

Both readers rejected 236 changed registers, 112 changed edges
and 80 changed literals. Each guest tested the four extracted helpers
on 272,911 inputs per overflow mode, including every 16-bit value
in decimal and hex, byte substitutions and long strings of zeros
and nines. The oracle used the standard Rust numeric parsers with
explicit length and character checks. Each run committed 259,123
JSON prefixes and compared the exact slice pointer and length on
both success and failure.

## ARM shift and mnemonic selectors

The [switch translator](arm_switch.py) follows every edge of eight
acyclic MIR graphs. Five selectors use natural numbers, with zero
for an absent mnemonic and the dense declaration index plus one
for each present mnemonic. The proofs cover register counts, pair
address modes, multiply choices and the three bits selecting vector
increment or decrement. They include fallback behavior outside the
usual register counts. Boolean and pair-kind inputs must have valid
tags. The bit calls use the separately checked `field_bit` contract.

For the shift helpers, the kernel checks every four-bit high field
and three-bit low field. Each result packs an option tag and two
32-bit values. The specification derives the element width from
the highest set bit, then uses the immediate arithmetic for
[SHL](https://www.scs.stanford.edu/~zyedidia/arm64/shl_advsimd.html),
[SSHR](https://www.scs.stanford.edu/~zyedidia/arm64/sshr_advsimd.html)
and [SHRN](https://www.scs.stanford.edu/~zyedidia/arm64/shrn_advsimd.html).
It includes the reserved zero field and narrowing size exclusion.
Caller checks for vector length, feature availability and validity
of a full instruction are separate.

On each target Lean rejected 45 changed mnemonic choices, three
changed bit positions and nine shift mutations. Both Linux guests
tested the extracted helpers against independent field arithmetic
and mnemonic construction. Each overflow mode covered the 384
shift cases, 1,536 structure selections, 392 pair and multiply
selections and 192 increment or decrement selections.

## ARM64 tables and prefetch operands

The [reader](arm_tables.py) translates three prefetch selectors into
[Lean](ArmTables.lean.in) and checks the label constants, fallback
immediates and all 112 in-range inputs. It reads 60 atomic operation
names and checks the five 32-entry register banks. [Ten fixed graphs](ArmTables.mir.in)
cover these lookups, scalar sizes, the tile register, wide move
selection, conditional branches and pattern names. Claims require
valid field widths, valid table indices and returning callees. Pattern
checks cover the named range and table contents. Full instruction
decoding, alias preferences and exact rendering remain separate.

Each guest in each overflow mode ran extracted functions on 196,608
prefetch fields, 262,144 register choices, 16,384 move fields, 60
mnemonics, 256 patterns, eight branch cases and one tile. Per target
the fixed graphs rejected 94 block deletions and changes to 300
registers, 112 edges, 88 operations and 71 constants. Lean rejected
13 altered claims.

Three more graphs cover SVE logical immediates. Lean proves that the
signed byte test selects MOV exactly when no signed byte, with or
without a left shift of eight, can represent the signed element.
It checks low-bit extraction at widths from 1 to 64 and the operation
and register counts for a valid mask. These assume correct sign
extension, size selection and returning operand helpers. Per target
the reader rejected 37 block deletions and changes to 87 registers,
41 edges, 11 operations, ten constants and one field. Lean rejected
five altered claims.

At `c33444cb` the decoder differed from LLVM on 79 of 5,334 distinct
mask aliases. The revised decoder matched all names, widths and values.
Each guest in each overflow mode checked all 1,048,576 combinations of
four operations, 8,192 immediate fields and 32 registers, including
65,536 reserved encodings. Three closures disappeared, two previously
checked. The helper gained a proof and two former expression checks
now use the selector proofs. This reduces the unchecked total by two
and saves 144 bytes on ARM64 and 192 on x86_64 in full installations.
Compact installations omit objdump and were unchanged.

LLVM 23.1.2 reassembled all 33,187 instructions printed by each installed
full-profile objdump. The 80 hint and predicate cases included 33
spelling differences after whitespace normalization, including seven
numeric prefetch hints in place of names. Another 320 cases exercise loads
and stores. Another 21,336 cases cover all distinct SVE masks
for the four operations and check the MOV or DUPM alias explicitly.
The [decoder field checks](#aarch64-decoder-fields) added 8,525 arithmetic,
vector and shift cases. [Operand checks](#aarch64-operand-output) added
2,926 more. Four altered logs failed in the earlier run.
To repeat, generate the
object on the host, run the middle command on each Linux target and
check the captured logs on the host.

```sh
python3 tests/release-mir/arm_roundtrip.py >ops.o
objdump -d ops.o >output.log
python3 tests/release-mir/arm_roundtrip.py output.log
```

## Fetch and accounts

The [reader](fetchaccounts.py) matches 136 fetch and nine account bodies,
6,346 blocks and 97 promoted constants per target. One graph for reading
the account database differs on x86_64. Lean rejected an altered version
of each of the 145 [claims](FetchAccounts.lean.in). Graph comparisons
detected 40,621 individual edits per target, including deletion of each
basic block in turn.

For the ChaCha20 quarter round the reader also follows the successful
MIR edges with four distinct, in-range lanes. It builds expressions for
wrapping additions, XORs and rotations and compares all four results and
the eight call sites with [RFC 8439 sections 2.1–2.3](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.1).
Each of the four rotation changes and 32 lane changes failed this check
on each target. Lean evaluates the section 2.1.1 vector separately.
This leaves the general TLS implementation and its external I/O outside
the scope of that result.

Build the fetch unit tests once per target into a fresh directory, then
use the [offline guest harness](fetch_account_cases.py).

```sh
for a in aarch64 x86_64
do
    cargo test --frozen --target "$a-unknown-linux-musl" --target-dir "$units" \
        -p rustbox-fetch --lib --no-run || exit 1
done
python3 tests/release-mir/fetch_account_cases.py "$stage" "$packages" "$logs" "$units"
```

The harness uses the full installation. For compact runs, stage the compact
binaries in the same guest input location. The 14 fetch tests used the same
debug test binary for both profiles of a given architecture. The installed
`useradd` and `passwd` commands created a locked user and reported its
status. Duplicate names and UIDs failed without changing passwd, group or
shadow. The guest checked mode 0600 on shadow.

## Platform operations

The [reader](sysplatform.py) checks 187 graphs, 7,734 ARM64 blocks and
7,735 x86_64 blocks, with 70 x86_64 graph variants. Of 98 promoted
constants, one poll list differs on x86_64. The comparison substitutes
that exact line once. The [claims](Platform.lean.in) include terminal
settings, publication decisions, partition entry offsets, worker counts
and recursive split bounds. Before the startup split, Lean rejected 183 altered
claims and graph comparison distinguished 44,775 ARM64 edits and 44,613 x86_64 edits.

Run `python3 tests/release-mir/platform_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both profiles on both targets decoded Python gzip, xz and bzip2 fixtures
and extracted a Python tar. BusyBox read a Rustbox tar, and byte comparisons
covered a newc round trip, in-place sort, sed backup and diff with patch.
Reapplying the patch failed and preserved the result. These cases do not
exercise every filesystem or thread interleaving.

## File and environment bindings

The [reader](filebindings.py) checks 145 graphs, 3,784 blocks and 59
promoted constants with 63 x86_64 graph variants and two pointer signature
changes. In the earlier 141-graph run, Lean rejected 141 altered [local claims](FileBindings.lean.in).
The graph comparison distinguished 20,944 changes on ARM64 and 20,856
on x86_64. Claims include field boundaries, path splitting, descriptor
results, partial transfers and allocation bounds. They do not establish
filesystem semantics across concurrent writers.

Run `python3 tests/release-mir/file_binding_cases.py STAGE PACKAGES LOGS GNU_BIN`.
In all four guest installations, BusyBox observed both source and
destination unchanged after nine failed copies, moves and installs
with directory suffixes. Sixteen more cases per installation cover two
sources with matching leaf names, both operand orders and both initial
destination states for cp, mv, install and ln -f. The first result survives
and the second operation fails. Only mv removes the first source.
Further checks covered /dev/null, dd offsets,
sync, tee, truncate, link counts, permission changes, directory removal,
split and a cleared environment with one assignment.

## Linux platform calls

The [reader](systemcalls.py) checks 100 graphs, 3,065 blocks and 21 promoted
constants, including 33 x86_64 graph variants and three pointer signature
changes. The [claims](SystemCalls.lean.in) concern local record sizes,
time conversions, descriptor results, stream progress and bounds. Lean
rejected 100 altered claims. The reader distinguished 17,144 graph edits
on ARM64 and 17,092 on x86_64.

Run `python3 tests/release-mir/system_cases_abi.py BUILD ARM_HEADER X86_HEADER`
with the release build directory and each architecture's exported Linux
`asm/unistd_64.h`. The [separate check](system_cases_abi.py) covers the whole
rustbox-sys artifact. It matched 78 literal syscall numbers by caller and
all four flush mode constants against the headers distributed with Zig.
Changing any one of these 82 numbers failed on each target. The other
two calls use variables. Their operands and the flush mode table are
checked separately. This does not prove argument validity, runtime
selection or kernel behavior.

## Interfaces and paths

The [reader](interfaces.py) checks 65 graphs, 4,963 blocks and 77 promoted
constants with one x86_64 variant. It checks four-byte netlink alignment
at the length check and cursor advance. Lean rejected 65 altered
[claims](Interfaces.lean.in). Earlier comparisons distinguished 27,474 graph edits
per target. The claims concern local lengths, offsets, byte representations,
selections and bounds. They do not establish protocol correctness.

Run `python3 tests/release-mir/interface_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both profiles on both targets matched 12 GNU path outputs and rejected
two invalid operands. The guests checked ip against sysfs, found the
local fixture in ss, compared 65,792 bytes from curl and wget, and
preserved the previous file on HTTP 404. Only guest loopback was used.

## Stream checksum lengths

The [reader](sum_path.py) follows the `sum` operand loop and both
counting loops in ConsoleTools and Utilities. Three [wrapper graphs](SumPath.mir.in)
cover the checksum call and error conversions. The typed conversion
replaces a straight-line call previously counted by the operand reader.
Both checked additions add a Try route. A read error and an overflow
take different paths to the diagnostic or errno.

The [12 theorems](SumPath.lean.in) include induction over chunk sizes.
Starting from a valid count, the scan succeeds exactly when the total
is less than 2^64. The addition precedes digest updates. A positive
read decreases remaining bytes and EOF advances the operand loop,
assuming finite inputs and serviced I/O. Both targets rejected 21
mutations each, including acceptance on overflow. The [guest checks](../qualification/README.md#stream-checksums)
cover the callers. These claims leave the SHA-2 rounds and general
verification behavior open.

## Console tools and dispatch

The [reader](consoletools.py) checks 76 graphs, 140 promoted constants,
6,842 blocks on ARM64 and 6,844 on x86_64 with one variant graph.
It checks utmp field offsets and follows wc counters into the output
column order. The [local claims](ConsoleTools.lean.in) include set ranges,
checksum block counts, buffer consumption and dispatch. An earlier run rejected 75
altered claims. Earlier comparisons distinguished 37,911 graph edits on ARM64
and 37,925 on x86_64. These checks do not establish complete editor
or signature verification semantics.

Run `python3 tests/release-mir/console_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both installations on each target passed the [console](../rootfs/wave-console.sh),
[terminal and login](../rootfs/wave-extra-console.sh) and
[signature](../rootfs/wave-gpgv.sh) suites. The guests also matched GNU
output in 15 cases covering tr, wc, sum and factor. Each wc comparison
used matching descriptor types, with regular files and pipes tested separately.

## System and process tools

The [reader](systemtools.py) checks 103 graphs, 11,543 blocks and 184
promoted constants with 16 x86_64 variants. It checks the use of
saturating addition and the priority clamp in renice. [Local claims](SystemTools.lean.in)
cover selected process fields, copy progress, cache layout, CPU masks,
resource limits and counter arithmetic. Lean rejected 103 altered claims.
Earlier comparisons distinguished 61,525 graph edits on ARM64 and 61,497 on
x86_64. These checks do not prove all scheduler or filesystem interleavings.

Run `python3 tests/release-mir/system_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both profiles on each target ran the existing [guest suite](../rootfs/wave-process.sh)
for process observations, EFI fixtures and local rsync. Additional checks
covered four memory units, /proc totals, CPU architecture, sysctl, which,
flock contention and release, watch and prlimit. The guests compared
ldd names for BusyBox with the native musl loader and required a
diagnostic and exit 1 on a failed listing write. The static ARM64
executable returned 1 with a diagnostic. The x86_64 static PIE returned
0 with a static-link message. No network transfer or real firmware
change was exercised.

[Listing output](ListingOutput.lean.in) follows three projections of the
[compiled paths](output_path.py). Given a captured dynamic loader result,
`ldd` sends the listing to stdout, propagates a failed write and accumulates
the child status on success. Both `getopt` paths pass 3 to the checked
output helper. A failed normal output takes the explicit status 3 branch.
The reader changes each path separately and Lean rejects all three altered
claims per architecture. The claims assume the helper replies and leave
loader execution, pipe buffering and actual delivery to the kernel open.

### Diagnostic failure decisions

The [reader](diagnostic_status.py) follows eight release graphs. For
`sort` and ambiguous `blkid` probes, it checks that each diagnostic
result is dropped and follows the terminating status. The scheduler
and `time` launch paths distinguish ENOENT from other execution errors.
A failed timing report changes a successful child result into an error.
A prior failure continues to the next iteration. For mount, unmount
and the dump reader, the projection ends at the next loop header.
[Lean](DiagnosticStatus.lean.in) also checks the status assignments and
output selection of the shared Boolean handler for arbitrary argument
counts, given the comparison and write results. Eight mutations per
target test the claims.

These local projections assume returning calls and the helper contracts
for argument comparisons and output. The [guest checks](../qualification/README.md#blocked-and-failed-writes)
test selected complete invocations. Removing nine propagating write
errors leaves `sort::run` outside the Try subset, so the operand checker
now also rejects a mutation of that body's local storage.

### Session input and wipe diagnostics

The [reader](session_errors.py) projects login and process decisions from release MIR.
[Lean](SessionErrors.lean.in) checks that only an implicit live database
can treat ENOENT as absence. EOF finishes the reader only at a record
boundary. The claims assume the pin and read results. They leave the
record fields and the consistency of a changing live database open.
Given the result of the `pstree` root lookup, a match starts traversal.
Absence constructs the diagnostic and returns an error. The lookup itself
and the consistency of the process snapshot remain assumptions.

For the wipe filter, the reader decodes five instructions in emitted array
order. Given the syscall number in the accumulator, the prefix allows
`write` on descriptor 2 and passes every other case to the next checks with
the original number. This assumes the Linux syscall numbers, argument word
offsets, instruction constructor and ALLOW constant. It covers neither the
rest of the filter nor delivery of the diagnostic. Lean rejected five
mutations on each target across these four decisions.

The [console guest](../rootfs/wave-extra-console.sh) builds valid boot
and user records and appends zeros one byte at a time. Each of `who`,
`users` and `uptime` must fail with a truncation diagnostic and empty
stdout at all 399 incomplete lengths on ARM64 and 383 on x86_64. A full
empty record must succeed and leave the reported session unchanged. The [boundary cases](../qualification/boundary.py)
also check missing explicit inputs, a missing `pstree` root and diagnostics
for missing and non-directory paths in `shred`.

## Volumes and mount tables

The [reader](volumes.py) checks 100 graphs, 8,305 blocks and 145 promoted
constants. Two graphs differ on x86_64. It checks the use of checked
multiplication for 512-byte sector offsets and two checked additions
in the extended partition walk. The [local claims](Volumes.lean.in)
cover offset ranges, traversal progress, field boundaries, UUID encoding,
path components and mount selection. Lean rejected 100 altered claims.
The reader distinguished 44,601 graph changes on ARM64 and 44,593 on
x86_64. These checks do not establish crash consistency or successful
operation on physical devices.

Run `python3 tests/release-mir/volume_cases.py STAGE PACKAGES LOGS GNU_BIN`.
In each profile and guest, sfdisk produced an exact 4 MiB image matching
a Python [UEFI §5.3](https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html)
fixture with a protective MBR, both GPT copies, CRCs and a Unicode name.
Overlap, duplicate UUID, dry run and repeated initialization preserved
the image. A DOS type edit changed just byte 450. Both readers handled
an empty extended partition. Other cases covered partx and fdisk sizes,
Python UUID v3 and v5 comparisons, UUID type, stat, realpath, shuf and
a guest tmpfs mount, lookup and unmount. All image writes used private
regular files.

## File utilities and streaming codecs

The [reader](utilities.py) checks 109 graphs, 8,822 blocks and 160 promoted
constants. Ten graphs differ on x86_64. It also verifies that the four
SHA-2 callbacks each pass the entire chunk to the expected update method
once before returning success. The [local claims](Utilities.lean.in)
include bounds on file offsets, split positions and encoder carry, group
selection, digest text lengths and strict verification outcomes. Lean
rejected 109 altered claims in the original campaign. That graph reader distinguished 51,349
changes on ARM64 and 51,311 on x86_64. This does not establish all I/O
traces, scheduler behavior or the internal hash rounds.

Run `python3 tests/release-mir/utility_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both profiles on both targets passed 31 GNU byte comparisons covering eight
checksums, nine encodings, nine selected split chunks and five nl or numfmt
cases. Python hashlib supplied the SHA-1 of 128 MiB plus one zero byte.
Each guest verified that sparse file, reconstructed byte and line splits,
decoded two GNU streams, and checked paths, time, truncation, rename,
zero filling, removal and FIFO creation. The process tests ran true under
nice, nohup, timeout and chroot and queried the guest console. They do
not measure deadline races or physical media erasure.

## Listings and filesystem usage

The [reader](listings.py) matches 83 graphs, 5,891 blocks and 136
promoted constants, with three x86_64 variants. It checks that ext_of
uses the last match directly as the start of the suffix and that df
branches on zero total before rounding usage upward. The [Lean
claims](Listings.lean.in) cover local properties including dot retention,
column padding, traversal bounds and percentage rounding over natural
numbers. They do not establish full comparator correctness or exclude
machine overflow for every possible filesystem. The reader distinguished
33,708 graph edits on ARM64 and 33,688 on x86_64. Lean rejected 83 altered
claims.

Run `python3 tests/release-mir/listing_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Both profiles on both architectures passed 36 GNU C-locale listing
comparisons, including newline names, hidden files and trailing dots.
Two more comparisons cover all 361 names of length one through five over
`.az` except dot and dot-dot. The independent final-dot key and GNU ls
agreed on forward and reverse order. Guest checks also covered links,
FIFO mode, du hard-link accounting, dircolors and df at zero and 13%
usage. Only ext_of changed in the release MIR, from ten blocks to eight.
Each ARM64 installation shrank by 48 bytes. x86_64 sizes stayed constant.

## Security label options

[The reader](label_options.py) extracts the short option bytes and long
names from the emitted tables for cp, mv, install, mkdir, id, ls and the common
mkfifo/mknod options. It includes the standard options. Eight Lean checks
exclude byte 90 and the prefixes `context` and `preserve-context` where
applicable, including `context` in cp's preservation list. Restoring a
forbidden spelling in each table made all eight claims fail on both targets.

The reader also follows the error successors of the eight handlers, the
shared CLI parser and cp's preservation handler through status assignment
and cleanup. Returning success from the latter failed this check. This
assumes the option parser uses the extracted names with exact short and
prefix long matching. It does not prove the parser, the absence of earlier
side effects or the kernel's label policy. The [guest tests](../qualification/README.md#unsupported-security-labels)
cover concrete arguments, exit codes and visible state.

## File operations and attributes

The [reader](fileops.py) matches 84 graphs, 7,201 blocks and 117 promoted
constants. Twenty-seven graphs have separate x86_64 forms. For non-directory
destinations the reader checks that target_path_for branches directly to
a clone of its second argument and returns it. The [local proofs](FileOps.lean.in)
cover individual facts about suffix preservation, directory entries,
copy offsets, ACL merging, backup decisions and numeric ranges.
At `6da3dfae` the reader distinguished 41,335 graph changes on ARM64 and 41,257 on
x86_64. One altered claim per body failed in that run. These checks do not prove
the upstream classification of each operand or the complete mutation trace.

Run `python3 tests/release-mir/file_cases.py STAGE PACKAGES LOGS GNU_BIN`.
Each Linux guest checked cp, mv and install against five directory-requiring
suffixes on an existing regular file, hard link or symbolic link to a file.
All 45 cases returned failure with a diagnostic and retained source and
destination inode numbers and contents, including linked contents.
Real directories succeeded. Other checks covered 21 mode changes against
GNU chmod, sparse contents, simple backup, /dev/null, nested installation,
numeric ownership, user attributes and named ACLs. Setting a user attribute
on a test file just transferred to uid 200 failed with EACCES. The passing
attribute round trips use files owned by the caller. Cross-owner writes,
copy races and physical extent layout remain outside this result.

### Staged replacement

The [publication reader](backup_path.py) uses the two target graphs of
`cp`, `install` and `mv` and the common copy wrapper. For ordinary regular
copies, [Lean](Backup.lean.in) follows the attribute result through the
mode change, destination identity check, optional backup and publication.
It rejects three changed paths that ignore a copy failure, an identity
mismatch or a failed rename. This projection treats helper results as
inputs and observes the cleanup attempt on a created entry. It also
checks cleanup after failed exclusive creation, the order of optional
stripping, timestamps, required metadata, backup and rename, and the
source unlink guard after EXDEV. Inputs represent callee outcomes.
A cleanup or restore event means an attempt. The proof leaves its result
open. [The operand proof](CopyStatus.lean.in) separately rejects final
rename to a directory-only spelling of a stable regular destination.

[StagedReplace](../../proofs/StagedReplace.tla) explores 58 states for two
writers, distinct private names and a shared destination. Given atomic
rename, terminating calls and weak fairness, every writer finishes and
only complete output can replace the old entry. Exposing partial output
violates preservation. This model excludes backups and external unlink.

For ordinary `cp`, completing a sibling file and renaming it requires
directory write permission. A successful replacement preserves the old
regular file's basic permission bits by default. Other hard links and
open descriptors still refer to the old inode. The replacement has a
new inode and may change ownership, ACLs and extended attributes.
Explicit preservation and backup options affect the resulting metadata.
Use `--remove-destination` to replace a destination file symlink. A
directory operand may still select a directory through a symlink.

The [Linux checks](../qualification/README.md#linux-fixture-profile)
retain the old file on a failed regular-file write or strip. Publication
is per entry. Explicit metadata-only changes can affect the existing
inode. Limits include recursive directory moves, failure to restore a
backup, a process killed with a temporary file outstanding, crash
durability and concurrent changes between the last identity check and
rename or unlink. On
tmpfs, both this build and `35a28574` moved a symlink with metadata
warnings and failed to move a FIFO. The new failure path retained the
previous regular destination where the old build left a FIFO.

### Following an open file

[The reader](follow.py) checks the release graph for `suffix` and projects
one iteration from a range write to the next cursor update or exit.
[Lean](Follow.lean.in) compares the event order against the write, wait,
stat and diagnostic outcomes for arbitrary observed lengths. It checks
the arithmetic bounds separately and proves a list identity for an
append to an unchanged prefix. Six altered branches must fail per target.

[FollowAppend](../../proofs/FollowAppend.tla) models an append-only file,
a reader starting at record two, one possible rename and terminal faults.
With weak reader fairness and up to five records, TLC checks that the
reader catches up or fails, never switches files and stops output after
failure. Removing descriptor pinning must break the prefix invariant.

The implementation polls once a second. It follows one named regular
file by descriptor with end-relative line or byte counts. It rejects
stdin, multiple names, FIFOs and start-relative counts in follow mode.
There is no guarantee of detecting truncation followed by regrowth
between samples, or of delivering bytes concurrently rewritten during
a read. A short positional read is an error.

### Processor counts

[The reader](processors_path.py) matches fourteen release bodies for
`nproc`. It follows the CPU samples before confinement, the Boolean
index used by the accessor and the branches for environmental bounds,
exclusions, diagnostics and output delivery. It checks the parser
modes in both OpenMP closures, the membership scan result, the loop
step at each ancestor, the pinned regular file check and quota parsing.
The x86_64 graph uses its own stat layout. Four changed allocation
numbers in Platform still describe the same generator, sort, loop
control and procfs path bytes on both targets.

[Twenty-three theorems](ProcessorsPath.lean.in) include the strict increase
and upper bound for accepted CPU intervals, independence of the installed
count, exact ceiling division for positive quota and period, bounds on
a fold over ancestor limits and the ordering of OpenMP bounds and
exclusions. The progress lemma assumes each parent step removes at
least one byte without crossing the root. The graph checks the pop,
separator and return edges. These are local results under the Linux
input contracts, compiler branch correspondence and I/O assumptions
in the [guest checks](../qualification/README.md#processor-counts).

The option projection checks the two compiled specifications, defaults,
help and version exits, replacement of the exclusion amount, rejection of
operands and the decimal scanner. It connects the all-digit loop to the
two saturating operations. For any decimal prefix and digit, clipping
after each step yields the same stored value as clipping the exact result.
Excluding that amount from a representable count gives the same output
as excluding an unbounded integer, including the floor at one.

At `85a9252b` each target rejects 73 isolated changes. These include using raw
affinity in place of the quota sample, stopping before the parent,
rounding down, using the minimum as a replacement count, accepting
an invalid list suffix, swapping samples and reporting success when
the requested count is unavailable.

At `7b140ddd` each architecture rejects 74 changes. The installed
sample must use the same reader as cgroup input. The reader checks
the descriptor used for `stat`, the regular file branch and the
descriptor passed to `reopen`. A failed sample must return zero to
the caller without parsing a partial list. The previous `85a9252b`
graph reaches the explicit operand open and fails this check on both
architectures.

The [affinity reader](getconf_path.py) checks the shared
[compiled count](Affinity.mir.in) and the scheduler query used by both
`nproc` and `getconf`. Only EINVAL with room to double the mask retries.
An error reaches the caller before the word loop. The quota projection
checks that a failed sample yields the unavailable sentinel without
reading cgroup membership. On both targets the previous `f72cdecb`
graph failed that condition. The shared checks reject 19 changed paths
per architecture, including replacing a mask error with success.

### Environment output

The [reader](printenv_path.py) uses the installed operation review to
match seven release bodies on each architecture. It checks the command
graph, parser, quoting decision, three environment iteration functions
and the key comparison closure. It binds the compiled style tags, key
and value slots, separator, terminators, match counter and return codes.
Both record paths use the same buffer for the checked write and clear.
The failed edges return the error before advancing.

The [12 theorems](PrintenvPath.lean.in) cover the projected choices,
environment index decrease, selection count, publication order, a bound
on live output bytes for arbitrary record lengths and the prefix retained
on failure. Each target rejects 41 changed decisions in isolation,
including skipping the write in either loop, omitting a clear and
advancing after an error. These projections assume the slice iterator,
equality, formatting and write contracts and the correspondence between
MIR values and abstract inputs. See the [installed checks](../qualification/README.md#environment-output)
for byte examples, process isolation, model bounds and operating assumptions.

### Directory and terminal observations

The [reader](context_path.py) checks ten release bodies in Utilities,
Platform and SystemCalls. It projects the `pwd` and `tty` command loops,
startup paths for metadata and terminal access, the terminal name result,
logical directory validation, dot-component scanning and the Linux
getcwd retry path. It checks the syscall number for each architecture,
the terminal descriptor, the actual stat comparison slots in each layout,
option decisions, return codes and output edges.

The [17 theorems](ContextPath.lean.in) include the last-flag rule, fallback
and diagnostic ordering, exact dot and dot-dot boundary tests, the decreasing
scan remainder, the NUL adjustment and the increasing buffer sizes from
256 to 4,096. Silent terminal status is independent of name lookup success.
The projection follows the window query on stdin, the ENOTTY branch
and propagation of other probe errors through startup to status 4.
Each architecture rejects 61 changed decisions, including comparing the
wrong stat field, ignoring terminal detection, retrying the wrong error,
failing to advance the scan and returning the nonterminal code after a
failed write.

The projections depend on the matched compiler graphs, byte and option
comparisons, standard iterator behavior, the Linux stat and syscall ABI,
and the supplied results of the kernel and formatting calls. The shared
parser and output checks and [installed schedules](../qualification/README.md#directory-and-terminal-observations)
cover the exposed flags, actual bytes, failure channels and interference.
The proof assumes the caller's directory and terminal bindings remain
stable as specified there.

### Terminal commands

The [reader](terminal_path.py) matches the ConsoleTools graph and
checks both five-byte names through the compiled dispatch switches.
It verifies the promoted names, empty input list and `sane` argument.
From the shared entry it projects the help comparison, command test,
argument checks, confinement branches, stdin window query, probe error
return, mode change and writes. Output constants come from the MIR byte literals.

The [11 theorems](TerminalPath.lean.in) check the decision table,
exact messages and control sequences, the `clear` and `reset` grammars for arbitrary
argument lists, independent choices, early errors, a four-event bound
and payload sizes within the assumed pipe limit. On each target the
positive witnesses hold and all 24 individual mutations fail. They
include accepting invalid options, skipping a mode change, continuing
after failed setup and swapping control bytes.

Assume standard equality and slice operations and supplied service
results. The common dispatch, normal return and output proofs handle
the surrounding call and write outcomes. Pipe atomicity is a kernel
assumption. The [installed tests](../qualification/README.md#terminal-commands)
check both orderings as permitted outcomes.

The console projection treats the mode change as one service event.
Two separate Platform projections follow the TCGETS result and the
choice of TCSETS or TCSETSW. A failed update returns before readback.
A failed readback or a mismatch in any flag word, the line discipline
or the first 19 control bytes prevents success. These claims assume
the supplied comparison results.

The [stty reader](sane_path.py) checks the release setting loop, mode
helper, speed formatter and normalized terminal read. For `sane` it
reads 15 control entries, two explicit assignments, 72 mode entries,
the flag selector and speed constants. Lean checks the four 32-bit
transformations for arbitrary words using bitwise distributivity and
associativity. For 29 other spellings the reader follows each literal
comparison to its true arm. It accounts for every flag mask, intermediate
word and character assignment through the return. The [ordered edit
lists](SanePath.lean.in) distinguish a three-character `dec` update from
resetting unrelated bytes. They also require the cooked EOF and EOL
defaults and preservation of the input UTF-8 flag in raw mode.

For a single validated `size` or `speed` token the path from open to
return has no configuration write. Check the speed table, indices and
one or two output fields. For `size` and the full display, a window
read error reaches the diagnostic before publication. The mixed case
checks the pending row and column sources and their fallback fields.
A batch with a pending row, changed attributes and buffered output
attempts resize, mode update and delivery in that order and stops at the
first reported error. Each target checks 11 theorems and rejects 28
mutations, including changing the raw mask, redirecting a control write,
dropping an output error and sending a read-only query to the setter.

The projections assume the matched loop operations, Rust slice iteration,
validated arguments and the stated service results. The installed
checks cover actual dispatch, formatting, partial changes and later
writers. These checks leave arbitrary batches open. They cannot make
a read-modify-write atomic or force a device to drain.

### Implicit time inputs

[ZonePath](zone_path.py) follows the two constant mode arguments through
the pinned input selector. For configuration, the only route to a
readable open requires successful metadata and a regular file on the
same operand. Stream mode bypasses that test. The [graphs](ZonePath.mir.in)
also cover the date environment lookup and the release of the selected
zone buffer. The shared environment and inherited environment paths
agree on UTC fallback when no `TZ` is set and loading fails.

The same regular-file gate now covers implicit session, boot-time and
account inputs. [The reader](zone_path.py) checks all 13 calls in the
compiled graphs, including the two password lookups in `pinky` and
the colon parser shared by the ACL tools. Switching any one call to a
stream read must fail its own witness. The exact graph checks bind the
calls to their operands. The model does not validate account data.

For numeric zones the [projection](zone_path.py) reads the hour limits
at the standard, daylight and transition calls. From the range checks
it follows the compiled branches to rejection or the first multiply.
For nonnegative fields supplied by the digit reader, the resulting
magnitude cannot exceed 604,799 seconds. Both signs and the extra
3,600 seconds for an implicit daylight offset fit a signed 32-bit value.
This proof does not establish historical transition selection.

The local clock path resolves the selected zone at the sampled second
and adds the offset with saturation. For a named file the graph checks
the zone directory prefix and follows the pinned directory to a rooted
reader. That reader checks the type on the same descriptor it reopens.
Missing inputs, failed metadata and special files cannot reach that open.
These checks assume the kernel resolves names relative to the pinned root.

For TZif, a successful transition read appends one timestamp per iteration,
for both 32-bit and 64-bit inputs. The index slice has one byte per
transition. The projection checks failure on a short slice or an overflowing
end offset. For ordered transitions the partition point is the number of
timestamps at or before the query. A nonzero position selects the preceding
index within the slice. Position zero selects type zero. A parsed footer
takes precedence at and beyond the final transition, including the entire
timeline if the transition table is empty. These proofs assume successful
allocation, Rust iterator and slice semantics, and correctly decoded
timestamps and footer rules.

For recurring rules, express the query relative to each transition's
clock and the offset in effect before it. This puts the change at midnight
on its rule day. The day can reach January 1 of the next year, so either
the current or previous rule year supplies the latest change. The
[projection](zone_path.py) checks the divisors, day comparison, fallback
year, reconstruction and choice between the latest start and end.
Lean proves maximality assuming ordered rule days and the calendar bounds
on adjacent years. It checks the 400-year remainder assuming Gregorian
periodicity. Equal instants select daylight time.

Both architectures check [25 theorems](ZonePath.lean.in) and reject
69 mutations. These include admitting a FIFO, accepting failed metadata,
switching the two modes, losing either buffer release, bypassing
individual field checks and substituting the offset bound at a transition.
The check assumes
kernel pin identity, stable descriptor ownership, returning metadata
operations and the [session descriptor model](#session-listings).
The [installed cases](../qualification/README.md#implicit-time-inputs)
also exercise the locale archive and deliberate batch streams.

### Session listings

The [users reader](users_path.py) checks the ConsoleTools entries, the
[visitor graphs](UsersPath.mir.in) and the [signal-zero probe](Platform.mir.in).
For a positive PID, the result distinguishes success and permission
denial from absence and other errors. The shared callback propagates
an unexpected error through the record loop. The caller checks cover
`users`, `who` and `uptime` before any listing is published.
For `users`, the reader also projects argument and information handling,
file selection, trimming, collection, sort entry and one output iteration. The active record predicate comes
from the [terminal login check](#terminal-login-fallback).

The live database path checks the pinned operand before attempting a
readable open. A pin or metadata error stops the listing. A missing
default remains empty. A present default must be regular. An explicit
operand skips that extra type check. The reader checks which argument
selects live mode in all four callers and projects both confinement
branches for `users`, `who -q` and `uptime`. A failure in either branch returns
before scanning. This relies on Linux preserving the type of a pinned
object and on the descriptor and metadata operations returning.

The record loop reads into the remaining slice of a 400-byte ARM64
or 384-byte x86_64 buffer. Assume finite input, returning callbacks
and serviced reads that return an error, EOF or a positive count within
the requested size. The measure is twice the unread byte count plus
one for a full buffer. A positive read decreases it even when the buffer
fills. A successful callback clears the buffer count and spends the extra
step. A read error stops immediately. EOF succeeds only at a record
boundary. For a prefix of successful reads and callbacks Lean checks that
the byte count equals the number of visits times the record width plus
the buffered remainder. The trace has at most two events per byte and
two per visit. EOF succeeds exactly at multiples of the native width.
A final read failure is an error even at a record boundary. The caller
checks include `pinky` and the direct return of the `utmpdump` write result
through the callback.

The reader checks the O_PATH and close-on-exec flags, the stat branch
and the file type mask on each ABI. It follows the pinned descriptor
into the procfs filename and checks the read-only openat flags and error
branch. The replacement model takes two object identities. A successful
reopen selects the pinned object even when the current pathname points
elsewhere. A failed reopen returns no object. This assumes a stable
descriptor table and faithful kernel resolution of procfs links.

For `who`, the slice pattern tests arity and both lengths before checking
the three bytes in `am i`. The proof covers all operand counts and byte
values. Both this form and `-m` request the input terminal. Comparing
the optional line with the complete record line precedes the count
and display branches. A different line skips both. For a matching
quick listing the proof covers the active test and the separator before
each subsequent name.

The report selector follows the compiled record type switch through
the option tests to the first block of each renderer. Lean checks the
chosen renderer for every record type and flag list, given the active
user, default selection and all-record predicates. Only an active
user can reach the user renderer. Init, login and dead processes
share a renderer but require distinct selectors. Old clock records
and unknown types are skipped even with `--all`. This proof stops
before display formatting and assumes a stable terminal association.

The [row reader](who_row.py) follows the option branches into the state,
idle, short and exit fields. It checks the [flag and column helpers](WhoRow.mir.in)
and obtains the byte tested by the final pop loop from the compiler's
promoted constant. The [layout proof](WhoRow.lean.in) checks all 32
combinations of these four fields and host presence. It covers field
order, minimum widths in bytes, PID alignment, host delimiters and
removal of trailing ASCII spaces. Each pop shortens the buffer. The
eight theorems assume normalized option bytes, faithful slice operations,
representable buffer sizes and successful allocation. Each target
rejects 30 individual changes. The proof takes formatted arguments as
inputs, including the timestamp and the result of device metadata lookup.

For `uptime`, the operand switch selects the source, initial clock and
visitor mode. Induction over the record list shows that no live record
can change the initial clock result, even if that result is absent.
A forward scan of a named archive agrees with finding the last positive
boot timestamp by reverse search, regardless of timestamp order. The
model assumes the signed 64-bit contract of Rust's `checked_sub`.
An out-of-range difference clears the previous result. For any signed
wall sample a positive boot timestamp produces a visible age exactly
when it does not exceed that sample. The load projection follows file
and parse failures before
the scan. The [decimal graph](CoreTools.mir.in) checks the empty
fraction, one-digit scaling, field boundary and both final arithmetic
failure branches. The option and information branches have the same
outcomes as `users`. The clock projection checks confinement, wall time
failure, and selection of seconds from the boot clock. For every elapsed
second, the test for an unknown duration complements the display test.
Check day selection, separators between averages, the final newline and
write failure taking precedence over a missing duration. These checks
assume the digit loop supplies the stated values, standard option and
iterator semantics and returning clock calls.

The [load parser projection](load_path.py) cuts the space, integer,
fraction and output loops at their back edges. Its [eight theorems](LoadPath.lean.in)
cover the consuming branches, decimal point, required digits, three
output slots, both checked arithmetic stages and truncation after
two places. A successful digit step advances the cursor and count by
one. The count starts at zero for each run and stays below the signed
32-bit limit because `read_contents` caps the slice at 128 MiB.
The claims assume the standard byte predicates, valid slice lengths
and checked arithmetic semantics. They cover individual steps. The
composition over arbitrary complete inputs is still open. Both targets
reject 26 altered paths.

The wall fields reconstruct the Euclidean second of day for every signed
local timestamp, including negative values. Their bounds justify the
narrowing casts in `hms_utc`. For every nonnegative elapsed duration
the days, hours and minutes reconstruct the whole minutes. Each displayed
load reconstructs the parsed hundredths with a fractional part below 100.
The reader extracts each divisor independently, follows argument order
and decodes the literal runs, padding and width in these release format
strings. The layout theorem assumes three averages in iteration order,
integer display in decimal and successful formatting into a string.
Clock accuracy, timezone resolution and the formatter implementation
remain outside the proof.

For `who`, a boot record stores the timestamp in an option. The
[reader](users_path.py) checks the initial state, captured slot and
assignment. A recorded value suppresses inference for every timestamp,
including the minimum signed second. Without a record the fallback
requires a boot request or all records, no terminal filter and an
available kernel time. The proof assumes the caller supplies those
flag values correctly.

For `uptime`, the wall time call selects `clock_gettime` with Linux
clock ID 0. The boot clock uses ID 7. The projections follow each
success arm to the initialized timestamp and each error arm to an
error return without reading the timestamp. The boot projection uses
the sign test in `transfer::cv`. Assume the Linux return convention,
initialization of both fields on success and a faithful errno read.
The [clock tests](../qualification/README.md#uptime) exercise the
resulting applet behavior with controlled failures.

The `who` count path selects the session reader before report setup.
The projection tracks database and visitor failures, selection by
terminal and active user, leading space suppression, trimming and the
increment. It follows the first write through its failure branch and
checks that only success reaches the count write. The latter returns
its result directly. Assume sufficient memory and a count that fits
`usize`. The [session checks](../qualification/README.md#session-listings)
exercise the concrete bytes and failed writes.

For reports the clock projections start with parsed flags and layout
fields. `who` requests wall time only in a non-short idle layout that
includes user rows. `pinky` skips the clock in quick mode. The projections
check clock failure before further processing. They leave the general
option parser, time zone conversion and device metadata outside this
claim.

For counts the reader composes the compiled PID filter with the count
callback. It recovers the initial count, increment, separator and
decimal format from MIR. Induction over a finite sequence of successful
visits proves that names occur in input order, with exactly one space
between them and the total increased by the length of the selected
subsequence. The bound assumes the initial count plus the number of
records fits in 64 bits. The byte model takes the result of
`trim_ascii_end` and the terminal comparison as inputs. A failed PID
probe bypasses the callback. The output contract assumes Rust's decimal
display for `usize`.

The shared `who` and `pinky` writer starts after any host lookup. Each row
attempts the line, host, display suffix beginning at the first colon,
closing text and LF. Lean checks all five failure branches and both
iterator outcomes. After any number of complete rows, the first failed
write ends the trace at that field, independently of the remaining rows.
For `n` successful rows the trace has `6n + 1` events including iterator
advances and completion. This assumes a finite iterator, returning writes
and valid host slices. The guest checks the bytes within failed fields.

After a successful wall clock sample, `uptime` selects local time, reads
and parses load, samples the boot clock only in live mode, then opens the
database. The proof checks the exits at each load and database failure.
For successful file reads it composes those events with independent
descriptor pins. The count projection follows the non-boot branch through
the PID test and increment. Induction counts eligible visits with a separate
probe reply per record, assuming the count fits in 64 bits. Boot records
affect elapsed time separately. This model does not decode zone files.

The [81 theorems](UsersPath.lean.in) include preservation of duplicate
counts under a permutation, independent lists for two input sequences
and the length and final event of the output trace for a finite list
with successful writes. A failed scan bypasses sorting and output.
A failed name write bypasses the separator. Either write failure stops
the loop. Each target rejects 194 individual changes, including incorrect
record selection, continuing past each failed report field, swapped
fields, incorrect divisors, wrong padding, missing line feeds, wrong
clock IDs, reading a timestamp after failure, accepting another
operand pair, ignoring the terminal when counting, bypassing the
live type check, continuing after confinement fails, accepting
an unexpected probe error as a live session, dropping a permission-denied
session, continuing after a failed scan and ignoring a failed separator.

Assume correct field decoding, PID probe replies, reverse search,
bounded slices, a sorted permutation, a faithful iterator and returning
calls. The proof supplies already trimmed bytes to the list model.
It checks the last non-space predicate and exclusive end calculation
separately. The [installed checks](../qualification/README.md#session-listings)
cover concrete sorting, split reads, blocked output and visible prefixes.
The model starts from the rows each reader saw and makes no claim of
an atomic filesystem snapshot.

### UUID generation

The [reader](uuid_gen.py) selects the compiled generator and name reader
from the [volume graphs](Volumes.mir.in). The [13 theorems](UuidGen.lean.in)
and 31 changed decisions per architecture cover option exits, mode
selection, count handling, input dependencies, field construction and
delivery. Check every version and every combination of exhausted count,
entropy failure, clock failure and out-of-range time. Only versions
1, 6 and 7 sample time. The [entropy loop](CookiePath.lean.in) must
complete first. Require a fresh 16-byte request for every random or
time-based row. Output failures stop the loop.

Check the extracted masks on all 256 possible bytes and the time
scales over every signed 64-bit second and normalized nanosecond.
The 128-bit intermediates fit. The split version 1 and reordered
version 6 fields reconstruct the same 60-bit ticks. Check group
boundaries, separator positions and 37 bytes per successful write.
The [guest](../qualification/README.md#uuid-generation) checks both
sides of the timestamp bounds and decodes the actual bytes.

Read the namespace trie and check the selected byte for each name.
The digest callback copies the smaller of buffer capacity and remaining
input. Its prefix and suffix reconstruct the namespace followed by
the name. A positive capacity decreases the remaining length unless
already at EOF. The proof stops at the digest interface.

### UUID parsing

The [reader](uuid_path.py) checks the [release graphs](Volumes.mir.in)
and [column and UTC helpers](UuidPath.mir.in). The
[21 theorems](UuidPath.lean.in) and 41 altered decisions on each target
cover both [installed routes](../qualification/README.md#uuid-parsing).

Check argument exits, column validation and confinement before source
selection. Only stdin uses the [descriptor comparison](#native-session-dump).
An identity error or overlap stops before output. The heading precedes
the first record or operand. Follow read, word, operand and column steps
through every loop exit. The row returns the result of writing to fd 1.
A failed read or row cannot resume the loop. Use the shared record
reader and write progress assumptions.

The separator schedule consumes 36 bytes for 16 pairs, including the
four hyphens. The [digit check](digits.py) supplies the two nibbles.
Check recombination, variant thresholds, the 16 version labels, empty
fields on reserved variants and column padding. Translate the unsigned
shifts and masks from the timestamp body. Prove equality with independent
bit slices and concatenation for every 64-bit prefix. Bound the signed
epoch correction and millisecond conversion. Euclidean division gives
a nonnegative fractional part before 1970. Check the UTC day and clock
decomposition against the bounds of the [civil date conversion](#civil-time-and-date-formatting).
As elsewhere, assume the standard slice, iterator and formatting contracts.
The installed checks compare the complete rendered bytes.

### Native session dump

The [reader](dump_path.py) projects the option exits, single operand,
descriptor check, file identity and record rendering from the installed
`utmpdump` code. The [14 theorems](DumpPath.lean.in) cover both ABIs.
A stat error stops the command. For regular stdout compare the device
and inode before reading. The guest checks the same inode through a
hard link. The [record loop](#session-listings) supplies framing,
progress and immediate propagation of write errors.

Check the native field ranges, NUL test, display order, widths,
padding, printable byte mapping and address choice. On x86_64 the
shared reader decodes signed little-endian seconds and widens them
to 64 bits before the visit. The dump passes this value directly to the
UTC converter. The proof recovers every signed 32-bit value from its residue.
ARM64 passes the native signed seconds through. These checks assume
the ABI layout, Rust slice and formatting semantics, address formatting
and UTC calendar conversion. They do not validate the contents of a
session file. Lean rejected 28 altered decisions on ARM64 and 29 on
x86_64, including removal of the signed conversion.

### Terminal login fallback

The [reader](logname_path.py) projects three ConsoleTools graphs and
[three source graphs](LognameSources.mir.in) for `logname`. The
[15 theorems](LognamePath.lean.in) cover argument rejection and information
returns before lookup, inclusion of each available pin before confinement,
regular-file checks before reopening, and the absent and unset branches
of the audit ID lookup. Assume the array iterator yields each of the
three candidates once. A failed ID read or parse must stop lookup.

Each account step distinguishes a failed read, EOF, a skipped record
and a match. Induction over the row results proves first-match selection
and a bound of one more request than the number of rows. A match ends
the search before a later fault. Without a match the final read decides
between failure and absence. This assumes the record, parser, comparison
and system call contracts. The [record reader](rev_path.py) checks the
same refill, delimiter and buffer consumption paths used by `rev`.

The terminal checks require type 7, at least one byte other than ASCII
whitespace in the decoded name, a matching line and an empty result
slot. The proof models the library trim by dropping trailing whitespace.
Induction shows the result is empty exactly when every byte is padding.
The compiled reader must pass the trimmed slice to the emptiness test.
A failed scan precedes any write of a matched name. Only a successful name write
reaches the newline call. The proof stops at this call and leaves its
return handling to the [guest checks](../qualification/README.md#terminal-login-fallback).

The list model assumes a finite sequence of decoded records, correct
equality tests and successful copies. Folding the extracted selection
rule preserves a saved name and agrees with taking the first active
matching record. Two independent folds return the first matches for
their respective sequences. This assumes separate state and does not
establish filesystem isolation, snapshot consistency or scheduling
progress. Each target rejected 39 changed paths, including testing the
untrimmed name, skipping a pin, accepting extra operands, ignoring an
audit read error, accepting a nonregular input, overwriting the first
match, accepting a truncated scan and following a failed write with a
newline.

### Decimal fields

The [reader](decimal_path.py) projects the decimal branch of the same
CoreTools parser used for hexadecimal fractions. The [seven theorems](DecimalPath.lean.in)
check digit, point and exponent scanning, rollback at a missing exponent
digit, the complete consumed prefix, the separator offset and progress.
The checked range starts at the first unsigned byte and ends at the
parser cursor. Only the branch with a non-dot separator clones the field
and translates the point. The checks assume valid slice and conversion
operations. They leave binary64 rounding and allocation failure open.
Each target rejected 17 changes, including substituting an end capped
at byte 800 for the consumed position. This mutation checks retention
of the first significant digit after a long run of zeros.

### Hexadecimal fractions

The [parser projection](hexfloat_path.py) checks the 267-block
`parseExtended` and 42-block `significand` graphs in CoreTools.
The [19 theorems](HexFloatPath.lean.in) separate positional scale
from significand storage and rounding. After a digit the
scale is the number of fractional positions minus the number of digits
discarded for lack of storage. When the significand is full it must
already be active. A leading fractional zero advances the scale without
taking a slot. A discarded integer digit decreases it and a discarded
fractional digit leaves it unchanged. A nonzero discarded digit sets
the sticky bit. The shift bound assumes a nibble below 16 and a fitting
prefix. The progress argument assumes a finite slice and representable
indices. The leading-zero witness failed on the `44c7be76` digit graph
on both targets.

The exponent loop limits its magnitude to `2^67`. For decimal digits
below ten, the accumulation theorem shows that clipping after each
digit preserves the clipped mathematical value. Even the intermediate
product plus the digit fits in a signed 128-bit integer. The scale
bound assumes at most `2^64` positions in either direction and a nonzero
significand with one to 96 bits. For both signs, using the clipped
exponent gives exactly the same final exponent after clamping to
[−100000, 100000] as using the full mathematical exponent.

For rounding, assume a normalized 128-bit word, the exponent of its
leading bit and an accurate indication of any further nonzero digits.
The upper 64 bits supply the significand. Nonzero bits in the lower
word also set the sticky bit. In the exponent range −1075 through 1023
the shift is 11 through 64, with spacing bounded below by 2⁻¹⁰⁷⁴.
The separate width-64 branch keeps zero bits and tests the top bit
directly. The `nearest` and `exactTail` lemmas compare the decision
against the exact midpoint for any residual fraction `n/d` in [0,1).
An exact tie increments only an odd retained integer.

The encoding proof covers carry into the smallest normal value,
carry into a new exponent and overflow to infinity. The range flag
for a nonzero input marks rounding to zero or infinity. The sign
occupies a separate bit. The earlier zero and exponent exits are
checked as control flow. Composition assumes the scan produced the
stated word, exponent and tail and that Rust bit operations and
binary64 bit conversions have their specified semantics.
Each target rejected 44 changes, including the old exponent limit,
loss of the sticky bit at width 64, incorrect tie handling and a
missed carry. See the [release library checks](../qualification/README.md#hexadecimal-fractions).

The [caller projection](duration_path.py) checks 13 bodies across text,
macro, duration and system code, including the checked carry addition.
The [23 theorems](DurationPath.lean.in)
trace parser calls, selected retries and errors, enabling a nonzero timer,
watch bounds, accumulation, the zero wait and the nanosleep retry loop.
The sum lemma assumes normalized nanosecond fields. The retry trace assumes
the kernel supplies a valid remainder on interruption and eventually
returns success or a different error. The failed wait path passes
its errno and the reason `cannot sleep` to the formatter, sends the
result to stderr and returns 1. For normalized subsecond inputs, the
initial requested nanoseconds equal the minimum of the input duration
and `2^63 * 1000000000 - 1`. This value is monotone.

Follow the compiled sleep access variant through the platform switch
to its promoted call list. Require the target's nanosleep and restart
numbers. The retry assignment preserves the caller's own remainder
under interleaved service of two processes. A cancellation prefix ends
at a pending call without a result. For supported timers, assume each
interrupted service covers the request in elapsed time plus remainder
and the final successful service covers its request. Induction then
bounds total elapsed time from below by the initial request.

Each target rejected 40 changes, including omission of restart,
substitution of a retry argument, restoration of the old clock message
and clipping only the seconds field. See the [guest checks](../qualification/README.md#sleep-waits)
for signal delivery, diagnostic failures and the operating assumptions.
Floating-point rounding, kernel scheduling and the complete command
paths remain outside this projection.

### Named lock targets

The [reader](flock_path.py) checks the command's inherited and named
routes, the access mode, the close-on-exec flag, exclusive creation,
the pin, file type and procfs reopen. The [lock checks](FlockPath.lean.in)
use the target-specific mode field. Both the metadata call and the
procfs name use the live pin. A failure after obtaining the pin drops
it, including failures of the metadata call and the data open. The
retry projection starts at the remaining-time calculation after timed
contention. Zero remaining time returns conflict. After a successful
or interrupted sleep, a failed clock returns an error, an expired
deadline returns conflict and only an unexpired deadline retries.

The creation witness rejected the original read-only open with
`O_CREAT` alone on both targets. At `972efe95`, each target rejected 19 mutations.
Assume Linux flag semantics and a working descriptor directory in
procfs. The projection checks call order and selected operands. It
does not prove that the filesystem completes a request or that a peer
releases a lock. See the [contention and failure checks](../qualification/README.md#named-lock-targets).

### Lock timing

The [projection](flock_path.py) follows the timeout and verbosity
branches into the first attempt. It distinguishes mandatory deadline
errors from optional measurements. After a successful syscall, a failed
second sample must still return a committed result with no duration.
The command projection checks the resulting output choice, write error
and continuation to descriptor success, direct exec or fork. A separate
contention path distinguishes immediate conflict from a timed recheck.

On both targets the success witness failed on the `972efe95` graph,
which propagated the second clock error. At `fa8ab744`, the
[nine theorems](FlockPath.lean.in) passed and each target rejected 30
individual changes, including routing a failed sample to the error exit.
These traces assume the modeled syscall results and valid option tags.
They stop at command dispatch. The [guest checks](../qualification/README.md#lock-timing)
observe actual lock state and command output.

### Named command lifetime

The [reader](flock_path.py) follows the lock owner through the calls
to `run_command` and `execvp`. On return, both paths must drop the
owner before the result handler can report an error. Successful direct
exec never returns. A failed verbose write follows the cleanup path
before returning an error to the dispatcher. The separate
[descriptor check](SystemIO.mir.in) binds the owned descriptor drop
to `close`.

The [launch and wait projections](FlockPath.lean.in) cover setup pipe
and fork failures, the parent closing its writer before reading, EOF
or a four-byte error, interrupted reads and waits, child reaping and
the signal status offset. They assume Linux descriptor semantics,
a working child error channel and no competing reaper. They do not
prove delivery of an error when the child cannot write the reply.

The two return-order witnesses failed on `fa8ab744` on each target.
At `7f889c56` all 13 theorems passed and each target rejected 46
changes. The [guest checks](../qualification/README.md#named-command-lifetime)
observe child death, descriptor inheritance and lock availability.

### Captured command output

At `9521f2ae` the [launch reader](flock_path.py) followed the borrowed capture reader
from `capture` into the parent branch of `spawn`. After dropping the
output writer and exec status writer, a successful EOF leaves the reader
with the caller. EINTR returns to the status read. A four-byte errno,
short reply or other read error must take and drop the capture reader
before reaping. The [caller check](HostId.lean.in) covers draining and
waiting after a successful launch. These checks assume the Rust Option,
descriptor drop, Linux pipe, exec and wait contracts.

On each architecture the `7f889c56` projection failed all three error
witnesses and retained EOF and retry. At `9521f2ae` each target passed 14
[launch and lock theorems](FlockPath.lean.in) and rejected 51 changed
paths. The five capture changes bypass the reader branch, skip the drop,
accept a short reply, reject EOF or abandon an interrupted read.
The [guest tests](../qualification/README.md#captured-command-output)
exercise the installed callers. Child termination on reader loss is
an assumption. The next check replaces the four-byte reply.

### Launch error reporting

At `eddbc4c5` the [reader](flock_path.py) follows the mapping before fork,
the shared flag, the child release store of the launch result before exit
and the parent acquire load after EOF. An allocation error or null pointer
prevents fork. A fork failure drops the mapping. The parent probes one
byte on the private status pipe. EINTR retries. Unexpected data or a read
failure gives EIO. Only EOF with a zero word selects the successful path.
A nonzero word requires cleanup before returning the error, assuming reap
succeeds. The [page lemma](SystemCalls.lean.in) checks the rounded size
for a four-byte mapping and unmap with page size at least four.

On both architectures the `9521f2ae` projection rejected independent error
publication and failure after a lost write. Successful exec and delivery
of all four bytes remained passing controls. Each new target passed 16
[lock and launch theorems](FlockPath.lean.in) and rejected 60 changes.
The nine additional changes cover private mapping, two allocation checks,
fork cleanup, skipped publication, wrong errno, both memory orderings and
accepting a nonzero word. The projections assume Linux fork, mapping,
descriptor and exit behavior, including visibility of the store after
pipe closure. They check the compiled choices under these assumptions.
The [installed checks](../qualification/README.md#launch-error-reporting)
record caller policies and the limits of this model.

### Timeout signal delivery

The [reader](timeout_path.py) matches the command supervisor and monitor
against SystemCalls and projects the setup, reporter loop, grace timer,
signal dispatch and cleanup branches. The [six theorems](TimeoutPath.lean.in)
require nonblocking setup before monitoring, separate child and group
targets, and closure of the notification pipe before joining the reporter.
The signal trace stops at a synchronous diagnostic call. Removing the
one-byte notification attempt from this prefix must yield the same
signal calls as quiet mode. The projection checks KILL, CONT and the
default branch, represented by TERM. The old `07c052d2` graph stopped
before the first child signal on both targets. Each target rejected 15
changed paths, including a blocking pipe and a skipped child signal.

Assume reserved standard descriptors, Linux pipe and process group
semantics, successful signal delivery to live targets and finitely many
interruptions per write. A one-byte write to the nonblocking pipe can
succeed or fail without waiting for a reader. The proof concerns the
monitor's call order. Scheduling, signal coalescing, the contents of
diagnostics and eventual reporter exit are outside this projection.
See the [guest checks](../qualification/README.md#timeout-signal-delivery)
for the controlled wait cycle and tested failure cases.

### Echo output

The [reader](echo_path.py) checks the echo driver in Operands, the
renderer and flag recognizer in CoreTools, and [three smaller graphs](EchoDigits.mir.in)
for the POSIX environment query and numeric digits. The option and
informational strings are pinned separately by the corresponding
promoted constant checks. The six graphs must match on each target.

The [fourteen theorems](EchoPath.lean.in) cover the information gate,
failure status arguments, option start, recognized flags and updates,
literal and escaped fields, separators, final LF, cancellation, fixed
control codes, hexadecimal digit values, numeric scan paths, byte bounds
and positive advances. The octal accumulator wraps modulo 256. Each
accepted flag consumes a byte, each accepted bundle or finished field
consumes an argument, and each continuing text step consumes at least
one byte. Numeric lookahead stops at a missing or invalid digit or its
fixed bound. Cancellation moves the current vector to the return slot.
Each target rejects 55 isolated changes to control flow, output bytes,
limits, arithmetic or counters.

These are local projections with a manual composition argument. They
assume Rust slice, range, vector and equality semantics and the specified
callee outcomes. The [installed tests and delivery model](../qualification/README.md#echo-output)
check output and progress under the stated I/O assumptions. The proofs
do not formalize all of Rust, allocation failure or kernel scheduling.

### Encoding pipes

The [reader](radix_path.py) matches five compiled graphs in Utilities
and two in NumberTools.
It checks the format layout and follows path acquisition and dispatch,
the Base58 read loop and final writes, and the streaming encoder and
decoder. It projects all eight fixed-width input sizes and the arithmetic
for the retained suffix. The [sixteen theorems](RadixPath.lean.in) cover
the observed branches, including read errors, nonempty final columns,
URL translation, strict rejection and ignored bytes. A non-EOF encoding
step consumes a multiple of the quantum, leaving less than a quantum
and space for another read. It consumes at least one group whenever
one is available. The URL path feeds the bytes preceding a foreign
alphabet symbol before reporting the error. The switch has four
explicit byte values and a shared default edge for all other bytes.

The compiled option tables bind twelve names to their constructors and
tags and the nine format selectors to their ordered variants. Each
target rejects 35 altered tables. For parsed option events, check the
decode and ignore flags, wrap handling and selector interval. Before
invoking a transform, reject extra operands or a missing format. After
invocation, check success and the diagnostic path on error.

For Base32hex, the compiled selector distinguishes decimal digits,
uppercase letters through V, padding and invalid bytes. Check the
translation constants, filtering, complete blocks and the decision to
pad or reject at EOF. The output prefix precedes the canonical padding
comparison. For Z85, a missing digit takes the same ignore branch for
every byte, including NUL. The projection follows checked accumulation,
overflow rejection, big-endian output, reset and the EOF tail check.
For an in-range counter on an accepted digit, the increment fits and
the next count is again below the group size, including at wraparound.

Each architecture rejects 58 isolated changes, including both returns
to a new read before processing the input. The separate [guest
checks](../qualification/README.md#encoding-pipes) exercise the emitted
executables. The projection assumes successful allocation, valid slice
bounds, iterator and read contracts, the supplied branch outcomes and
the codec and write callees. It does not prove every digit, padding
rule, option combination or scheduling outcome. Iterating over the
URL input slice removes two indexed bounds checks in `decode_stream`.
The other functions retain their previous assertion counts.

### Repeated output

The [yes reader](yes_path.py) matches the command and byte builder
in Operands and CoreTools. It projects the default bytes, separator,
terminator, loop increments, packing threshold, capacity and transitions
on successful and rejected writes. The [11 theorems](YesPath.lean.in)
cover the entry paths, rendering a finite list of operands and repeating
the line. The packed buffer has positive length at most the larger of
8,192 and the line length. After any finite number of complete buffers,
any accepted prefix of the next buffer preserves the sequence of input
lines. Each successful write strictly increases the accepted byte count.

Each architecture rejects 18 isolated changes, including interchanging
the information flags, dropping a separator, changing a loop increment,
truncating a long line and continuing after a failed write. The reader
assumes the matched vector operations, iterator contracts and successful
allocation for representable Linux argv. The [guest](../qualification/README.md#repeated-output)
checks the finite observations and the required reader service.

### File synchronization

The [reader](sync_path.py) matches the compiled sync command, flush
driver, pin and reopen closure, descriptor action and close-result
closure. It checks the two option declarations and Flush layout.
The [12 theorems](SyncPath.lean.in) cover event handling, empty
operands, mode conflicts, architecture-specific syscall selection,
the acquisition and output loops, descriptor flags, error order and
the number of diagnostics for an arbitrary finite reply list. The
ordinary file modes are fsync, fdatasync and syncfs. Each operates on
the reopened descriptor. A failed request is saved before close.
The close result is consulted on successful requests.

The reader rejects 29 mutations independently on each architecture,
including switching the file and data syscall targets, accepting a FIFO,
changing a reopen flag, ignoring an initial error and skipping close.
The event labels depend on the matched MIR templates. The argument
and stream proofs below supply the parser and serviced-write assumptions.
Linux lookup, procfs identity, syscall results, Rust iterators and the
effect of dropping an owned descriptor remain assumptions. See the
[guest checks and model](../qualification/README.md#file-synchronization).

### Standard flags, entry commands and identity queries

The [operation review](../qualification/operations.py) runs the
[reader](standard_path.py) on `link`, `unlink`, `whoami`, `arch` and
`uname`. It checks the flag tables and matches the applet graphs,
the shared getopt implementation, the [helper graphs](StandardPath.mir.in)
and the terminal write paths. [Lean](StandardPath.lean.in) checks 25
claims. Each architecture must reject 20 changed decisions including
an invalid index increment, incorrect field choice and ignored errors.

The parser proof covers flag-only transitions. It assumes a valid
argument cursor, the release enum layouts, correct slice operations,
a finite iterator of matching options, and the candidate state after
each match. Each repeated index step advances within its input, option
table or short bundle. An information flag ends parsing. The first four
applets have no other options. For `uname`, test each option event
separately, including the transition back to the iterator, and check
one field at a time in the output loop. The [guest tests](../qualification/standard_cli.py)
cover the complete flag table, subsets, order and displayed messages.

[Identity](Identity.lean.in) verifies the system structure layout, field
indices and byte decoding. [Accounts](Accounts.lean.in) checks selection
of the first matching account given parsed records. The projection follows
the effective UID into that lookup and checks the returned name slot.
[Output](Output.lean.in) connects the port return to the two-stream
prefix and isolation proofs, preserves status 1 after diagnostic failure
and proves that the ordinary hard link uses the two resolved entries
with flag zero. The review regenerates the file operations before using
them. See the [operating assumptions](../qualification/README.md#entry-and-identity-commands)
for the limits of these results.

### Directory requirements during removal

The [reader](removal_path.py) matches the release graphs for `rm_stat` and
`rm_unlink`. It projects the final-byte tests, mode mask, directory tag,
error code and flags from the paths after successful parent lookup and,
for the type decision, a successful stat. [Lean](RemovalPath.lean.in)
requires a directory type for a nonempty operand ending in byte 47. A
failed directory check reports ENOTDIR. A file-only request after a
successful directory lookup returns EISDIR before the syscall. Only
AT_REMOVEDIR can reach the kernel for a slash operand. Seven altered decisions
must fail on each target, including bypasses of each check.

This assumes correct resolution of the parent and leaf, the stat layout
and Linux removal semantics. The proof treats the length, last byte and
mode as inputs. It does not establish identity across a later rename.
The [guest and model checks](../qualification/README.md#directory-only-removal)
cover type changes at two distinct points.

### Link and unlink

[The reader](link_trace.py) projects ordinary operand paths for `link` and
`unlink` from the release MIR. [Lean](LinkTrace.lean.in) checks all natural
operand counts and Boolean parser, preparation, admission and operation
outcomes on those paths. Only an admitted pair or singleton respectively
can request the operation. A request must use the entry itself. A failure
requires a diagnostic and status 1. Eight altered paths per target test
the bounds, admission, operation flags and error branches.

The directory model assumes only a successful request changes the named
entry. Under this assumption Lean proves preservation elsewhere and that
linking to an absent name then unlinking it restores the mapping. This
omits timestamps, concurrent modifications and the kernel implementation.
[EntryRace](../../proofs/EntryRace.tla) compares every completed prefix
with the allowed sequential orders of two callers. Each independently
links or unlinks one initially occupied or empty slot, with or without
a fault. TLC visits 294 states. Progress assumes weak fairness and a
returning operation. Using stale initial state must violate preservation.
Preventing a failed caller from completing must produce a deadlock.

The [installed sweep](../qualification/README.md#installed-command-sweep)
replays 31 operand counts, statuses and diagnostic flags per installation
against the projection. Observations alone cannot distinguish preparation
failure from a failed request. Guest checks also compare symlink identity,
link counts and contents, and run eight pairs of creators and eight pairs
of removers. [Mixed pairs](../qualification/README.md#per-applet-review)
also check both starting states and permission failures. Scheduling may
serialize the pair. The 27 Lean observations exclude these concurrent runs.

### Numbered backups

A backup numbered `18446744073709551615` exposed data loss in `cp`, `mv`,
`install` and `ln`. Saturating addition reused the occupied name. The shared
code now compares canonical positive decimal suffixes by length and bytes,
then propagates carry starting at the last digit. A separate rule governs
repeated destination names. `--backup=existing` can choose a numbered name
for the first input, but only explicit numbered mode permits the second
input to replace that result.

The [reader](backup_path.py) follows selected compiled branches, constants,
the numbering flag passed to rename and its Linux syscall argument.
[Lean](Backup.lean.in) proves decimal increment for every length of valid
ASCII digits and checks the mode distinction. Ten theorems passed and
nineteen altered paths were rejected per target. [BackupRace](../../proofs/BackupRace.tla)
checks two competing moves with a fixed parent under atomic no-replace
semantics. TLC explored 14 states. Allowing replacement violated preservation.
The proof assumes correct directory enumeration, byte comparison and kernel
semantics. The model excludes parent rebinding, rollback and the separate
same-file copy path. These checks do not establish general race freedom.

Run `python3 tests/release-mir/backup_cases.py STAGE PACKAGES LOGS PROOFS`
after the full MIR run. Each of the four installations passed 70 version and
length cases, 64 multi-source cases and 36 option checks. Lean replayed
55 observed numbered names and 64 duplicate decisions per installation.
GNU coreutils 9.12 on the macOS host agreed on the 124 directory and status
observations within the name limit. In the ten over-limit cases GNU wrote
a simple backup. Rustbox deliberately fails and leaves the original files
intact when a numbered name would exceed 255 bytes on the guest filesystem.

A separate 56-case multi-source comparison matched GNU 9.12 including
missing inputs and occupied backup directories. GNU 9.1 in Linux guests
agreed on 53. In three simple-backup cases it left no `key~` at the observed
path. Both GNU versions rejected a repeated target under existing mode.
All four installations also matched the eight GNU 9.1 overflow cases.
Compared with `6da3dfae`, installed bytes increased by 400 on ARM64 and
decreased by 544 on x86_64 for either profile.

## Transfers and command operands

The [reader](operands.py) checks 103 functions, 7,097 blocks and 118 promoted
constants, including four graphs with target-specific operations. It resolves
the pending-byte selector to the input and output fields in DdState and
checks both the cache modulus and the named decimal step limit. [Lean](Operands.lean.in)
checks properties including partial block arithmetic, cache remainders,
padding, field widths, decimal carry and short option argument consumption.
One changed claim per function failed. Earlier graph comparisons distinguished
42,653 changes on ARM64 and 42,637 on x86_64.

Run `python3 tests/release-mir/operand_cases.py STAGE PACKAGES LOGS GNU_BIN`.
The installed binaries passed 93 successful stdout comparisons to GNU
coreutils 9.12 per guest. Cases include dd with mismatched input and output
block sizes, sequences crossing 10²⁴, printf conversions and tab expansion.
Separate checks exercise tee copies, env and getopt quoting, numeric and
named identity, processor limits, uname and arch agreement and simple
process exits. The compatibility-mode `getopt` case checks output and
requires a diagnostic and exit 3 on `/dev/full`. These tests do not simulate media faults, exhaust signal
interleavings or establish general floating point accuracy.

## Text streams and pagination

The [reader](textstreams.py) checks 89 graphs, 6,230 blocks and 68
promoted constants, with a target-specific traversal graph. It interprets
the 28 blocks of cat_show_byte for both tab settings and every byte. The
independent rule removes the high bit, prints a meta prefix when needed
and uses XOR 64 for controls. Each target passed all 512 cases. This
assumes successful vector appends. The caller handles newlines separately.
The [local proofs](TextStreams.lean.in) also cover record partitioning,
backward scan progress, range selection, tab stops, pagination and
line-break cost comparisons. The earlier fixed-buffer run distinguished
35,578 graph edits per target. For the current `cat` graphs see the
[concatenation checks](../qualification/README.md#concatenation). The claims leave
global layout optimality and general I/O error handling open.

Run `python3 tests/release-mir/text_cases.py STAGE PACKAGES LOGS GNU_BIN`
with the boot fixtures and GNU coreutils. Each guest matched coreutils
9.12 on stdout for 105 inputs covering cat, cut, head, tail, tac, od,
paste, pr, fmt and ptx, including 8 KiB and 64 KiB record boundaries.
The guests separately reassembled csplit output and compared redirected
less and more output to all 256 input bytes. This exercises redirected
output only. [The shared harness](offline_guest.py) also reran the M4
and predicate fixtures on both targets.

## Search and expression predicates

The [reader](predicates.py) matches 86 functions, 6,196 blocks and 103
promoted constants. Seventeen graphs have separate x86_64 forms and
seven signatures use the target's stat type. The reader checks size units,
nanosecond scales and xargs statuses directly. The [local proofs](Predicates.lean.in)
include commutativity for pure predicates, timestamp normalization,
delimiter bounds, signed LOCATE02 deltas, expr short circuit values and
test exit conventions. The graph comparisons distinguished 37,825 edits
on ARM64 and 37,727 on x86_64. Lean rejected all 86 altered claims.
These properties do not establish purity of every reordered predicate,
termination of a child process or correctness of every file traversal.

Run `python3 tests/release-mir/predicate_cases.py STAGE PACKAGES LOGS GNU_BIN`
with the boot fixtures and a directory containing GNU test and expr.
Each offline guest matched coreutils 9.12 on stdout and status for 184
cases. The staged commands also passed find at optimization levels 0–3
with block rounding, permissions, pruning and formatting, parallel NUL
input and exit handling in xargs, and locate on a tree with long prefix
changes. An update from a missing root preserved the entire prior index.

### Xargs dispatch and child outcomes

The [independent policy](Xargs.lean.in) uses the order in which the parent
observes child results. Ordinary failure sets status 123. The first exit
255 or death by signal stops new submissions with 124 or 125 respectively.
Already admitted jobs must finish. A later ordinary failure cannot erase
the reason for stopping.

The [reader](xargs_path.py) projects decisions from five Predicates graphs
and checks the fatal-return helper, the command byte sum and its length
callback. It checks the five normal submission sites and the separate
malformed-input path. At `b596d1f0` each architecture passed 11 theorems
and rejected 17 altered paths or values. The proofs cover finite child
lists, the positive worker limit and argument bytes including each NUL.

For [empty input](../qualification/README.md#xargs-empty-input), the
reader follows the command size from the sum to the comparison with the
configured limit. Lean checks the final decision for arbitrary lists of
argument lengths. The `eddbc4c5` projection failed both oversized examples,
including one with an empty argument. It retained the exact fit, `-r`
and prior-submission cases. The three new changes bypass rejection,
reject an exact fit or omit the terminator.

Run `python3 tests/release-mir/xargs_cases.py STAGE PACKAGES LOGS PROOFS`
after the full release check. The guest driver requires each installed
executable to match the proof build. At `b596d1f0` Lean checked 267 observations
per installation on ARM64 and x86_64, full and compact. These include all
256 child exit codes with a second job queued, nine dispatch cases and
two command size boundaries. The guest also compares output bytes,
diagnostics and completion markers. A 32,895-byte argument contains
every nonzero byte. The table links selected obligations to the archived
XCU identifiers in [rows.csv](../qualification/README.md#reproduce).

| XCU xargs source lines | Observable requirement | Evidence |
| --- | --- | --- |
| 23–27, 29, 60 | Wait for children, report failures and stop dispatch | Serial and drain proofs, exit sweep, signals, failed exec, malformed input |
| 9, 35, 37, 59 | Empty input, adjacent NULs and non-text bytes | Compiled final submission decision and guest byte comparisons |
| 7, 10, 12, 38 | Argument counts, byte budget and rejection before launch | Compiled size decisions and 8 versus 9 bytes for `echo a b` |
| 4–6, 11, 57 | EOF marker, insertion, line batching, trace and default command | Selected guest examples only |

GNU findutils 4.9.0 matched 265 of the 267 observations per installation.
In both parallel cases it returned 123 after a later ordinary child
failure. Substituting these results failed both Rustbox claims. A separate
empty replacement string check returned 0 under GNU and 2 under Rustbox.
These status choices are Rustbox policy within the tested profile.

The [TLC model](../../proofs/Xargs.tla) explored 479 states for four jobs
and two worker slots. It checks the worker bound, job partition, sticky
failure, no admission after a fatal result, draining and eventual finish.
The suite requires counterexamples for early return, excess workers and
a blocked drain. Progress assumes weak fairness and returning child waits.
The Lean composition assumes valid outcome classification, tracked child
PIDs, successful blocking waits, representable byte sums and the stated
collection contracts. It does not cover every parser combination, terminal
prompts, arbitrary wait failures or children that never exit.

## M4 streams

The [reader](macros.py) binds 73 functions to 4,771 blocks and 83 promoted
constants. It follows the byte switch for all eleven debug flags and checks
selected refill, recursion, output and error constants. The [local lemmas](MacroStream.lean.in)
cover properties including deferred newline accounting, definition shadowing,
precedence, division progress and record sizes. Lean rejected one altered
claim per lemma, and the reader distinguished 27,107 graph edits per target.
Graph equality preserves the reviewed operations. It does not derive the
lemmas from Rust or prove termination for arbitrary macro expansion.

Run `python3 tests/release-mir/m4_stream.py STAGE PACKAGES LOGS GNU_M4`
with the same staging and Alpine directories as the boot tests and an absolute
GNU executable path. Each guest matched GNU M4 1.4.21 stdout on 51 inputs
in both normal and interactive mode. These include the 1,296 operator
combinations from [the C comparison](../m4-eval.sh), 180 radix cases,
ordered diversions, quoting and file boundaries. Both the GNU and Rustbox
frozen files restored a 16,385-byte definition, the shadowed definition and
a diversion. This comparison checks successful exits and bytes on stdout.
It leaves error diagnostics and the reverse direction of frozen file
interchange to [the Linux suite](../m4.py).

## PID 1 service administration

The [reader](initadmin.py) matches 93 bodies, 5,553 blocks and 78 promoted
constants, including four target-dependent graphs. It checks the CPU, memory
and clock scales and both EFI target strings directly. Each [Lean claim](InitAdmin.lean.in)
also failed with its deliberately incorrect alternative. Per target the graph
reader rejected 27,336 changes to registers, edges, blocks, operations,
fields and constants.

Run `python3 tests/release-mir/init_rules.py > target/rules.rs` and build
that program with Rust 2024 and overflow checks for each Linux target. In
offline guests it passed 25,208 comparisons per target covering calendar
minutes, log priorities, size boundaries, equivalent CPU percentages and
core counts, and CLI arity. These calls use extracted private functions.
The [PID 1 test](init_events.py) separately booted the installed binaries,
checked sysusers precedence, temporary file ownership and modes, observed
the service PID and limits in cgroup v2, exercised manual and conditional
restarts and queried ps and top. A rejected crontab with hour 25 left the
previous schedule intact. Removal cleared the file. Installed executables
were byte-identical to the preceding build. These local checks leave
installation, live DHCP, physical watchdogs and credential changes untested.

## PID 1 boot and size formatting

The previous multiplication saturated before adding the rounding
offset. For example, 1,844,674,407,370,955,160 bytes displayed as
0.0 MB in release mode. Both large-unit paths now widen before
multiplication. [The reader](initboot.py) follows both MIR arithmetic
sequences through the narrowing conversion and digit split.
[Lean](InitBoot.lean.in) checks the two intermediate ranges and
nearest-tenth error bounds for every u64 input to those paths.
Run \`python3 tests/release-mir/init_sizes.py > target/sizes.rs\` to
extract both functions with an independent remainder-based oracle.
Each Linux guest passed 394 checks with overflow checks enabled.
Only these two MIR bodies changed. Each lost one block. Installed
rust-init stayed at 455,376 bytes on ARM64 and shrank by 32 bytes
to 538,848 on x86_64 in both profiles.

This group covers 89 bodies, 4,379 blocks and 39 promoted constants.
Before separating shutdown, Lean rejected 95 altered claims and graph comparison detected
22,303 edits per target. The [boot probe](init_events.py) also checked
that both guests generated a module index and loaded crc32c_generic
and libcrc32c, honored an fstab mount and noauto exclusion, applied
service overrides in filename order and executed a setup-only service.
Other properties such as retention counts and log-chain bounds rely
on manual mappings. The probe does not exercise rollback, EROFS
installation or physical device shutdown.

## PID 1 Linux interfaces

[The reader](initplatform.py) matches 45 rustbox-init-abi
bodies (1,392 blocks), 27 promoted constants and 12 target variants.
It checks the branch leading to truncation in file copy, the
same-inode error path and five terminal rate mappings. Before the startup split,
graph comparisons detected 7,568 edits on ARM64 and 7,570 on x86_64.
[Lean](InitPlatform.lean.in) rejected 46 altered claims. The claims
cover local properties such as copy identity, timeout conversion,
argument preservation and progress on positive reads. They assume
the modeled OS calls and do not establish full ABI or memory safety.

[The guest probe](init_platform.rs) uses the release library's own
entry point. Link it against rustbox_init_abi with panic abort and
fat LTO for each musl target. In a fresh guest with /proc, /dev,
BusyBox and /bin/sh, use /tmp/platform as the working directory.
Create test/ and an empty source with hard link test/twin, export
ALPHA=original and ALPHABET=second, then invoke /test "arg one" "".
Both guests passed same-file preservation, six copy lengths,
symlink selection, directory iteration and removal, process status
and capture, environment replacement, local datagrams and clock
bounds. Installed binaries were byte-identical.

## PID 1 service events

[The reader](initevents.py) checks 68 rust-init bodies, 3,005 blocks,
62 promoted constants and the ordered recipients on five paths for
service signals. One crontab graph differs between targets.
[Lean](InitEvents.lean.in) checks selected service, timer and logging
invariants. Before the split, it rejected 89 altered claims. Graph comparison
detected 22,602 edits per target. TLC completed InitRestart (30 distinct
states) and InitCondition (10). These finite models and manually
mapped properties leave full event-loop refinement open.

Run \`python3 tests/release-mir/init_events.py STAGE PACKAGES LOGS\`
from the repository with staged ARCH/full/usr/bin trees, the local
rootfs test's virt-ARCH package directories and an existing output
directory. Both offline Linux guests booted the installed rust-init
as PID 1. The probe checked a prerequisite, four worker launches,
manual restart and stop, held state across condition changes, recovery
with an optional condition absent, and timer execution. It observes
actual process IDs and exits. It does not cover every interleaving.
All installed binaries remained byte-identical.

## Digests, records and streams

[The reader](coredata.py) matches the last 86 rustbox-primitive-core
graphs, 4,203 blocks and 73 promoted constants. It derives the 176
SHA-2 initialization and round words from integer square and cube
roots of primes, checking the compiled arrays on both architectures.
Every single-word low-bit change was rejected. The reader also checks
four metadata key and cache flag pairs and follows the buffer borrows
to the first fixed-size read for eleven image headers.

[Lean](CoreData.lean.in) covers selected properties of padding, index
schedules, the inverse Keccak lane mapping, record and permission
packing, bounded reads and copy progress. Lean rejected 86 altered
claims. The graph comparison detected 27,903 edits on each target.
These checks depend on manual interpretation of the graphs. They do
not prove complete digest, parser or filesystem recognition semantics.

Run [the host generator](core_data.py) with Python and an OpenSSL
providing SM3, directing stdout to a file named vectors beside a
temporary copy of [the Linux test](core_data.rs). Linked against each
validated release library, it compared 14 digest configurations over
34 input lengths and two read sizes with hashlib and OpenSSL. Both
guests passed all 952 comparisons. Other cases include six synthetic
filesystem headers and their one-byte changes, 4,096 numeric modes and
ACL round trips, address literals, permutations and partial archive
reads. All installed binaries remained identical.

## Shared numeric and text operations

[The checker](coretools.py) matches 61 rustbox-primitive-core graphs
with 3,259 blocks and 38 promoted constants. It extracts the early
trial divisors from the release MIR and compares every decision from
2 through 1,680 with an independent sieve. Replacing each of the
twelve primes by 41 changed the result. [Lean](CoreTools.lean.in)
shows that, given a proper divisor and a stack of factors ≥ 2 with
product below 2⁶⁴, a split preserves the product and leaves fewer
than 64 pending values. It also checks progress within each bounded
Brent batch. These claims assume a successful search. They leave
termination of retries and primality above the trial range open.

Other local properties include decimal alignment, exponent rebiasing,
UTF-8 carry length, time normalization and signal offsets. The models
are manually related to the matched bodies. Full floating-point
rounding and complete option parsing are outside these proofs.
Lean rejected 61 altered statements. On each target 20,107 graph edits
including individual block deletions changed the certificate input.

[The Linux test](core_tools.rs) linked each validated release library.
Both guests passed all 65,536 binary16 bit patterns, 16,376 finite
binary64 print and parse cases, 40,401 signed integer pairs, 10,005
trial division comparisons and a factorization of 2⁶⁴+1. They also
checked all Unicode scalars and their nonempty proper UTF-8 prefixes,
85,995 short glob pairs against a reachable-length calculation, all
three-way splits of a multilingual word count fixture, all octal byte
escapes and option, signal, sleep and output boundaries. The installation
hashes did not change.

## UTF-8 cell widths and record reversal

[CellPath](cell_path.py) projects the environment keys, locale tests,
search bounds and UTF-8 decoder constants and guards from the optimized
graphs. The [eight claims](CellPath.lean.in) compare the decoder with
legal leading and continuation byte ranges for any four-byte window
and remaining length. Overlong encodings, surrogates, values above
U+10FFFF and truncations consume one byte. Every nonempty step fits and
makes progress. Induction gives a partition of any record that flattens
to the original bytes. The correspondence of the option chain, ASCII
case folding and up to three unrolled continuation steps to the checked
graphs is reviewed manually.

[RevPath](rev_path.py) projects option, operand, refill, delimiter and
write branches. Its [22 claims](RevPath.lean.in) include reversal of
any list of cells by reversing within cells and then reversing the record.
The read model takes a record renderer as a parameter. For any split
into nonempty delimiter-free chunks and terminated records, successful
output equals a byte-at-a-time specification across all operands. On
failure the output is a prefix and no later operand runs. Connecting
those transitions to the buffer operations and using the cell partition
as input to reversal are manual steps. See the [installed checks and
assumptions](../qualification/README.md#record-reversal). Each target
rejected 20 scanner changes and 33 record handling changes.

The shared record reader starts with EOF clear. A zero-byte refill
sets the flag before returning the final fragment, if any. On later
calls the reader clears the destination and returns false without
checking the buffer or reading the descriptor. The projection checks
the constructor, flag load and store, return value and branch order.
At `1ff601f7` the next call would reenter the refill path in both
[terminal cases](../qualification/README.md#terminal-eof). At `ed2301d8`
the new branch covers both cases. This preserves the read model's
assumption that a reader stops at the first EOF.

## Bare option defaults

The [parser projection](option_steps.py) checks the lookup in
[ConsoleTools](ConsoleTools.mir.in) and the transitions for both long
and short options. The [claims](OptionSteps.lean.in) distinguish a match,
a missed entry and an exhausted table. An option with a default appends
a value even when bare. Its short form resumes the bundle. Options that
consume the rest of a bundle still stop there. The last appended value
overrides any previous list, including when an explicit value is empty.

The caller tables are checked in [OrderConstants](OrderConstants.in),
[SystemToolsConstants](SystemToolsConstants.in) and
[TextStreamsConstants](TextStreamsConstants.in). Connect the tables
to the parser arguments and the last stored value to the caller's
selection by inspection. Both targets checked 19 parser claims and
rejected 25 changed paths. The previous long and short paths both
missed the append. See the [guest cases](../qualification/README.md#bare-option-defaults)
for the behavior of all six direct callers.

## Shared diagnostics

The [reader](stream_lock.py) extracts the error strings and branches
after the directory open and staged output mode change. The
[diagnostics theorem](Pipeline.lean.in) requires each failure to name
its operation and each success to bypass that diagnostic. Both targets
reject the two previous strings and both skipped failure paths. The
[guest tests](../qualification/README.md#shared-diagnostics) check the
complete messages and preservation through each output caller.

## Output directory contention

The [reader](stream_lock.py) checks the two `sorted` callers in
[Platform](Platform.mir.in), follows the mode through `locked_dir` and
`lock_directory` to `flock`, and projects both error exits before
`prepare_output`. The [five claims](Pipeline.lean.in) require exclusive
nonblocking acquisition, retry only on interruption, and propagation of
a busy lock before staging. Under Linux lock semantics the contending
writer needs no event from the reader to report failure. After finitely
many interruptions one further call suffices. The [guest checks](../qualification/README.md#output-directory-contention)
supply the pipe schedule and inspect both destinations.

Both targets rejected ten changed paths each, including the original
blocking flag at either caller. The [publication checks](compose.py)
still exercise 256 combinations through rename and cleanup. Downloads
and image updates keep their previous blocking policy.

## Sort byte order

The [reader](sort_prefix.py) checks the [shortcut](SortPrefix.mir.in)
and the filter, packing and comparison paths in [OrderTools](OrderTools.mir.in).
It projects the conditions for trimming, filtering, reversing and using
a raw byte fallback on ties. A specified key, numeric mode or version
mode disables the shortcut. Both targets reject 22 altered decisions.

For any byte transformation, [Lean](SortPrefix.lean.in) proves that
filling a bounded prefix while skipping discarded inputs gives the same
list as filtering first and then taking the prefix. A base-256 value
for a zero-padded prefix of length n is below 256ⁿ. Induction on n
shows that unequal values imply the same strict lexicographic order on
the full transformed lists. Complementing the 64-bit value reverses
that comparison. Equal values require a full comparison.

Assume standard slice iteration, Rust ASCII methods, matching cached
keys, lexicographic byte comparison, big-endian conversion and unsigned
complement. [Installed checks](../qualification/README.md#sort-byte-order)
exercise these assumptions and collisions with genuine zero bytes.

## Sort scratch files

The [reader](sort_scratch.py) checks anonymous opens in both Platform
graphs, the [output buffer](SortScratch.mir.in) and the run reader,
batch, merge and pass loop in [OrderTools](OrderTools.mir.in). It reads
the cursor source, destination and swap operands and both fan-in
constants from release MIR. [Lean](SortScratch.lean.in) checks the
two-open failure paths, range progress, buffering, row and refill
failures and the points at which a completed run becomes available.
The [positional I/O model](stream_ops.lean.in) assumes Linux byte counts
and eventual completion or failure after finite interruptions.

Given distinct initial files, induction keeps the read and write sides
distinct through any number of swaps. For any finite list of run IDs,
concatenating successive chunks recovers that list in order. One output
per successful chunk gives exactly the ceiling of the count divided by
32, strictly smaller above the final merge threshold. This uses ordinary
slice iteration and assumes a correct merge within each group. Both
targets passed 12 claims and rejected 36 isolated changes, including a
lost swap, a mismatched fan-in and accepting a truncated run.
See the [installed checks](../qualification/README.md#sort-scratch-files).

## Order checks

The [reader](sort_check.py) checks the `sort` and `runSort` bodies in
[OrderTools](OrderTools.mir.in). It recovers the three check-mode words
from the compiled byte tests and follows argument conflicts, opening,
both reads, comparison, reporting and failure exits. The
[eight claims](SortCheck.lean.in) include an induction over adjacent
comparison results. The number of accepted pairs is the index of the
first decrease or, with `-u`, the first decrease or tie. It is bounded
by the number of pairs. The error route attempts a diagnostic and a
newline before exiting with status 2.

Connect the two ordering constants to `Greater` and `Equal` by
[table inspection](OrderConstants.in). A successful comparison swaps
the current record into the previous slot before the next read. The
proof assumes the sequence of results from the chosen comparator.
Each target rejected 19 changed paths. See the
[guest checks](../qualification/README.md#order-checks) for the
input replacement and diagnostic schedules.

## Merge stdin ownership

The [reader](stream_lock.py) checks the merge flag, the initial Boolean,
the call to `retain` before output preparation and the
[predicate](MergeInput.mir.in). [OrderConstants](OrderConstants.in)
binds the comparison to a single dash. Assume that `Vec::retain` tests
each item once in order and that taking a Boolean returns the old value
and clears it.

The [four claims](Pipeline.lean.in) project the merge-only branch and
show by induction that a named prefix survives, the first dash stays
in position, and the suffix keeps all named operands in order. With
no dash the list is unchanged. Both targets rejected five additional
changes. The previous path passed every operand through to the readers,
violating the single-reader condition. The [guest](../qualification/README.md#merge-stdin-ownership)
checks record boundaries, terminal EOF and equal keys on opposite
sides of the first dash.

## Merge output identity

The [stream reader](stream_lock.py) follows both uses of the
[merge opener](MergeInput.mir.in) in [OrderTools](OrderTools.mir.in).
The direct path collects the open results before entering `merge_k`.
The scratch path propagates each error before constructing a reader.
Both use the [identity check](cat_path.py) for merges to stdout. The
captured merge flag and output option are checked against the caller.

The [five additional claims](Pipeline.lean.in) check guard selection,
the two routes, error propagation and refusal before a merge could
extend its own input. For a successful read, appending to another file
adds no bytes to the unread suffix. This uses stable Linux file identity
and the Rust iterator and `Result` contracts. Both architectures rejected
eight additional changed decisions. The previous paths both opened
operands directly and failed the alias refusal check. See the
[installed cases](../qualification/README.md#merge-output-identity).

## Adjacent records

The [reader](uniq_path.py) checks four `uniq` bodies in
[OrderTools](OrderTools.mir.in) and [four closures](UniqPath.mir.in).
The [22 claims](UniqPath.lean.in) cover parsing and rejection, capped
decimal conversion, field progress, slice bounds, lookahead, member and
separator selection, and failures writing the count, body or terminator.
Both targets rejected 52 altered decisions each.

For a repeated run, track the record index held in the first buffer
and the list already emitted. At each equal lookahead, `-D` emits the
first member once on the second record and each new member immediately.
With `-Du` the previous member is written before swapping buffers.
Induction over the equal lookaheads gives the exact index ranges for both
modes. End-of-run selection suppresses a second emission. An unequal
lookahead is carried into the outer loop. Each successful comparison
consumes a record from the finite input budget.

Connect the flags, literal method comparisons, slice positions, two
buffer references and swaps to the projected branches by inspection of
the matched graphs. Assume the Rust contracts for iteration, ASCII
comparison and decimal formatting. Combine with the shared option,
record reader, write, lock and publication checks under the
[guest assumptions](../qualification/README.md#adjacent-records).

## Comparing records

The [reader](comm_path.py) projects `comm` from [OrderTools](OrderTools.mir.in)
and checks [four option closures](CommPath.mir.in). The
[16 claims](CommPath.lean.in) cover argument precedence, input sharing,
record and output separators, visibility, column choice, refill, order
warnings, write failures, totals and final status. Both targets rejected
42 changed paths each. Projecting the previous build rejected input
access on conflicting separators with two readable inputs or either
input failing.

For sorted inputs, a smaller head cannot match the other remaining
records. Equal heads consume one copy from each side. The run model
counts the common copies and both remainders. The step theorem decreases
the sum of remaining records including the buffered heads. With shared
stdin, assign each successive record to the side requesting it. The
counter bound uses each side's unpaired count plus the common count
and its remaining records. Connect those counts to the two reader
indices, the byte comparison and the emitted slices by inspection.
See the [installed checks](../qualification/README.md#comparing-records)
for assumptions and independent output cases.

## Pasting records

The [reader](paste_path.py) projects the delimiter and merge graphs
from [TextStreams](TextStreams.mir.in). The [15 claims](PastePath.lean.in)
check all 256 escaped bytes, the empty-list fallback, separator indices,
operand setup, diagnostics, read and write error paths and row publication.
The serial index advances even for a suppressed separator. An exhausted
parallel column still occupies its slot. Later occurrences of standard
input use the first reader's index.

The model tracks one remaining count per reader. A pass through any
list of indices, including repeats, decreases the sum if it produces
a row. Otherwise the sum is unchanged and the loop exits. Connect
the counts to the record reader, list positions to vector indices and
the branch observations to byte concatenation by inspection. The
allocation, input and scheduling assumptions are in the
[installed review](../qualification/README.md#pasting-records). Both
targets rejected 33 changed paths on the `ed2301d8` executables.

## Column layout

The [reader](column_path.py) checks the shared `text` graph and
[13 helper graphs](ColumnPath.mir.in) for option values, positive
widths, environment fallback, separators and cell scanning. The
[26 claims](ColumnPath.lean.in) cover argument exits, the table and
heading decision, input errors, record and field charges, width
accumulation, maxima and both grid orders. Ceiling division covers
every record. Quotient and remainder recover each position and its
index. Once a row reaches a missing cell, later cells are absent too.

The reader recovers the checked sum from the compiled operands.
It includes only the previous cell's pending padding, the separator
when present and the next cell's bytes. Reject before any append.
The accepted sum bounds the actual list concatenation. A failed write
exits before another row. At `1ff601f7` each target rejected 37
changes. Projecting `82546768` also rejected its double charge, missing
final field check and unchecked down and across paths.

Use the shared record and scanner arguments above. The mapping of
locals to events, the value lookup and fallback chain, slice and
iterator semantics, the link between width maxima and the padding
precondition, and the composition of the finite loops are reviewed
manually. The proof takes the Rustbox display width of each decoded
unit as input. See [installed tests and assumptions](../qualification/README.md#column-layout).

## Init configuration

[The reader](initconfig.py) checks the remaining 30 rustbox-init-core
graphs with 1,754 blocks, 29 promoted constants and nine layouts. It
follows string comparisons to the return values for the two named boot
levels and fourteen signal spellings. It also checks the five cron field
ranges and equality between the three numeric fallback values and the
corresponding defaults. [Lean](InitConfig.lean.in) covers selected
properties including the decrease in pending logger work, strictly
later minutes, Sunday folding, name filtering, option order, octal
round trips and the upper bound for whole days. The correspondence
of these local models to the complete routines still needs proof.
Before moving notification parsing, the checker rejected 31 altered
claims and 9,503 graph edits per target.

[The guest test](init_config.rs) links the validated release library
with a standalone test driver. On each Linux architecture, all 13,824
three-service logger graphs agreed with transitive closure, including
cycles and disabled targets. The test checked twelve schedules for every
minute of January 1970 against a backward scan, comparing next wakeups
when the reference had a later match in January. It also exercised
32,768 ordered mount option sequences, all 256 octal byte escapes,
in-memory accounts, unit overrides, duration limits, quoted arguments
and 4,096 sequences of notification fields against a reverse scan.
The guest checks PID 1 delivery separately.

## x86 decoder and output

[The reader](x86output.py) checks 68 more binbun-x86 bodies on each
target, including 9 with loops. It compares all 2,519 blocks, 26 promoted
constants and the layouts used by the decoder. Three bodies use
target-specific references. [Lean](X86Output.lean.in) checks selected
properties of those graphs, including coverage of overlapping chunk
copies, register numbering, prefix capacity, cursor progression, address
truncation, rule progress and packed fields. The correspondence between
the graphs and these models is manually reviewed. This does not establish
the meaning of every instruction or every formatting path.

The reader traverses the compiled tables from all 5,120 page entries.
The 483 reachable decision nodes are acyclic with depth at most two.
Each rule list terminates within 21 entries. Rule and program indices,
action slices, opcode pages, operand templates, register name boundaries
and the 24 size combinations are checked against their own bounds or
width rules. Eleven altered tables per target were rejected. Lean rejected
68 altered claims. Each target distinguished 15,996 graph edits including
deletion of each individual block.

[The LLVM check](x86_roundtrip.py) builds an x86 object with 8,848
arithmetic instructions including scaled displacements, extended
registers and vector masks. Run it without arguments to produce ops.o,
run the full Linux installation's objdump -d on that file, then pass
the captured log to the same script. Both Linux guests matched every
address and byte, including reassembly of the rendered text. Changed
addresses, lost instructions and a changed operand were rejected on
both targets. Installed binaries were identical to the preceding build.

## AArch64 operand output

The LLVM comparison caught an incorrect destination in the installed
disassembler. The matrix outer products printed a Z vector instead of
a ZA tile in 124 cases. MOPA, MOP4, ADDHA and ADDVA now share the
tile constructor with TMOPA. The [reader](armoutput.py) checks the
constructor and its four direct uses. The [packing proof](ArmOutput.lean.in)
recovers all 16 tile indices and eight size codes independently.
The full installations grew by 288 bytes on ARM64 and 96 on x86_64.
The compact binaries stayed identical.

The [capacity proof](ArmCapacity.lean.in) follows all control-flow edges
in 25 functions. It checks that each direct push has a free slot assuming
an empty operand list on entry, except the pattern and barrier helpers
which permit three and four existing operands respectively. This uses
the reader's effect bounds for nested calls and assumes they hold.
Another [21 graphs](ArmOutput.mir.in) and [four promoted constants](ArmOutputConstants.in)
cover selection, tile packing, indices, cursor advancement and formatting.
Those correspondences are manual. Complete instruction decoding and
formatting remain open.

Each Linux full install passed all 33,187 [LLVM round trips](arm_roundtrip.py),
including every ZA mask. Lean rejected 25 changed operand counts and
21 changed claims. Each target rejected 805 block deletions and 3,993
other edits to the 21 graphs.

Sharing complex arithmetic operand construction and deleting five
unreachable guards removed 31 Rust lines and 33 MIR blocks. The full
installations then shrank by 224 bytes on ARM64 and 32 on x86_64.
On the ARM64 host, 4,194,304 generated words agreed with the previous
decoder on rendered text, operand count and invalid status. The two
Linux builds repeated all 33,187 LLVM round trips.

## AArch64 decoder fields

The [reader](armslices.py) connects 1,335 bit and field calls in 121
functions to [inclusive intervals](ArmSlices.in). The inventory records
block, destination, input, return block and helper before each high and
low bit. It freezes the observed locations. The [Lean proof](ArmSlices.lean.in)
uses the [scalar helper model](bit_fields.lean.in) to show that for every
32-bit input the result fits, each retained bit equals the corresponding
input bit and every higher bit is zero. At five variable sites the reader
follows scalar definitions through predecessor blocks. It checks 20
position and width combinations there and 1,330 fixed calls.

This trusts scalar def-use reconstruction and the MIR reader. The claims
leave the architectural choice of field and how each caller uses it open.
Lean rejected 121 changed widths. On each architecture, removing each
call and changing each of 6,171 operands or return edges separately
also disagreed with the inventory. LLVM reassembled all 30,261 outputs
of each installed full-profile objdump to the original instruction bytes
in the [round-trip test](arm_roundtrip.py). Compact installs omit objdump.

## Numbers and encodings

The [reader](numbertools.py) checks [41 graphs](NumberTools.mir.in) and
[22 promoted constants](NumberConstants.in). The [Lean proofs](NumberTools.lean.in)
include filename escape round trips, radix reconstruction, padding,
progress even when the line wrapper emits only a newline, tab alignment,
truncate bounds, saturated rounding and component slicing. The correspondence
to release MIR is manual. These local claims leave whole parser and
formatter refinement open.

Each full and compact Linux install passed 142 encoding checks against
Python and a whole-number Base58 converter, plus 12 tab, 30 path and 35
numeric comparisons with GNU utilities. These included 4,020 signed
inputs across four divisors and five rounding modes. All 24 file-size
checks passed on each install. Lean rejected 41 altered claims. Both
targets rejected 1,950 block deletions and 9,758 other graph edits each.

## Archive commands

The [reader](archivecmd.py) checks [100 graphs](ArchiveTools.mir.in),
[11 x86_64 variants](ArchiveTools.x86_64.mir.in) and
[130 promoted constants](ArchiveCmdConstants.in). The [Lean claims](ArchiveTools.lean.in)
include ZIP bounds, directory traversal order, segment changes, worker
counts, frame concatenation and module index properties. For one CPIO
inode with a single payload the model tracks waiting aliases, saved bytes
and delivery. It checks payload delivery across earlier or later selection.
The mapping to Rust is manual. This leaves arbitrary interleavings of
groups, filesystem effects and whole-command refinement open.

Both Linux targets in full and compact installs passed 59 stream and
archive checks, including all four individual paths from two concatenated
newc segments that reuse an inode. Python recovered the expected five
files (100,256 bytes) from each guest's tar and both ZIP outputs.
Nine more command checks covered module metadata, dependency and alias
indices and an invalid worker count. The dependency plan respected a
diamond graph over data-only ELF objects. Python recovered all 2,097,920
bytes in order from gzip with two and four workers. No live module
operations were exercised in these checks. The earlier 99-graph run rejected 7,350
block deletions per target. ARM64 rejected 33,710 other graph edits and x86_64
rejected 33,682. Lean rejected 99 altered claims.

## Sorting and grouping

The [reader](ordertools.py) checks [50 graphs](OrderTools.mir.in) and
[58 promoted constants](OrderConstants.in). The [Lean claims](OrderTools.lean.in)
include linear probing progress toward an empty slot, slot accounting,
key projections, byte filtering, prefix order, tie breaking, merge pass
progress and duplicate counts. The graph correspondence is manual.
These claims leave full comparator correctness and whole-command
refinement open.

For [map indices](../qualification/README.md#map-indices), the reader
extracts six empty markers and six deletion markers from the release
probes, including rehash and the store on deletion. [Lean](SlotIndex.lean.in)
checks their exact values on each target. A vector of entries must use
fewer than 2⁶³ bytes. Each entry includes a u64, so neither a live
index nor the last index during a swap can equal a marker. Each of 12
individual substitutions of the old 32-bit values breaks a witness.

For [graph ordering](../qualification/README.md#graph-ordering),
[the reader](topology.py) projects parser and input decisions, queue
operations, predecessor search, cycle reporting and final writes from
`tsort`. It checks the closures for delimiters, empty tokens, new nodes
and edge equality. The [model](Topology.lean.in) counts each parallel
edge separately. At a queue boundary every live node with no incoming
edges occurs once in the queue. A pop consumes one node and visiting
its successors restores this invariant. When the queue is empty, every
remaining node has a predecessor. Each fresh link preserves paths from
the new head to all linked nodes. Reusing a link gives a cycle whose
closing edge can be cut once. Either step decreases the sum of remaining
nodes and edges. Every complete run emits a permutation respecting the
uncut edges, with no cuts exactly when the input admits a strict ranking.

These checks assume faithful collection operations and a complete scan
of the node permutation. The correspondence between the graph data in
Rust and the abstract lists is manual. Lean checks 37 claims and rejects
34 altered decisions on each target, including reversed readiness tests,
incorrect counter updates and discarded output failures.

The ordinary and prefix comparisons now share one byte transform.
On Apple ARM64 the old and new comparators agreed on 2,097,152 pairs
across 32 flag combinations. The prefix shortcut agreed with full
comparison on the same inputs. A size-optimized build with full LTO
kept the median times of five local samples within 2.3% of baseline
across nine repetitions each. Installed executable sizes were unchanged.

Each Linux installation passed 160 comparisons with GNU sort, comm,
join, uniq and tsort. These included all 32 filter combinations with
stable and unique ordering, scratch runs and merges of 1 to 65 streams.
Each also repeated 35 AWK, 169 ed and 131 sed checks. Both targets
rejected 2,740 block deletions and 13,104 other graph edits each.
Lean rejected 50 altered claims.

## Civil time and date formatting

The [reader](timetools.py) checks [54 graphs](TimeTools.mir.in),
[the x86_64 date entry](TimeTools.x86_64.mir.in) and
[74 promoted constants](TimeConstants.in). The [Lean claims](TimeTools.lean.in)
include the two-digit year window, leap-second bounds, last-weekday
selection, TZif record widths, negative epoch rounding, signed zone limits
and formatter progress. The graph correspondence is manual. These are
local properties, leaving general date grammar and time zone behavior open.

The [release library test](core_tools.rs) checks both TZif timestamp widths.
For each width, assign three possible types to each of four transitions
in all 81 combinations. Compare the offset, daylight flag and abbreviation
with a reverse linear search immediately before, at and after each transition
and at both signed 64-bit limits. Two more checks use a seasonal footer
without transitions. Each `524124fa` library chose standard time before
the first transition. All four `dd156b32` libraries passed 2,270 checks each.

An independent walk from January 1600 to January 2000 checks the second
before, at and after five annual changes. It covers signed transition
hours, the first Sunday, day 365 in common years and a change specified
in daylight time. Three probes per year check permanent daylight time.
Two more use the signed 64-bit endpoints. Each of the four `dd156b32`
libraries failed the first early start. The `3f90872c` libraries passed all
7,202 additional comparisons each.

All four Linux installations initially disagreed with GNU date 9.12 on
16 of 154 cases. Rustbox allowed offsets past one day. The corrected
parser checks the total, preserving accepted spellings such as +2360.
Each installation then passed all 154 cases. An additional batch compared
both signs and both HHMM and HH:MM spellings for hours 00–25 and minutes
00–99. GNU date, a separate arithmetic oracle and each guest agreed on
9,448 timestamps and 952 rejected offsets. The
[unit test](../../engines/primitive-core/src/tz_datetime.rs) repeats
the matrix using minutes.

Lean rejected 53 altered claims. Both graph checks rejected 4,699 block
deletions and another 22,445 changes on ARM64 and 22,441 on x86_64.

## File identification

The [reader](filemagic.py) checks [23 graphs](FileMagic.mir.in),
[three x86_64 stat variants](FileMagic.x86_64.mir.in) and
[39 promoted constants](FileConstants.in). The [Lean claims](FileMagic.lean.in)
cover read progress, ELF note alignment, MIME output lengths, JSON parser
bounds, compression limits, symlink handling and other local decisions.
The mapping is manual. It does not prove the full format recognizers.

Each target rejected 1,601 block deletions. ARM64 rejected 7,552 other
graph edits and x86_64 rejected 7,544. Lean rejected 23 altered claims.
Each Linux installation passed 82 file cases including JSON nesting at
255, 256 and 257, gzip output around 64 KiB, bzip2 trailing data,
symlinks and file lists. After the decoder change each installation
also repeated the 48 encode and 74 decode and error checks below.

## Compcol streams

The [reader](compcoltools.py) checks [205 graphs](Compcol.mir.in)
and [69 promoted constants](CompcolConstants.in). The [Lean claims](Compcol.lean.in)
cover local properties of Huffman codes, DEFLATE, LZMA, XZ, LZ4, bzip2
and the branch and delta filters. The correspondence between the claims
and graph operations is manual. Full codec equivalence and termination
remain open. The bzip2 decoder now owns its output limit directly. Removing two
empty trait defaults and their two forwarders left no pending Compcol bodies.

Each target rejected 8,494 block deletions and 62,445 other graph changes.
Lean rejected 205 altered claims. Full and compact Linux guests on ARM64
and x86_64 produced identical sets of 48 frames. Host gzip, xz, bzip2
and lz4 recovered all 2,132,776 input bytes per installation. Each
installation also passed 74 decode and error cases, including concatenated
frames, one- and four-byte truncations and XZ x86 and ARM64 filters.

## Zstandard encoding

The [reader](zstdencode.py) checks [90 graphs](ZstdEncode.mir.in)
in zrip_encode, 2,766 blocks and [10 constants](ZstdEncoderConstants.in).
[Lean](ZstdEncode.lean.in) covers table bounds, packing, repeat offsets,
match positions, skipping interior positions, input consumption and
frame size encoding. The graph correspondence is manual. The checks
do not establish globally optimal parsing or all compression ratios.

The high-level encoder was repeating match searches inside long
matches that candidate collection already skipped. It now retains
literal transitions at each position and resumes search at the match
endpoint. On one native Apple ARM64 release run for 128 KiB of zeros,
level 13 took 2.52 ms after the change versus 7.96 s before, level 19
took 3.52 ms versus 26.42 s. Each result was 29 bytes. These single
measurements concern a highly repetitive input. In 308 comparisons at
levels 13, 15, 19 and 22, all sizes matched and one frame changed bytes.
Host zstd recovered the original input in every case.

The earlier ARM64 guest timed out during the 132,000 zero byte cases.
The complete rerun passed on both guests and profiles. All four produced
the same 54 frames from 2,934,223 input bytes, including dictionary
and multi-block inputs. Host zstd decoded every frame. Only
rustbox-archive changed, shrinking by 32 bytes on ARM64 and growing by
16 bytes on x86_64. Each target rejected 2,766 block deletions and
18,315 other graph changes. Lean rejected 90 altered claims.

## Zstandard decoding

The [reader](zstddecode.py) checks [104 functions](ZstdDecode.mir.in)
in zrip_core and zrip_decode and [17 promoted constants](ZstdConstants.in).
Five [x86_64 graphs](ZstdDecode.x86_64.mir.in) differ from ARM64,
including the optional Huffman row lookup and a crate reference in the
sequence tables. Each target requires its exact variant.

The [Lean claims](ZstdDecode.lean.in) include conservation of unread
bits on refill, FSE stride coprimality for logs 5 through 12, direct
weight packing, the empty XXH64 vector, chunk bounds, repeat offsets,
header widths and decoder staging. The cold hint has no state effect.
Mapping to [RFC 8878](https://www.rfc-editor.org/rfc/rfc8878.html)
is manual. These checks leave general decoding equivalence and
termination of the complete stream open.

Each guest and profile passed 115 cases against host zstd, including
31 input sizes with three data distributions, ten pairs of concatenated
frames, eight raw or trained dictionary cases and four missing dictionary
errors. The graph checks rejected 3,832 block deletions and 25,906 other
changes on ARM64, 3,804 deletions and 25,729 other changes on x86_64.
Lean rejected 104 altered claims.

## Compression streams

The [reader](compressiontools.py) checks the remaining [14 driver
graphs](CompressionTools.mir.in), 634 blocks and [21 promoted
constants](CodecConstants.in). The [Lean claims](CompressionTools.lean.in)
cover input progress, splitting and replaying a prefix, the legacy LZ4
magic number, bounds on chunk sizes, and skipping successive metadata
payloads. These claims rely on manual mapping and the stated codec
progress assumptions. Codec equivalence remains open.

### Driver, drain and worker paths

The full checker joins four readers to the same 14 release bodies by
artifact, MIR position, signature and claim. A missing or duplicate
match fails the run. See `ARCH-compression-paths.tsv`. The last two
readers below also follow calls into the shared archive and worker code.
All counts below apply separately to ARM64 and x86_64. These checks add
properties to the existing body inventory.

| Reader | Lean theorems | Rejected mutations | Observable behavior |
| --- | ---: | ---: | --- |
| [Chunking](compression_path.py) | 8 | 7 | Finite fragmentations of the same input yield the same writes, failed attempt and stop reason. |
| [Raw DEFLATE pool](deflate_path.py) | 10 | 12 | Reset, delivery order, progress and first failure across replies. |
| [Legacy LZ4](legacy_path.py) | 9 | 11 | Repeated magic words, block bounds, short reads and delivery across output slices. |
| [Stream driver](stream_path.py) | 22 | 15 | Dispatch, metadata recognition, prefix replay, encoder progress, decoder retries and end checks. |
| [Archive I/O](archive_io.py) | 7 | 8 | Exact reads reject insufficient input. The compressed visitor must succeed and the remaining chunks must end at clean EOF. |
| [Workers](worker_path.py) | 13 | 14 | Thread limits, task handoff, join order, failure propagation and acknowledged frame prefix. |
| Total | 69 | 67 | |

For each changed edge or operand, the [shared checker](launch_path.py)
first proves the concrete observation on the original graph. It then
changes one instruction in memory, regenerates the definitions in an
isolated Lean namespace and requires the corresponding observation to
fail at its own line. This also applies to the six PID 1 graph readers,
launch and notify. Mutants never run in the installed binaries.

The proof maps instruction and field positions to events manually.
It assumes Rust slice, iterator, allocation and result contracts. Codecs
must report valid consumption and initialized output within the supplied
buffers. The DEFLATE termination argument requires a finite output bound.
The worker proof assumes normal pthread ownership and join behavior.
It preserves handle order given ordered replies. A rejected write can
have external effects before reporting failure. The proofs leave the
bitstream algorithms, allocation failures, kernel effects and general
thread interleavings open. The existing ArchiveWorkers and ArchivePublish
models cover 53 and 226 distinct states respectively.

Run the [guest check](stream_cases.py) from the repository root with
`python3 tests/release-mir/stream_cases.py STAGE PACKAGES LOGS`. Supply
the installation tree with `ARCH/{full,compact}/usr/bin`, the nine.py
Alpine fixtures with `virt-ARCH` directories and a writable log directory.
It needs QEMU, zstd and lz4. Each guest checks five reference tar streams,
truncation, unchanged source and destination on failure, valid replacement,
skippable metadata, legacy concatenation and a two-entry ZIP. The host
independently decodes eight guest outputs, including a two-worker Zstandard
stream with two full frames and a partial frame. All four profiles passed.
The [Rust tests](../../engines/compression/tests/streams.rs) inject sink
and source failures and exercise DEFLATE reuse after errors. Run them with
`cargo test --frozen --release -p rustbox-compression` on a native host.
The three unit and two integration tests passed in each Linux guest architecture.

### Compression semantics and live module effects

These additional checks reuse the existing release inventory. Each full
run checks the following properties separately on both targets.

| Reader | Theorems | Isolated mutations | What is checked |
| --- | ---: | ---: | --- |
| [Command arguments](compression_args.py) | 16 | 24 | All 16 alias defaults, common decode flags, test mode, gzip and LZ4 planner and Kbuild |
| [LZ4 blocks](lz_match.py) | 35 | 37 | Block acceptance and output, token fields, capacity, termination and overlapping copies |
| [Kernel bindings](module_kernel.py) | 7 | 20 | File acquisition, job checks, C strings, syscall arguments, status before cleanup, dry runs and duplicate loads |

The [command model](CompressionArgs.lean.in) uses UTF-8 arguments and
fixed worker counts. The complete alias table checks suffix, decode,
stdout, multi-input and retention defaults. The reader checks the codec
tag layout and follows the two separate compiled suffix tests for
display commands. The switch projection checks the common option
assignments and the final test override. The longer argument planner
covers selected gzip and LZ4 combinations only. It excludes automatic worker selection and help/version
exits. A missing plan can indicate an argument outside this subset.

The [LZ4 proof](LzMatch.lean.in) uses the [block format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md)
as the byte contract. The two block decoders select between wide copies,
direct copies, filling, repeating a short pattern and growing history.
For positive distance d the model terminates and preserves the d history
bytes. Byte j of the match equals the byte d places before it, including
when that byte was produced in the same match. The long-match proof
composes the continuation run, remaining input, capacity check and copy.
The projection binds branch targets, stride arithmetic and minimum
operations. It also reads the literal ranges, both slice space checks
and both wide store lengths. Lean bounds the physical read and write
widths. Each modeled match store stays inside the slice and writes at
most 15 bytes beyond the logical end. The proof preserves the tail
beyond that bound. It assumes valid history, representable indices,
successful vector growth and the specified behavior of Rust slice and
vector operations.

The `Block` relation specifies complete token sequences with arithmetic
nibbles, a little-endian distance, a mathematical length sum and periodic
history bytes. The projected decoder uses the compiled bit operations,
extension branches, guarded copy loop and early return. `blockCorrect`
proves equivalence for successful output, including preserved history
and the output bound. Each continuation consumes at least one byte.
A top-level empty input succeeds. A match with no following token fails.
`decoderAgreement` proves equal acceptance and bytes for the two models
starting with empty history. `matchBound` covers adding four to the match
length with at most 2^56 input bytes.

This is a logical block contract. It permits short final literals and
does not enforce encoder layout recommendations. It groups failures
together. Error variants, partial buffers on failure, the translation
from all MIR instructions to list operations, framing and encoding
remain outside this proof.

[ArchiveVisibility](../../proofs/ArchiveVisibility.tla) models two writers
sharing a destination and a reader holding a descriptor. Only the first
writer removes its input. Linux [rename](https://man7.org/linux/man-pages/man2/rename.2.html)
with RENAME_NOREPLACE claims an unused sibling before Rustbox checks its
device, inode and link count. [Unlink](https://man7.org/linux/man-pages/man2/unlink.2.html)
then acts on that sibling. A failed check or unlink triggers a no-replace
restore. A collision during restore leaves the captured file at the
reported sibling and the new occupant at the original name. The diagnostic
uses lossy UTF-8 for non-UTF-8 names. The move can temporarily hide a
replacement. Unsupported renames, overlong names or 256 collisions can
leave the output committed and the input in place with a failure status.

TLC explored 330,084 states to depth 269. Only completed states admit
an explicit idle step. Deadlock checking is enabled. Eventual completion
assumes weak fairness of the next action and returning operations.
The [suite](../check-proofs.py) also requires a deadlock with the claim
disabled and lost-file traces for direct unlink and for replacement of
the claimed sibling after inspection.

**The acquired sibling must remain private.** Use keep mode for inputs
in directories where other writers can change these names. The model
assumes local filesystem operations, disjoint inputs, private output
staging and no outside destination edits, crashes, inode reuse or
in-place changes. A second forced publication can supersede the first.
Cleanup failure can leave a partial output sibling.

[ArchiveDurability](../../proofs/ArchiveDurability.tla) checks a separate
single-writer model. A named job that will remove its source calls
[fsync](https://man7.org/linux/man-pages/man2/fsync.2.html) on the staging
descriptor after codec success and before close. After metadata and
publication it syncs the destination directory using the pinned output
root. A failed file sync prevents publication. A failed directory sync
returns an error with the output published and the source still present.
Keep mode and stdout skip the two syncs.

TLC explored 18 states with separate file and directory persistence,
failure and crash outcomes. It stops counting the input at the first
rename of its name. The suite requires loss of the last guaranteed copy
if either barrier is omitted. The model assumes an initially durable
input and parent directories, correct codec bytes, honored filesystem
barriers and no competing destination changes. It covers data and the
published name. It excludes metadata durability, automatic cleanup of
leftover siblings, persistent input removal and storage device faults.

The [compiled path proof](CompressionJob.lean.in) follows the final keep
flag and both dash comparisons through the job tuple and closure.
For any modeled failure or change result, keep mode, stdin or stdout
excludes the input claim. The parser separately checks keep and removal
precedence. These checks assume the parsed operands reach the job intact.
The proof links the named limited
decode, sync calls, publication outcomes, change checks and unlink decision.
It uses the observed change time before claim because rename changes
that timestamp. It compares size and modification time after claim.
Identical observed metadata does not guarantee identical bytes. Writes
after inspection and writers with access to the acquired sibling still
require external coordination.

Run `python3 tests/release-mir/retire_cases.py` for 130 deterministic
fault and replacement schedules over the production helper. Append
`BUILD PACKAGES LOGS` for the same schedules and five filesystem cases
in Linux guests. BUILD holds the full release target directories.
Appending `PROOFS` after `LOGS` also checks all 135 guest observations
against the compiled decision model on each architecture. Each guest
reports the injected conditions, attempts, ordered filesystem calls,
success, recovery warning and final identities at both names. The
[Lean model](CompressionJob.lean.in) proves the first free slot for
any occupied prefix and evaluates the trace and name changes for each
schedule. The helper uses an injected filesystem for 130 schedules.
Distinct injection times can map to the same Lean trace. Five further
cases use real Linux syscalls with controlled timing.
The probes check restoration, deletion with a new occupant, conflicting
restore, a length change and a same-size overwrite with a one-nanosecond
mtime change. All four installations also passed 256 occupied staging
slots, retry with the last slot free and directory sync failure followed
by successful retry after restoring read access.

In a separate Linux experiment, the release entry point and release
libraries were relinked with a test-only fsync wrapper. On each target
an injected EIO at the first sync preserved the old destination, while
an EIO at the second left the new output visible. In both cases the
input survived and the command returned 1. Forced process exits just
after each successful sync also preserved the input. The first left
the completed temporary file. These tests used guest memory filesystems.
They did not simulate power loss on physical storage.

The [disk test](durability_cases.py) uses QEMU's
[blklogwrites](https://github.com/qemu/qemu/blob/master/block/blklogwrites.c)
and e2fsprogs on private image files. Each guest overwrites an existing
destination on a fresh ext4 filesystem. The test replays each logged
write or flush in order and runs [journal recovery](https://man7.org/linux/man-pages/man8/e2fsck.8.html)
with `e2fsck -p -E journal_only` on a separate copy. It reads both names
with debugfs, requires an intact source until publication and checks the
new bytes independently with Python gzip or the original payload.
The full log must reproduce the final disk image exactly.

The eight gzip encode and decode runs passed 202 prefixes including
initial states, 175 cuts inside requests at 4 KiB boundaries and 248
additional subsets of complete requests between flushes. The default
run assumes intact 4 KiB blocks. Requests in each interval must be
disjoint so their order cannot change the result of a subset. Masks
in the `.cuts` log use bit zero for the first request after a flush.
Partial requests are tested in recorded order. Each ordered trace
advanced from the original pair to the source and complete new output,
then to the new output alone. The final guest sync records deletion.

**The separate `--sector-cuts` experiment failed journal recovery.**
The single-group control passed 188 prefixes and 154 reordered subsets.
Of 2,092 partial requests at 512-byte boundaries, 2,076 recovered.
All 16 failures ended at byte 1,536 of the disk image. The first and
second halves of the ext4 superblock came from different writes.
e2fsck reported a superblock checksum mismatch and exited 8. The
harness records these failures and returns nonzero. It performs no
repair. File contents after those cuts are unknown. Counts depend on
write scheduling. These results exclude physical hardware faults,
lost flushes and simultaneous tears and reordering.

**Offline recovery with a backup superblock.** The original 32 MiB image
has only one group. A separate run used [mke2fs](https://man7.org/linux/man-pages/man8/mke2fs.8.html)
with 4,096 blocks per group to provide a second group. Only for this
fixture, the [alternate superblock](https://man7.org/linux/man-pages/man8/e2fsck.8.html)
is at block 4,096. Only the observed checksum failure at byte 1,536
triggers a repair. The harness saves the torn bytes in a compressed
image and boots a fresh guest with a disposable copy. It installs the
[pinned upstream recovery tools](../rootfs/RECOVERY.md) from CACHE.
A second copy with the backup erased must fail. Guest e2fsck repairs
the unmounted disk using the intact alternate, then checks it read-only.
Linux mounts it with `ro,noload` for byte comparisons. Host e2fsck and
debugfs independently check the disk and the exact pre-tear state.

All eight traces passed 198 ordered prefixes, 422 reordered subsets and
2,306 partial writes. Sixteen required offline repair, eight before
publication and eight after. These are fresh traces on the two-group
fixture. Historical single-group failures remain failures.

[ArchiveRecovery.lean](../../proofs/ArchiveRecovery.lean) proves that
permutations of any disjoint persisted subset produce the same sector
values. The trace checker enumerates partial requests and non-prefix
subsets independently, checks the ordered state transitions and requires
the prior state at each alternate recovery. It rejected an omitted case,
a duplicate, a rollback and a failed repair. It assumes the recorded
device writes and byte comparisons are accurate. It does not verify
ext4 or the repair tool implementation.

Run from the repository root with the same directories as stream_cases.py.
Use separate log directories and populate CACHE for both targets.

```sh
python3 tests/release-mir/durability_cases.py STAGE PACKAGES LOGS
lean --run proofs/ArchiveRecovery.lean 8 LOGS/*.tsv
python3 tests/release-mir/durability_cases.py STAGE PACKAGES REPAIRS --backup-recovery CACHE
lean --run proofs/ArchiveRecovery.lean 1 REPAIRS/*.tsv
python3 tests/release-mir/lz_cases.py STAGE PACKAGES LOGS PROOFS
python3 tests/release-mir/kernel_cases.py STAGE PACKAGES LOGS
```

`PROOFS` contains the two target directories with
`ARCH-lzvectors.cases` and `ARCH-compressionjob.lean` from the release proof run. Omitting it runs the
original corpus only. [Lean](LzVectors.lean.in) generated 2,336 cases
per target. The production vector decoder matched 532 successes and
1,804 rejections. The slice decoder matched all 2,080 cases with empty
initial history. The corpus includes every token byte, prior history,
out-of-range offsets, short limits and all prefixes of a long sequence.
Both installed and upstream lz4 decoded the 256 complete multi-sequence
blocks in legacy and standard frames.

Each installation decoded 364 hand-built blocks in each of two LZ4
formats. The one-byte reference expansion and host lz4 agreed. Four invalid
blocks left a prior destination intact. The host also decoded the Kbuild
legacy stream. A reader held across replacement recovered the old bytes.
Two writers retained one complete result in each replacement mode.
Each guest checked the six keep, removal and stream cases with an occupied
sibling. A separate [overflow-checked probe](lz_bounds.rs) compiled the
production decoder source for each guest. It checked 364 vector appends,
6,552 slice decodes with 0 through 17 extra bytes and 6,552 corresponding
one-byte-short limits. The latter required a corruption error. Both slice
paths checked sentinel bytes outside the allowed write region.

The [kernel model](ModuleKernel.lean.in) assumes the libc result contract,
descriptor ownership, format detection and filesystem effects. In four
offline Linux 6.12.121-0-virt guests, the installed commands loaded loop
with parameters, exercised duplicate and absent cases, loaded ext4 with
its dependencies and observed busy removal. The kernel fixtures lack
[in-kernel decompression](https://man7.org/linux/man-pages/man2/init_module.2.html).
Direct gzip insertion returned EOPNOTSUPP and left loop absent. Explicit
Rustbox gzip decompression recovered the original module, which loaded.
The harness also checked [nonblocking removal](https://man7.org/linux/man-pages/man2/delete_module.2.html).
[ModuleLifetime](../../proofs/ModuleLifetime.lean) with `--matrix`
matched 32 FAT observations per guest, including the original 12 boot
observations. Lean proves the trace exercises all 25 pairs of a closed
state and an action. The guest checked both holder links after each
step and then ran four pairs of concurrent loads and removals. The
harness established the initial two consumers explicitly. The model
covers one shared provider, two consumers and no outside users.

The [concurrent model](../../proofs/ModuleLifetime.tla) explored 65
states with deadlock detection and an idle step only after completion.
Progress assumes weak fairness and returning kernel calls. The suite
requires a deadlock if release is disabled and a safety violation if a
busy provider can be dropped. Atomic kernel dependency checks are an
assumption. Live results are specific to the tested kernels.

### Compression batches

For a named output, the key is the parent device and inode plus the
leaf bytes. This works even when the output is absent. The
[reader](compression_job.py) checks the release graph for the parent
lookup, stat fields, borrowed job destination, set insertion, retry
edges and exit through cleanup. [Lean](CompressionJob.lean.in) checks
the error paths and proves that with successful lookups and no input
aliases, the scan accepts exactly the duplicate-free key lists disjoint
from the keys already seen. This uses the set insertion contract and
assumes stable parents and byte-sensitive names throughout publication.

With `PROOFS`, [the gzip cases](lz_cases.py) turn three exit statuses per
installation into Lean checks using parent identities from BusyBox stat
and independently derived output names. A late collision must preserve
an earlier unrelated input, reversed operands must preserve an existing
destination, and matching leaves in separate directories must succeed.
The guest checks bytes and source removal separately. A process racing
to rename a parent or alter a private sibling is outside this claim.

### Archive command paths

The [archive join](init_paths.py) requires one path reader for each of the
100 archivecmd rows per target. It checks the artifact, line, signature,
family and claim, rejects overlap and writes `ARCH-archive-paths.tsv`.
The 19 ZIP and shared staging rows below retain their previous mappings.
Three more rows reuse the [worker proof](worker_path.py). The other 78
rows have the following checks on each architecture.

| Reader | Rows | Theorems | Rejected mutations | Selected behavior |
| --- | ---: | ---: | ---: | --- |
| [Dispatch and input](archive_front.py) | 12 | 15 | 16 | Name switches, status, retries and buffered byte order |
| [Creation](arch_create.py) | 21 | 27 | 24 | Member selection, traversal decisions, name stripping, counts and finalization |
| [Extraction](newc_path.py) | 12 | 26 | 20 | Hard-link delivery, replay, segment reset and deferred links |
| [Compression jobs](compression_job.py) | 9 | 40 | 59 | LZ4 operands, destination keys, dictionary limits, sync, commit, input changes and restore |
| [Modules](module_path.py) | 24 | 30 | 27 | Metadata, dependency ordering, index publication and inspection mode |

The [newc proof](NewcPath.lean.in) compares the visitor counts for a
single inode against an independent tally for arbitrary finite selection
and payload sequences. It assumes valid link counts, sufficient budget
and successful reads and visits. The [compression proof](CompressionJob.lean.in)
uses the compiled publication outcomes for a named, limited decode once
a temporary file is acquired. A source unlink attempt requires successful
decode, final write, close, metadata and rename, requested removal and a
matching identity check. The reader follows path operands through their
borrows to check which name each rename, stat and unlink uses. The
claims also cover the 256-attempt bound,
the second identity and single-link checks and preservation of a new
occupant during recovery under the private sibling assumption.
The ordinary suffix result covers entry to the strip path after the
special archive suffixes are exhausted. The exclusive publication result
assumes two private stages, successful bodies and metadata, and an atomic
no-replace rename with one success and one collision. The losing job
attempts cleanup and never requests source removal. The composition
reader also rejects an inverted rename flag with unchanged syscall
results, since outcome checks alone cannot detect that change.
The [module proof](ModulePath.lean.in) derives
reverse postorder for finite DFS derivations with valid indices and fresh
visit stamps. These results rely on the mapping of MIR operands and calls
to events and on library, codec and Linux contracts. They leave full
parsing, traversal, concurrent filesystem changes and kernel effects open.

Run `python3 tests/release-mir/archive_cases.py STAGE PACKAGES LOGS` with
the same directories as stream_cases.py and Clang on PATH. Both installed
profiles on ARM64 and x86_64 passed the two-input LZ4 cases, output
collisions, hidden .tgz, failed and successful gzip replacement, repeated
tar extraction and two concatenated newc segments sharing an inode number.
Each segment puts the data on an unselected name, in opposite orders.
Clang generated target ELF fixtures for plain, gzip, XZ and Zstandard
module files. Each guest read their metadata, built indexes, resolved an
alias and compared the dry-run plan with the expected dependency order.
No module was loaded or removed.

### ZIP extraction and publication

The [archive join](init_paths.py) checks the 13 ZIP graphs and six shared
archive graphs against the release inventory. See `ARCH-archive-paths.tsv`.
These are additional properties of existing entries. Per architecture
the 61 theorems include four checksum compositions. All 64 mutated
observations first passed on the release, then failed in isolation.

| Reader | Theorems | Mutations | Scope |
| --- | ---: | ---: | --- |
| [Commands](zip_command.py) | 3 | 8 | Option bytes by command, operands and final operation |
| [Directory](zip_directory.py) | 13 | 11 | End record, ZIP64 fields and bounds, timestamp decisions |
| [Writer](zip_writer.py) | 11 | 10 | Entry policy, sizes, output failure and directory writes |
| [Delivery](zip_delivery.py) | 16 | 14 | Header agreement, delivery, length, EOF and checksum |
| [Extraction](zip_extract.py) | 9 | 12 | Read errors, file publication, writes and sparse extension |
| [Staging](archive_stage.py) | 5 | 9 | Destination policy, name collisions, failure and cleanup requests |
| [Checksum composition](ZipCrc.lean.in) | 4 | 0 | Incremental IEEE CRC-32, stream acceptance and rejection before rename |

The ZIP64 reader now measures space before accessing the 56-byte fixed
record. It adds the variable length with checked arithmetic after proving
the 12-byte prefix fits. The old expressions could wrap before validation.
The [bounds proof](ZipDirectory.lean.in) covers both layout constraints
and overflow. The checksum proof uses the generated numeric proof and
the archive projections. Grouped updates over any finite fragmentation
give the same checksum as byte-wise processing. Assuming the visitor
continues reading and propagates failures, an invalid member cannot
authorize a rename. An acquired staging path incurs a cleanup request.

The [guest test](zip_cases.py) takes the same arguments as stream_cases.py.
Both profiles on each architecture read classic and ZIP64 fixtures, checked
empty files and three zero-filled layouts, exhausted all 256 temporary
names and then used the last available name. Four invalid ZIP64 records
and a bad CRC failed validation and extraction without replacing the old
file. Two simultaneous writers produced one successful result without
overwrite and two with overwrite. The final file matched a complete input.

[ArchiveSlots](../../proofs/ArchiveSlots.tla) models two writers and two
temporary names, including pre-existing names, failed cleanup and both
replacement policies. TLC visited 860 distinct states. Allowing occupied
names, ignoring the replacement policy or publishing the previous value
each violated an invariant in separate temporary copies of the model.

The projections rely on the event mapping, successful allocations,
reader and codec contracts, and Linux seek, write and rename semantics.
They cover selected effects of regular files. They leave complete byte
serialization, the entire ZIP grammar, crash recovery, unrelated writers
and the full Linux implementation outside the proof.

### Skippable frame detection

With a skippable frame before a Zstandard frame, zstdcat previously
returned the compressed input unchanged with status zero. Both
architectures and both profiles reproduced this. Detection now reads
past shared metadata using the same 16 KiB buffer as the decoder.
On each installed profile and target, 64 cases passed, including all
16 skippable prefixes, both Zstandard and LZ4 data, repeated metadata,
truncation, plain input, concatenation and checksum errors. Only
rustbox-archive changed, adding 272 bytes on ARM64 and 304 on x86_64.
Each target rejected 634 block deletions and 3,184 other graph changes.
Lean rejected 14 altered claims.

The shared [graph reader](graph_group.py) now includes promoted
constants in method paths containing spaces. This adds 221 checks
across the six groups below without increasing body counts.

## JSON queries

The [reader](jqtools.py) checks the remaining [102 jq graphs](JqTools.mir.in)
with 6,541 blocks and [88 promoted constants](JqConstants.in).
The [claims](JqTools.lean.in) cover surrogate decoding, precedence
climbing, shadowing, stream limits, object probes, negative array
indices, wide integers, slices and updates. The mapping is manual.
The rounding checks use fixed point units and exact corrections.
Floating point semantics and general filter equivalence remain open.

Each installed profile on each guest ran 47 programs against host
jq 1.7.1-apple. Of those, 38 matched stdout and status exactly.
Nine arithmetic programs agreed on values with 369 differences
in the rendering of zero. Rustbox emitted 0 where the reference
emitted -0. All 27 arithmetic programs also matched independent
integer evaluation on 343 triples each. The remaining cases exercise
binding, selection, stream control, array updates, Unicode and large
indices. An index of 2^53 returned false for has, null for indexing
and the complete array for an upper slice bound. Each target rejected
6,541 block deletions and 31,461 other graph changes. Lean rejected
102 altered claims.

## AWK

The [reader](awktools.py) matches [119 graphs](AwkTools.mir.in),
7,684 blocks and [92 promoted constants](AwkConstants.in) from
rustbox_awk and rustbox_awk_syntax. [Lean](AwkTools.lean.in) checks
token budgets, precedence thresholds, range activation, field indices,
record counters, buffer sizes, numeric classification, progress on
empty matches, output widths and integer bounds. Manual correspondence
and the exact arithmetic assumptions leave full interpreter semantics
and floating point rounding open. The 16-bit function index bound
assumes at most 65,536 entries.

Both profiles per Linux target agreed with host awk 20200816 on
stdout and status for 35 programs. An independent integer evaluation
also checked 27 of these programs on 728 records each, varying
operators, grouping and arguments. The other cases cover field
assignment, ranges, numeric and byte formatting, short circuiting,
substitution, splitting and long strings. Each target rejected 7,684
block deletions and 35,548 other graph changes. Lean rejected 119
altered claims, one per body.

## Package metadata

The [reader](pkgconfig.py) checks the last [48 graphs](PkgConfig.mir.in)
in rustbox_pkgconf, 3,318 blocks and [33 promoted constants](PkgConstants.in).
The [claims](PkgConfig.lean.in) cover flag grouping, escape lengths,
version keys, provider masks, byte budgets, dependency traversal limits,
and repeated slash removal. The separate [provider proof](../../proofs/PkgProvides.lean)
also passed, including the comparison with the compiled table source.
Graph correspondence is manual. Complete option parsing, graph
resolution, and flag ordering remain open.

Both installed profiles per guest matched Linux pkgconf 1.8.1 exactly
on stdout and exit status for 224 queries split between the pkgconf
and pkg-config names. They cover 192 version comparisons and 32
queries on four packages with public and private requirements.
The initial ARM64 comparison with host pkgconf 3.0.7 differed in
20 flag lists. The newer tool omits a final space and in one static
link query also drops a repeated dependency. The 1.8.1 reference
repeats it. Each target rejected 3,318 block deletions and 14,583
other graph changes. Lean rejected 48 altered claims.

## Calculators

The [calculator reader](calculator.py) checks the last [52 graphs](Calculator.mir.in)
in rustbox_bc, 3,497 blocks, [47 promoted constants](CalcConstants.in)
and the decimal, parser and VM layouts. [Lean](Calculator.lean.in)
checks decimal scale alignment, the magnitude division identity and
remainder bound, binary exponentiation progress, expression grouping,
short circuit results, output wrapping and restoration of two possibly
aliased bindings. The mapping is manual. General expression parsing,
arbitrary precision arithmetic and VM refinement remain open.

On both Linux targets and profiles, bc and dc each produced the
expected results for 440 signed integer operations, 280 powers,
65 square roots and 225 scaled divisions. Python integer arithmetic
and the host calculators agreed on those results. Separate cases
covered recursion, variable restoration, array defaults, power
associativity, register stacks, macros, quiet mode and inline commands.
Each target rejected 3,497 block deletions and 16,760 other changes.
Lean rejected 52 altered claims.

## Parser generators

The [reader](generators.py) checks [44 graphs](Generators.mir.in)
with 3,699 blocks, [33 promoted constants](GeneratorConstants.in)
and the LALR, Bison and Flex data layouts. The [proofs](Generators.lean.in)
cover linear probing, bitmap operations, nullable progress, equality
of lookahead sets within a strongly connected component at a fixed
point, precedence decisions, sparse row lookup, signed action encoding,
repetition bounds and trailing context. Correspondence is manual.
Convergence to the least fixed point and correctness of arbitrary
generated parsers and scanners remain open.

Each Linux guest ran both installed profiles to generate an arithmetic
parser and scanner. Host Clang compiled all four C outputs and a
reference generated with GNU Bison and Flex. All five programs agreed
with independent integer evaluation on 3,375 expressions, including
parenthesis and precedence cases. They also matched on status, stdout
and stderr for five malformed inputs. Each target rejected 3,699 block
deletions and 17,050 other graph changes. Lean rejected 44 altered claims.

## Diff and grep

The [reader](diffs.py) checks [60 graphs](Diffs.mir.in), 4,606 blocks
and [44 promoted constants](DiffConstants.in) for diffy and rustbox_grep.
The [proofs](Diffs.lean.in) cover escape decoding, hunk arithmetic,
progress for nondegenerate splits, preservation of the two edit
projections under adjacent swaps, linear probe coverage, search
positions, tab stops, match progress and error status. The graph
correspondence remains manual. Full parser, matcher and edit-script
correctness remain open.

[Myers, Algorithmica 1986](https://gi.cebitec.uni-bielefeld.de/_media/teaching/2013summer/818myers-1986-difference-algorithm.pdf)
gives the shortest edit script objective. A separate dynamic program
counted the minimum insertions and deletions for every pair of 125
inputs at three context widths. Each guest, in each probe overflow
mode, matched all 46,875 distances and applied each patch forward and
backward. Filename quoting round-tripped all 256 byte values.
Two larger fixtures with zero or one shared line each required
8,400 edits and round-tripped. These cases exercise the depth cutoff
at 4,096 without establishing general optimality of the fallback.

Both profiles passed 64 command tests per guest. The tests cover grep
offsets and counts, cmp status, ignored hunks, patch reversal, a merge
and suppressed common lines. Each target rejected 4,606 block deletions
and 22,262 other graph changes. Lean rejected 60 altered models.

## DWARF and ELF reports

The [reader](dwarf.py) checks [32 graphs](Dwarf.mir.in), 3,440 blocks
and [18 promoted constants](DwarfConstants.in) from rustbox_readelf
and rustbox_nm. The [Lean models](Dwarf.lean.in) cover section budgets,
half-open ranges, line opcode arithmetic, unit consumption, query
deduplication, relocation fields and output bounds. The signed LEB
claim covers sign extension below 64 bits. The relocation packing model
assumes disjoint fields. The graph correspondence is manual. Complete
DWARF semantics, overflow rejection and formatting remain open.

Clang and LLD produced tiny linked executables for both machines at
DWARF versions 2 through 5. For each guest and profile, 120 checks
included 2,656 absolute and section-relative address queries compared
with LLVM addr2line on plain and zlib-compressed sections, including
reversed and duplicate queries. Additional cases exercised section
limits, hex dumps, absence of relocations and nm ordering against LLVM.
Each target rejected 3,440 block deletions and 16,195 other graph
changes. Lean rejected 32 altered models.

## Static libraries

The [reader](libraries.py) checks [42 graphs](ArFiles.mir.in), 3,556
blocks and [27 promoted constants](LibraryConstants.in) for ar, ranlib
and rustbox_core. The [Lean models](ArFiles.lean.in) cover
occurrence order for a single name, insertion length and suffix,
member alignment and progress, symbol map rebasing, timestamp field
preservation, extraction predicates, ELF class choices, section
numbering, symbol filters and address ranges. These models assume successful
calls, the specified ordering and valid sizes. The correspondence to
graphs is manual. Hash table behavior, complete encoding, publication
and callback effects remain open.

Each profile on each guest passed 48 checks. They include byte comparisons
for regular and thin archives, duplicate replacement, a move before an
anchor, selective extraction and deterministic indexing of two synthetic
ELF members with different machines, nm filters
and eight ELF class and machine combinations. Lean rejected 42 model changes.
Each target rejected 3,556 block deletions and 16,569 other graph changes.

For the 216 explicit relocation choices extracted from MIR, local LLVM
23 tables agreed on 208 spellings. Two values lacked entries, four names
differed and two AArch64 P32 TLS entries reversed DTPMOD and DTPREL.
Rustbox follows [GNU binutils](https://github.com/RTEMS/sourceware-mirror-binutils-gdb/blob/master/include/elf/aarch64.h#L205-L210)
for 184 and 185. [Arm's ABI](https://github.com/ARM-software/abi-aa/blob/main/aaelf64/aaelf64.rst)
documents the platform choice. Lean covers these two pairs including
1028 and 1029, leaving the rest of the mapping outside that proof.

## Object tools

The [object reader](objects.py) uses the same [graph check](graph_group.py)
as archives. It checks [23 graphs](ObjectTools.mir.in), 2,145 blocks and
[13 promoted constants](ObjectConstants.in). The [Lean claims](ObjectTools.lean.in)
cover strip and objcopy operand counts, removal pairs over validated names,
section buckets, checked totals, buffer order, cross-chunk string prefixes,
digit bounds, reporting modes and relative and physical addresses.
All emitted bodies in rustbox_elfedit, rustbox_objdump, rustbox_size and
rustbox_strings now have a functional check. The models are matched to
graphs manually. File transformations, decoder semantics, complete scan
output and I/O effects remain outside these claims.

Both guests passed 50 checks per profile including offset and minimum
length choices at 16 KiB boundaries, two ELF machines and totals for a
350-member archive. Full installations passed 11 more objdump checks,
including segment fit at and one byte below the boundary, and a short
AArch64 instruction tail. Each target rejected 2,145 block deletions
and 9,800 other graph changes. Lean rejected 24 altered models.

## Archive records

The [reader](archives.py) checks [28 release graphs](Archives.mir.in),
1,895 blocks and [42 promoted constants](ArchiveConstants.in) for newc,
USTAR, GNU and PAX. The [proofs](Archives.lean.in) cover segment counting,
checksum arithmetic, alignment, field bounds, negative timestamp rounding,
PAX byte counts and stream progress. For ordered sparse extents within
the logical file, stored bytes and gaps account for its whole length.
These claims assume valid field and layout premises. Linking the models
to the graphs is manual. Complete parsing, callback effects and the bytes
delivered by all possible read sequences remain open.

On each target the release libraries passed probes with overflow checks
both on and off in the probe. Each run checked 2,340 headers, 1,170
payloads, two bad checksums, 20 sparse reads and overlap rejection.
Fixtures included concatenated newc and CRC segments, byte names,
fractional PAX times, and GNU sparse 0.1 and 1.0 files cross-checked with
Python tarfile. The graph tests rejected 1,895 block deletions and 8,936
other changes per target. Lean rejected 28 altered models, including a
missing byte in the PAX length that the digit bounds alone had missed.

## Regex dialects

The [reader](compat.py) checks [16 graphs](Dialects.mir.in), 1,650
blocks and 44 promoted constants. [Lean](Dialects.lean.in) covers
branch delimiters, group numbering, optional copy counts, character
classes, lazy suffixes, references and backreference advances. The
repeat argument decreases even for zero-byte moves under the stated
progress rule and bounded input. It assumes monotone positions and
representable counters. Parsing composition, decoding, the full syntax
and the correspondence of the heap and stack to these models remain open.

Each target and probe overflow mode passed 58,590 shared decisions over
basic and extended patterns and 13 syntax cases. A further 3,906 inputs
tested a dialect difference. For `^(a|b)x\1$`, the extended sed parser
matches `axa` and `bxb`. The compatibility parser in `PosixExtended`
matches `ax1` and `bx1` instead. The latter two strings were also checked
separately. These decisions do not establish parity between the modes.
Each reader rejected 1,650 block deletions, 8,713 other graph changes and
44 altered constants. Lean rejected 16 model changes.

All 446 emitted rustbox_sedes bodies now have at least one functional
check per target. The number measures coverage of claims, with the
limitations above.

## Regex backtracking

The [reader](sedes.py) checks [22 backtracking graphs](Backtrack.mir.in)
and [six search graphs](Span.mir.in), including ten promoted mode values.
[Backtracking proofs](Backtrack.lean.in) cover forced runs, lower bounds
on path lengths, memo keys and capacity, register restoration, overlap
between search windows, pruning and longest-end tie handling.
[Span proofs](Span.lean.in) cover selection from ordered matches,
reverse traversal, bounded retries and split priority. These are partial
contracts. They rely on conservative relaxed matches and closure tables,
valid offsets, sound memo keys and the ordering of candidate spans.
The graph mapping, full state transitions and global termination remain open.

Each guest run checked 51,667 capture and Boolean pairs and 29,524
ordinary group spans against separate matchers. Cases include anchors,
repeated captures, alternatives and lengths around 16,384. Both targets
passed under each overflow setting of the probe linked to the release
library. Each reader rejected 1,476 block deletions and 9,486 other
changes. Lean rejected 29 altered models.

## Regex position matching

[Eleven release graphs](Position.mir.in) cover 491 blocks of the
[regex engine](../../engines/sedes/src/regex.rs). [Lean](Position.lean.in)
relates the union of active positions to single-thread matches beginning
at any offset. It checks the 64-position cutoff, closure coverage, literal
filters and the overlap needed after appending bytes, balanced disjunction
and language inclusion when relaxing backreferences. This assumes correct
first, last and follow sets, immutable previous bytes in a growing buffer
and valid capture bindings. The MIR mapping, actual bitset iteration,
dynamic binding updates and choice of mandatory text remain manual.

Per target and overflow mode, the linked library passed 63,221 pairs
of span and Boolean checks, 5,832 union queries and 6,357 incremental
prefix searches. Cases include width 8, position counts 63 through 65,
empty matches and distinct captures accepted only by the relaxed union.
Each reader rejected 491 block deletions and 2,887 other changes.
Lean rejected fourteen model changes.

## Regex automata

[Twenty-four bodies](sedes.py) cover 813 blocks across the
[Thompson compiler](Thompson.mir.in) and [lazy DFA](LazyDfa.mir.in).
The [compiler proofs](Thompson.lean.in) relate ancestor tracking to a
separate tree predicate, literal construction to prefix concatenation,
and byte equivalence to all splitter decisions. They include context
classification and inversion of split edges. The [DFA proofs](LazyDfa.lean.in)
check state keys, table insertion, stride, skip and repeat searches,
tail loops, first accepting group priority and reverse reachability.
They assume valid closures, consistent caches, disjoint flag fields and
representable offsets. The mapping is manual. Full compilation, closure
traversal, capture behavior and the complete match algorithm remain open.

On each target with overflow checks both on and off, the release library
matched a direct span oracle on 13 patterns over all strings of length
zero through five over four bytes, twice across a cache reset in a separate
source build of the DFA. Each run checked 35,490 spans, 201,162 reverse
positions, 314,104 stay queries and 4,608 byte classifications. Each
reader rejected 813 block deletions and 4,948 other changes. Lean
rejected 31 altered models.

## Sed chain skips

The [run reader](runs.py) checks [237 blocks](RunChains.mir.in) for
construction and entry in [runs.rs](../../engines/sedes/src/runs.rs).
[Lean](RunChains.lean.in) proves which aligned blocks have a right half,
including a short tail. For any list of eligible trials, a skip preserves
the last regex of a sequential scan and selects the next member or chain
exit. This assumes the miss path, valid block ends, representable arithmetic
and a union that covers every actual match. False positives are allowed.
The MIR mapping is manual. Construction of the miss path, relaxation of
backreferences, scheduling and heap behavior remain separate obligations.

For chains of one to 35 members, the linked engine and a source copy
agreed on 120,136 entries per target and overflow mode. A separate
literal and anchor matcher checked 51,772 skips spanning 865,971 members
including labels, branches and blocks. Each reader rejected 237 block
deletions and 1,626 other changes. Lean rejected eight model changes.

## Sed command line

[Seven graphs](SedDriver.mir.in) cover 618 blocks in the
[command driver](../../applets/sed/src/lib.rs). The [reader](sed_script.py)
also checks script and edit result tags, option strings and backup
markers. The [models](SedDriver.lean.in) cover script order and file
indices, input operand splitting, explicit script selection, quiet mode,
label errors, validation after read errors, failure and quit precedence,
and backup expansion within the original parent. They assume correct
tokenization, valid paths and accurate compile, read and edit outcomes.
They leave the full filesystem transaction and parser composition open.

The seven checks bring the rustbox_sed crate to 74 of 74 bodies on
each target. The separate sedes engine still has open bodies.
Each installed profile passed 131 command cases per architecture,
including 64 script combinations, 36 quiet and extended mode combinations
and 16 in-place edits. Each reader rejected 618 block deletions and
2,576 other changes. Lean rejected ten model changes.

## Ed row editing

[Six graphs](Ed.mir.in) cover 517 blocks in the [line editor](../../applets/sed/src/ed.rs).
[Lean](Ed.lean.in) checks bounded input growth, address acceptance after
parsing, one-based print ranges, splicing and the resulting current line,
joining, byte counts, incomplete last lines and undo state. The models
assume valid spans, representable lengths and successful primitive I/O.
They do not prove that all command sequences meet those assumptions.

Differential testing exposed two discrepancies with the system editor.
A range before insert now uses its last address, and joining a single row
preserves both the current line and undo history. Empty appends and inserts
preserve history too. The [POSIX commands](https://man7.org/linux/man-pages/man1/ed.1p.html)
also specify the addressed line after empty input and address zero for
change. Each installed profile on each target passed 169 editor sessions
and [four regressions](ed.sh). Seventy editing and printing
sessions also matched the host editor. The first test model overlooked
that printing a range moves the current line before undo.

The shared sed binary grew by 608 bytes on ARM64 and 448 on x86_64.
The three preceding guest suites passed again on all four installations
(604 cases apiece). Each [reader](sed_script.py) rejected 517 block deletions
and 2,232 other changes. Lean rejected eleven model changes.

## Sed interpreter cycles

[Three graphs](SedCycle.mir.in) cover 280 blocks across the
[cycle, outer loop and editor substitution](../../applets/sed/src/exec.rs).
[Lean](SedCycle.lean.in) checks selection and consumption of the success
flag for both conditional branches, scheduler masks, decimal line number
encoding and the first-segment split. The finite outer trace stops at
the first quit status. The editor reports the last changed row. For
16 MiB rows and bounded replacement programs, the expansion estimate
fits 64 bits given disjoint captures per reference and at most one
counted match per endpoint. These are conditional properties. No claim
is made that arbitrary scripts terminate or that the regex engine always
supplies the required spans.

Each installed profile on both architectures passed 136 interpreter and
40 editor cases, including repeated branching, hold and pattern spaces,
output on quit, partial deletion and last-change reporting.
The [checker](sed_script.py) rejected 280 block deletions and 1,684
other edits per target. Lean rejected eight model changes.

## Sed matching and substitution

[Six graphs](SedMatch.mir.in) cover 289 blocks of the [interpreter](../../applets/sed/src/exec.rs).
[Lean](SedMatch.lean.in) checks previous-site selection, capture mode,
periodic addresses, saturated next multiples, numeric range inclusion,
capture slices and concatenation, splice endpoints, octal output and
wrapping. Substitution uses a decreasing natural number equal to twice
the remaining length plus one when a zero-length match can be counted.
After an empty replacement at the same offset, a second empty match
must consume a byte or stop. The proof assumes ordered, bounded spans,
representable lengths and a terminating matcher. It does not prove the
entire regex engine or the in-place memory moves.

A strict upper bound on a newly opened range survived the original
consecutive-line theorem. Earlier commands may skip the start. The new
first-visit theorem rejects this change even if execution begins on the
last addressed line. Both profiles on both Linux architectures passed
304 command cases including 63 with skipped lines. Tests included 255
input strings per substitution script, optional captures, empty matches
and wrapped byte listings. Each [reader](sed_script.py) rejected 289
block deletions and 1,855 other edits. Lean rejected eleven model edits.

## Sed stream I/O

[Eleven graphs](SedIO.mir.in) cover 220 blocks in the [stream and
interpreter](../../applets/sed/src/exec.rs). The [models](SedIO.lean.in)
show that arbitrary buffer splits preserve the first record, delimiter
presence and the exact unread suffix. They also cover refill size, operand
and failure counts, last-file lookahead, initial buffer and range state,
range reset on address zero and the first-file reset policy. Output checks
cover flush order, supplying a missing delimiter exactly once, prefix and
full printing, and appending successful reads in queue order.

These properties assume correct byte search, valid offsets, representable
counters and the specified reader and writer outcomes. The queue proof
models unreadable entries as absent and successful reads as byte chunks.
It excludes fatal errors mid-drain and does not model kernel effects.

Each installed profile on both Linux targets passed 124 output and exit
status cases. These include 65,535, 65,536 and 65,537 byte prefixes,
newline and NUL records, unterminated input, adjacent files, empty files,
unbuffered reads, deferred appends and missing operands. Each [checker](sed_script.py)
rejected 220 block deletions and 1,124 other changes. Lean rejected twelve
model changes.

## Sed execution plan

[Four graphs](SedPlan.mir.in) cover 412 blocks across the
[command parser](../../engines/sedes/src/script.rs) and the
[interpreter](../../applets/sed/src/exec.rs). [Lean](SedPlan.lean.in)
characterizes substitution flags over recognized tokens including
duplicate and zero rejection. A translation takes the last assignment
for each byte. A finished block sequence has equal brace counts and
never closes more blocks than it opened in any prefix.

The reverse pass computes the first non-skipped instruction at or
after every position, bounded by the end sentinel. The skip predicate
requires an unaddressed, uninverted label or closing brace. Other
checks cover compact opcodes, single-regex address selection and
refreshing precisely the pending chain entries even with duplicates.
These manual models assume correct tokenization and table lookups,
valid indices and positions that fit u32. They cover selected parser
decisions, leaving whole-program equivalence open.

Both Linux guests in both overflow modes ran the linked parser and
extracted table code on 10,000 option strings, all 4,095 brace strings
through length 11, 729 translations over all byte values and 64 jump
scripts. Each [reader](sed_script.py) rejected 412 block deletions and
1,801 other edits. Lean rejected ten model mutations.

## Sed script actions

[Five graphs](SedAction.mir.in) cover another 268 blocks in the
[script compiler](../../engines/sedes/src/script.rs). The [reader](sed_script.py)
also checks the command, site, jump, address and replacement layouts.
[Lean](SedAction.lean.in) checks reuse and insertion of engine keys,
capture bounds, address flags and positive steps, text line termination
before normalization, escape classification, replacement packing and the
maximum referenced group. A branch with no name targets the script end.
Reverse lookup returns the last matching label or reports absence.

The models assume a consistent key index including both flags, correct
byte and regex primitives, valid command positions and representable
sizes. Token packing starts after lexing. Full command composition and
error propagation through the interpreter remain open.

Both targets in each overflow mode passed 68,096 replacement inputs
(including every two-byte string), 272,384 text reads, 3,072 numeric
addresses, 64 regex sites, 11 reference checks and 12 branch cases.
Each reader rejected 268 block deletions and 1,252 other edits.
Lean rejected nine model changes.

## Sed script reader

[Seven graphs](SedScript.mir.in) cover 246 blocks of the
[script reader](../../engines/sedes/src/script.rs). The [checker](sed_script.py)
also verifies the reader layout, error and text tags, delimiter range and
buffer constant. The [proofs](SedScript.lean.in) cover decimal saturation
at the signed maximum, consumed digits, label and terminator boundaries,
first-chunk quiet mode and newline insertion. The class loop implements
four phases after any leading literal caret and closing bracket. Searching
first for three delimiters then for a bracket gives the same literal run
as a single scan. Escape checks cover backslash retention, the translation
table, refusals, nonexpansion and skipping ordinary text in bulk.

These are manual models assuming correct byte search, cursor operations,
representable lengths and successful allocations. They do not compose the
entire parser. Guest tests also exercised special prefixes, control escapes,
EOF and cursor movement. Each target in each overflow mode passed 14,616
reader inputs, 263,088 delimiter parses and 42 two-chunk scripts. The first
test oracle mishandled repeated colons inside a bracket. The corrected one
follows [GNU sed](https://github.com/mirror/sed/blob/master/sed/compile.c)
4.10's switch back from phase 3 to 2 on a second colon. Each reader rejected
246 block deletions and 1,017 other changes. Lean rejected ten model edits.

## Sed run scheduling

[Eight graphs](Runs.mir.in) cover 172 blocks in the [sed optimizer](../../engines/sedes/src/runs.rs).
The [reader](runs.py) checks command tags and record fields. In the
[model](Runs.lean.in) a missing cost entry descends to the first cached
left child or the leaf. Reweighting adds the calls and weights of the
selected scans. A trial pays when the cost of the union on all observed
records is less than the cost of individual scans on the misses alone.
After a substitution, building a new union also requires enough accrued
savings. The history stays below 1,024 samples after aging.

Other claims cover site eligibility, substitution masks, retry delay,
waking exactly the jobs due and processing watches in reverse order.
These assume valid indices, correct child costs and union lengths,
representable cost arithmetic and a heap observed in removal order.
The tree model abstracts the bottom-up storage layout. Correct skipping
of an entire chain by the interpreter remains separate.

In both overflow modes on both targets, the extracted scheduler and
linked run constructor agreed on chain locations for 192 scripts. Tests
checked 26,916 cost lookups, 67,200 decisions against wider arithmetic,
watch removal, wake order and deadlines. Each reader rejected 172 block
deletions and 1,140 other changes. Nine model changes failed in Lean.

## Capture selection

The [reader](compat.py) checks the [seven graphs](Compat.mir.in), parser
fields, literal tags and UTF-8 constant. [Lean](Compat.lean.in) checks
the syntax decisions for extended expressions and newline matching,
and characterizes selection of the case-sensitive literal path from a
successful parse. The sequence proof uses a relation for each node.
When at most 4,096 distinct states arise at each step, removing duplicates
and stopping on an empty frontier preserves reachability.

The longest end position wins. On a tie, the first enumerated state
retains its captures. Forward search includes the final position.
Backward search uses the truncated subject and excludes its upper
endpoint. Separate claims cover the first capture projection, existence
and absolute offsets from a relative literal hit. These rely on the
per-position matcher and first-hit byte search. They do not establish
the node semantics, POSIX subexpression disambiguation or completeness
after truncating a larger state set.

Each guest in each harness mode checked 7,056 existence and anchored
queries plus 43,008 forward and backward queries against literal
alternatives with capture positions. The first oracle wrongly rejected
an unmatched closing parenthesis. POSIX.1-2024 XBD 9, archived clause
`V1_chap09#76`, requires a preceding opening parenthesis for its special
meaning in an ERE. Both guests matched the literal `a)` and rejected
unclosed openings. The graph checks rejected all 153 block deletions
and 699 other changes per target. Nine altered models failed in Lean.

## Scanner derivatives

Use the language derivative from [Owens, Reppy and Turon, JFP 2009](https://doi.org/10.1017/S0956796808007090).
For any byte b and word w, the derivative accepts w exactly when the
original expression accepts b followed by w. The [proof](Scanner.lean.in)
starts with languages of byte strings and finite repetition. It checks
simplification of stars, flattening concatenations, merging sets and
removing empty alternatives. It derives nullability and handles every
nullable prefix, including repeated empty matches. Two bytes that agree
on the collected sets produce the same derivative.

The [reader](scanner.py) checks the expression variants and five
[graphs](Scanner.mir.in) covering 167 blocks. The model assumes the
sort and deduplication step preserves membership, represents sets by
Boolean predicates and models the stack of alternatives as recursive
flattening. This leaves the stack translation, allocations, machine
bounds and table construction separate. On each architecture 709
operand, operation and edge changes and all 167 single-block deletions
were rejected. Eight model changes failed in Lean.

Link [scanner.rs](scanner.rs) like [search.rs](#two-way-search) against
the release library. Its independent matcher propagates sets of input
positions. Both guests in both harness overflow modes passed 4,096
generated rule lists on every word of length zero through four over
bytes 0, 97 and 255. Each run compared 495,616 winning labels, 1,486,848
normalizations, 491,520 nonempty derivative cases and 1,048,576
single-byte queries. The generated labels deliberately differ from rule
order. The table must choose the first matching rule.

The [minimizer proof](Minimize.lean.in) uses a partition and a set
of pending block and byte pairs, following [Hopcroft, 1971](https://www.cs.cmu.edu/~cdm/resources/Hopcroft1971.pdf).
For states still grouped together, if their successors disagree, one
of those successor blocks must have pending work for that byte.
Splitting preserves this invariant and never separates states whose
outputs agree on every word. When no work remains, two states share a
block exactly when they agree on all input words. The pending count
plus the alphabet size times the number of possible additional splits
decreases at every pop given one new job per split and alphabet class.

The same theorem connects the original rules to an emitted table
model. Byte representatives need only agree on the original set leaves.
The first nullable rule in a derivative vector supplies the label.
The specification independently selects the first original rule whose
language contains the input. A zero transition may replace a rejecting
self-loop block. The [420-block release graph](Minimize.mir.in) is
checked in full. The proof assumes successful construction, correct
raw derivative transitions, worklist steps with consistent split
counts and correct mapping of the emitted representatives. Refinement
of the concrete queue, reverse indices, numbering, allocation failures
and state limit remains open. No runtime bound for this implementation
follows from the paper alone.

Each guest in each harness mode explored all 256 transitions at 4,184
reachable pairs of table states and independent epsilon-NFA subsets
across 1,025 rule lists. This checks all word lengths for those lists.
The tests also checked reachability, pairwise distinguishability,
the raw state limit and a full 256-class alphabet. Each graph reader
rejected 420 block deletions and 2,208 other edits. The original proof
shared the label definition with its premise and missed a constant-zero
mutation. The independent label proof rejects that mutation and the
suite rejected nine other model changes.

## Regex byte parsing

The [reader](regex_bytes.py) checks eight [release graphs](RegexBytes.mir.in),
parser fields, token tags and three promoted delimiter constants.
[Lean](RegexBytes.lean.in) proves that the four-word set returns byte n
exactly when its only bit is n. The proof uses the highest set bit to
rule out any second bit and the trailing zero count to recover n.
It also checks ASCII case folding, complement with newline exclusion,
bracket lookahead and basic versus extended branch endings.

The collation scan stops at the first closing pair. A missing pair and
a payload of length other than one produce distinct errors. Decimal
scanning saturates at 2⁶⁴−1 and consumes the entire digit prefix.
Repetition fields distinguish omitted, invalid and capped counts.
These are manual models of the graphs. They assume valid slices, set
membership and insertion, iteration and a token source that supplies
digits, malformed tokens and the first delimiter or end. Translation
from raw bytes to that token stream and the full grammar remain open.

Per architecture and overflow mode, Linux guest tests of the parser
source checked 393,216 bracket lookups, 393,216 branch boundaries,
43,690 collation cases, 196,610 unsigned scans and 262,150 repetition
fields. The set oracle checked 4,096 masks across all bytes and every
ordered byte pair for singletons, also calling the release library for
those pairs. Each reader rejected 158 block deletions plus 835 changes
to operands, operations and edges. Nine altered models failed in Lean.

## Regex selection and byte cache

The [reader](sedes.py) binds nine [release graphs](Regex.mir.in) to
field and variant declarations. [Lean](Regex.lean.in) proves that for
every starting offset in bounds the occurrence cache returns the first
matching byte or reports absence. Its five entries describe a prefix
that stays valid across appends. A stale stamp resets the prefix and
buffers of at least 2³²−1 bytes bypass the cache. This uses the first-hit
contract of the underlying scan. The reset proof requires the high
counter to have room for one increment.

Other checks cover initialization flags, the prefix miss sentinel,
search weights for shifts up to six, literal runs, and the grep group
test. Full matching, filter construction and caller invalidation remain
separate. Each guest in each overflow mode checked 2,236,416 cache
queries against a linear search and 319,488 literal searches against
sliding windows. Extracted code covered 17,496 runs and a forced stamp
wrap across 256 entries. Each reader rejected 83 block deletions and
changes to 312 registers, 93 edges, 50 fields, 46 operations and 37
constants. Lean rejected eleven altered claims.

Nine more [tree walks](RegexTree.mir.in) use a separate
[language model](RegexTree.lean.in). It permits arbitrary reference
substitutions, allows any byte at non-singleton sets and only enforces
start assertions. By induction on accepted strings, the extracted
prefix must be present and a whole literal must equal the string.
The same model checks anchoring and match preservation when dropping
groups or assertions. Other claims cover first group lookup, assertion
flags, nullable loops and matching at the buffer end. These assume
returning calls, correct singleton and prefix iterator results,
sufficient stack and space. Exact captures and the mapping of a real
parse to the model are open.

In each mode each guest exercised 32,768 generated trees, 127,407
accepted examples including 35,828 exact literals, and 261,121 prefix
pairs. Each reader rejected 182 block deletions and changes to 680
registers, 236 edges, 131 fields, 46 operations and eight constants.
Lean rejected ten altered claims.

The [path proofs](RegexPaths.lean.in) cover three more
[graphs](RegexPaths.mir.in). In the same acceptance model, coalescing
a final literal or singleton with the next byte preserves acceptance
in both directions. Flattening preserves every accepted string in an
ordered sequence of bytes, set repetitions and unconstrained gaps.
The ending mask is exact for the abstract paths through the tree.
A reference may be empty or consume bytes, and an assertion may always
succeed. Each set or literal counts as a byte-consuming node. The
four-bit mask for a star reaches a fixed point after at most one
update. These results assume the singleton and concatenation helpers,
valid tree storage and sufficient stack. They do not determine the
winning capture or validate every use of the resulting filters.

Per guest and overflow mode the tree tests checked 49,152 joins by
expanding literals, 65,536 masks by propagating reachable states, and
16,384 flattened trees by a stack walk. Each reader rejected all 72
block deletions and 415 changes to operands, operations and edges.
Eight altered models failed in Lean.

## fmt path selection

The [reader](linebreak.py) binds six [release graphs](Linebreak.mir.in)
to the declared fields. [Lean](Linebreak.lean.in) checks sentence
boundaries, spacing and restart width and flags given a fitting sum.
Lean proves the selected entry has minimum cost. Starting at index
`i`, the loop follows at most `i` links and returns the path in
reverse order. The empty active list returns no breaks.
This assumes valid indices, strictly earlier predecessors, the
first-minimum iterator contract and successful allocation. The
construction and scoring of candidate breaks remain open.

Each Linux guest in each overflow mode compared 184,320 selections
across all 720 predecessor trees on seven ordered slots, every active
subset and both iteration orders. Extracted functions also checked
128 spacing cases, 72 sentence boundaries and both restart states.
The reader rejected deletion of 39 blocks and changes to 124 registers,
44 edges, 18 operations, 16 fields and five constants per architecture.
Lean rejected six altered claims.

## Named variant checks

The [jq graphs](Jq.mir.in) cover value ranks, operator precedence
and term parsing. The [reference grammar](https://github.com/jqlang/jq/blob/jq-1.7.1/src/parser.y#L95-L103)
groups multiplicative operations together and makes comparisons
and assignments non-associative. [Lean](Jq.lean.in) checks all
operator tags and proves the two-bit record of pending comparisons
and assignments agrees with two independent flags on every finite
trace. A looser operator clears the corresponding flag. The term
proof starts after the head atom succeeds, treats errors as failure
and checks the list passed to tree construction. It assumes returning
calls and drops, successful allocation and finite operator streams.
Tokenization, error text, tree construction and evaluation are outside
this claim.

Each target rejected 62 block deletions and changes to 131 registers,
95 edges, 24 operations, nine fields and three fixed constants. Lean
rejected changes to all 16 rank and precedence results and three
changes to the mask logic. The [guest comparisons](../rootfs/json_query.py)
added 137 cases including all 25 arithmetic pairs, 36 comparison pairs
and 64 assignment pairs.

The [variant checker](variants.py) binds discriminants to variant names from
the expanded declarations. Lean enumerates every valid tag. It checks AWK
assignment targets, array and rule classification, regex split states, m4
file actions, LZMA match decisions and the gzip phase order. For jq it
quantifies over both Boolean values. For DEFLATE, completion also requires
zero pending bytes and a decoder that has not been poisoned.

For rust-init the checks cover active conflict states, the returned and
stored pending-action tags on service exit, and which conditions are
observed immediately or retained for polling. The active predicate also
links the reverse conflict lookup to three checked callbacks. The guest
tests covered forward and reverse conflicts, unrelated names and self
exclusion in each service state. The reader checks the exact
field accesses, calls and branches. The tag proofs assume normal returns
and the contract of `mem::replace`. They do not establish payload equality,
the result of evaluating a condition or progress of the supervisor.

Per target the reader rejected 126 changes to operands and edges, eight
renamed fields and one invalid Boolean projection. Lean rejected 16 tag
changes and a phase reordering. Both Linux guests exercised all seven
service states and five actions with repeated reads, replacement payload
checks, dynamic and static gates and the existing conflict test in both
overflow modes. Installed jq, awk, sed, m4, gzip and xz passed command
checks including invalid assignment and truncated inputs.

## Local state transitions

The [local state checker](local_state.py) matches complete graphs, including
the two blocks that construct the empty digit vector. It resolves the projected struct fields from expanded declarations
and takes literal operands from release MIR. Lean proves that each valid
32-bit reduction number has a negative, invertible signed 64-bit code,
that a suffix hit gives an in-range absolute position, and that the
byte and bit offsets after a seek reconstruct the requested position.
These checks assume a valid suffix hit and a position in the input.
The suffix callback occurs in a debug assertion.

The remaining contracts cover two match-length conversions, the three
exhausted-budget stores and diagnostics, device and inode identity,
all five LZMA price validity fields, skip retention and checksum options,
zeroed Zstandard histograms and FSE tables, initial regex loop state
and the empty line counter. For repeated arrays the
reader checks which fields receive the array. The histogram sum proof
uses the shared array once. These checks do not prove the codec loops.

Before the change to the line counter, the reader rejected 94 operand
changes and seven invalid field selections per target. Lean proved the negations of 39 changed claims.
Linux guests exercised extracted helpers in both overflow modes. Each
run included 8,193 cursor positions, 1,000,001 line numbers checked
against decimal formatting, 16 synthetic device and inode pairs and
boundary cases for reductions, offsets, budgets and codec state.

## Slice and counter callbacks

The [callback checker](callbacks.py) follows the three promoted singleton
arrays used to strip a trailing NUL from interface, queue and table names.
A successful result is exactly the prefix before one final NUL. It may
still contain earlier NULs. For a valid join field range, the slice proof
checks contents and length. For system counters the difference saturates
at zero and fits in 128 bits. The Huffman index proof covers every byte
and width. The ELF predicate requires the flags tag and bit 27 of the
value returned by the separately checked `Dyn::d_val`.

Seven more caller traces link to ten callbacks. The callers include
the interface list builder, which releases its vector when the request
fails. These traces establish evaluation order under callee contracts.
They do not prove iterator implementations, device responses or the
absence of overflow when summing arbitrarily many code lengths.

On each architecture, removing any one of the ten links excluded the
corresponding caller. The reader rejected 80 operand and six suffix
mutations. Lean proved six changed statements false. In each overflow
mode the Linux guests ran 33,153 field ranges, 1,539 suffix inputs, 26
counter updates, 768 dynamic tables and 65,536 byte and width pairs.
The installed join, ip and zstd passed command checks. Both readelf
builds distinguished a static executable, a static PIE and the same
PIE with the dynamic PIE flag cleared.

## Bounded transfer loops

The [transfer reader](transfer.py) checks every block of five loops
against templates for iterator zip, gzip output and LZ4 input. It
checks the two array cursor layouts against the expanded declarations.
The [Lean model](Transfer.lean.in) uses the number of input elements left
as a decreasing measure. Induction gives the exact number of transfers,
both final cursors and the contents at every index, including unchanged
destination cells outside the written interval.

For gzip, the source sizes are ten header bytes and eight trailer bytes.
For LZ4 the target length must fit the twelve-byte accumulator. Each
completion flag is equivalent to having room or input for all remaining
bytes. The proofs assume valid initial cursors, representable lengths,
disjoint buffers and the standard slice and iterator contracts.
For the x86 decoder the copy stops at 32 bytes or the end of input.
For parser lookahead sets each output bit is the union of the matching
bits while both slices have elements, preserving any destination tail.

On each target the reader rejected 194 register, 48 edge, 28 operation,
28 field and 16 constant changes plus deletion of each of the 45 blocks.
Lean disproved six altered examples. Each Linux guest ran the extracted
loops with overflow checks on and off. Each mode covered 6,500 gzip
drains, 29,575 LZ4 fills, 4,225 unions and 65 short copies.

## Cursor loops

The [cursor reader](cursors.py) checks [eight complete loops](Cursors.mir.in).
The [Lean proofs](Cursors.lean.in) use the number of remaining elements
as a decreasing measure. They characterize the maximal skipped prefix
by the elements consumed and the first rejected element, if any. The
bc separator tests use expanded token names and assume the checked
`peek` contract. JSON whitespace includes exactly space, tab, carriage
return and line feed. The fmt result also gives the word length and
tests its last byte for punctuation only when the word is nonempty.

For the two reverse limb scans the result is bounded by the original
length. All removed limbs are zero and a remaining top limb is nonzero.
The reader checks the six-limb bound or the vector last and pop operations.
The vector result assumes the standard prefix preservation of pop.

Both width loops sum the widths of the same sequence of scanner results.
The proof assumes valid starting positions, representable lengths and a
scanner that consumes a positive byte count within the suffix and reports
a width no greater than that count. The scanner itself remains outside
this proof. The tests check progress and width bounds for every Unicode
scalar under UTF-8 and all two-byte inputs under the three locales.

Per target the reader rejected 225 register, 85 edge, 30 operation, 20
field and 16 constant changes plus all 71 single-block deletions.
Lean disproved ten changed predicates. Both Linux guests additionally
exercised 2,048 byte offsets, 5,103 parser starts and all 64 patterns of
zero and nonzero limbs in six slots. The extracted helpers ran with
overflow checks on and off against the installed build's core library.

## LZMA range transitions

The [reader](range_coder.py) matches the [four release graphs](Range.mir.in)
and the expanded field layout. Lean checks fourteen literal parameters
against the [XZ range constants](https://github.com/tukaani-project/xz/blob/master/src/liblzma/rangecoder/range_common.h)
and [encoder](https://github.com/tukaani-project/xz/blob/master/src/liblzma/rangecoder/range_encoder.h).
The [interval proofs](Range.lean.in) show the adaptive split is interior,
the two sizes sum to the old range and the probability stays between
31 and 2,017 inclusive. They cover the low offset modulo 2^64, direct
halving with its possible unused last point and normalization to the
interval from 2^24 through 2^32 − 1.

The cache proof compares the emitted bytes with a carried first byte
and a run of delayed bytes. It includes the case that emits nothing,
the number of bytes outstanding, and the low word after shifting.
It assumes a low value below 2^33 at the shift, a nonempty cache with
room for one more byte and successful vector pushes. The range and
probability invariants are preconditions on the individual steps.
Reachability of all preconditions through a complete stream is open.

On both targets Lean disproved all fourteen changed parameter claims.
The reader rejected 151 register, 34 edge, 33 operation, 30 field and
eight constant changes plus 31 single-block deletions per target.
Each guest tested the extracted encoder against interval arithmetic
and byte-by-byte carry propagation in both overflow modes. Each run
covered 119,220 adaptive steps, 60 direct steps and 8,192 carry cases.

## LZMA bit trees

The [reader](bit_tree.py) binds all 36 blocks of the [four loops](Tree.mir.in),
including the shared reverse traversal. For widths through 31, the
[proof](Tree.lean.in) gives each node from the value of the preceding
digits, bounds the node and the next shift, and shows that the low-bit
traversal reverses the high-bit order. It uses the same bit expansion as
[direct emission](emission.lean.in). The price fold sums the visited
costs when the sum fits in 32 bits.

For special distances the slot at step i is the base plus 2^i − 1 plus
the low i bits of the extra distance. Lean proves the initial value,
both transitions and bounds including the final unused index given
space for the offsets. These checks assume adequately sized tables,
ordinary range iteration and returning bit and price operations.
They do not establish the quality of the price estimates.

Per target the reader rejected 196 register, 39 operation, 37 edge and
17 constant changes and all 36 single-block deletions. Lean rejected
six incorrect examples. In each overflow mode each Linux guest tested
4,094 symbol and width combinations with both traversal orders,
price sums and 12,282 distance traces. The probes used the extracted
loops with a recording bit sink and every symbol through width ten.

## Bit buffers

The [reader](reservoir.py) checks the field layouts and 49 blocks of
[five operations](Reservoir.mir.in). The [proofs](Reservoir.lean.in)
reuse the little-endian byte expansion from [emission](emission.lean.in).
For DEFLATE the reader fills as many bytes as fit, advances within
the input and discards only the low partial byte on alignment.
Draining then reconstructs all aligned bits and empties the reader.

At 32 or more bits DEFLATE emits four bytes. The Zstandard writer
commits all complete bytes and keeps fewer than eight bits. Lean
reconstructs the combined value from the committed bytes and the
remaining word. It covers the Zstandard width and value guards,
including zero width, and the final padded byte count and value.
The assumptions are bounded counts, zero unused high bits, fitting
values on the writing paths, ordinary little-endian stores, enough
output space and successful buffer operations. The proofs describe
the logical prefix and leave the storage beyond it unspecified.

Per target the reader rejected 194 register, 51 edge, 34 operation and
17 constant changes and 49 block deletions. Lean rejected ten false
examples. In each overflow mode the Linux guests compared the extracted
operations to individual bits for 21,120 DEFLATE writes, 16,640
Zstandard writes with repeated flush and 34,125 refill and drain pairs.

## Multiword integers

The [reader](limbs.py) checks the limb layout and the [twenty-nine release
graphs](Limbs.mir.in). [Lean](Limbs.lean.in) interprets the vector
as a little-endian base 2^64 integer. It checks the one-word and
two-word constructors and shows that trimming drops only high zeros,
preserves the value and leaves a nonzero top word or the empty vector.

Induction over arbitrary word lists establishes multiply-add, including
the final carry, and the quotient and remainder identity for positive
one-word divisors. Products and the partial dividends fit in 128 bits.
Decimal powers use the 128-bit path through exponent 38. The proof
checks the bound, halving and squaring invariant and final scaling by
a power of two. It assumes correct multiword multiplication and left
shift there. All checks assume ordinary vector and iterator operations,
successful allocation and sufficient capacity.

Per target the matcher rejected 263 register, 105 edge, 44 operation
and 17 constant changes and all 96 single-block deletions. Lean
rejected eleven incorrect examples. In each overflow mode each guest
compared the Rust factor engine with Python integers on 4,096 cases
and all powers of ten from exponent zero through 1,023.

The Montgomery exponentiation checks cover right-to-left word powers
and left-to-right multiword powers. They assume a representation that
maps one correctly and a multiplication routine that preserves it.
The latter loop also assumes correct exponent bits, adequate scratch
space and matching widths. The GCD proof uses Euclidean descent and
assumes correct zero tests, conversions and division. The word GCD
proof restores the common power of two after odd-part subtraction.
The sum of the two operands decreases at each continuing step.
It assumes trailing-zero counts on nonzero words and ordinary swap.

Schoolbook multiplication freezes one low word per row. The proof
checks the schoolbook product, output length, index bounds and the
128-bit sum including both the existing word and carry. Decimal parsing
agrees with a digit-at-a-time fold for empty, invalid and valid input.
Each 19-digit chunk fits a word. Big-endian output checks zero, byte
order, length and removal of leading zero bytes under the standard
word byte conversion and leading-zero contracts. It assumes normalized
input and lengths that fit usize.

Across the constructor and these three loops, per target the matcher
rejected 232 register, 78 edge, 21 operation and 11 constant changes
and 72 block deletions. Lean ruled out eight wrong results. In each
overflow mode each Linux guest matched Python on 1,408 word contexts
and powers, 1,668 multiword powers and 3,336 GCD cases.

The two subtraction loops require the first operand to be at least
the second. The in-place early stop preserves the higher words.
Addition covers missing words and a final carry. Offset addition
accounts for the untouched prefix, zero extension and propagation
through the end of the vector. Comparison checks high words first
after removing redundant zeros. The reader rejected individual
changes to all seven promoted constants on both targets.

The multiplication proof uses induction on an upper bound for both
trimmed lengths. Below 32 words it uses the schoolbook theorem.
For long uneven operands it sums shifted block products. Otherwise
the three recursive calls use shorter operands including the two
half sums. Lean checks both subtractions in the cross term. The
recombination proof works on values and assumes the proved arithmetic
contracts, sufficient storage and index arithmetic fitting usize.

For these ten additional loops and functions the matcher rejected
1,120 register, 329 edge, 154 operation and 61 constant changes
and all 292 single-block deletions per target. Lean ruled out 19
wrong outcomes. Per overflow mode each Linux guest checked 165,536
word GCDs against Euclid, 4,096 products against Python, 816 decimal
and big-endian conversions, 2,449 invalid strings and 2,048 cases
across the six slice operations.

The factor proofs use `ARCH-factor.lean`. The field layout checker
previously replaced the factor proof and log in `ARCH-limbs.lean`
after the integer checks completed. Each writer now requires a new file.
The earlier 13 and 18 integer theorems reproduced their focused logs
when replayed at `16b5f076` and `0f011de0` on both targets.

The two shifts split a bit count into whole words and a remainder.
The left proof checks the carry and the disjoint OR. The right
proof reduces the high-to-low loop to division by a power of two.
Both check numeric value given the slice and trimming contracts,
successful allocation and index arithmetic fitting usize.

Across shifts and decimal appends the matcher rejected 321 register,
107 edge, 41 operation and 22 constant changes and 95 single-block
deletions per target. Lean ruled out ten wrong results. Each Linux
guest checked 12,288 shifts and 4,096 prefixed decimal outputs per
overflow mode, including right shifts by usize::MAX.

For six fixed-width word-array operations, Lean checks the two
overflow flags per word, the final carry or borrow identity, mask
selection, complement and absolute difference. Reduction requires
a one-bit carry and an input below twice the modulus. The doubling
proof gives the residues at 64k and 128k steps for k words.

For Montgomery multiplication the invariant is that the running
value stays below twice the modulus and each digit removes a
multiple of the radix. At completion, multiplying the result by
the radix power recovers the operand product modulo the modulus.
Conversion uses k cancellation steps with no product contribution.
These are arithmetic proofs under the word-array interpretation
and the negative-inverse contract. They assume reduced inputs,
a positive odd modulus, matching nonempty widths, sufficient scratch
space and representable index calculations. Scratch contents on
return and timing behavior are outside the claims.

The matcher rejected 906 register, 196 edge, 198 operation and
57 constant changes and 182 block deletions per target. Lean ruled
out ten wrong outcomes. Each Linux guest compared all six routines
against Python integers for 2,800 cases per overflow mode with widths
from one through 32 words, checking the untouched scratch suffix.

For `BigUint::div_rem`, the Algorithm D model proves that the trial
digit decreases to a value at most one too high. The subtract loop
bounds the borrow by the trial digit. A negative result requires one
add-back. Induction over the high-to-low windows gives the division
identity and a remainder strictly below the divisor after rescaling.
The proof assumes a positive divisor, correct normalization and window
layout, sufficient quotient digits and representable array indices.
It models the value of each window. Equivalence of the in-place vector
updates to those windows remains open.

Each guest checked 4,096 quotient and remainder pairs against Python
integers per overflow mode. The input generator classified 134 digit
steps requiring add-back and 1,607 requiring two trial corrections.
Lean ruled out eleven wrong outcomes. Per target the matcher rejected
614 register, 169 edge, 82 operation and 32 constant changes and
all 143 single-block deletions.

## Find arguments

The [reader](find_args.py) matches the [argument fetch and ten
diagnostic closures](Find.mir.in) in find. The [cursor proof](Find.lean.in)
shows that a present token is returned with exactly one increment
within the word bound. An absent token leaves the position unchanged.
The [format interpreter](display.lean.in) checks the argument order,
literal bytes and end marker against a separate message list. It
accepts a two-byte little-endian length after marker 128 for long
literals, used here by the list of supported regular expressions.
All 60 earlier template proofs ran again with the extended interpreter.

The contracts assume the declared captures and ordinary lossy UTF-8
conversion, allocation, formatting and drops. The outer program name
and newline use the existing find_err check. The choice of predicate
or failure at the call site remains outside these local claims.

Per target Lean rejected a changed literal in each of eleven messages.
The matcher rejected 367 register, 118 edge, 93 operation, 23 capture
and one increment change plus 128 single-block deletions. Both full
and compact Linux installations returned the expected statuses and
diagnostics in eleven failure cases and one successful argument fetch.

## Integer roots and decimal output

For a positive alignment, Lean proves that archive padding is smaller
than the alignment and is the least amount that reaches a multiple.
For a positive group and a divisor above one, repeated exact division
terminates at one precisely for powers of that divisor. The ext
backup selector applies this loop to groups above one and divisors
3, 5 and 7. The proof covers the predicate under these preconditions.
It leaves the parent disk operation open.

Together with the ordinal loop, these checks rejected 65 register
changes, 18 changed edges, 17 operations, four constants and deletion
of any one of 19 blocks per target. The guests compared 266,772
padding cases with widened ceiling division and 196,884 group tests
with power tables per overflow mode. The padding function came from
the release library. The driver extracted the predicate from source.

The [reader](roots.py) checks [eight bodies](Root.mir.in), including
the promoted comparison with Less. The [root proofs](Root.lean.in)
use the floor square root from Lean's standard library. Averaging
the estimate and the integer quotient preserves the lower bound
given by that root. Continuing strictly decreases the estimate.
At the first nondecrease the estimate equals the floor root.

For a 128-bit input the initial estimate is at most 2^64. The proof
bounds the addition on each step. For larger inputs clearing the
low bit of the shift leaves an even shift and at most 128 high bits.
Rounding their square root up before scaling gives a sufficient
starting estimate. This assumes accurate bit lengths fitting usize,
normalized inputs, correct conversions, successful allocation and
correct multiword comparisons, shifts, addition and division.

The decimal proofs cover digit values, readback, no leading zeros,
and reverse write positions in 20, 24 and 40 byte arrays. Archive
fields pad on the right and reject a short field without modifying
the prefix. The final output length must fit usize.

Per target the reader rejected 270 register, 82 edge, 59 operation and
45 constant changes and 77 block deletions. Lean rejected nine wrong
results. In each overflow mode each Linux guest compared the factor
engine with Python integer square roots for 3,842 inputs. Extracted
writers matched Rust formatting on 8,192 decimal writes and 90,112
archive fields including error status and prefix preservation.

For larger decimal writes each division extracts 19 digits. The
top chunk has no padding. The proof shows the lower chunks occupy
exactly 19 bytes each and recombine to the ordinary decimal output
without touching the prefix. It assumes correct word division,
conversion and zero tests and enough space for the result.

## Ordered expressions

The reader uses the unique module suffix among free functions with
the same name and arity. It keeps empty declaration rows so a missing
expression cannot shift the mapping. Eleven more functions resolve
this way, including two distinct SME register group helpers. Four
regex call sites also check the unit variant, import and callee
signature where MIR omits the enum type. These checks cover argument
selection and forwarding under the existing callee contracts.

Per target the reader rejected 33 scope changes, four import changes,
ten alternative variants and eight missing callbacks. Lean rejected
31 changed results. Both overflow modes on both guests exercised
53,248 single-byte cases using the release regex library, plus the
byte width of a dot match and rejection of an incomplete bracket.
Extracted functions covered 1,024 register groups, 514 IP address
cases and 258 kernel events including duplicate and missing fields.
The group tests assume a first register from 0 through 31.

The reader combines enclosing captures and local parameters for
nested closures, respecting shadowing. Seven callers in ar, ZIP,
flex, ldconfig, ln and readelf link to eight checked callbacks.
Three AWK callbacks resolve the imported boxed statement type before
borrowing the pointee. For the two empty fixed-pattern grep paths,
the compiler can reuse a copied pair of the same by-value index.
The captures occupy argument one in MIR, so explicit closure arguments
start at two. Lean rejected 17 changed results per target.

Both full and compact Linux installations checked thin archive moves,
multiple readelf members, library link and cache publication, logical
and physical links, and an AWK loop with both branches. BusyBox extracted
both stored and compressed ZIP data byte for byte. Both grep modes
matched an independent word-boundary test over 1,555 lines. The flex
test checked the mode definition and action in generated C, without
compiling the scanner.

The reader tracks borrowed values through implicit conversions to
formatting traits and a time-zone loader. The associated traces cover
jq display, pending output and error reporting in both Zstandard
directions, and forwarding the six date-parser arguments. The contracts
assume Rust dispatches to the corresponding trait implementation.

For scalar rewrites, a checked assertion can include a diagnostic
string free of register names. Lean proves that each valid DEFLATE
distance maps inside the 512-entry table and into the correct distance
bucket. For a positive tab width with room for the intermediate sums,
the formatter's quotient formula advances to the next stop and adds
the trailing width. Both proofs require the matching source and MIR
paths. Lean rejected nine altered results per target.

Each Linux guest checked all 32,768 distance codes by symbol span,
278,528 widths by stepping columns, 1,025 JSON renderings, 258 date
cases including the zoneinfo lookup order and 128 streaming frames.
The probes used the actual jq value module, extracted distance and
width functions, and linked release date and codec libraries. Probe
overflow checks ran both enabled and disabled.

The reader separates earlier writes to the scalar return place
from the final value along each path. It excludes borrowed and
projected writes. The x86 generic decoder reloads its error field
from the state after tail and again after part1. Lean rejected 36
changed returns and seven stale reads on each target. These nine
bodies include six functions and three byte-mapping closures.

The Linux probes checked all 256 byte values in each map, 225
nonempty regex end-mask combinations, 3,472 cron day selections,
119,988 month starts against Julian and Gregorian day numbers and
810 block limits. They used extracted functions and a frame with
the three fields read. The linked x86 decoder rendered all 256
sign-extended immediate additions exactly and rejected all 1,024
truncated inputs in each run. Both guests ran with probe overflow
checks enabled and disabled, using release settings in dependencies.

The constant reader checks the expanded libc mode_t alias and
matches the numeric constants against MIR. Eight traces were added.
Two already had decision checks for null_device and mkfifo, giving
six newly covered bodies. For the six file-kind tests,
Lean proves the mask selects bits 12 through 15. The reader checks
the file-kind comparisons, GPT size guards and the order, offsets
and arguments of the five writes. Given a stable sector-aligned size
of at least 68 sectors, the two 32-sector tables and headers fit with
at least one data sector between them. This assumes the call contracts
and does not prove crash recovery. Each target rejected 28 changed
layout operands and Lean rejected 24 changes to masks and sizes.

Both installed profiles in both guests created one-sector partitions
on temporary images of 68, 69 and 128 sectors. Reads matched the
requested extents and both copies of each partition table agreed.
Dry runs, rejected lengths of 34,304, 34,815 and 34,817 bytes and
repeated initialization left the images byte-identical. The guests
also checked cat on hard-linked output and a distinct output, plus
archive listing and directory rejection.

For seven functions using `vec!`, the reader checks the allocation,
the pointer to its uninitialized array, the single complete write and
conversion of that same allocation. It checks the element type, count
and register uses before representing the write as the expanded Rust
intrinsic. Lean checks the operand order, including command argument
cleanup and release of the proc directory on two error paths. The
intrinsic and allocator semantics are assumed. On each architecture
the reader rejected 54 changed lowering sequences and Lean rejected
25 changed allocation, array and element operands.

Both Linux guests linked the release libraries into a no_std probe.
Each run checked 65,536 mode values against three ACL entries, 512
scanner expressions, 521 time-zone path cases and a command that
retained its program name after the original input changed. The
probe ran twice with its own overflow checks enabled and disabled.
The linked libraries kept their release settings.

The operand reader follows explicit record imports and local re-exports
when they resolve to one declaration. It uses the target's libc layout
for fields projected from a successful stat call. For df it matches the
zero-sized Paths capture to the caller's field order and checks release
of the pinned inode after the metadata or filesystem call. The thirteen
additional traces include five service configuration closures, ar archive
type selection, awk function construction, four df closures, csplit file
identity and pr timestamps. Lean rejected 25 changed field, capture and
cleanup operands per target.

Both profiles in each guest exercised df on existing and missing paths,
awk parameter order, archive replacement with extraction, rejection of
a thin archive update on a regular archive, csplit output and cleanup
after an out-of-range split, and a fixed pr timestamp. The separate
`ar p` print operation remains unsupported. These runs do not exercise
every callback or establish PID 1 behavior.

The byte-string reader accepts a compiler escape for an apostrophe
only when the decoded bytes before and after removing it agree.
This covers the help suffix and rm's search for its first five bytes.
Eight other bodies have explicit rules for 36 releases across 26
paths in rust-init, grep, jq, env, getopt, the regex engine and two
file operations. Per target Lean rejected 36 substitutions of a
different owner and four changed help literals.

The two profiles in each Linux guest exercised valid, empty and
unterminated environment files, option errors, file tests, readlink,
recursive grep with both directory spellings, sed captures and jq
array output. A missing environment file returned 125 but reported
a generic I/O error because env_file maps all open errors to EIO.
The trace check covers propagation of that error. Accurate open
diagnostics remain outstanding.

The [Rust reader](types/src/chain.rs) uses syn to read call sequences
from expanded functions and closures at their original source spans.
It assigns results by evaluation order. The [MIR reader](chains.py)
follows basic blocks to a normal return. It tracks
temporary registers, captures, field projections and implicit unit
returns. It skips ambiguous declarations and unsupported operands.

For `if`, `&&` and `||` the source reader replays the expression on
both outcomes of each encountered condition, up to eight decisions
per path. The MIR reader separately follows jumps and both edges of
Boolean switches. It rejects loops, unsupported arms, unvisited blocks
and path count disagreements. A single conjunction covers all paths of
a body. A guard fails when the observed Boolean disagrees with the
chosen edge. Lean proves the two guards select exactly the corresponding
continuation for a bound operand. The test function on abstract values
is arbitrary. These comparisons assume stable logical inputs and do
not prove the meaning of an opaque predicate.

An explicit return ends the source path immediately. In 74 bodies
the compiler switches directly on an unsigned value or a character.
The source reader combines a literal equality or inequality with its
immediate branch. The checker pairs the paths by their guard sequence,
rejecting duplicates and missing paths. Lean checks the selected edge
against equality on the numeric view of the operand. Per target the
reader rejected 404 tag changes, 404 edge inversions and 316 changed
return values. Lean rejected six altered claims.

For direct scalar loads through shared references the reader checks that
the destination type matches the pointee before interpreting the branch.
For signed integers it accepts equality or inequality with zero. Lean
proves that a bit vector is zero under the unsigned view exactly when
its signed value is zero. This assumes a valid, stable reference.

These changes added 42 bodies on each architecture. Changing either
the operand or the outcome at 146 branch occurrences failed all 292
comparisons per target. Lean rejected all 278 distinct altered claims.
Both installed profiles on each target passed 2,049 AWK sign-format
rows and focused join, grep, dd and sleep checks in Linux guests.
Each overflow mode also checked 15,375 durations in exact eighths
with dot and comma separators and six invalid inputs per target.

The 45 initial `match` bodies use 37 fieldless enum switches and
eight integer switches. The source reader expands alternatives and
accepts at most 64 labels, including a final wildcard. It obtains enum
discriminants from the expanded declarations. Each explicit tag must
have exactly one path and the wildcard must exclude all explicit tags.
Lean proves unique selection for distinct tags with a default. An
unreachable default requires all valid enum tags to be covered. The
reader rejected 256 missing and 256 duplicated labels per target, 45
changes to default reachability and 45 extra blocks. These checks
assume valid Rust enum values and the corresponding numeric projection.

For tuple variants, the reader checks the declared arity and binds
payload fields only inside the selected arm. It resolves enum fields
through the owning record layout. The new traces cover 75 paths in
23 bodies, including three already checked for patch reversal.
For the other 20 bodies per target, the reader rejected 62 missing
tags, 62 duplicates, 62 edges redirected to entry, 20 altered defaults,
20 extra blocks, 27 wrong variants and 27 wrong payload slots.
Lean rejected 25 changed numeric field projections on each target.

A separate Lean replay of `RunningService::desired_config` checked
all five actions and rejected incorrect removal and replacement results.
Each Linux guest checked object identity for the active and replacement
configurations and absence on removal with debug assertions and overflow
checks enabled and again with both disabled. This checks the selection
given a pending action. Scheduling the action is outside that proof.
Both guests also checked the AWK expression and assignment-target
starter predicates for all 63 token variants in both modes. These
tests supply tokens directly and assume the lexer classified them correctly.

For `?`, the MIR reader checks the discriminant register, both edges,
the unreachable default, the success projection when used and the
failure path through `FromResidual` to return. It rejects extra calls on that exit
except for the checked cleanup below. The Lean model continues with the
success payload or ends the trace with the conversion of the actual
error or `None`. Decoding the response and performing that conversion
are supplied contracts. The reader trusts rustc for the resolved types
and uses the existing [Linux errno table](fragments.py) for literal
error codes.

The [Lean interpreter](chains.lean.in) loads those registers and fails
on an unbound read. Each operation takes the current state and arguments
and returns a new state and value. The theorem compares every operation
name, argument list, state transition, intermediate result and return
value with direct composition in source order. The model treats inputs
as logical operands. Reborrows, slice coercions and standard content
dereferences preserve their identity. It trusts rustc for name resolution,
types and borrow validity. It assumes returning operations and leaves
their implementations, memory effects and termination to separate proofs.

For records, Lean pairs the MIR field names with their values and fails
if the counts differ. The source side supplies named pairs directly.
Array literals preserve order. Repetition is checked against the value
at every index in the specified extent. The mapping from aggregates
to logical values remains abstract. For writes to named fields
through mutable arguments, the state is a function from field paths to
values. The source specifies the new value at the selected field and the
old value everywhere else. This comparison holds after each write. It
assumes distinct logical field paths and does not model physical layout.
A later call receives the state after the write. The reader rejects
subsequent uses of the written field, its subfields or its parent as
unchanged inputs, including aliases and returns. It also skips scalar
locals used again after a mutable borrow. For example, the regex
engine passes a work counter to a helper and reads it back. Reusing
the initial zero here would give an incorrect trace.

At `bd127792`, 24 of 64 bodies with field writes gained traces.
PID 1's retry scheduler already had a decision proof. Independent
rules check the two outcomes of a byte match in Flex and jq, the
union of sorted overlapping closed ranges in cut, and the four paths
by which PID 1 processes a readiness report. The readiness rule checks
that a service enters Running only from Starting, in its run phase,
with one-shot mode off. It assumes the equality operations follow
Rust's derived semantics.

For the 23 newly covered bodies on each target, the reader rejected
128 changes to destinations or stored values, 384 dependent reads
and 37 incorrect returns. Lean rejected 22 distinct changed claims.
Each Linux installation checked every ordered pair of nonempty closed
ranges over six byte positions against set union (441 cases), plus
valid and malformed jq and Flex inputs, AWK, find, sed and round trips
of a mixed binary input through Zstandard and LZ4.

For 11 more bodies, both readers emit a separate operation for each
scalar read after a write. The source reader tracks the field path at
the point of evaluation. The MIR reader requires a typed copy into a
fresh register. Lean reads the field from the state at that step.
The checks distinguish an old value saved before a write from a later
load. Ambiguous aliases and unmodelled effects through mutable borrows
remain outside this rule. One of the 11 bodies, PID 1's delay update,
already had a decision proof.

Separate rules check the Flex node charge, bc step and output error
priority, and the hash, chain and window size clamps for Zstandard.
These assume the standard saturating addition, comparison and clamp
contracts. The window proof accounts for inputs whose size logarithm
is below the configured minimum. Per target the reader rejected 81
changed loads, 27 loads with no prior store, 76 changed writes, 228
dependent reads and 25 wrong returns. Lean rejected 11 changed claims.
In both Linux guests, with overflow checks enabled and disabled,
each run of the extracted methods checked 17,664 output column cases,
24 budget boundaries, 98,316 node charges, 47,905 sed buffer cuts and
19,635 BCJ buffer drains including the untouched output prefix and suffix.

A final method call may move the mutable receiver after a field
update. The trace passes the same reference identity and the updated
state to that call. The result must be unit or the call result. Eleven
bodies satisfy this rule. No later projections are permitted. Eight
other functions with ambiguous short names have a unique printed
module path and one scope per candidate declaration of matching arity.
Four closures use 32-bit byte reader aliases. The checks require a
unique expanded import target and the spelling in the closure source.
Each target rejected 42 altered calls, 14 extra continuations, 16
absent or ambiguous scopes, 13 byte-order changes and five changed
imports. Lean rejected 23 altered call traces.

For nested generic calls the reader balances type arguments during
name matching and retains the resolved MIR name in the trace. For folded
integer constants it requires a unique declaration and a matching typed
MIR constant. The reader rejected 2,383 method substitutions on ARM64
and 2,387 on x86_64.

For local constants and unit variants the reader records the enclosing
module and requires a single matching scope. All 25 additional bodies
lost their matches when those scope records were removed. Swapping
the gzip and zlib Deflate references excluded the four affected
methods, even though the unqualified names agree. The check assumes
Rust name resolution for identifiers in the expanded declarations.
Per target the reader rejected 286 operand and alias mutations and
Lean rejected all 283 distinct altered claims.

Linux probes exercised the two phase predicates with supplied inner
decoder results, observing short-circuit behavior and call counts in
8,192 cases. Each target and overflow mode also passed 12,300 window
initializations and 65,536 hash updates against wider arithmetic.

The shared borrow rules check receiver and result types and require
separate checks on five local Deref implementations. The model uses
the contents of immutable string, path, table and state wrappers. It
assumes pure shared projections and abstracts away addresses. Calls
through Files select its sys field. The archive callback also uses
the original wrapper for metadata.

Across 22 new bodies per target the reader rejected 69 changes to
receiver type, mutability or return type at 23 borrow sites and
seven missing sys projections. Removing either callback proof
excluded its caller. Lean rejected 204 distinct altered claims from
208 argument and alias changes. Linux guests checked 100,620 table
decisions and 65,536 path and string cases per compiler mode.

For constant Ok and Err returns with a unit payload, the reader
checks the declared Result type and the payload position. Lean
assembles the selected variant and its unit field without a call.
The check applies to 16 bodies including SystemTime::duration_since,
which already had a decision proof. This adds 15 distinct bodies.

Per target the reader rejected 72 changes to the constructor type,
payload and declared local. Lean rejected all 38 distinct altered
claims from 40 tag and argument changes. The Linux probes checked
17,157 bounded writes, 258 delimiter writes, 257 split byte streams
and 144 pairs of timestamps in each overflow mode.

For 109 additional methods the reader uses the file and span of the
`impl` header, method name and arity to recover the owner and expression.
It requires the same expression in the expanded declaration table.
This disambiguates 46 cases with multiple declarations. The other 63
include associated functions without a receiver. The reader rejected
545 changed source records and all 109 removals of matching declarations
per target. Three methods already had decision proofs. Of the remaining
106 bodies, 102 are runtime bodies and four are constant-evaluation copies.

The reader binds evaluated operands to fields in declaration order without
moving the calls that produce them. For `RawProgress` and `FileStat`, it
rejected all 139 pairwise field swaps, 20 changed values and 18 duplicate
field names. Lean rejected a swapped result in each record. Thirteen more
bodies use a renamed enum. Removing, shadowing or changing the import, or
introducing an ambiguous import, excluded all thirteen in each case.

The 21 additional constant-evaluation bodies assume sufficient evaluator
fuel. Only the 33 explicit `ConstEvalCounter` statements in marked bodies
are erased for these traces. Removing the marker or changing the counter
to an unknown instruction excluded all 21. The checks make no claim
about the compiler's evaluation budget.

The [LZMA check](lzma_states.py) interprets the guards and results of
the four state updates as 64-bit unsigned operations. For each of the
twelve previous states, Lean requires exactly one matching path, the
next state from a separate transition table and a result below twelve.
`ARCH-lzma.tsv` links the four runtime and four constant-evaluation
bodies to these extra proofs. Changing the first threshold in each
body failed all eight claims. This check assumes
a valid starting state and leaves the encoder's symbol choice open.

For all four recent-distance slots, the separate `reorder` theorem checks
that moving the selected element to the front preserves the other three
in order. The proof works for arbitrary words, including equal distances.

For 303 bodies the reader checks 681 index operations across all paths.
These include 113 element selections, 363 guarded loads or fixed array
projections and 205 slice ranges. A range must
be built immediately before use with matching start and end operands.
Lean checks each selected element against its position. For half-open
ranges it proves equivalence to taking the prefix through the exclusive
end and dropping the start, provided the endpoints are ordered and in
bounds. Invalid indices terminate the trace with an explicit abort event.
This assumes the supplied list and natural number views represent the
Rust values. It leaves panic diagnostics and caller bounds open.
Per target the reader rejected 726 changes to operands or range kinds
and Lean rejected eleven incorrect claims.

For 21 further bodies rustc reloads a shared reference between the
bounds check and the indexed load. A reloaded slice must refer to the
exact field used to obtain the length. The two projections, metadata,
comparison, assertion and load must be adjacent on the path.
For a fixed array the bound must equal its declared size. Each target
rejected 76 changed operands, 43 changed registers and 33 changed fields.
Lean rejected a substituted index base in each of the 21 traces.

Nine guarded loads select fields of the indexed element. The reader
keeps the base projection separate from the selected field. Two
checks connect these projections to predicates over adjacent records.
For half-open ranges sorted by start, Lean proves the adjacent test
equivalent to checking every earlier end against every later start.
For sorted device and inode pairs, it proves the adjacent equality
test detects any duplicate. These results assume the indicated sort
order and complete traversal of two-element windows.

Each target rejected 18 operand changes, nine wrong fields, two missing
callback links and a wrong capture. Lean rejected the ten changed
field and capture traces. Separate witnesses distinguish touching
partitions from overlaps and different inodes sharing a device.
Per overflow mode, each Linux guest checked 54,241 lists against
all-pairs comparisons, 57,344 map lookups against linear search,
1,974 bit costs for two-symbol tables and 348,192 decoder states.

Static table references require a unique source declaration and matching
allocation bytes, length and alignment. The reader follows the relocation
and checks the length of an ASCII string before using its value.
Lean proves the equivalence of shifts and masks to division and remainder
for five x86 fields. The reader checks the mnemonic, flag and operand
ranges for all 9,611 emitted records. This covers the internal consistency
of the generated tables. Instruction semantics and arbitrary raw index
values remain outside the claim. Per target, changing one byte in each
of seven tables prevented the match and Lean rejected five field edits.
Linux guests exercised the lookup methods on all records and checked
530 ARM mask cases per mode, varying the bits outside each mask.

For eleven more x86 decoder bodies, the reader uses the independently
checked projection of `State` onto its first field. The two records have
disjoint field names. Lean proves the register and table index formulas
for all byte inputs, including the 32, 64 and 128 entry bounds. The
reader requires the six corresponding table lengths, field names,
masks, shifts and dispatch calls. Lean also proves the size index is
below 24 for three modes and Boolean flags, and that the three parts of
a tail entry reconstruct its 16 bits. The calls on the tail path assume
the input buffer is stable and use the value of the EVEX flag at the
branch. The proofs leave the effects of the invoked handlers open.

On each target, 356 changes to source operations or operands failed the
formula checks. Lean rejected all 228 changed trace operands. In Linux
guests with overflow checks on and off, each run compared 32,768 register
and table selections, 48 mode and size results and all 65,536 tail entries
against separate arithmetic driving the same handlers.

Fixed projections require a declared array, an in-bounds constant
index, the corresponding minimum length and a matching element type.
The reader skips these projections in bodies containing mutable borrows.
For direct unit variants it checks the declared owner and variant, or
matches the payload type of a standard `Option::None`. On each target
Lean rejected 79 distinct changes to variant and index traces plus three
wrong distance permutations. Both Linux guests checked nine option
constructors for every short byte, ten long return codes and the extracted
distance helper at all four slots with assertions on and off.

For guarded loads, the comparison, assertion arguments, index and
load on the success edge must agree. The length must come from the same
slice or the array type. The reader rejected 672 changes per target.
The [word reader proofs](word_reads.py) separately check ten 16-, 32-
and 64-bit readers in the archive, primitive core and compression crates.
They compare the actual byte accesses and packing order against a
positional base-256 sum. The read succeeds exactly when the full word
fits. This assumes valid slices shorter than 2^63 bytes, 64-bit release
addition and the standard byte conversion contracts. Each target rejected
ten reversed byte orders and ten altered length thresholds.
`ARCH-reads.tsv` links each body to both the trace and the word theorem.
Linux guest runs of the extracted helpers checked 655,360 values and
446 out-of-bounds cases with overflow checks and debug assertions on
and off on each architecture.

Three further word checks cover the 16-bit big-endian helper, an EFI
little-endian reader and the DNS reader. At `022d0a93` the DNS theorem assumed an
offset no greater than the packet length, so adding two cannot wrap.
On both architectures and in each overflow mode the extracted functions
passed all 65,536 values per reader and 21 DNS length and offset pairs.
Each guest run also checked 65,536 ext block counts, 131,072 RAID reads
and 7,684 exFAT checksum comparisons across four sector sizes.

The DNS reader now delegates its two loads to the checked big-endian
16-bit reader and converts a missing word to an error. For all natural
offsets, the 16-, 32- and 64-bit readers succeed exactly when the
whole word fits. The checks tie the slice start, chunk width and both
failure exits to the traced operations. Lean compares each successful
byte fold with its positional base-256 sum. A separate lemma checks
the polarity of folded enum tag comparisons. Both emitted versions of
the byte-order selector must agree with the declared tags.

Each Linux guest checked 920,717 reads with overflow checks on and
again with them off. Both installations matched the previous `file`
output on 134 inputs and 110 independent PE expectations. Per target
the reader rejected 74 altered operands, widths, orders or selectors.
Lean rejected six changed bounds or byte weights. Each installation
shrank by 160 bytes in `rustbox-primitives`.

Twelve more bodies use implicit conversion of a mutable array reference
to a slice of the same element type. The trace checks the buffer identity
passed to callees. It assumes valid Rust borrows and does not establish
callee memory effects. For two of the twelve, the word proofs separately
require a fixed local array, one exact slice copy and byte conversion of
the same array. Under those standard library contracts the LZMA reader's
offset modulo 512 always leaves eight bytes in a 520-byte array. The LZ4
reader requires four available bytes. A wrapped endpoint cannot pass its
range test. On each target the reader rejected twelve changed element
types and 22 changed operands. Lean rejected reversed byte order and
altered bounds for both loads. Linux guests checked 525,568 values and
4,683 invalid intervals per overflow-check mode.

For constant half-open ranges the reader expands the typed endpoints
into a fresh temporary. For `IndexMut` it checks the method and mutable
result type. The index theorem covers selection at that point. Later
writes through a borrow still need a separate contract.

For the BCJ writers `wr_le32` and `wr_be32` and ELF `put32`, the reader
requires the exact slice, conversion and copy operands. Assuming the
standard conversion and copy contracts, Lean reconstructs every 32-bit
value from its four bytes, proves the overwrite preserves length and
both flanks and models an invalid interval as an abort before mutation.
Each target detected 20 changed endpoints, 20 invalid fields, 15 trait
mismatches and 21 changed writer operands. Lean rejected six altered
claims about bounds or byte order. Per target and overflow-check mode,
Linux guests ran 1,310,788 success checks and 176 rejection checks on
the writers, the ELF width dispatcher and the date reader.

For integer expressions the reader also emits bit-vector operations
from MIR and a natural-number formula from source operands. It uses the
compiler's integer widths on both sides. Signed narrowing concerns the
result bits. It skips signed widening, signed order and signed right shifts.
The formulas use modular release arithmetic and masked shift counts.
Division and remainder require a positive literal or an unsigned divisor
already separated from zero by a switch on that operand. The bit-vector
proofs exclude signed division and remainder. For constant evaluation,
the reader pairs the divisor comparison, diagnostic and guarded operation.

`ARCH-quotients.tsv` links seven checked traces to four further rules.
The UTC components reconstruct the Euclidean remainder modulo one day,
including negative timestamps. Tab advancement selects the next multiple
of eight modulo 2^64. Block rounding saturates at the largest u64 and
keeps the original size for a zero block size. The LZ4 and Huffman size
expressions fit in 64 bits for byte slices shorter than 2^63. Their
adequacy as bounds on encoder output remains open. Per target the reader
rejected 88 changed operands, 44 swapped operators and six guard edits.
Lean rejected all four altered arithmetic claims. Linux guests ran
2,575,827 cases per overflow-check mode including rust-init watchdog
intervals and four days of timestamp values.
`ARCH-chain-bits.tsv` links each formula and trace to its body. Two
bodies with the same register operations can require different widths.

| Ordered expressions | ARM64 | x86_64 |
| --- | ---: | ---: |
| Functions | 1,892 | 1,892 |
| Closures | 1,221 | 1,223 |
| Also checked as decisions | 26 | 26 |
| With additional arithmetic proof | 94 | 95 |
| Distinct trace and arithmetic theorems | 2,991 | 2,994 |

For eleven more bodies the reader follows promoted values to their
initializers, checking the type, value and returned borrow. The
`outputMode` theorem checks that a successful first LZMA2 request commits
the delivery mode and a failure preserves it. Contiguous output must
resume at the recorded offset within capacity. The reader checks the
comparisons, stores and returns on each path. The `dueNow` theorem
distinguishes zero remaining delay from an absent retry time. It assumes
the result of the scheduler's delay calculation.

Per target, the reader rejected 48 changes to initializer types, writes
and borrows. Lean rejected 23 changed literals and two wrong stores.
Each Linux guest exercised 235,824 LZMA2 cases, 65,538 retry decisions,
131,072 device and time pairs, 512 translation markers and 30 command
names using extracted code in both overflow modes. The linked scanner
also matched all 65,537 empty, one-bit and two-bit set inputs including
ordered duplicates. The Ed25519 check covers the sequence of operations
and zero-array comparisons under callee contracts.

A copied bounds comparison can serve multiple array reads only with the
same index and bound. A moved comparison cannot be reused. For four
LZMA price reads the reader follows the box field, unique pointer and
array view through to the load. This assumes the compiler's box layout.
The reader rejected 64 guard and projection changes and four invalid
reuses per target. Lean rejected 41 operand and binding changes.

The `rexNibble` theorem checks reconstruction from the W, R, X and B
fields. The `seqRoundTrip` theorem covers all three Zstandard sequence
count encodings from 0 through 98,047 and preserves any trailing bytes.
It assumes callers stay in that range. The reader checks the masks,
thresholds, shifts and byte order against the expression traces.
Each Linux guest exercised the extracted writer and parser on all
98,048 counts and every truncated prefix in both overflow modes.
Additional probes exercised 104,448 price reads, 256 REX bytes, 3,072
ARM64 addressing choices and four unit settings using just the
required state fields.

The source reader follows both arms of `if let Some` and
`let Some … else`. The MIR reader checks the discriminant, both explicit
destinations, the unreachable default and the option type. The interpreter
uses the dead tag register to hold the extracted value on the present
edge only. This assumes the same option split contract as `?`. The 26
new bodies span 84 paths and 425 blocks. The AWK output helper must drop
the pipe on an early append error. The `comparePrefix` theorem checks
the sign and remainder for `find`. Given the bit width, `permutationBytes`
checks rounding to bytes and the overflow sentinel.

On each target the reader rejected 99 altered branch instructions,
33 reachable defaults and removal of each of 22 callback links.
Lean rejected 102 altered tags, 102 substitutions of the tested value
and one wrong pipe owner. Per overflow mode each Linux guest passed
65,537 prefix comparisons and 131,072 digit-option cases on extracted
helpers. The linked engines also passed 37,828 permutation bound cases,
512 diagnostics and twelve patches with varied filename delimiters.

Two-arm Option matches also accept either order of explicit MIR tags.
The reader rejects guards and requires a wildcard to come last.
The 25 matches cover 386 blocks per target. The reader rejected 102
altered edges, 34 reachable defaults and six missing callback links.
Lean rejected 84 inverted tags and 84 changed inputs. Under the slice
and iterator contracts, `tarName` proves the prefix ends at the first
NUL and `wordTail` checks whole-word and short-tail lengths even when
the release offset wraps. Neither theorem verifies the decoder loop.

On each Linux guest, extracted helpers passed 33,153 tar field cases,
8,193 bit lengths and 33,667 pairs of four- and eight-byte reads in
each overflow mode. With wrapping enabled, 2,056 additional pairs
checked offsets near `usize::MAX` against zero.

The Result interpreter binds the selected payload on both edges.
It checks seven bodies across 95 blocks. On failure to pin a parent,
the rewrite closure must release the leaf name. For a valid search
miss, `searchInsert` proves the inserted value occupies the returned
slot and erasing that slot restores the table. `servicePool` checks
stable IDs under append. `bufferedRead` proves the file classifier's
read count fits both buffers and specifies when it is zero.

Each target rejected 21 altered edges, seven reachable defaults and
three missing links. Lean rejected 18 inverted tags, 18 substituted
inputs and one wrong cleanup owner. In each overflow mode, each guest
compared 4,112 service-name and M4 diversion operations apiece with
ordered maps. The classifier callback passed 304,920 offset and length
cases including checks for unchanged destination bytes.

Six bodies across 116 blocks inspect Option fields directly. The reader
resolves each field through the type layout. Lean checks cooldown rounding
for representable delays, seasonal interval selection given UTC boundaries,
window limits and checksum truncation. The checksum proof assumes
a completed hash. The seasonal proof assumes computed transition times.

Each target rejected 21 altered edges and seven reachable defaults.
Lean rejected 42 tag changes and 42 field substitutions. Per overflow
mode, both Linux guests passed 126 listener polls, 514 window choices,
16,962 checksum cases and 2,920 timestamp queries across two seasons.

A match arm can contain multiple guarded paths. The reader resolves
unit variants through unambiguous local aliases and checks the full
path count for each arm. Both the reader and the Lean generator
require the exact number of excluded labels on a default path.
Each generated file contains at most 800 distinct expression proofs
to bound memory use without changing certificate identifiers.

Across 15 new bodies on each target the reader rejected 448 mutations
of 224 guards and 32 changes to default label counts. Lean rejected
all 434 distinct mutated guard claims. Linux guests independently
checked 320 regex boundary decisions, 1,280 scale suffixes, 2,048
vector arrangements, six size codes and 393,216 element masks per
target in each overflow mode.

For array literals promoted to constants, the reader checks the
initializer, any shared reborrows and the reference returned by the
initializer. It resolves the owner and slot, checks the element type
at slice coercion and compares array construction in the trace.
The check assumes Rust typing and abstracts from reference identity.
For 22 promotions across 16 bodies per target it rejected 132 changes
to length, initializer, borrow, owner, slot and type. Lean rejected
64 changed elements and 35 changed lengths across the paths.

In each compiler mode both Linux guests checked 1,152 filenames
against both module helpers, 12,288 standard option lists and the
present and absent Huffman tables. The initial option test incorrectly
continued past help and version events. The corrected test treats those
events as terminal, matching the consuming commands.

For integer field updates the source reader evaluates the right operand
first. The MIR reader splits the operation from the write with a fresh
register and requires the two operands and destination to agree in
width and signedness. A terminal store can also have a separate bit
arithmetic proof. For operations on borrowed integers the full resolved
method remains in the trace. The arithmetic interpretation relies on
Rust's primitive operator contracts.

Three PID 1 closures request a deadline seven seconds after the clock
sample. The reader checks the call sequence and the ABI addition body.
Lean proves the deadline in nanoseconds including signed saturation,
assuming a valid clock sample. Delivery and scheduling remain separate.
Across 21 new bodies per target the checks rejected 14 changed method
targets and 116 changes to operands or store destinations. Lean rejected
the 110 distinct altered claims. In both Linux guests, with overflow
checks on and off, each run compared 20,485 deadlines and 4,097 cases
each for codec positions, `tr` runs and `sed` input pushback.

For 18 of 25 ELF and ACL closures the checker also fixes the expected
field, comparison and tag number independently of the imported constant.
Changing any one of these or removing the corresponding arithmetic proof
failed all 72 checks per target. Lean also rejected all 18 altered tags.
Linux guest runs exercised the 25 source expressions with parsed ELF
records and every 16-bit ACL tag. Each overflow mode passed 282,576
comparisons per architecture. The tests use a reduced section wrapper
and observe arguments to callbacks. They exclude callback internals.

A Boolean negation immediately consumed by a branch may reverse the
selected edge. Lean proves the guard identity for both truth values.
The reader pairs whole paths by the resulting guard sequence and checks
their operands and actions. This added 21 traces per target, including
two bodies already checked as decisions. Across the additional 71 paths,
changing each of 148 guards or replacing its operand led to rejection.

For `RunningService::record_spawn_failure` the `spawnFailure` theorem
requires exactly one outcome for each combination of the four conditions.
Only an automatic, non-oneshot service without a socket, with restart
policy `always` and no manual stop, schedules an unstable retry and enters
`Starting`. All other combinations enter `Failed` without scheduling.
Lean rejected 24 changes to guards, scheduling and final state. Linux
guests exercised the in-tree service methods with a test entry point
and the frozen release dependencies. Each mode passed 1,728 cases per
target varying the configuration, starting state, counter, delay and cap.
The check covers the method and its retry effects, excluding the live
supervisor event loop.

[Folded integer arguments](folded.py) use expanded declarations, typed
MIR literals, explicit import paths and the in-tree libc constant exports.
The reader checks short names for ambiguity and skips imports from crates
with multiple artifacts. It relies on compiler name resolution, type
checking and the 64-bit Linux ABI. Lean checks shifts, products, unsigned subtraction,
bitwise unions, complements and unsigned quotients with a final cast.
For each supported expression, it validates
the source arithmetic and bounds before the trace uses the resulting
integer. The 138 distinct arithmetic checks on ARM64 and 137 on x86_64
include declarations outside the matched bodies. None earns separate
body coverage. Flipping one bit in each result failed every proof.
Duplicating declarations excluded 1,389 local short names on ARM64 and
1,388 on x86_64. Five widths rejected 40 malformed or overflowing cases,
including self references. Duplicating any of five inputs to the
compression constants prevented resolution. The gzip and LZ4 reserved
flag constants share a name and resolve separately.

The [gzip header contract](https://www.rfc-editor.org/rfc/rfc1952.html#section-2.3.1)
checks the magic, compression method, reserved flags, failure order and
flag store. `gzipFlags` proves the test accepts exactly bytes below 32
and preserves their low five bits. `deflateSizes` bounds the block and
hash sizes for every clamped memory level and relates their powers of
two. In each overflow mode both Linux guests checked 10,240 gzip header
cases with varying input splits and 512 DEFLATE configuration round trips
against explicitly clamped settings. The LZMA checks cover initial
probabilities for length encoding and the literal reset slice. The x86
check covers the finalization decision, assuming the flag lookup.

The reader matches signed literals and unsigned maxima to their typed
MIR definitions. It follows the two rust-init signal and poll constants
through the ABI re-export. On both targets the reader rejected 34 changed
arguments, four lost callback links and a missing directory handle drop
when listing scripts fails after open.

For `fe_unpack`, the same trace checks the order of 32 bytes in four
little-endian words. In `ARCH-limbs.lean` the [reader](folded.py) translates
the checked masks and shifts into bit-vector operations. For every 256-bit
input, Lean checks each output against the zero-extended 51-bit slice
starting at bit 0, 51, 102, 153 or 204. Bit 255 has no effect. Each
target rejected five changed masks. This covers unpacking under the
little-endian read contract. Each Linux guest compared 65,792 inputs
with a bit-by-bit reference per overflow mode. It also checked the sed
cursor over those inputs, 65,729 compression size logarithms against
powers of two and 65,536 map operations against a B-tree.

The declaration reader keeps module paths for codec imports. It resolves
the DEFLATE tables and re-exports, XZ CRC aliases and error variants
before comparing traces. XZ and LZ4 decoder fields use the declaration
order of their respective modules. Changing or duplicating the imports
at eleven sites changed the resolved expressions. Both targets rejected
swapped decoder owners and four altered traces.

[Two bounds proofs](limits.lean.in) require all four Zstandard Huffman
table validation paths and both LZMA repeat match paths. Validation
succeeds exactly for bit counts from 1 through 12 with room for every
index. For positions within the window and a 32-bit encoded distance,
both match slices stay within the window. The match length limit is the
smaller of 273 and the remaining byte count when that count fits in
32 bits. For larger counts the bound accounts for truncation. The
comparison routine has a separate obligation. Lean rejected four
alterations of the limits and inequalities.

Per overflow mode, both Linux guests checked 1,049,088 table sizes and
bit counts, 34,816 short DEFLATE cases and 139,256 window matches. With
procfs and devtmpfs mounted, the installed commands decoded a gzip stream
and four XZ streams using no check, CRC32, CRC64 or SHA-256. Each result
matched all 377,696 input bytes.

[Additional bounds](limits.lean.in) apply to the checked LZMA price
lookups and Zstandard hash and window calculations. Both prices index
the 128-entry table for probabilities 1 through 2,047. At the endpoints
one branch would index 128. The ideal adaptation recurrence preserves
the open interval. Establishing the initial state and every update in
the encoder remains separate. Hash widths must be positive and at most
the word width. Window descriptors encode the clamped logarithm in the
upper five bits. On both targets, Linux guests exercised the original
functions for all 2,047 interior probabilities, 65,536 hash inputs at
each width, 258 logarithms and six content sizes per overflow-check mode.

[SHA-2 initialization](sha2.py) follows [FIPS 180-4, sections 4.2 and 5.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).
The `ARCH-sha2.tsv` index identifies the eight runtime and four constant
evaluation bodies for construction and reset, plus four previously checked
core constructors. The trace must select the right core, copy its initial
state, and start with a zero buffer and counters. Lean checks the SHA-224
words directly and bounds the scaled square or cube roots for the other
168 words using integer powers. Each target rejected all 176 single-bit
changes and 18 malformed declarations. Each Linux guest matched Python
`hashlib` across 2,060 input and variant pairs per assertion mode for both
one-shot and reset followed by chunked updates. The compression loops
and padding still need general proofs.

The reader pairs integer range literals with compiler-promoted
initializers of the same kind and type as the `contains` call. Lean
checks closed and half-open comparisons against a mathematical
integer interval. The proof assumes the standard library semantics
and the integer and Boolean representations supplied to the interpreter.
The 13 new direct bodies use closed ranges, with three additional
callers. The reader rejected 66 endpoint and inclusivity mutations
across 22 path occurrences. Lean rejected 60 mutations after identical
proofs were shared. Each Linux guest exercised ten watchdog timeout
settings and all 1,025 numeric stop signal inputs from −512 through 512
in both debug and release assertion modes.

For named function items the MIR callback must match the function in
the generic arguments and the source expression. Before the changes
to function paths, each target rejected
62 changes to the resolved and passed targets across 31 calls in 27
bodies. The general trace still assumes the contracts of these methods.

The reader now recognizes the qualified paths of two character tests,
two vector methods, `Some`, `drop` and the bc zero constructor. The full
target stays in the trace. Each target rejected changes to the resolved
and supplied targets in ten additional calls, six different method owners
and four missing callback links. Lean rejected ten altered argument traces.

In each overflow mode both Linux guests checked whitespace and the
account field predicate on all 1,112,064 Unicode scalar values. They
checked 131,082 USB number selections, 65,536 m4 macro pushes and
131,074 find user and group lookups using extracted source and test data.

For 22 closures the checker requires a single owned value to be dropped
on each return edge. This includes two closures with an early error
return. When returning one of two owned decimals, cleanup must release
the other element. Lean checks the drop argument, ordering, incoming
state and preservation of the returned value. The destructor itself
must return normally. The reader rejected 66 changed cleanup edges
per target and Lean rejected six altered claims. One other closure is
an explicit empty unit callback, counted as a unit return.

Eleven additional bodies move one field and release another. Seven use
pairs, three return a DNS answer and one returns the entries of a jq
object. The signature determines the expected sibling and the declared
layout resolves MIR field numbers. Per target the reader rejected 44
altered edges and 11 wrong moves. Lean rejected 22 changes to the moved
or released field. Linux guests replayed the projections with instrumented
values in both overflow modes, checking release order and the empty case.
The tests substitute observable destructors for the production ones.

For 50 further bodies the [cleanup rules](cleanup.tsv) specify the owned
argument or the unique source operation producing the value to release.
A numeric suffix selects a tuple field. The reader checks that all paths
into the return block go through the specified cleanup and extracts the
actual operand. Lean loads it from the input or the final register state
and compares the resulting event with the source value on each path.
This assumes returning destructors, valid lifetimes and the existing
logical value model for references. Four more callers gained checks
when their callbacks passed.

Before the `logname` reader closure was removed, both target readers
rejected omission and duplication at each of 53
drop sites. Lean rejected a missing event and a wrong owner in all 51
bodies. Linux guests used an input that records its borrow and overwrites
its bytes when dropped. With debug and overflow checks enabled and
disabled each target matched Unix path joining on 121,836 byte-string
pairs and preserved 781 command arguments through child execution.

Fifteen more bodies have 25 release sites. Eight release multiple
values. Each column after the function name lists one source owner
in release order. Brackets select a zero-based occurrence of a repeated
call. For example, `current_locale` reads `LC_ALL`, `LC_CTYPE` and
`LANG` and releases the three results in reverse order. The reader
works backwards from the sole return, requiring every incoming edge
to release the same place at that step. Lean threads the state from
each destructor into the next, checks the source sequence against the
live registers and proves successful cleanup preserves the return
value with one event per owner.

On each target the reader rejected 75 altered edges and eight shortened
plans. Lean rejected all 58 claims with missing, unresolved or reversed
operands. In both overflow modes Linux guests used observable destructor
substitutes with the extracted Rust expressions for 343 locale triples,
five hook paths and 65,792 parser token cases. Both installations also
ran `bc`, `m4`, `patch`, `awk` and `bison` examples.

For 135 bodies, [scope rules](scopes.tsv) specify a release on particular
paths. Each row names a crate, function and source operation. An argument
or source result (`%N`) in the fourth column is released at the end of paths containing the
operation. A number releases the operation result after that many more
operations, with -1 denoting the end of the path.
A suffix such as `%6@3` releases result six after three more operations
following the trigger. Multiple trigger and owner pairs apply in order,
so a later rule can also insert a release before an earlier one.
For field replacement, `old` on a store requires the previous contents
of that field to be released immediately before the write. A zero-based
suffix such as `remove[1]` selects the second call on that path.
The MIR reader takes the owner from the actual drop edge. Lean checks event order, the updated
state and subsequent calls, assuming destructors return. Under the
binary search contract, `setInsert` also checks membership and accounts
for the discarded duplicate in the account and patch sets.

For the first 32 bodies across 324 blocks, each target rejected five missing callback links.
Lean rejected 38 changed owners, 38 missing and 38 repeated releases
and seven late releases. Per overflow mode each Linux guest compared
16,384 insertions with an ordered map and checked that every value was
released exactly once. Another 1,280 cases tracked closure destruction
when the Zstandard match table ran or skipped its clearing callback.

The next 26 bodies cover 382 blocks. Each target rejected nine missing
callback links. Lean rejected 35 changed, 35 missing, 35 repeated and
eight delayed releases, plus ten incorrect owners on error paths.

For `bc`, `decimalDigits` proves that the positive magnitude lies in
the decimal decade selected before applying the scale floor. It covers
one to one billion bits given correct bit length and exact comparison
with a power of ten. The kernel checks the rational bounds with integer
powers. Each Linux guest compared 109,404 signed length cases per overflow
mode with decimal string lengths, including zero and values immediately
around powers of ten through exponent 4,096.

Another 15 bodies include M4's definition stack. The `macroPop` theorem
shows that popping after a push restores the previous stack or removes
the entry if it was the only binding. Per target Lean rejected 30 owner
changes, 30 omissions, 30 duplications, three delayed drops, 31 changed
owners on failure and seven reversed release sequences. The reader
rejected removal of each of 14 callback links. On both architectures
both installed profiles passed a 256-level M4 stack, a 512-word formatting
case, a `bc` read, package graph simulation, a `free` report and UTC date
conversion at the epoch.

Nine additional bodies cover field replacement. The three `set_optstr`
paths check the bytes copied, the optional prefix and the replaced field.
`getoptPrefix` proves idempotence and preservation of the raw suffix.
On each target Lean rejected 21 changed owners, 21 missing, 21 doubled
and 16 delayed releases and two changed owners on failure. Removing
either callback link also failed. Linux probes in both overflow modes
per architecture exercised the Rust functions with 33,280 option and
literal pairs, 512 buffer selections and 128 dictionary replacement cycles.

Sixteen further bodies include decimal arithmetic, archive sessions,
module indexing and the LZMA chunk chooser. When the search window
is enabled, `chunkChoice` proves the shorter length wins and the
first candidate survives a tie. With the window disabled the path
requires just the greedy call. In both overflow modes per target,
Linux probes compared 144 chunk choices (36 first wins, 69 ties,
three greedy wins and 36 single candidates), 30,840 decimal products
and 1,542 scale and root cases against separate expectations.
Lean rejected 73 changed, 73 omitted, 73 doubled and 17 delayed
releases, 34 changed owners on error and seven reversed sequences
per target. Each of three callback links was necessary.

For 15 additional bodies the compiler emits complete `Option` or `Result`
constants. The reader checks the destination type, payload type, integer
range and enum declaration where applicable. Lean constructs the tag
and field on both sides. `chargeSpec` checks when an entry or nesting
increment is allowed and that rejection preserves the counter.
`ratioSpec` relates saturated multiplication to the mathematical bound.
Both require the corresponding Rust paths, including the input update
before output overflow and both updates before a ratio error.

Each target rejected 50 changed payloads, 50 changed tags, 14 wrong
stores and loss of one callback link. In both overflow modes on both
Linux guests the library passed 63 sets of item, entry and nesting
checks, 32,805 expansion ratio cases and 20,490 raw path checks.

Eleven closures capture another zero-sized closure by reference.
The reader checks field order at construction, the projected slot,
the reference type and the call target. Each target rejected 11 wrong
slots and 11 wrong callees in MIR. Removing any of 11 links also failed.
Lean rejected 16 changes each to receivers, argument tuples and tuple
elements. The `initialRun` theorem relates the first negative predicate
to prefix length and the remaining suffix. The source paths require
negation of the captured predicate in `pkgconf` and `uniq`. Per target
and overflow mode Linux probes of those Rust functions passed 12,276
operator sequences and 234,372 field selections.

For 15 bodies the MIR reader follows a boxed value through its unique
pointer, the compiler's box conversion and an immediate borrow or copy.
This checks the projected operand and types. It assumes a valid box.
The DEFLATE history contract accounts for the change to `hist_end`
made by `slide`, with three explicit reads after the call. Given a
valid starting index, enough space for the configured window and
nonoverflowing machine additions, `historyAppend` proves the bound
and retained length assuming the specified slide and copy effects.

Both guests passed 4,452 ordinary and 3,048 sliding history writes
in each overflow mode against the suffix of the input stream. Each
target rejected 15 changes each to pointer origins, conversions and
pointee types, and one missing callback link. Lean rejected 104
changed aliases and three stale position reads per target.

Eleven decoder bodies use the separately checked mutable projection
to disjoint state fields or a constant error code. The reader requires
the declaration of `DecodeError::Invalid` and its imports before folding
the cast. `decodeBytes` proves the flag rearrangement, recovery of a
byte from its scale, index and base, and the high-bit error encoding.
Per architecture Lean rejected 48 changed fields, 48 changed values,
32 changed shifts or masks and three changed tags. Linux probes of
the Rust functions exercised 65,536 byte pairs, 15,360 address byte
splits, 3,840 opcode pairs, 256 prefix, rounding and displacement
cases each and 16 end positions in both overflow modes.

The source reader also expands integer and byte matches following
earlier operations, requiring distinct literal tags and a final wildcard.
Expansion stops at eight decisions per path and 128 paths per body.
The MIR reader checks each unsigned switch including the complete
set of tags excluded by its default. On each target it accepted reordered
entries in all 40 new bodies and rejected 40 duplicate tags, 40 missing
arms and 40 cycles. Lean rejected 40 altered explicit tags, 40 altered
default sets and 80 changed operands per target.

For the [Zstandard block header](https://www.rfc-editor.org/rfc/rfc8878.html#section-3.1.1.2)
the reader requires the three-byte check, little-endian assembly, all
three block types, reserved-type error and short-input error.
`blockHeader` proves the bit split, size bound and reconstruction.
In each overflow mode each Linux guest checked all 16,777,216 headers
and three short inputs against an arithmetic oracle. This covers header
parsing only. The probes also checked 512 suffix and 641 integer
conversion cases.

When rustc splits a tuple across locals, the source reader substitutes
individual field projections from constants and already evaluated
temporaries. It preserves producer order and refuses whole-tuple
uses and invalid indices in this substitution. This adds ten A64
decoders and the DEFLATE level selector. Per target Lean rejected
78 changed projection operands and 45 changed tuning fields.

The selector must construct the exact row of `deflateLevels` for
each arm. Assuming the standard integer clamp, `deflateLevel` proves
the positive search budget up to 4,096, ordered match thresholds
within [3–258](https://www.rfc-editor.org/rfc/rfc1951.html#section-3.2.5),
the lazy matching cutover at four and the special limit for six and
seven. Each Linux guest exercised the extracted private selector
on all 256 inputs and the linked decoder on 4,194,304 literal words
per overflow mode. The decoder oracle checked the mnemonic, operand
count and applicable target address over all 19-bit displacements
and eight opcode classes, with the register and PC varying by field.

The extra depth covers eleven A64 decoders, the `ls` visibility
predicate and the regex dispatcher. The runner splits proof files
between complete theorems at a target of 24,000 generated
lines to bound memory. For claims over 4,000 generated
lines the runner gives Lean 500,000 heartbeats for that theorem.
The regex source and MIR readers independently reload the prefix
length, Glushkov matcher or engine reference after a build. Six initial
paths and six reuse paths must check the same offset before slicing
when they select the Glushkov matcher. `regexSuffix` proves the checked
suffix matches dropping the offset, including the empty suffix at the
end and a false result past the end. This assumes the builder and the
underlying matchers meet their contracts.

Per target Lean rejected 96 changed guard inputs and ten altered
reload keys. Removing either pattern callback also prevented approval
of the caller. Each Linux guest ran 53,790 regex executions and 24
installed `ls` flag combinations per probe mode. The regex oracle
enumerated five finite languages, starts through the end of each binary
string of length zero through seven, three result modes and initial and
repeat calls. It compared presence and the requested whole-match span.
The directory oracle compared sorted name lists for
dotfiles, backups, hide and ignore patterns.

Tuple matches use two to four components and at most 128 arms.
The reader evaluates each input once, keeps matching literal and
wildcard rows in source order and selects the first survivor.
It rejects guards, bindings and unsupported patterns. `firstArm`
proves that successive filtering selects the first row satisfying all
component predicates. The row translation is trusted. The checker
also derives four A64 arrangement tables from vector width, element
width and whether a single 64-bit lane is permitted. Every path
checks construction of a callback even when the path never invokes it.

This covers 33 A64 and four x86 decoder bodies. Two layout selectors
share a certificate. Per target the checker rejected a missing callback
link and Lean rejected 111 changed operands, 86 changed numeric tags,
14 Boolean reversals and 11 changed default sets. Guest probes of
extracted selectors exercised 264,196 A64 layouts and 5,242,880 x86
tuples per target and overflow mode. The latter include every 16-bit
element size, five length selectors and four broadcast selectors.
Checks included preservation of untouched count and broadcast fields.

When the compiler folds nonnegative integer operations within an
expression, the reader checks the resulting literals and registers.
`ARCH-inline.lean` validates 49 distinct natural number equations and
bounds, including representable casts. This assumes the source constants
and intermediate operations fit their original Rust types. A modified
result failed in all 49 cases per target. Lean also rejected changes
to 58 operands and four register copies. Six callback dependencies
were checked by removing the corresponding targets. The 26 expression
checks add 25 bodies because `poll_millis` already had a decision proof.

The reader binds the LZ4 high-compression hash to `hcIndex`, which
proves the wrapped multiplication and the 15-bit index bound.
For [NTP timestamps](https://www.rfc-editor.org/rfc/rfc5905.html#section-6)
the reader checks the two big-endian words, pivot, epoch subtraction
and scaling. `ntpParts` proves the selected seconds are congruent to
the wire value in Rustbox’s fixed window beginning at 2³¹ NTP seconds.
It proves the fractional product fits 64 bits and conversion rounds
down to less than one second. This fixed window assumes an era.

Each Linux guest ran 589,860 timestamp conversions, 65,540 hash and
65,540 fixed-point price cases, 65,537 length threshold cases and 54
timer cases per overflow mode. The timer probe linked the engine.
The remaining probes used extracted private functions.

The reader shares identical literal masks and widening casts on
by-value unsigned arguments. For the LZMA properties parser, the
source and MIR paths must agree on both rejection tests and all
three fields. `lzmaProperties` proves the accepted byte encodes
the fields in bases nine and five with the engine’s joint limit
on `lc + lp`. A probe of the extracted parser compared all 256 bytes
with independently enumerated field triples.

For the two Zstd reverse readers, `reverseField` proves each output bit
selects the corresponding input bit for widths up to 32 and enough
buffered bits. This includes width zero at exhaustion. The regular
reader reloads the cursor and word after refill, rejects insufficient
input and advances the cursor on success. The branchless reader requires
enough buffered bits from its caller. The proof assumes a correct refill.
Lean rejected 149 changed operands and five stale reads per target.

In each overflow mode on each Linux guest, the linked engine matched
a bit-at-a-time reference for 2,242,064 reads per method. Another
197,296 short reads reported exhaustion without consuming input.

For guarded unsigned division and remainder the reader checks the
zero test, diagnostic operand and operation on the success edge.
The source divisor must agree with the guard and operation. A zero
divisor is outside the successful trace. The check leaves the caller
responsible for nonzero inputs and does not prove panic behavior.
The reader rejected 216 incompatible guard and operation combinations.

`nextTab` bounds the next indentation stop for any positive tab width.
`rateNearest` checks rounding of the two vmstat ratios with ties upward
when the numerator fits 128 bits. `padShare` bounds the product and
the cumulative padding assigned to each field in od, including the
exact total at the last field. Each Linux guest checked the extracted
expressions against 524,416 indentation, 1,049,600 rate and 2,154,688
padding cases per overflow mode.

The MIR reader counts nested parentheses in function parameters and
counts only outer tuple fields for calls through trait objects. It
checks the source closure, its captured visitor and the coercion to
a mutable callback. Removing any of six new callback dependencies or
omitting the release of the partially collected byte buffer on a copy
error failed the check. Lean rejected 81 changed operands per target.

For cpio, `cpioEndSpec` checks error propagation and rejection of
foreign suffixes after the prefix reader returns. `visitEntries`
proves that dropping the segment identifier preserves visit order,
state transitions and the first failure. This assumes the prefix
reader supplies the correct entries. In each overflow mode the linked
engines passed 1,280 archive tests and 2,145 exact-read tests per guest.
The inputs include concatenated archives reusing inode 1, plain and gzip
streams, truncated trailers and an error returned by either visitor.

On a single path, each assignment to an unborrowed integer or Boolean
gets a fresh register. Earlier reads keep the value they saw. The
reader rejected 13 unsupported substitutions, including borrows and
projected places, and checked 64 chains of dependent assignments.
Lean rejected 32 altered operands on each target. Eight new bodies
include the two instruction decoders, ls column sizing, the LZ4 header
and the runtime form of the LZMA window constructor.

`windowLead` proves the minimum dictionary size and bounds saturated
slack in both forms of the constructor. `periodicBytes` proves that
the three bytes repeat the low twelve bits twice. `hashRotate`
specifies the rotation inside the wrapping xxHash64 round. These
lemmas leave the full hash and decoder algorithms open. In each
overflow mode on each Linux guest, 32,772 digest results agreed with
`xxhash-rust` 0.8.21 across four seeds. All 32 LZ4 header configurations
matched the expected fields and xxHash32 check byte. The byte test
covered all 4,096 patterns with both extreme upper-bit settings.

For named tables the reader checks the qualified constant, its unique
declaration and the array type including the length. A promoted slice
must refer to that same array with the expected element type. These
checks establish which table is used. The ECDSA wrappers, for example,
check argument selection only. On each target the reader rejected
31 changed table names or shapes and three missing callback targets.
Lean rejected 92 altered operands per target.

`splitRow` shows how to recover each field from a packed Zstandard
length entry. `splitLength` proves reconstruction and the extra-bit
bound given the selected interval. `baudSlot` checks the terminal flag
encoding, `byteDigits` checks the two hex indices and `tarEndBlocks`
identifies the final write as two zero blocks. The proofs assume the
correct entries and returning callees. Both Linux guests in both
overflow modes checked extracted encoder helpers against decoder tables
for 131,072 literal and 131,072 match lengths, 256 byte renderings,
65,536 flag values and 4,000,002 rates. The linked tar writer called
its sink once and propagated both success and failure.

Fourteen additional functions cover replacement and cleanup in
compression, init and filesystem metadata handling. The final
method call may consume a mutable receiver before a literal
Boolean return. The checker still rejects later projections
of the updated record. On each architecture the reader rejected
27 missing drops, 15 stale results and two absent callback links.
Lean rejected all 27 wrong cleanup owners and five reversed results.

Each Linux guest exercised 72 codec operations, 270,848 metadata
updates plus short UUID rejection, 256 child setup replacements and
six directory mode checks in each overflow mode. Tests appended
private probes to copies of compcol and the init ABI, and extracted
the tag builder and init directory helpers. The init ABI probe used
unwinding to let the guest test runtime provide the exception symbols.
Only the release build uses the normal aborting ABI in that comparison.
These checks cover successful directory creation and mode repair.
They leave the policy of ignoring filesystem errors open.

Another twelve scoped traces include the XZ constructor, legacy
LZ4 output, the init poll callback and the login record visitor.
Matching the callback and the local tuple constructor also covers
the argument-matching wrapper and IP literal dispatch. The declaration
checks resolve the DNS type numbers through the dependency alias
and the default status cache mode through the mount module's import.
On both targets the reader rejected 15 missing drops and seven
missing links. Lean rejected 14 changed operands, 15 wrong drop
arguments and two wrong cleanup owners on error paths.

Each Linux guest ran the extracted polling helper on 4,096 combinations
of four local listeners. Address dispatch agreed with the Rust standard
library on 65,536 IPv4 and 65,536 IPv6 addresses, with seven additional
malformed inputs rejected. DNS type dispatch covered every one- and
two-byte string, plus all case variants of AAAA, PTR and CNAME with
and without an extra NUL. Both overflow modes passed. The tests
use the init ABI with unwinding for linkage to the standard runtime.

The installed commands also exercised jq assignment and failure,
environment passing, bad options and file operands, a populated
login database, paging, XZ and legacy LZ4 round trips and mountpoint
detection. The first missing-database expectation was wrong. Linux
GNU coreutils 9.4 and Rustbox both returned success without output
for `who /absent`. The successful record test checked both the user
and the count. These observations do not prove the caller's full
input handling or all behavior of the invoked callbacks.

For 54 bodies the owners to release depend on which `?` fails.
For thin archives the same step number represents two distinct
fallible calls on different paths. The rule also names the preceding
operation to distinguish their cleanup sequences.
The [source rules](chains.py) identify arguments or earlier expression
results at that point. Lean loads the corresponding live MIR registers
and checks the ordered sequence of drops after error conversion.
The rules assume that destructors return. Unit and `core::fmt::Error`
have just one value each. A constant residual requires matching types
on the branch, conversion and payload. This covers returned errors and
leaves panic unwinding outside the claim.

Across 20 new bodies the checker rejected 61 extra or missing releases
per target. Lean rejected all 89 changes to operands, owners and ordering.
Both Linux guests checked 20,480 fstab rows and 8,192 allocation results
per overflow mode. Both installed profiles exercised AWK ranges, ternaries
and five syntax errors, jq success and failure, and seven-way splitting.
The guest checks observe results, while the proofs check drop events.

The reader matches a closure by argument count and expression at its original source span.
It requires a unique emitted body in the same artifact and a separate
certificate for that body. Cycles cannot justify themselves. The
`ARCH-callbacks.tsv` index links 487 ARM64 callers to 640 callback references
and 488 x86_64 callers to 642 references.
Removing each dependency in turn excluded its caller. All thirteen callers left open
at `693a23aa` now have callback proofs. The reader rejected 218 changes to
callback arguments and Lean rejected six altered claims per target.
At `b2e04a77` each target had 79 callers constructing closures with captured values. The
source reader lists enclosing bindings in order of first use. The MIR
reader checks each field name and operand and requires the corresponding
slot in the callback's debug bindings. Lean checks construction and
forwarding of these values. Changing the slot mapping excluded all 79
callers. The reader also rejected 192 substitutions of callbacks or
values, 90 name changes and 12 swaps. Lean rejected six altered capture
claims. These proofs assume valid references and compiler debug mappings.
The behavior of iterator methods remains under contract.

The source reader now carries the enclosing implementation type into
nested closures that use `Self`. When field order differs from first use,
the reader accepts one unambiguous layout for that set of names. Caller
fields must agree with the callback projections. Only already evaluated
operands change positions. The eleven new bodies per target span 74
blocks. Removing any of seven callback links excluded the caller. The
reader rejected four wrong owners. Lean rejected six capture swaps and
fourteen operand changes.

For the init ABI, `extensionSpec` checks the last dot in a supplied
filename. A lone leading dot gives no extension and a trailing dot after
a nonempty stem gives an empty one. The reader checks both early returns,
the delimiter, the positive index test and the suffix start. It assumes
the contracts of `file_name`, `rposition` and the path view. On each Linux
guest the linked ABI matched a forward scan on 488,537 byte paths with
probe overflow checks both enabled and disabled. This includes every
string through length eight over slash, dot, two letters and byte 255.

Another 22 callers per target pass captured values into nested callbacks.
The checker uses the nested expression to identify enclosing bindings and
checks the new closure against both layouts. Shifting the debug slots
excluded the 101 then-covered callers on each target. Lean rejected 51 altered claims
per target, including one that substituted a different operand for the
child PID in `Supervisor::reap_children`. This checks the PID passed to
the callback under the same debug mapping and callee assumptions.

At `664a3cd3`, 34 bodies invoked function arguments or captured callbacks.
For each of those 35 calls, the reader checks the receiver, the method for
`Fn`, `FnMut` or `FnOnce` and the arguments in order. It requires unit
or a fresh tuple of matching arity. The target is a supplied value, so
these traces leave its effects under contract. On each architecture
the reader rejected 35 changes each to receivers, methods and tuple
operands, 43 field substitutions and 31 arity changes. Lean rejected
one altered receiver per body.

The reader also checks one-byte argument tuples folded into `Fn` calls
and typed tuple fields extracted from the successful branch of `?`.
The 26 additions cover 415 blocks. On error, `stat` releases the
copied process name at 18 exits. `Pieces::contexts` releases the reader
if its prefix is absent. The editor releases the saved name if opening
the directory fails, and the directory then the name on a later error.
The checker rejected 21 missing releases per target. Lean rejected 56
changes to used fields, 12 to byte arguments, two to inputs of `?`
and four to owner identity or order.

For the DWARF cursor and scanner, `consumeSpec` and `popSpec` characterize
success by exact prefix length and reconstruction of the input. On
failure the cursor is unchanged. This assumes the slice split contracts.
Both Linux guests exercised extracted functions with overflow checks
enabled and disabled. Each run passed 66,563 DWARF reads, 257 scanner
drains, 7,424 process rows, 65,536 hardware IDs, 10,006 uptime cases
and six command selections. The probe used just the scanner input field
and an uninhabited type for the absent task handle.

For `blkid_superblocks` the `blockRead` theorem assumes a callback that
writes a prefix and reports its exact length. Under this assumption
`read_buf` preserves the zero tail and `read_vec` returns the bytes
exactly when the read fills the request. Lean rejected both a nonzero
initial byte and a strict comparison. Linux guests tested each helper
on 132,612 combinations per mode and target, including all short reads
through 256 bytes at four offsets and checks of both surrounding regions.

Each architecture covers 4,573 paths through 1,007 bodies and
305 bodies with error propagation. At `e46b23c4` the corresponding
Boolean counts were 254 and 117. The 80 additions
since `d4659555` include 20 bodies using `?` on `Option` and 20 on
`Result`. The reader rejected 1,373 mutations per target, including
300 edits to error paths. Lean rejected seven changes to the input,
response kind, conversion target, state, error, absent value and return.

At `d4659555` Lean checked 222 paths for 101 bodies with switches.
One already had a decision proof. Four more bodies had constant
conditions. The 104 additions since `b9145539` exclude the overlap.
The reader rejected 2,700 mutations per target. Lean rejected eight
changes to branch direction, condition input, register binding, eager
or omitted evaluation, state, call target and result.

The 150 additions between `1e4763c4` and `b9145539` on each target include 68 record
constructions, 18 array repetitions, five array literals and 31 field
writes. A body may contain multiple operations. The reader rejected
1,197 mutations per target. Lean rejected fourteen altered claims,
including a field permutation, missing field, wrong array length,
wrong element, misdirected write and failure to preserve other fields.

For the additions between `5db7546b` and `1e4763c4`, the reader rejected 3,116 ARM64
and 3,119 x86_64 mutations. On each target Lean rejected nine altered
claims covering the output, input, intermediate result, order, unbound
register, alias, capture, state and target. Concrete counterexamples
also distinguished five changes to narrowing, shifts, masks, order and
wraparound.

## Compression prefix loops

The [reader](prefix.py) checks [110 blocks](Prefix.mir.in) in
`common_prefix`, `match_len_from`, `match_extend` and `count_match`. It
also checks the two blocks of the already counted tail predicate.
The [proof](Prefix.lean.in) uses the [low-bit lemmas](LowBits.lean.in)
shared with patch search. Little-endian word XOR compares eight byte
pairs at once. The first set bit identifies the first unequal byte.
Lean checks the four strides, three shifts and divisor from MIR.
It proves the scan reaches at least length k exactly when both inputs
have k bytes and their first k bytes agree.

The window proofs require valid slice lengths and nonoverflowing
offsets. They cover unequal inputs, overlapping windows and the initial
skip in LZMA. The skip and limit must fit in 32 bits for the exact
return conversion. The reader checks both failed slice lookups return
the converted skip. The model assumes core slice, iterator and integer
operations and the reader's translation of the matched loop shapes.
The guard proof shows the remaining length decreases on each advance.

On both targets the reader rejected 112 control-flow changes,
191 register changes and nine changed literals. Lean rejected all eight
changes to the extracted constants. Eight equal bytes witness a bad
stride. A difference at bit eight distinguishes dividing by nine or
shifting by two from dividing by eight. Each Linux guest ran 967,252
joint comparisons, 194,688 trials varying input lengths and mismatch
positions, and 122,146 invalid windows per overflow mode.

## Patch search

[The reader](patch_search.py) checks every [block](PatchSearch.mir.in)
of the byte and substring searches, line iterator and three callbacks.
It passes nine constants from the release MIR to [Lean](PatchSearch.lean.in).
The subtraction mask may flag a later byte after a borrow. The kernel
checks that the first set lane nevertheless gives the first match.
The byte loop agrees with linear search. A substring result is the least
position whose suffix starts with the needle, including the empty needle.
Failure rules out all such positions. Each mismatch skips the failed
candidate and preserves possible overlapping matches. A line step preserves
the input as the returned line followed by the remaining bytes, includes
the first newline if present and makes progress on nonempty input.

These proofs assume valid slices of at most 2⁶³−1 bytes and standard
slice, iterator, integer, option and result operations. The reader and
the translation from advancing offsets to recursive suffixes are trusted.
The kernel checks bounds and strict decrease. The tests rejected 129
changed MIR statements and nine altered constants per target.
Each Linux guest matched scalar references for 139,313 byte searches,
18,695 line scans and 654,325 substring searches and splits with overflow
checks and debug assertions enabled, then again with both disabled.
Only the three outer bodies add coverage.

## Patch reversal

[The reader](patch_reverse.py) binds the three emitted line variants to
their switch arms, payloads and output constructors. It requires checked
hunk and patch traces with the corresponding reversal callbacks.
[Lean](reverse.lean.in) proves that reversal swaps the two visible line
sequences and applying reversal twice restores the original line, hunk
or patch. The proof assumes valid Rust values, value-preserving clones
and ordered, successful iteration and collection. The reader rejected
13 changes to the line graph. Lean rejected all six incorrect line
mappings. The reader also checks both image iterators and their exact
callbacks. Lean checks which lines each keeps, including the payload.
`ARCH-reverse.tsv` identifies eight bodies. Six also have ordered
expression checks, leaving two image iterators counted separately.

[Edit interval checks](diff_spans.py) bind the length and six updates
to the emitted fields and require both sides of an equal edit to receive
the same operations. Lean checks the resulting half-open intervals and
64-bit arithmetic given valid starting bounds and enough lines or space
for each update. Verifying these conditions at all call sites remains open.
On each target the checks rejected 134 changed MIR instructions or
callback identities, seven changed interval endpoints and two swapped
image filters. Each guest passed 87,210 updates on slices of length
up to 16 with overflow checks enabled and again with checks disabled.
Paired edits used a second slice three elements longer.

For an empty unified range the start counts preceding lines. The offset
proof recovers the original position for both empty and nonempty ranges.
It assumes the standard integer and emptiness operations. Testing found
that subtracting one unconditionally inserted data one line early.
The corrected [engine](../../engines/diffy/src/lib.rs) also accepts the
Apple diff spelling of an empty first range at line one.

Each Linux guest checked 57,122 generated patch cases with overflow
checks and debug assertions enabled and again with both disabled.
The checks compared forward and reverse application with the input
bytes and verified double reversal. In both full and compact installs,
eight file pairs per target passed forward and reverse application
using Rustbox, GNU diffutils 3.8 and Apple diff output. These checks
leave the general parser and patch placement algorithms open.

## Closure operands, filesystem calls, diagnostics and packed words

The [operand reader](bindings.py) checks 878 bodies per architecture using
722 distinct Lean certificates. It reads closure patterns at the source span
and single-expression functions from the expanded Rust syntax tree. The
reader separately traces argument registers, captures, declaration fields,
reborrows and temporaries through straight-line MIR. Lean compares the source
operands with the values obtained by following those bindings.

* 655 calls preserve the ordered request and response under a returning
  callee contract. The reader checks the printed target against the Rust
  spelling and trusts rustc for method resolution, shortened paths and types.
* 61 other calls check the conversion of each possible response to a Boolean
  or optional value. For example, `ok()` must retain every success payload
  and discard an error.
* 79 integer predicates compare against mathematical relations, including
  slice and byte vector lengths. Inputs denote represented integer values.
* 54 projections or tuple constructions preserve the selected values in order.
* 29 record constructors check field names and associated values.

The model treats standard vector and string dereferences and array-to-slice
coercions as preserving contents. Cleanup must return normally. In a separate
run, 76 original record and conversion certificates passed and all 76 altered
copies failed. Changing the actual MIR inverted 14 success or presence tests
per target, which the reader rejected. Changing the decoder's initial offset
from zero to one failed in Lean.

These checks trust compiler source spans and debug capture names. They
observe values through valid Rust references and leave borrow lifetimes,
pointer identity and the implementation of each callee outside the model.
In a separate mutation run, Lean accepted the original translations and
rejected reversed comparator inputs, reversed tuple elements, an altered
length threshold and a changed file synchronization flag on both targets.

[25 init ABI bodies](fs_ops.py) compose path conversion and result handling
with callers. They cover the order of rename and symlink operands, rejection
of embedded NUL before a call, metadata lookup with and without following
links, changes to descriptor metadata and error classification. They assume
Rust conversions, returning OS calls and initialized metadata on success.

[35 diagnostic bodies](text_ops.py) check message construction, attempted
standard error writes and return values. Shared quoting, formatting and error
helpers are abstract. Allocation is assumed to succeed. A changed exit code
and a changed newline give disagreements.

The operand and numfmt helpers check the quoted operand position, suffix
and program name passed to the help formatter. The seq, cksum and attr
closures check ordered writes and the final None or exit status given
the captured arguments and usage bytes. Per target Lean rejected six
altered results. Of 56 single-block deletions the reader rejected 54
and two produced changed traces. Both installed profiles on both
architectures matched 17 command output and status cases each.

[45 packed operations](packed.py) include three constant-evaluation copies.
Four bit reversal bodies check every output position and the decreasing loop
bound. Other checks include masks, ACL roles and the exponent of the highest
set bit. They assume standard leading-zero counts, nonzero inputs for
`high_bit` and `of_code`, offset symbols below 32 and representable bit counts.
The reader also checks a mutation that narrows the recognized magic range.

For eight [file operations](FileFields.mir.in), [Lean](FileFields.lean.in)
checks all 256 IBM byte translations against GNU dd 9.12, the dd
factor clamp, CHS reconstruction below the cylinder cutoff and ZIP
type and permission bits for each host class. It checks one ELF
renumbering step and overlap of nonempty half-open ranges with
representable endpoints. It also checks ldconfig's dot component
test and one pkgconf slash suppression step. Caller ranges, whole
paths and publication remain separate.

Per architecture the reader rejected 53 block deletions and changes
to 166 registers, 74 edges, 44 operations, 36 constants and ten fields.
Lean rejected eight altered claims. Each guest in each overflow mode
checked the extracted Rust on all 256 bytes, ten clamps, 917,504 ZIP
mode cases, all 16,450,560 representable CHS addresses and two larger
inputs. Tests also covered 4,096 section maps and slash sequences,
18,496 pairs of intervals and 65,536 two-byte path components.

## ELF records

The ELF library has functional checks for all 202 bodies emitted on each target.
Of these, 117 share existing checks and 85 have ELF-specific checks.
The release inventory fails if any emitted ELF body lacks a functional check.
The first 55 ELF-specific checks cover the following operations.

* [14 byte operations](elf_words.py) cover byte order, sign conversion,
  arithmetic overflow, slice bounds, error conversion and entry size.
  [Lean](elf_words.lean.in) relates byte weights to Horner evaluation.
* [31 record operations](elf_records.py) cover 13 pairs of parsers and
  size functions, plus five symbol and header predicates. Field order
  comes from the [ELF gABI](https://gabi.xinuos.com/elf/) and
  [glibc ELF declarations](https://github.com/bminor/glibc/blob/master/elf/elf.h).
  [Lean](elf_records.lean.in) compares sequential reads with offsets from
  the record base, including packed relocations and version rejection.
  Failure preserves the offset of the first unread field. An unsupported
  GNU version consumes its two-byte field. A control swaps the version
  dependency name and next offset.
* [10 range and table operations](elf_ranges.py) cover section and segment
  extents, indexed requests, iterator transitions and string lookup.
  Generic callbacks may fail or leave the cursor unchanged. The proofs
  assume valid MIR, 64-bit usize, Rust library semantics and the translation
  of the recognized graphs. They do not prove arbitrary external readers.

The remaining 30 cover the following behavior.

* [Identification and headers](elf_headers.py) checks five bodies, including
  extended counts and the sizes and byte ranges of both header tables.
  The first section read is a callback. The direct `parse_ident` helper
  returns `SliceReadError((0, 9))` before indexing inputs under nine bytes.
  The guest probe checks every shorter length and valid prefixes of nine
  through fifteen bytes. The file parser still requires all 16 bytes.
* [Metadata](elf_meta.py) checks seven bodies covering file parsing,
  section name and segment lookup, nested error sources and formatting
  requests. Section and segment errors require distinct messages. The
  model assumes returning subparsers and Rust formatting.
* [Notes and labels](elf_notes.py) checks nine bodies, including GNU note
  selection, padding, cursor effects and 141 known labels plus unknown keys.
* [Section queries](elf_sections.py) checks nine bodies. A NOBITS section
  has no file payload. For compressed sections the returned slice starts
  after the compression header. A present section table suppresses the
  program table fallback for dynamic entries. These proofs assume the
  iterator, field selectors and called readers fulfill their contracts.

On each target the graph checker rejected the old unguarded identifier
parser. Lean rejected an eight-byte minimum and the old segment diagnostic.
For 481 changes to section queries per target, the checker rejected the
changed graph or produced a different contract. A changed contract alone
does not establish a difference in observable behavior.

Build [elf.rs](elf.rs) for both targets using the release dependencies.

```sh
deps=target/release-proofs/build/$arch-unknown-linux-musl/release/deps
rustc --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
  -C panic=abort -C lto=fat -O -D warnings -L dependency="$deps" \
  --extern elf="$(echo "$deps"/libelf-*.rlib)" tests/release-mir/elf.rs -o elf-check
```

Linux guests passed 1,920 decodes of 12 public structures and 8,064
truncations per target, plus 80 truncations through Note. Its public
parser uses the 12-byte note header for both classes. Changing the ELF32
relocation symbol shift from eight to seven failed on both guests. Each installed readelf passed
four synthetic symbol cases and four final-byte truncations in
[guest_values.py](guest_values.py). The synthetic big-endian ELF32 case
tests decoding only. Whole-command proofs remain open.

A separate test build enables std for the vendored library's test suite.
All 101 tests passed per guest. The [private note test](../../engines/elf/src/note.rs)
calls the 24-byte branch directly at eight starting offsets in both byte
orders, checking 16 complete rows and all 384 truncations. It rejected a
copy with a 32-bit final field. The public parser never selects this branch.

```sh
rustc --edition 2021 --target "$arch-unknown-linux-musl" -C linker=rust-lld -O \
  --test --cfg 'feature="std"' --cfg 'feature="to_str"' engines/elf/src/lib.rs -o elf-unit
```

## DEFLATE bit reader

The [reader](bit_reader.py) matches eight complete release graphs against
[Lean contracts](bit_reader.lean.in). The oldest unread bit has weight one.
A valid accumulator has value below 2^n for n between zero and 64.
Appending a byte preserves the previous low bits. Reading and consuming k
bits split the word into the remainder and quotient after division by 2^k. Other checks
cover initialization, reset, alignment, removal of whole bytes and restoring
a saved state. The proofs assume a valid initial state, room for each byte,
requests within the available bits, and the Rust semantics of zero extension
and unbounded right shift. The decoder's callers remain separate work.

```sh
rustc --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld -O \
  tests/release-mir/bit_reader.rs -o bit-reader
```

The [guest probe](bit_reader.rs) compiles the private reader source and
compares it with a queue of individual bits. Each target passed 8,580
splits and 58,368 appends. Both guests rejected the previous reader at
width 64. Five changes to constants failed Lean checks and the graph
matcher rejected three other changes per target. Both installed gzip
profiles on each target decoded zlib streams with stored, fixed and
dynamic blocks, rejected a missing final byte in each stream and produced
a gzip file that BusyBox decoded to the original bytes.

## bzip2 bit streams

The [checker](bzip_bits.py) matches the [basic blocks](bzip_bits.mir.in)
of ten reader and ten writer methods, including their branches and call
arguments. Two other reader methods already have constructor and field
checks. The full inventory requires a check for every emitted method in
the bzip2 and DEFLATE bit modules and in the bzip2 encoder and CRC modules.

The [Lean model](bzip_bits.lean.in) uses the following contracts.

* Reads start at the most significant bit. The weight of a bit depends
  on the length of the suffix. Induction relates the left-shifting loop
  to this sum. Short reads leave the cursor at the first missing bit.
  The 48-bit operation combines two 24-bit reads. Lookahead selects 32
  bits from a zero-padded big-endian window without moving the cursor.
* Only the low pending bits of the writer's accumulator are live. The
  append and spill proofs conserve the value across full-word and byte
  output. A packed code commits at most three bytes. Its eight-byte
  store fits the reserved buffer given the preceding position bound.
  Settled output ends before the last field. A full drain transfers
  whole bytes and retains the partial byte until alignment.

The translation trusts the graph reader, Rust library contracts, allocation,
representable sizes and offsets, and the caller's width and code-table
invariants. The `payload` induction accounts for every committed byte,
including leading zeroes. For any list of fields up to 32 bits and groups
of valid codes 1–24 bits wide, `output` proves the byte count and big-endian
value after zero padding. It models a continuous stream starting empty.
Intermediate drains have separate checks.

The complete `pick_num_tables` graph supplies the comparisons and return
values. Lean compares the result to two plus the number of thresholds
reached. The count includes EOB. The matcher checks every block of the row
initializer, optimizer, stream header, block encoder and stream footer
(301 blocks in five bodies). The arithmetic and sequence contracts below
assume the checked call order, iterator semantics and callee results.

`shortest` proves that a quota consumes the shortest sufficient prefix.
A zero quota consumes nothing. `remainder` proves that returning the last
bin restores its mass. `seed` starts the next row at the exclusive end,
assigning rows in reverse order. Only odd interior splits with at least
two bins return one bin.
`row` and `costs` check packing, addition and recovery of four independent
16-bit costs per word. Fifty symbols at up to 17 bits each cost at most
850. For costs in this range `firstMin` proves the earliest minimum wins.
`groupIndex` and `selectedRow` bound the group and flattened row offsets.
`optimized` relates the fourth set of selectors to the third rebuild.
`histogram` compares nested counter increments to counting a symbol in
the concatenation of the groups assigned to a table. Rebuilding assumes
the length builder returns widths at most 17.

`bitmap` checks bit membership for both levels of the alphabet map.
`selectors` and `lengthRow` recover complete rows and the untouched bit
suffix. `block` checks selector recovery, group count and lookup of the
exact row in the flattened array for equal-width tables. The marker proofs
check the block and end tags with supplied CRC and origin. The input contracts below address CRC updates and individual transforms.
The full field sequence and equivalence of the MIR translation to Rust
remain separate obligations.

Each Linux guest ran an [instrumented optimizer](selector_cases.py) on 3,330
symbol blocks with alphabet sizes 3–258. Independent scalar sums and
histograms agreed across all four passes on 379,528 group decisions,
including 49,418 ties. Changing `<` to `<=` selected table 1 instead of
0 on a tie. Both targets matched all 1,538,334 initial costs from the
[Lean replay](selector_cases.lean). Reversing the split parity changed a
four-symbol row. Each target rejected three MIR mutations through Lean
and eleven through graph matching.

Generate the replay files on the host. Run `probe` in the target Linux
guest. The `tie` and `split` controls must fail their respective assertions.

```sh
out=target/release-proofs
python3 tests/release-mir/selector_cases.py "$out"
for arch in aarch64 x86_64; do
  cat "$out/$arch-bzip-bits.lean" tests/release-mir/selector_cases.lean > "$out/$arch-seeds.lean"
  lean -c "$out/$arch-seeds.c" "$out/$arch-seeds.lean"
  leanc -O2 -o "$out/$arch-gen" "$out/$arch-seeds.c"
  export SEEDS="$PWD/$out/$arch-seeds.bin"
  "$out/$arch-gen" "$SEEDS"
  for name in probe tie split; do
    rustc --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
      -O -Dwarnings -C overflow-checks=yes "$out/$name.rs" -o "$out/$arch-$name"
  done
done
```

Generate [libbz2 fixtures](bzip_stream.py) on the host and copy the
directory to a writable location in each guest. Use an absolute path to
the installed applet and an independent `cmp` on PATH.

```sh
python3 tests/release-mir/bzip_stream.py target/bzip-cases
# Inside the guest
sh /cases/check.sh /bzip2
```

Full and compact on both targets matched all 39 compressed files and
decoded all 39 references. Cases include all nine levels, a multiblock
level-1 stream and run lengths around RLE boundaries. Directly sorting
rotations excludes inputs that would change symbol counts around 50,
100 and all four table thresholds. The reference headers also confirm
the expected selector and table counts.

Build the [independent queue test](bzip_bits.rs) for each Linux target.
Repeat with both flags set to yes. Add `--test` for the five upstream
unit tests.

```sh
rustc --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld -O \
  -C overflow-checks=no -C debug-assertions=no tests/release-mir/bzip_bits.rs -o bzip-bits
```

Both modes passed 395,080 reads and 32 mixed write sequences per target.
Each sequence checks 24 groups of codes, empty groups, repeated drains
and final padding. Both guests rejected copies with reversed bit order
or premature output. On each target, Lean rejected 24 changed constants
and the graph matcher rejected six changed operations. Each installed
profile decoded four Python bz2 streams, rejected all four one-byte
truncations and produced four streams that BusyBox decoded byte for byte.

## bzip2 input and streaming

The [input graphs](bzip_input.mir.in) cover 245 blocks in 21 additional
bodies, including the constant-evaluation copy of the CRC constructor.
The [Lean contracts](bzip_input.lean.in) check the following properties
under Rust library semantics, successful allocation and the named callee
contracts. These are local functional checks.

* `absorption` compares the eager byte writes and final flush with a
  run-oriented specification. It preserves the unconsumed suffix and
  bounds the encoded packet within the five bytes reserved at the block
  limit. `flushRun` recovers the run length including the extra count byte.
* `predecessor` checks the BWT last-column index for a supplied sorted
  rotation. `rotation` checks repetition and origin placement given a
  valid period and order. `prime` and `reducedRank` explain why feeding
  the reversed distinct alphabet to a move-to-front list works.
  See the [rotation and rank checks](#rotations-and-move-to-front) for
  the properties established separately for these callees.
* `ranks` shows that the zero-run digit stream expands to the original
  ranks, fits in the input length and leaves EOB distinct.
* `consumed` and `crcSlice` identify the consumed prefix. The
  [numeric check](numeric.py) uses the shared slicing-by-eight proof to
  relate that range to the MSB-first polynomial, starting with all bits
  set and complementing the result. The combined block CRC and the full
  encoder control loop still need a composed proof.
* `drainOut` and `finishOnce` preserve the byte sequence across partial
  writes and retries under the phase invariant. `reset` shows that the
  stale last character cannot affect a zero-length pending run.

Build the [probe](bzip_input.rs) from the repository root for each target.
Run it with the fixture directory generated by `bzip_stream.py` above.

```sh
for arch in aarch64 x86_64; do
  for mode in yes no; do
    rustc -O --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
      -C overflow-checks=$mode -C debug-assertions=$mode -Dwarnings \
      tests/release-mir/bzip_input.rs -o "target/input-$mode-$arch"
  done
done
```

Both compiler modes on each Linux guest matched 1,047 intermediate traces.
The oracle sorts rotations directly, scans a scalar alphabet, derives run
digits from length plus one and computes CRC bits without tables. It covers
every nonempty binary string through length nine and 25 additional inputs.
Each mode also matched 117 libbz2 streams across three input/output chunk
sizes, including one-byte buffers. Four fixtures start a 256-byte run zero,
one, four or five bytes before the level-1 block limit. Each target rejected
nine MIR changes through Lean and eight through graph matching. Separate
builds that stopped copying a run one byte early or included unconsumed
bytes in the CRC failed their respective runtime checks.

## Rotations and move-to-front

The [graphs](rotations.mir.in) pin 380 blocks across 34 additional
bodies. The [Lean proofs](rotations.lean.in) use byte equality, lexical
indexing and a one-symbol move as their specifications.

* `prefixTable` proves that each prefix stores its longest proper border.
  A failed extension follows a strictly shorter border. `smallest` proves
  that the answer is the shortest shift that tiles the entire block.
  For example, `ababa` has a shift of two but needs a period of five.
* `dispatch` checks both the early period return and the fallback from
  the [suffix order](#suffix-order-and-byte-search). Other checks cover
  rotation offsets, padding, prefix sums for bucket boundaries and
  eight-byte slice bounds.
* `batch` compares ranks computed from the old permutation with sequential
  moves for distinct symbols. `positions` recovers their final ranks.
  `bias` checks all 256 signed conversions. `maskBound` and `decodeHead`
  check the masked shift bit by bit, including the wrapped mask at rank
  15. These local checks assume valid permutations, correct batch splits,
  library copy semantics and enough storage. They do not yet compose the
  two encoding modes across arbitrary chunk sequences.

On each Linux target 19 module tests passed. Two optional timing probes
were skipped. The new encoder matched the output and primary index from
`74e4a3e5` on all 32,766 nonempty binary strings through length 14 and
54 periodic or modified inputs up to 900,000 bytes. The independent
[input probe](bzip_input.rs) caught both forcing every period to one and
omitting the rank correction for a symbol initially at the front.
Each target rejected eight changed constants in Lean and ten altered
operations in the graph checker.

### Suffix order and byte search

Fourteen of these bodies cover 129 blocks in the rotation search and
suffix helpers. The [Lean model](rotations.lean.in) compares cyclic
byte sequences at their first difference. `least` proves that a search
trace preserves the earliest minimum, including ties and collisions.
Dropping a candidate decreases `remaining` even when the matched length
resets to zero. A successful comparison decreases it by the bytes matched.

`suffixOrder` proves that a sorted pair of suffixes of the least rotation
cannot be reversed in cyclic order. When the shorter suffix is a prefix,
its continuation starts at the least rotation. `primitive` proves the
length of the least suffix equals the smallest whole-block period.
`dispatch` now uses those results under the ordinary suffix order contract.

`byteScan` checks the first matching byte of a word. A borrow can mark
later bytes too. The proof only uses bits through the first match.
Other checks cover big-endian comparison, flag packing, leftmost S-type
suffixes at word boundaries, enumeration, counts and predecessor cutoffs.
They assume the standard meanings of trailing zero count, population
count and iterator operations. The predecessor check assumes the greatest
set bit within the upper bound has been located. The full predecessor traversal and
the translation from optimized comparisons to search traces remain open.
See [suffix types and induction](#suffix-types-and-induction) for the
separate table and sweep checks.

Compile the [scalar comparison probe](rotation_order.rs) on the build
host and run each binary in the corresponding Linux guest.

```sh
for arch in aarch64 x86_64; do
  for mode in yes no; do
    rustc -O --edition 2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
      -C overflow-checks=$mode -C debug-assertions=$mode -Dwarnings \
      tests/release-mir/rotation_order.rs -o "$out/rotation-$arch-$mode"
  done
done
```

Each mode on each target passed 32,926 blocks, 589,824 byte searches,
82,320 predecessor queries and 49,392 chunk comparisons including budget
effects. Both targets rejected three altered constants in Lean, fourteen
changed graph operations and three changed implementations in the guest.
The guest changes selected the larger final index, scanned the mask from
the wrong end or shifted the word-boundary carry by one bit.

### Suffix types and induction

The [sorter graphs](suffix_sort.mir.in) cover 24 bodies and 655 blocks.
The pair-key projection already had a value certificate. The new count
is 23 distinct bodies and 654 blocks.

The [Lean checks](suffix_sort.lean.in) use the following specifications.

* A position is S-type exactly when its suffix is lexicographically
  smaller than the next suffix. `suffixTypes` derives every bit by
  starting with an empty right boundary, generating the less-than and
  equality masks, then propagating carries through reversed 64-bit
  words. The full-word packing identity is checked separately by
  `pack` in the rotation model. The scalar tail leaves padding clear.
* `sweep` compares cached and flat bucket updates in either direction,
  including a destination aliasing the current slot. It compares the
  logical cursor table with the live cache entry overlaid. It assumes
  the same candidate function, valid indices and enough bucket space.
* `reduction` bounds the recursive input and the halved position slots.
  `scatter` shows that placing sorted marked positions in reverse cannot
  overwrite unread positions. `radix` uses the modular inverse of 40503
  to check that all 65,536 buckets are visited exactly once.
* The remaining checks cover local properties of key permutations,
  equal runs, position recovery on insertion fallback, shifts, budget
  charges and rank bounds. They assume library sort and iterator
  semantics. They do not prove that the candidate rules, recursive
  naming and deep-group refinement produce a sorted permutation for
  every input. Graph matching checks the emitted operations separately
  from the mathematical proofs.

The [same probe](rotation_order.rs) now compares direct suffix sorting
with the recursive path and both final induction paths. Each mode on
each target passed 63,150 cases including all nonempty ternary strings
through length nine, boundary runs and stale scratch space. Every input
ran with both byte symbols and sparse 32-bit indices. Four more blocks
of lengths 16,383, 16,384, 16,385 and 32,769 tested forced budget failure,
workspace reuse, direct LMS order and three fallback thresholds.

Each target rejected ten changed constants in Lean and twelve changed
operations in the graph checker. A changed radix stride initially passed
the guest checks because the repeated keys occupied even buckets. After
adding odd buckets, both guests rejected all four changed binaries,
covering overflow carry, inactive slots, traversal stride and scatter
direction.

### Recursive suffix naming

The sorter marks each S-type position preceded by an L-type position.
It assigns equal names to matching substrings that extend through the
next mark, then sorts suffixes of the names. The overlap matters.
In `10210212` the substring at offset four, `021`, is a prefix of
`0210` at offset one. The suffix at offset one sorts first.

In [Lean](suffix_sort.lean.in), `pieceOrder` derives this prefix rule
from the order of L and S suffixes at the same symbol. A terminal piece
ends the input and sorts first in a prefix tie. A nonterminal boundary
sorts last. `numbering` checks the adjacent comparisons including the
zero length used for the terminal piece. Six constants come from the
release MIR. The proofs cover inclusive lengths, counter updates, the
vacant slot, dense ranks and reverse compaction.

* `shortcut` proves that writing each position at its unique rank
  yields a sorted permutation even with stale workspace contents.
* `lifted` translates a sorted permutation of reduced suffixes to one
  of original marked suffixes, including runs of equal names. It
  assumes the first induction produced ordered groups, the packed
  entries correspond to consecutive marked slices, and the recursive
  call meets its contract. The [scan proof](#induced-suffix-order)
  derives the group order from local conditions on the two arrays.

[Generate the probe](naming.py) with
`python3 tests/release-mir/naming.py > "$out/naming.rs"`. Compile the
result with Rust 2024, optimization and warnings denied. Run once with
overflow checks and debug assertions enabled and once with both disabled.
Only the test copy observes the initial order, packed names, class
count and expanded positions at every recursion level. The [reference
code](naming.rs) uses raw suffix comparisons for boundaries, a symbol
larger than any input for nonterminal ends and direct suffix sorting
for the final comparison.

Each mode on each target checked 10,420 empty reductions, 85,336 with
unique names and 5,458 with repeated names. Together they covered
221,551 positions and 1,057 nonterminal prefix ties among adjacent
distinct keys. Each target rejected six altered MIR constants in Lean
and six altered operations in graph matching. Both guests detected
a missing endpoint, incorrectly split classes, an incorrect expansion
index and a reference comparator using ordinary prefix order.
The inventory counts each previously covered body once.

### Induced suffix order

[Lean](suffix_sort.lean.in) models the occupied forward slots and the
completed array, each with an empty suffix at rank zero. `Scanned` tests
neighbors. Symbols increase across buckets. Within a bucket the L suffixes
precede the S suffixes. Two L suffixes keep the forward order of their
tails. Two S suffixes in the completed array keep the reverse pass's
resulting order of their tails. Equal-symbol S seeds in the forward array
require full suffix order only in the final induction.

`scanRules` extends these local rules to every ordered pair. `traceSeed`
shows that any inversion must reach a pair of seeds after matching
symbols and types. The first pass can therefore disagree with full suffix
order only within a group of equal marked substrings. `seeded` uses this
fact in the recursive naming proof. For the final pass, `completeScan`
derives both strict order and a permutation from the local rules, length
and index bounds. Strict order rules out duplicates, so no index can be
missing. Six distances in the cached and flat release MIR determine the
last suffix and the predecessor steps.

The [instrumented test](induction.rs) runs with the naming probe above.
It derives types from suffix comparisons and checks live entries, holes,
marker signs, bucket membership and relative ranks before subsequent
passes can overwrite the evidence. Each target in each mode covered
101,214 initial scans, 164,364 cached final scans and 63,158 flat final
scans. These covered 4,511,622 occupied forward slots and 5,973,782
completed slots. Each target rejected six changed distances in Lean,
six changed operations in graph matching and four changed guest binaries
covering both marker comparisons, seed order and reverse scan direction.

A separate replay used `10210212`, `21121122`, `20202020` and `22222222`.
Both guests emitted the same 18 observations including recursive calls.
Lean checked the local rules for all ten distinct array pairs and applied
`completeScan` to the five final pairs. Swapping the first two positions
of the first final pair failed a tail-rank comparison. This finite replay
is separate from the general proof. Establishing the local rules for
every execution of the in-place Rust loops remains open.

### Bucket writes and live replay

The [model](suffix_sort.lean.in) derives bucket boundaries from histogram
prefix sums and partitions each bucket by suffix type. `liveCursor` counts
active writes in a prefix of the actual mutable-array model, including
positions written by previous steps. The same count applies to cached
and flat cursors. `candidateMarker` and `activation` relate the sign of a
stored position to the type of its predecessor. Seven seed increments,
cursor steps and sign thresholds come from release MIR.

`nextStore` assumes a well-formed prefix of distinct, correctly typed
positions, the source in its bucket, an active entry with the right key
and an initialized cursor. A source of the same type must have been
issued earlier in this pass. The theorem gives the next address, bucket
half, direction, payload and preservation outside the source and target.
It permits writing a future slot. The end-to-end proof still needs to
establish the prefix assumptions throughout the two loops, including
which seeds survive until consumption.

The [guest probe](induction.rs) records each active write as source slot,
source index, destination slot and encoded value. It independently derives
the required writes from raw suffix types and occupied ranks. Per target
and mode it checked 328,736 initial seeds, 945,020 forward writes across
symbols, 2,513,156 forward writes within one symbol, 1,009,052 reverse
writes across symbols and 1,177,818 reverse writes within one symbol.
Each target rejected seven altered constants, six altered MIR operations
and four guest binaries with altered cursor updates or cache writeback.

Generate the small replay with `python3 tests/release-mir/naming.py --trace`
and compile the output as for the naming probe. Capture each guest's stdout.
The 18 observations contain seven distinct raw states because the same
arrays can occur at different stages. Lean computes both output arrays
from the symbols and initial cells alone. It matched all seven and rejected
a flipped bit in an intermediate cell. To check fresh logs, run

```sh
python3 tests/release-mir/replay_scans.py "$out/aarch64-suffix-sort.lean" \
  "$arm_log" "$x86_log" > "$out/live.lean"
lean "$out/live.lean"
```

## Canonical Huffman codes

The [bzip2 graph checker](bzip_bits.py) matches [eleven emitted bodies](huffman.mir.in).
[Lean](huffman.lean.in) relates each row's capacity to the area consumed
at the final depth. The Kraft bound allows unused prefixes. It rejects
tables that require more leaves than exist. Short codes fill disjoint
ranges of a ten-bit lookup table. The long path checks widths 11 through
20 in order. An unmatched 20-bit prefix is invalid. The tests call
the same window decoder as the installed command.

Ten bodies count toward the Huffman total. The generic integer cast
check separately counts the conversion of leaf depths to bytes.
The two packed field projections have separate checks. Lean checks row
updates, positions, prefix packing, lookup order and packed weight addition.
The encoder proof treats each heap as a one-based array with a zero
sentinel. Insertion and removal restore parent order and preserve the
sum of any function of the active IDs, adjusted only for the ID added
or removed. Choosing a single ID's indicator gives its exact multiplicity.
Removal returns a minimum even with equal keys or a single active node.

`passBound` composes the initial insertions and every pair of removals,
packed parent weight update and reinsertion. It proves conservation of
total frequency and a root height below 60 for up to 258 positive 32-bit
leaf frequencies. For a node of height d the minimum active mass is at
least F(d+1) and its own mass at least F(d+2), with F(1) = F(2) = 1.
A height of 18 therefore requires at least 6,765 units of mass.
`retryBound` proves that after 32 reductions the root height is at most
17. At that point each normalized frequency is at most two and total
mass is at most 516. Heap slots may contain stale IDs except for the
sentinel. The root parent slot starts at zero and stays zero.

`leafLengths` covers every accepted pass with 2–258 input frequencies.
Each extracted node occurs once. Its new parent has a higher ID, and
later merges leave that link untouched. The descending pass replaces
each link with one plus its parent's depth. Lean checks the returned
vector against `Path`, which counts edges in the original tree. Each
byte equals its symbol's distance to the root and lies in 1–17. All
bytes are at most a given bound exactly when the packed height is.
The empty and single-symbol cases use the separate `builder` check.

`treeCodes` connects accepted passes to the canonical writer. Each merge
preserves the combined area of the two children at depth 20, so the
accepted lengths satisfy Kraft equality. The writer counts lengths,
advances each row's first code and increments it in symbol order.
`interval` identifies the start of each code's range independently as
the area of all shorter words plus the area of earlier equal-width words.
`disjoint` proves that these ranges do not overlap. `rowBounds` covers
the counters including empty rows. `zipCodes` and `fieldSplit` prove
that pairing lengths with codes loses no entries and packing them
satisfies the width and payload premises of the bit writer.

These results assume the graph translation, Rust slice and iterator
semantics and successful allocation. The model uses natural numbers.
Long lookup uses abstract per-width answers. A general proof of the
MIR translation, composition with the input transforms,
construction of the full field sequence from input bytes and the
DEFLATE builder remain open.

Build [huffman.rs](huffman.rs) with the same flags as the bzip2 bit tests.
Both modes on each guest rejected 4,071 oversubscribed tables. The oracle
sorts symbols by width and assigns consecutive ranges of leaves in a
depth-20 tree. It checked 1,413 valid tables, 100,352 bzip2 slots and
15,062 DEFLATE windows, including short reads and cursor preservation.
An independent sorted list of weighted trees checked the final height
and weighted cost after rescaling for 1,036 distributions, spanning
every alphabet size from zero to 258. Its 3,838 retries include skewed
powers of two. The previous encoder at `87e95efe` returned identical
lengths on all cases. All nine module tests passed. For the builder each
target rejected ten constant changes in Lean and seven graph changes,
including substitutions of the parent write and depth read indices.
The installed gzip and bzip2 profiles also repeated the interoperability
and truncation checks above.

The [model replay](heap_cases.lean) generates inputs and expected slots
for every valid assignment of weights one through three to an identity
heap of up to ten nodes. The [Rust probe](heap_cases.rs) compares all
slots, including the sentinel and stale tail. Each Linux guest matched
4,824 insertions, 3,088 removals and 2,337 code and length pairs across
63 skewed distributions of 2–64 symbols and one 258-symbol zero histogram.
The bit writer emitted the predicted tables in groups of up to 50 symbols.
A scalar reader checked the prefix bits, codes and final padding at all
eight starting offsets. Each target rejected four writer constant changes
in Lean, five graph changes and separate builds that reversed the code
vector or omitted the left shift between widths.
The Lean replay initializes non-root parent slots to 65,535 to expose
missing writes. The theorem `replay` proves that caching preserves the
key and all links. `replayTable_eq` proves the replay can use list counts
in place of repeated functional updates when producing expected words.

Build the probe for each target from the full runner's output and run
the resulting executable in Linux.

```sh
out=target/release-proofs
for arch in aarch64 x86_64; do
  cat "$out/$arch-huffman.lean" tests/release-mir/heap_cases.lean > "$out/$arch-cases.lean"
  export HEAP_CASES="$PWD/$out/$arch.bin"
  lean -c "$out/$arch-cases.c" "$out/$arch-cases.lean"
  leanc -O2 -o "$out/$arch-cases" "$out/$arch-cases.c"
  "$out/$arch-cases" "$HEAP_CASES"
  rustc --edition 2024 -O -C overflow-checks=yes -C linker=rust-lld \
    --target "$arch-unknown-linux-musl" tests/release-mir/heap_cases.rs -o "$out/$arch-heap"
done
```

## CRC and I/O checks

[CRC contracts](numeric.py) cover 36 bodies. The [graph checker](crc_graph.py)
matches both slicing loops and the runtime and constant-evaluation table
builders. The [Lean proof](crc_slice.lean.in) shows that eight lookups
equal eight sequential byte updates from any state. Induction handles
every list length and the zero to seven trailing bytes. All three CRC-32
streaming updates use this result. Lean checks the 4,608 distinct release
table entries against polynomial recurrences and bounds each index.
The 32-bit builders cover the actual one-row and eight-row instances.
The CRC-32C and CRC-64/XZ loops also cover arbitrary lists. POSIX length
encoding, its inverse and the final complement retain separate proofs.

The MIR translation trusts little-endian layout, Rust integer operations,
array writes and slice iterators. Lean rejected a swap of two byte lanes
and a one-bit change to row seven in each slicing table.

Run [crc.rs](crc.rs) with the release libraries using the same rustc command
as [scans.rs](#scan-and-membership-decisions), changing the source and output
paths. On both Linux 6.12.121 guests, 65,536 generated inputs with lengths
0 through 24 and offsets 0 through 7 matched four table-free references.
Another 41 checks used the input `123456789`, including all ten ways of
splitting it across two updates for four checksum types.

[Transfer contracts](file_results.py) cover 13 bodies including four loops.
The specification tracks the unconsumed suffix on partial writes, retries,
zero progress, EOF, cancellation and bounded reads. Ending a reply trace
with work left yields a pending state. These results cover finite traces
and assume Linux transfer bounds, stable errno, successful allocation and
standard Rust conversion semantics. They give no eventual progress guarantee
under repeated interruptions.

[Positional I/O](stream_ops.py) adds 11 bodies, including four loops for
disk, reader and sort scratch transfers. The proofs compare offsets,
buffer ranges, retries and error classes on finite traces. They assume
valid transfer counts and disk sizes. They do not establish payload
contents or progress under endless interruptions. Six controls change
the retry errno, seek origin or default sector size.

[Decimal parsing](parse_ops.py) covers eight helpers and two callbacks.
Lean compares accumulation with positional decimal value, including
overflow, leading whitespace, zero and reserved ID handling. The models
assume 64-bit usize, standard iterators, ASCII tests, successful allocation
and validated digits where required by a callback. Two controls substitute
base eight for base ten.

### Account lookup and group membership

[The reader](accounts.py) checks 157 [blocks](Accounts.mir.in) across
18 bodies, including the delimiter callbacks and declaration layouts
they use. [Lean](Accounts.lean.in) proves first-match lookup on LF-split
records, skipping empty lines, comments and rejected rows. It also checks
group field selection, trailing login UID whitespace, numeric fallback,
the leading plus convention, and name versus ID projections. The primary
group comes first. Supplementary IDs are unique and require an exact
comma-delimited member match. The claims assume the iterator, record
parser, display and allocation contracts. They do not cover NSS or the
entire argument parser.

The shared decimal reader accepts the full u32 range. Numeric account
operands and login UIDs exclude the all-ones value. Sharing it with find,
chown and chroot, combining name and ID scans, and using splitn for group
records removed 38 production lines and saved 480 ARM64 and 512 x86_64
bytes per installation. Each Linux guest checked 131,072 lookup and
membership results against the preceding implementation and 357 numeric
cases against an independent parser. Both profiles passed 13 command
checks per target, including the name `123` versus the number `+123`.
Each target rejected 157 block mutations and 15 altered Lean claims.

### CLI parsing

[CLI parsing](cli_ops.py) checks 12 functions with their callback bodies,
including acceptance ranges, canonical device numbers, join field positions
and diagnostics. The proofs assume UTF-8 validation, decimal recognition,
integer display and successful allocation. Generic parsing uses an arbitrary
returning parser. Fatal errors are observed at the call boundary.

## Installed builds

After a successful full run, build the compact profile in a fresh directory with the same compiler and wrapper. Set `full_bin` and `small_bin` to the respective staged usr/bin directories for the selected architecture. Repeat on the other target.

```sh
RUSTFLAGS="-C force-unwind-tables=no --emit=mir" \
RUSTC_WRAPPER="$PWD/tests/release-mir/expand.py" \
make release WITH_OBJDUMP=0 TARGET="$arch-unknown-linux-musl" TARGET_DIR="$PWD/target/compact-mir"
python3 tests/release-mir/installed.py "$arch" target/release-proofs target/compact-mir "$full_bin" "$small_bin"
```

The [comparison](installed.py) checks installed binaries against their respective builds. Each compact MIR file and its expanded declarations must match a single pair in the full build. Cargo artifact hashes can differ. For each matching pair every function signature and line must appear exactly once in the full inventory with its check flag set. This check assumes unchanged sources and intact proof outputs. It does not prove compiler lowering.

## Configuration queries

The [reader](getconf_path.py) follows the one- and two-operand switches
through every tested byte and length. It partitions the byte domain at
each branch. Each accepting path must identify a single complete spelling
and the expected service or numeric selector. All length tests compare
against values through 17, so 18 represents all larger lengths.

[Ten theorems](GetconfPath.lean.in) check the query and output branches,
the standard path length guard, affinity retries and counting bounds,
memory result and product bounds, descriptor selection, errno handling
and finite control traces. The reader checks the Linux field order and
the two selected RAM fields. The product of the 64-bit count and 32-bit
unit fits in 128 bits before division by a positive page size. The mask
bound assumes a valid kernel byte count and at most 64 set bits per
word. The trace bound treats called routines as returning operations.

At `f72cdecb` each architecture rejected 17 changed paths, including
accepting a negative mask result, ignoring failed memory observations,
reading total instead of free RAM and writing after an error. At
`2d8387f9` the four dynamic keys all reached a nonnegative libc success
branch even after kernel failure. See [the guest checks](../qualification/README.md#configuration-queries)
for the actual replies and the limits of the evidence.

## System names and host identifiers

[Linux uname](https://man7.org/linux/man-pages/man2/uname.2.html) supplies
the field order and return convention. The [reader](identity.py) checks
both layouts, the syscall result branches, the byte conversion on signed
and unsigned targets, five field selectors and the node name used by
`ls`. [Lean](Identity.lean.in) proves that each decoded field ends at
the first zero byte and that the domain field is omitted.

For `hostname`, [the reader](identity.py) extracts both tests for the
two dash bytes and the startup branches for one and two arguments.
[Seven theorems](Hostname.lean.in) check the markers, profile selection,
option routing, read and set paths, output field and a bound of seven
abstract steps. The bound counts control transfers in the projected
traces. It assumes the called routines return. The read uses the owned
node name and appends LF on descriptor 1. A denied operation skips the
syscall. With a successful confinement step the setter forwards the
single operand and returns the mapped syscall result.

At `2d8387f9` the checks rejected 18 changed paths per architecture.
[Startup replay](port_paths.py) distinguishes an empty argument from no
arguments and checks both marker positions on all four routes. A separate
452-case replay per architecture found 20 wrong selections on
`b596d1f0` and zero on the fix. The [guest checks](../qualification/README.md#hostname)
exercise the permissions, namespace and output assumptions.

For [hostid](https://man7.org/linux/man-pages/man3/gethostid.3.html)
the file check requires a successful open, sufficient reported size and
a prefix of nonempty replies totaling four bytes. EOF or an error before
that point fails the read. Replies after that point have no effect.
This assumes each read respects the requested remaining length.
The fallback closures select the first IPv4 address or A record in
order. Each of the eight lowercase digits is proved equal to a base-16
digit of the input, followed by a newline. The decoder check matches the size guard,
four loads and `u32::from_le_bytes` call. Lean checks that the projected
indices give the little-endian sum below 2³² for arbitrary input bytes.
Changing any one index or raising the minimum length to five failed
the proof on each target. System calls and address lookup have separate
contracts.

The [file decision proofs](HostId.lean.in) follow the optional pin,
size, open and read branches and the caller's fallback decision.
A file error must propagate to the caller. The remaining byte count decreases
toward zero on every positive reply within the requested length.
The option checks cover early returns and rejection of operands.
The successful file branch must format the ID and return the result of
writing to descriptor 1. Eleven theorems passed and 36 altered paths
were rejected per target, including a failure sent to address lookup.
The [guest checks](../qualification/README.md#host-identifier) cover
open and read errors, pathname replacement and premature EOF.

For [resolver inputs](../qualification/README.md#resolver-inputs), the
reader projects the regular file check before reopen and seven switches
whose error edges must lead to residual conversions. The table model
distinguishes missing input from failed input and preserves a read error
through parsing and diagnostic construction. For the two download commands
the projected capture path reads the pipe and attempts to reap a spawned
child even on read failure. Only a successful capture with status zero
can supply addresses. An empty address list fails. Changing the reopen,
error, wait or acceptance branches breaks the corresponding checks.

The mapping from MIR calls and branch labels to these steps is manual.
These checks assume the contracts of pinning, reads, process creation
and waiting. They do not prove DNS accuracy, successful reaping, bounded
network waits or consistency across independent file opens.

In an earlier run the reader rejected changes to each of 125 blocks across
20 bodies. Lean rejected 14 altered claims. Existing rules already cover
one body on ARM64 and three on x86_64. Each Linux installation ran 24
`uname` and `arch` comparisons with BusyBox at two hostname lengths,
plus five `hostid` cases with short, exact and overlong files and
ordered local addresses. The tests used no external DNS service.

## PID 1 Linux calls

The [reader](linux_io.py) reuses the ABI graph matcher for 58 release
bodies including five cyclic bodies. It checks [377 blocks](Linux.mir.in),
target-specific pointer casts, declaration layouts, C string allocations
and unit callbacks. The [Linux](Linux.lean.in) and [buffer](Buffered.lean.in)
contracts use 102 extracted values. The original 99 mutation checks
covered the owner and group slots, signal list, buffer size, flags
and call targets. Three new mutations cover the stdout failure flag.

The checks include errno access, descriptor-pair ordering and conversion
of a returned minus one to an error, the zero-terminated argument vector,
signal reset and the watch mask. The process probe models a successful
zero-signal call for a positive PID. Failure can include a permission
error. The standard descriptor check covers the first extra descriptor
closed on a finite sequence of opens. The parking loop checks finite
prefixes of returning calls. The watchdog check covers the selected
timeout given the two ioctl results. Reboot checks cover the chosen
request and returned status under the syscall contract.

The buffer proof compares the byte accumulator with a remaining-budget
reader on finite traces. It assumes the reported bytes are initialized,
the allocator reports its result and UTF-8 decoding is correct. It
covers interruptions, EOF, a full 65,536-byte line, and preservation of
the caller's string on failure. The [delivery proof](#from-output-requests-to-process-status)
connects the formatter to the status returned after stdout failure.

The smaller formatter saved 128 bytes on ARM64 and 64 on x86_64. In
each guest and mode, the old and new writers matched on 526,338 length
pairs and 2,052 Unicode cases with a failing sink. Real files and pipes
covered 392 bounded reads, 1,026 formatted writes, seven line reads
and six numeric errors. Full reboot and compact shutdown passed on both
targets.

Linux guest runs with overflow checks and debug assertions enabled and
disabled each tested 1,025 pipe lengths, 256 datagram pairs and 512
delivered signals on both targets. They also checked argv, non-UTF8
names, symlink targets, file ownership, umask and inotify. The runs
used no physical watchdog or Pi firmware. Kernel behavior, pointer
validity, asynchronous delivery and progress require separate evidence.

## Signals, triggers and guards

The [reader](signals.py) checks 196 blocks in 28 bodies against the
[fixed graphs](Signals.mir.in). It resolves atomic allocations by static
name and initial bytes and checks the trigger paths, control reply tags
and missing-file case. The signal switch and read limit feed the
[Lean proofs](Signals.lean.in) directly. The correspondence between
the other fixed blocks and their local models is manually reviewed.

* PID 1 records pending signals before attempting a one-byte wakeup
  and restores the saved errno. Drain stops after an empty or failed
  read or 1,024 reads of at most 64 bytes. An existing trigger counts
  even when removal fails, so the next poll can see it again.
  The shutdown flag stays set after the first observation.
  The client uses files only for an unavailable control request.
  The reply parser classifies a busy server as unavailable. The client
  attempts the reboot file before the shutdown file.
* The pager flag stays set and the dd report count wraps modulo 2³²
  until collection. The guard checks cover both mutex initializers,
  weak compare-exchange, polling, the two cell projections and release.
  They assume legal borrows, returning callees and the specified atomic
  operations. They do not prove Rust aliasing rules or eventual acquisition.
* [Pending events](../../proofs/InitPending.tla) checks up to four
  posts with a two-byte pipe, failed wakeups and a fair polling consumer.
  [Mutex ownership](../../proofs/InitMutex.tla) allows three threads,
  spurious failures and stale polling. TLC explored 266 and 20 states.
  A split read and clear lost an event. Removing the acquisition check
  allowed simultaneous guards. These are abstract interleavings.
* Before the shutdown change the reader rejected 267 statement deletions and 21
  changed atomic references. Lean rejected three wrong routes and a
  shorter drain loop. Linux guest tests with overflow checks and debug
  assertions enabled and disabled covered 1,292 signal selections,
  256 delivered HUPs, 131,072 direct handler calls, 24 trigger and flag
  combinations, four socket responses and 40,000 mutex increments per run.
  Separate cold boots used the installed binaries and a single service.

## Process entry and allocation

The [ABI reader](abi.py) checks 74 bodies per target against [complete graphs](Abi.mir.in) and the binary entry templates. Each line after a signature represents one block. A trailing `=>` means a call with the next block as its only return and unreachable unwind. Captured constants and call names feed [Lean](Abi.lean.in). The check requires the same allocator decisions in both packages. Replay the generated file with `lean target/release-proofs/aarch64-abi.lean` or its x86_64 counterpart.

* **44 binary bodies** cover 14 entry points, 14 panic handlers, ten constant policy closures and six argument adapters. The entry proofs check the requested callback and argument selection. The init and accounts binaries share the same fatal message and request parking for PID 1. Others request exit 101 after writing to descriptor 2. The callbacks, including the sed and ELF routers and init's own startup, require separate proofs.
* **Five shared entry bodies** cover argument conversion, selection of ordinary startup and the order of policy, setup, dispatch and diagnostics. The policy sees all arguments. Setup omits the command name. A setup error precludes dispatch. An invalid count or null vector gives status 2. A returned error requests a newline-terminated diagnostic and status 1. A returned success gives status 0. Applets may exit directly.
* **Ten bodies in each allocator** cover the layout shims, allocation, zero filling, release, resizing and the two abort calls. Above alignment 16, a successful resize requests copying exactly the shorter length before release. Invalid layout or allocation failure leaves the old block alone. Ordinary resizing delegates to C realloc.
* **Five libc bodies** cover the data-free DIR clone, both emissions of the sender PID projection at byte offset 16 and forwarding the two real-time signal bounds.

The model assumes a valid CRT vector of the indicated length when accessed, each string terminated at its first NUL, successful collection, Rust type and name resolution, valid layouts and pointers, and the contracts of callbacks, C allocation and memory operations. It observes requests, independently of successful delivery of a diagnostic. It trusts the reader's translation from fixed graph shapes. Five altered graphs exercise the argument offset, error descriptor, fill byte, copy length and null check before copying and releasing.

## Init and filesystem checks

The reader consumes complete basic blocks for the selected definitions. It follows each supported branch, accounts for integer widths and saturation, checks projections against declaration order and recognizes specific loop shapes. Unsupported instructions or control flow in these definitions stop the run. Generated files combine the extracted expressions, independent contracts and proofs. Inspect them in the output directory and replay a positive result with `lean target/release-proofs/aarch64.lean`. Both positive proofs and counterexamples check their axiom lists against Lean's standard `propext`, `Quot.sound` and `Classical.choice`.

| Release code | Checked properties |
| --- | --- |
| [Clock ABI](../../crates/rustbox-init-abi/src/time.rs) | All 13 production functions. Signed timestamps, clock choice and failures, bounded conversion to Duration, elapsed time, deadline arithmetic, timespec construction and interrupted sleep requests. |
| [Init policy](../../engines/init/src/lib.rs) | Seven functions. Mandatory and optional conditions, backoff, poll rounding, timer precedence and wait status decoding. |
| [Services](../../applets/rust-init/src/service.rs) and [condition polling](../../applets/rust-init/src/condition.rs) | Four functions and one closure. Rescheduling resets the start timestamp, the retry counter saturates, and a poll reports loss or recovery of launch eligibility. For an unstable restart the automatic deadline depends on the new timestamp and all conditions. Manual restart permits an unmet optional condition, including on a socket service. |
| [Destination spelling](../../crates/rustbox-sys/src/primitives/files.rs) | `ending` and two closures. For any byte slice of length below 2⁶⁴, the slice end is in range and the returned suffix matches the [independent specification](../../proofs/BuildContracts.lean). |
| [Path selection](Select.lean.in) and [parent search](Parent.lean.in) | 14 bodies including seven closures. `clean`, `cat`, `under`, `within`, `Slot::relative`, `Files::slot` and `Slot::new`. Covers raw path components, suffix rules, match priority, ancestor retries and their termination bound. |
| [Filesystem requests](file_ops.py) | 29 bodies including three closures. Path splitting, C strings, entry and inode lookup, pinned reads, descriptor transfer, libc result handling, file types, reopening, creation, truncation, rename, links, removal, directories and special files. The [proofs](Files.lean.in) compare attempted mutations and return values with [independent contracts](../../proofs/FileEffects.lean). |

Run `bash tests/release-mir/files.sh /absolute/path/to/staged/usr/bin` on Linux with Bash and the full installation. It checks copying and installing from `/dev/null`, nested installation through repeated slashes and dot components, two generations of numbered backups, inode identity, contents and failed operations through command links and group dispatch.

The negative run changes fifteen decisions in a copy of the compiler output. The original proofs must fail in the expected declarations. Lean must also prove a concrete disagreement for each change in the separate witness file. The cases cover a wrong poll unit, clamping a timestamp to boot, retrying the wrong errno, missed loss of a required condition, a blocked manual restart, a lost trailing slash, a rename using the source name twice, a retry on ENOENT instead of EEXIST, a missing directory removal flag, reopening a write target read-only and treating descriptor zero as an error. The path cases change the fallback for the current directory, the error for an unsealed table, the list searched for inputs and the errno permitting a parent retry.

## Init file opening

The [reader](open_options.py) checks 13 bodies in the init ABI. It matches signatures, every basic block, closure spans and the promoted path byte against [graph patterns](Options.mir.in), then supplies the emitted constants to [Lean](Options.lean.in). The three direct setters for read, write and mode are counted separately under value operations.

`option_submit` combines the access decision, path conversion, open request and return code. An embedded NUL or missing access mode means invalid input with no system call. Otherwise the request preserves the original path bytes with one terminator, adds close-on-exec, includes the caller's mode and grants write access for append. A return of −1 forwards errno. Descriptor zero is valid. Separate theorems cover the default mode, custom flags and setting or clearing selected bits while preserving the others. The contract for `create_new(false)` clears both creation bits as a pair.

The proofs assume Rust slice, allocation, CString, error conversion and cleanup contracts, valid callback arguments and the Linux musl ABI. They check the bounds and contents used to construct the borrowed C string. Pointer validity, the syscall implementation and its external effects remain assumptions. Four negative cases drop exclusive creation, confuse append with truncation, admit a 256-byte path into a 256-byte stack buffer or reject descriptor zero.

After the full run, use the following command with QEMU system emulators, cpio and a kernel directory containing `aarch64/Image` and `x86_64/bzImage`.

```sh
python3 tests/release-mir/options_guest.py target/release-proofs target/kernel-qualification/6.12.0
```

The [probe](options.rs) links the release ABI and boots as PID 1 in each disposable initramfs. It checks descriptor zero, mode, exclusive creation, no access mode, append, truncation and raw paths of 255, 256 and 257 bytes with and without NUL. A successful guest prints `RUSTBOX_OPTIONS_PASS`. The runner stops that VM and retains the serial log.

## Value operations across the release

The full run also builds a host-only [declaration reader](types/src/main.rs). Its separate Cargo lockfile pins syn 2.0.119, proc-macro2 and unicode-ident. To populate a fresh host cache once, run `cargo fetch --locked --manifest-path tests/release-mir/types/Cargo.toml --config net.offline=false`. The actual check uses frozen builds. No helper dependency is linked into Rustbox.

The [wrapper](expand.py) runs a separate print-only compiler invocation with the target's release configuration. Only that process sets crate-scoped `RUSTC_BOOTSTRAP` to use Rust 1.99's unstable expanded-source printer. The original compiler command then runs through the existing strict wrapper. The host reader extracts field order, variant names, default attributes and explicit or sequential discriminants from the expanded declarations. For single-call functions and methods it also extracts the destination and ordered operands. It records other declarations to detect ambiguous names. The [MIR reader](values.py) uses the declaration table, signature and derive span to select contracts. For supported closures, it reads the expression at the closure's source span. The [closure reader](fragments.py) checks calls, literal values, captures and branch targets.

The [Lean semantics](../../proofs/ValueMir.lean) distinguish actual operations from required results. A certificate applies to all well-formed inputs for one pair of contract and operation. Identical pairs share a theorem, including across crates. Each matching body still has its own inventory row. Replay a certificate file with `lean target/release-proofs/aarch64-values.lean` or the x86_64 equivalent.

| Family | ARM64 | x86_64 | Obligation |
| --- | ---: | ---: | --- |
| Tuple and variant constructors | 1,114 | 1,114 | The declared name and every argument in order, including constant-evaluation copies |
| Direct copies in derived Clone | 391 | 391 | The returned value is the receiver |
| Derived Eq markers | 266 | 266 | The compiler's marker method returns unit without doing work |
| Fieldless enum equality | 154 | 154 | Distinct variants have distinct tags and both operands are compared |
| Record equality | 87 | 87 | Every field is compared once on the all-equal path, with early return on a mismatch |
| Derived record and enum Clone with fields | 125 | 125 | Active variant and placement of copied and cloned fields |
| Derived record Default | 88 | 88 | Each field receives its corresponding default result |
| Derived Hash | 32 | 32 | Hash the enum tag where required, then the active fields in order with the same hasher |
| Debug calls | 342 | 342 | Correct names, projection order, variant dispatch and forwarding of the formatter's result |
| Byte literal and ASCII digit tests | 417 | 417 | Equality, inequality and digit classification agree with the source for every byte |
| Literal messages | 275 | 275 | Return the exact source string |
| Closure field projections | 169 | 169 | Select the declared field or tuple position |
| Nonempty tests | 66 | 66 | Negated emptiness agrees with positive length |
| Index increments | 25 | 25 | Addition by one modulo 2⁶⁴ |
| Unit Clone and Default | 26 | 26 | Construct the declared unit type |
| Enum Default | 5 | 5 | Select the variant marked as default |
| Derived PartialOrd | 17 | 17 | Forward both operands in order to Ord and return its result in Some |
| Field accessors | 58 | 58 | Read the field named by the method or its reviewed mapping |
| Setters | 18 | 18 | Change exactly the intended field and return self or unit as declared |
| Byte sets and ASCII classes | 52 | 52 | Match the intended set for every byte, including negation |
| Captured flags | 33 | 33 | Membership in the captured byte sequence with the requested polarity |
| Literal byte slices | 19 | 19 | Membership in the source literal including borrowed byte arguments |
| Unsigned thresholds | 55 | 55 | Preserve the relation and boundary |
| Captured integers | 104 | 104 | Compare a scalar or selected field with the captured value in source operand order |
| Linux file types | 17 | 17 | Compare bits 12 through 15 of the architecture-specific stat mode against the requested type |
| Owned literal messages | 66 | 66 | Copy the source string |
| Display and ToString | 143 | 143 | Preserve the argument and both surrounding literals |
| Constant error codes | 47 | 47 | Return the numeric literal or Linux errno |
| Parse to Option | 49 | 49 | Keep integer successes and discard errors |
| Checked addition | 12 | 12 | Return the exact sum in range and None on overflow |
| Direct call forwarding | 192 | 192 | Preserve the destination, argument order, literals and arbitrary response |
| Byte equality | 31 | 31 | Compare the complete input with the promoted constant, respecting negation |
| Literal prefix and suffix | 30 | 30 | Return the exact remainder on a match and None otherwise |
| Byte literal copies | 11 | 11 | Copy every byte in order |
| Unsigned casts | 14 | 14 | Retain the low bits at the destination width |
| Checked integer conversions | 11 | 11 | An unsigned input survives exactly when representable in the target type |
| Captured vectors and byte slices | 53 | 53 | Preserve the sequence of elements |
| Length | 4 | 4 | Count all elements |
| Fieldless error variants | 18 | 18 | Return the named variant with no payload |
| Successful result literals | 16 | 16 | Preserve unit or the exact returned count |
| Identity closures | 7 | 7 | Copy the selected input value |
| Discard | 34 | 34 | Return unit after any required argument cleanup |

The expanded declaration reader separately records automatically derived
methods on named types. The inventory must match the multiset of crate,
short type name and method, and every match must have a functional check.
Both targets have 1,590 such methods. These comprise 530 Clone, 342 Debug,
280 PartialEq, 266 Eq markers, 106 Default, 32 Hash, 17 PartialOrd and 17 Ord.
These counts overlap the tables above. [Ord](ordering.py) checks operand
order for eight wrappers and tag comparisons for nine enums, including
payload dispatch on ties. Clone checks track outstanding field borrows across
calls. Hash checks thread the state through the tag and active fields.
These checks assume valid Rust projections and the contracts of nested
calls. Trait laws for arbitrary callees and all compiler-generated glue
remain outside this comparison.

The reader binds eleven libc stat field selections to the target declaration. The two old cut decoding loops now share one scalar length projection, which is required separately. The reader requires complete recognized control flow. Unsupported bodies stay outside its count. Per-family minimum counts detect aggregate losses. The runner changes temporary MIR for 32 cases. Lean proves concrete disagreements covering argument and field order, names, tags, comparisons, hash order, byte tests, messages, increments, clone and default placement. Examples include swapping real and effective user IDs, writing the wrong OpenOptions flag, reversing an ordering, changing a service gate's default and removing a byte from a switch.

The direct call reader requires one returning call into `_0` and a second block containing only a return. Fourteen errno closures allow a drop of the ignored argument between the call and return. The check assumes that cleanup completes. It uses a single expanded declaration for a given crate, owner, name and arity or an expression at the closure span. Lean checks the translation from zero-based source positions to one-based argument registers, including the extra closure environment slot. The model observes the target, all forwarded values and the response. It trusts Rust name resolution, type inference, shortened paths, passing modes and the behavior of the callee. A changed Boolean selector between chown and chgrp yields a concrete disagreement.

For literal matching the reader resolves the promoted value within the same function section. Lean checks the prefix operation against list prefix membership. The `removed` theorem characterizes success by concatenation with the exact remainder. Suffix handling reverses both sequences. Results concern byte contents under the Rust slice and UTF-8 contracts. Integer casts compare fixed-width truncation against modular arithmetic. Checked conversions compare round trips against the mathematical range. Additional witnesses change an equality operator, the hexadecimal prefix, the root path literal and a cast width.

For captured comparisons, the reader binds a borrowed scalar by rustc debug name and follows copies and projections through the complete block. The Lean inputs are the selected argument and the captured value. Signed comparisons are restricted to equality and inequality on bit patterns. For file types the reader locates `st_mode` in the target libc declaration. Lean compares the extracted mask with division and remainder on the mode value. Additional witnesses reverse a greater-than comparison and substitute zero for the directory bits.

The TSV joins results by artifact, line and signature. `emission` distinguishes ordinary MIR from a second body marked `MIR FOR CTFE`. Ordinary MIR can still be eliminated before linking. `decision` records the original clock, init and filesystem check. `family` and `certificate` identify proofs outside the original decision checks. Four byte closures, an errno closure, an index increment, a byte sequence comparison and a prefix removal also have decision proofs. `checked_here` counts the union.

These proofs trust Rust typing, the readers, the derive and source spans, valid discriminants, borrow and move semantics, and pure terminating comparisons of individual fields. The Eq marker check proves only the behavior of that generated method. It provides no equivalence-law proof for the underlying type. The Debug checks stop at the request to the formatter. The record construction proofs assume each nested call is pure, terminates and returns its corresponding field result. Hashing models state changes with an arbitrary function of the current state and field or discriminant. Enum payload proofs follow the entire selected arm, checking the downcast, jumps and calls for every declared tag. The closure checks establish source-to-MIR agreement. Integer parsing and Display supply arbitrary results under the called library's contract. Allocation, copying, conversion, argument cleanup and formatting are assumed to succeed and terminate where required. In particular, the parser proof checks the mapping from Result to Option, leaving the integer parser itself outside scope. For signed C characters the reader permits only equality or inequality with zero. Setter proofs quantify over an arbitrary observed field. Whether a caller chose the correct separator for a particular format requires an independent format specification.

## Fixed-width operations

The [word reader](words.py) translates straight-line MIR and a small set of calls into Lean bit vectors. It checks the exact signatures and follows the sequence of basic blocks. It uses the release target's 64-bit usize, distinguishes signed from logical right shift, and rejects unsupported casts and calls. For a function with both emissions in scope, the translated expressions must agree after eliminating identity shifts and copies. There are 38 ordinary bodies and 30 constant-evaluation copies. For DEFLATE kind and the byte mask, only the runtime body has the constant masks folded into the operations the reader supports.

[Layout proofs](Words.lean.in) reason about each output bit for arbitrary inputs. Replay them with `lean target/release-proofs/aarch64-words.lean` or the x86_64 equivalent. The 74 word and scan theorems per target cover the following obligations.

* For every 64-bit input, the [byte scan](../../engines/sedes/src/bytes.rs) sets precisely the top bit in each zero byte. A second theorem shows that the previous subtraction formula mislabels a neighboring byte on input 0x0100. The [scan proofs](#scan-and-membership-decisions) extend coverage through the chunk loops and scalar remainder.
* An ACL entry stores its tag in bits 0 through 15, permissions in bits 16 through 18, thirteen zero bits and its full ID in the high word. The unpackers recover the tag, masked permissions and ID. Effective rights intersect the low three bits and mask accumulation takes their union.
* Linux device numbers split into 32-bit major and minor fields. Packing and unpacking are inverse in both directions. All three Rustbox mode helpers agree with the corresponding platform bindings for every input, including the constant-evaluation emissions. Ten wait helpers cover status construction, signals, exit codes, stops, continued processes and the core flag, including the signed byte comparison in WIFSIGNALED.
* The five ARM64 system register fields partition the 16-bit encoding. Decoding and repacking recover every encoding.
* DEFLATE table fields and literal and match representations agree with their layouts. For lengths 3 through 258 and distances up to 32,768, unpacking a match recovers the distance and the length biased by three.
* Permission bits, the directory creation mask and widening a bfloat16 bit pattern to binary32 match the specified bit positions.
* The [ldconfig cache](../../applets/primitives/src/ldconfig.rs) uses a 48-byte header. The offset of each record agrees with the four 32-bit and one 64-bit fields for every 32-bit index, without wraparound. Earlier records end before or at the next start. The proof covers offsets, leaving content validation and publication outside scope.
* The BSD checksum step rotates a 16-bit accumulator right by one and adds the byte modulo 65536. The System V fold adds the 16-bit halves and folds the carry into the low half.
* Changing either device mask, the BSD rotation, the System V addition, register shift, match bias, cache stride or exit mask must produce an executable disagreement in Lean.

Run `bash tests/release-mir/words.sh /absolute/path/to/staged/usr/bin /path/to/fixtures` on Linux. Provide a file named `plain` and its independently compressed `reference.gz`. The QEMU run used the 256 byte values repeated 257 times followed by 11,771 copies of ABC, compressed with host `gzip -cn`. The smoke test checks the installed commands for permissions, empty installation from /dev/null, six child exit codes, external gzip decoding and a local round trip. It does not establish which codec paths execute.

## Move parent mounts

[The reader](move_mount.py) projects the option decision, preparation
and masks from the release graphs for `mv`, the file bindings and the
platform. It checks the exchange flag in the wrapper and the flag
argument of the Linux syscall. The constant check binds the job to
`Job::Move` and the ordinary rename filter to zero and
`RENAME_NOREPLACE`.

[Eighteen Lean theorems](MoveMount.lean.in) check the decisions. The
ordinary move scan starts with destination parents and consumes one
parent per back edge. An arbitrary finite prefix of equal mount IDs
preserves the first ID. Exhaustion
keeps the narrow mask. A failed lookup stops preparation. A mismatch
selects the copy mask without consulting later parents. Consequently
a mismatch can prevent observation of a later lookup failure.

For matching mounts, the narrow destination mask excludes file read,
write and truncate. A directory pin adds the entry creation bits to
the moving tree itself. The union of these bits, directory read and
ordinary source parent rights matches the directory destination mask.
Exchange skips the scan, uses the same entry mask on both parents
and selects the filter branch that requests flag 2. The reader checks
the projected filter arguments. Kernel enforcement and emitted filter
execution are separate assumptions.

For a mixed batch, the first ID belongs to the shared destination.
The non-directory projection requires a regular file, a saved ID and
a matching ID on that file's own pin. A failed lookup aborts preparation.
Adding 16,386 to the read bit gives the same read, write and truncate
mask as at the destination. For a local directory the reader also
requires the 8,128 entry creation bits. The additional 24,514 bits
together with existing read and parent rights give the destination
mask of 32,766. A foreign pin receives neither addition.
The move filter emits the writable open
flags only for exclusive creation. Reopening through the descriptor
directory uses the read-only flags even when copying is enabled.
These checks cover the selected arguments and branches. They assume
a sealed filter, no inherited writable source descriptor, the open flag
ABI and an unchanged binding between the pin and the entry being moved.

Each target rejected 66 changed decisions. These include reading source
mounts first, using a different pin, ignoring a lookup error, losing
the directory bit, skipping local trees in mixed batches, ignoring
exchange, permitting non-exclusive creation
and enabling writable descriptor reopens.

Assume the Linux ABI, valid pinned descriptors, returning calls,
reported file types and mount IDs, the decoded option number, iteration
and job equality contracts. The recursive scan uses the projected step.
These checks leave effective rights of overlapping rules, filesystem
behavior and full command refinement open. See [move identity](../qualification/README.md#move-identity)
for the release tests and remaining tree publication limits.

## Move metadata errors

The [reader](move_metadata.py) checks the release wrapper for
`finish_mv_attrs` and the metadata, fallback and move graphs.
[Six Lean theorems](MoveMetadata.lean.in) check the preservation
flags, timestamp failure and ownership EIO paths, propagation of the
result for symlinks and regular files, and the failed copy branch
without a backup. A failed copy bypasses the publication and source
removal paths. It requests cleanup of the staging name if created
and records failure. Both targets rejected 28 changed paths, including
the previous optional preservation flag, incorrect diagnostic and
cleanup operands, and a branch to publication after failure.

The projections take the syscall results and the presence of a staging
file as inputs. A required ownership error now rejects the newly created
file before any effective-user test. For a link with both attributes
required, the sixth theorem follows the pin through time and owner
updates. It checks the public diagnostic, rejection and drop path at
each applicable failure and stops on success before extended attributes. Assume returning
diagnostics, drops and cleanup calls. A cleanup request alone does not
establish removal. Non-root ownership exceptions, extended attributes,
failed backup restoration, directory rollback and complete caller
refinement remain open. See [metadata failures](../qualification/README.md#metadata-failures)
for the model, fault injections and peer schedules.

## Sed branch input

[The script reader](sed_script.py) projects four previously matched
graphs and checks the parser finish callback. The
[five theorems](SedBranch.lean.in) cover the non-editing compilation
entry, parser and error-handler sequence, empty and named targets,
and missing-label reporting. For a parsed nonempty jump whose reverse
lookup fails, the projection returns a missing-label error. The handler
requests stderr, drops the write result and requests exit 4. Ten
modified paths failed on each target, including skipped lookup,
misclassified matches, redirection to stdout and a success status.

Assume the ordinary non-editing path, successful parsing through the
first jump, the supplied lookup result, standard Result combinator
behavior and returning allocation, formatting, writes and drops.
The release fragments do not prove that every script reaches those
paths, or that all diagnostics return. See the [two input schedules](../qualification/README.md#branch-input).

## Link metadata

[The reader](link_metadata.py) checks six release bodies and uses
five caller graphs. [Seven theorems](LinkMetadata.lean.in) cover the
following decisions on ARM64 and x86_64.

* The decoded copy mode determines the source pin before copying.
  No-follow mode leaves the final source link untouched during
  preparation. Both following modes still follow command-line links.
  Move requests a no-follow pin in every projected mode.
* Copy and move request a no-follow output pin. A failed lookup, failed
  metadata query or non-link type cannot yield a usable link handle in
  the projected branches. Both updates use the pin and empty path with
  flags 4352. The tuple projection preserves seconds and nanoseconds.
* The syscall guard uses the architecture's timestamp and owner numbers
  and flag offsets. The reader checks the reserved descriptor prefix
  and sparse comparison pattern, then follows the emitted jump offsets
  in the final block. After sparse rejection a low word mismatch
  continues to the next rule. Matching the page requires both words,
  a nonnegative descriptor above the reserved prefix and exact flags.
* Given the decoded option and mount flags, copy without ownership,
  move without copying and rename-only preparation request a capability
  drop. A reported failure cannot proceed on those paths.

Lean rejected 34 altered decisions on each target. These include
following the final component, changing the time tuple, switching
the owner argument, changing the reserved descriptor comparison,
misrouting a guard jump and ignoring a failed capability drop.
The proof assumes the Linux ABI, correct inode lookup, descriptor
lifetime, valid pin lists, sorted iteration, an immutable empty path,
working syscall dispatch and returning calls. The filter checks cover
emission and the projected final block. General filter execution,
staging-name isolation and publication after a replacement remain open.
See the [guest and model checks](../qualification/README.md#symlink-metadata).

## Copy error destinations

[The reader](copy_names.py) checks eight release graphs and projects
three control-flow fragments of `copy_reg_stream`. The
[ten proofs](CopyNames.lean.in) check the following decisions.

* New or data-bearing copies request creation. Metadata-only updates
  of an existing file request write access. Both use the I/O path.
  On failure the source close precedes the destination diagnostic.
* Forced clone failure and EIO both require a failed return after
  closing output and input in order. The message names the requested
  destination and the source. Other optional clone failures can fall
  back to copying.
* On a write failure both close attempts precede the diagnostic.
  A failed output close also requires an input close. Only an input
  close failure after successful output close selects the source name.
* Operand checks distinguish the I/O and diagnostic arguments in
  `copy_one`, install's byte copy, the move fallback, metadata and
  xattr handling. The separate [status reader](copy_status.py) also
  checks the destination and the unchanged errno at the failed open
  diagnostic in the one-source execution.

Both architectures rejected 22 changes, including replacing the requested
name by the private path, swapping descriptor roles, losing the source
operand and skipping a close. The reader trusts the mapping from the
matched MIR temporaries to path roles. The projections assume valid
result tags and returning helpers. They check which paths and descriptors
reach calls. They do not prove the success of close or cleanup, all
callee effects, the entire transfer loop or the eventual delivery of a
diagnostic. The [guest checks](../qualification/README.md#staged-outputs)
exercise byte-level diagnostics and persistence after interrupted writes.

## Staged destination preparation

[The reader](stage_path.py) checks the release graphs of `stage_pair`
and `prepare_staged`, including the job discriminants and slot layout.
The [five Lean proofs](StagePair.lean.in) project branches after sibling
name generation. Only unsealed Copy, Install and Move jobs enter the
new routine. A failed lookup returns before publication. Invalid names
and disallowed sibling paths also stop before publication. When the
parent already equals the directory operand, the output slot alone
covers the child. Otherwise a sibling requires a successful
`F_DUPFD_CLOEXEC` on the pinned directory with minimum descriptor 3.
A failed duplication publishes neither slot. Success publishes the
destination followed by the sibling using the returned descriptor.

For a literal target the caller requires one destination. A pair error
selects the original operand and errno and returns before sealing.
Success passes an empty output slice to the next preparation step,
avoiding a second parent lookup. Anchored batches keep the complete
slice. Each architecture rejected 22 independent changes, including
switching operands, skipping publication, discarding an error and
reusing an incorrect descriptor.

These claims assume the checked MIR interpretation, valid result tags,
returning calls, successful allocations and Linux descriptor semantics.
They concern the preparation decisions. They do not establish bytewise
diagnostic formatting, atomicity of later writes or progress under
unbounded interference. See the [guest observations](../qualification/README.md#staged-outputs).

## Directory resolution

The [reader](slot_reader.py) compares every basic block, closure and promoted constant in the seven path routines with [MIR patterns](Slots.mir.in). It expands the abbreviations on the pattern side, checks field order and substitutes the captured byte values, field projections and error numbers into [Lean definitions](Slots.lean.in). An unrecognized branch, instruction or call stops the check. The translation from each recognized graph to its Lean definition is trusted.

The independent [contract](../../proofs/FileEffects.lean) builds a list of eligible directory and name pairs. The first pair must agree with the early returns in the three Rust loops. For every write, including moves, `writeUsesOutput` requires an actual matching output. The [file operation reader](file_ops.py) checks the move discriminant and the negated test passed to entry lookup for unlink and the source of rename. Those requests can use input slots on moves. The destination of rename always requires an output. The parent search records each directory attempted. Only a missing directory with parent creation enabled can trigger a retry. Neither the root nor the current directory can trigger another retry. The rank drops on each retry, so the number of attempts is at most the initial rank plus one. These results assume each pin operation returns. The pin now supplies
the errno directly to the retry test and the failing return.

For the `link` and `ln` jobs, [the reader](link_parents.py) projects the
two branches of unanchored slot preparation and the lookup after all
grants miss. Failed inputs and outputs record the canonical operand,
access direction and returned errno separately from grants. After a miss
each iteration consumes one record. The first record matching both
fields supplies the error. The absence of a match gives EACCES. The
[proof](LinkParents.lean.in) uses equality classes of canonical byte
strings and assumes finite tables. It checks all access directions,
job tests and result branches. Eight independent edits must be rejected,
including discarding the error, swapping a direction, ignoring the path,
and returning EACCES without examining a saved failure. This covers the
ordinary single-entry path. Batch resolution and concurrent changes to
a parent directory remain outside the claim.

## Assumptions and limits

The trusted boundary includes rustc, the Python MIR reader, standard Rust library and derived comparison semantics, valid Rust representations, and Linux ABI contracts. Clock reads use explicit syscall outcomes. Successful samples have signed 64-bit seconds and normalized nanoseconds. Sleep requests use seconds that fit a signed timespec. A finite response list models a completed sleep or an interrupted prefix. Termination requires an eventual response other than interruption. Condition samples are inputs. The checker does not establish that the operating system returned the right observation.

The filesystem model fixes responses for one operation. It assumes successful allocation, valid slice lengths, descriptor ownership and cleanup, prepared tables and Linux lookup results. `Slot::new` and selection from a supplied table are checked separately. The remaining `Files::prepare` logic, including anchors, descriptor duplication and collection of pins, remains outside the proof. The reader normalizes libc responses to success or an errno using the checked `raw` branch. It recognizes the exact `take` descriptor transfer. It trusts the target libc field layout, device encoding, metadata, descriptor name conversion, proc filesystem and syscall results. The reopening proof checks flags and results including reads from `/dev/null` and refusal to write to that device.

For a stable regular destination, Linux must reject lookup, exclusive creation and rename with a trailing slash. Requests using the bare name remain unconstrained. Under these premises `regularDestinationRefused` proves both an error return and failure of every attempted mutation for create and rename. `noSlotNoMutation` proves both traces empty on a selection failure. `regularOutputSafe` handles either selection result for every job when every matching output has the regular-destination property. Inferring unchanged contents requires that failed requests preserve state. Concurrent directory changes and complete cp, mv and install control flow remain outside this proof.

The generated proofs cover selected decision logic up to MIR. Proof of the reader, unsafe memory operations, syscall implementations, compiler lowering, complete application control flow and the resulting machine code remain open. The two inventory files measure the scope of this check only. They cannot establish a percentage of system behavior proved.

## Two-Way search

[The release implementation](../../engines/sedes/src/bytes.rs#L146) searches byte slices.
Use [POSIX.1-2024 memmem](https://pubs.opengroup.org/onlinepubs/9799919799/functions/memmem.html)
as a behavior reference, translating a pointer to an offset and a null result to
`None`. Every byte participates, including NUL. Return the least matching offset,
zero for an empty needle, and no offset if the needle is longer or absent. The
archived `memmem#1` clause alone omits the return rules.

[Crochemore and Perrin, JACM 1991](https://igm.univ-mlv.fr/~mac/Articles-PDF/CP-1991-jacm.pdf)
supply the critical factorization and shift arguments. Compare the
[glibc implementation](https://codebrowser.dev/glibc/glibc/string/str-two-way.h.html)
for the period test. [TwoWay.lean](../../proofs/TwoWay.lean) uses zero-based
indices. Let m be needle length, n text length, c the split and p the global
period.

| Rust decisions | Independent obligation and result |
|---|---|
| 146–177 | Represent the wrapping sentinel by zero and all other left indices by their successor. The four transitions preserve array bounds. The sum of the translated left index, right index and comparison offset strictly increases up to 2m. Each pass terminates in fewer than 2m iterations. |
| 179–206 | Directly specify empty and too-long cases. One byte delegates to the scanner. Lengths two to four advance past a rejected first byte and compare at most four bytes per candidate. The short-search proof models the one-byte case by the same first-match rule. |
| 208–214 | The two suffix passes supply a critical split and the right factor's least period. Prefix agreement gives the true period. On disagreement the larger side length plus one is a safe lower bound on p. |
| 221–229 | A skipped occurrence would require its last byte inside a region known to lack that byte. The anchor scan advances monotonically. |
| 230–238 | For a mismatch at i the next possible start advances by at least i − c + 1. The proof reduces a repetition crossing the cut by p, following Lemma 2.1. A temporary Rust mutation adding one more to the shift missed offset 1 for `aaaaa` in `baaaaa`. |
| 239–249 | A complete right match excludes shorter shifts after a left mismatch. The periodic branch carries m − p matching bytes. The first-match and exhaustion lemmas require exclusion of all earlier starts. |

For the two inner scans the budget at a start is twice that start plus the
remembered prefix length beyond c, floored at zero for the latter term.
The Lean lemmas preserve this budget on each failed attempt and bound the
final attempt by 2n cumulative comparisons. That count excludes preprocessing,
the anchor and the short branch. The anchor visits disjoint skipped ranges
and at most one successful anchor per attempt. Together these arguments
support linear work and constant auxiliary space. A single cost bound
covering the entire Rust implementation remains open.

[The Lean model](TwoWay.lean.in) proves maximality in both byte orders
and minimality of the returned suffix period. A repetition crossing the
later cut would contradict one of the two maximal suffixes unless it
extends to a global period. This discharges the critical split premise.
The theorem `twoWay` composes the short scan, skips, mismatch shifts,
remembered prefixes and exhaustion for arbitrary byte strings. Its
only inputs are the two strings and their lengths.

[The reader](two_way.py) compares all [115 MIR blocks](TwoWay.mir.in)
and checks both theorems. The translation of those blocks into the loop
model is manual. It assumes valid slices, first-hit byte scans, slice
equality and indexing. The 64-bit sentinel equations are proved for
nonempty slices shorter than 2^63. A proof of every Rust machine
operation remains open. On each target the reader rejected 751 separate
operand, operation and edge changes and 115 block deletions. Lean
rejected seven changes to the suffix order, period, cut, advances and
success result.

Run the independent suffix and search checks from the repository root with
a temporary output directory. For the last command use the target and release
dependency directory from the scanner test above.

```sh
lean proofs/TwoWay.lean
cat engines/sedes/src/bytes.rs tests/release-mir/suffix.rs > "$out/suffix.rs"
rustc --edition 2021 --test -O "$out/suffix.rs" -o "$out/suffix"
"$out/suffix"
rustc --edition 2024 --target "$a-unknown-linux-musl" -C linker=rust-lld \
  -C panic=abort -C lto=fat -O -L dependency="$deps" \
  --extern rustbox_sedes=$(echo "$deps"/librustbox_sedes-*.rlib) \
  tests/release-mir/search.rs -o "$out/search-$a"
```

Each ARM64 and x86_64 Linux guest ran the linked release search and a
copy of the private suffix function with overflow checks on and off in
the test harness. Per run the independent oracle checked both orders,
least suffix periods and critical splits on all 219,642 nonempty binary
words through length 16 and ternary words through length 10. The window
oracle checked 4,095 binary texts against 511 binary patterns including
empty strings, plus 384 longer cases across 32 periods, for 2,092,929
searches.
