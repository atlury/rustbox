# Release MIR refinement

Use Rust 1.99.0 with both Linux musl targets, Python 3.9 or newer and Lean 4.36.0. From the repository root, choose a fresh output directory for each run.

```sh
python3 tests/release-mir/check.py target/decision-proofs
python3 tests/release-mir/check.py --full target/release-proofs
```

The focused command compiles the four packages used here. The full command runs the frozen release build with the strict compiler wrapper and requests MIR alongside the binaries. It writes one TSV per target with the package artifact, MIR line, membership in this check and function signature. Counts include compiler-generated bodies, closures, generic definitions and local dependency code. A zero in `checked_here` means this checker makes no claim about that body. The [archive](../archive-codecs/refine.py) and [M4](../m4-mir.py) checks are separate.

## What Lean checks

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

## Directory resolution

The [reader](slot_reader.py) compares every basic block, closure and promoted constant in the seven path routines with [MIR patterns](Slots.mir.in). It expands the abbreviations on the pattern side, checks field order and substitutes the captured byte values, field projections and error numbers into [Lean definitions](Slots.lean.in). An unrecognized branch, instruction or call stops the check. The translation from each recognized graph to its Lean definition is trusted.

The independent [contract](../../proofs/FileEffects.lean) builds a list of eligible directory and name pairs. The first pair must agree with the early returns in the three Rust loops. For a non-Move write, `writeUsesOutput` requires an actual matching output. The parent search records each directory attempted. Only a missing directory with parent creation enabled can trigger a retry. Neither the root nor the current directory can trigger another retry. The rank drops on each retry, so the number of attempts is at most the initial rank plus one. These results assume each pin operation returns and its errno stays stable across reads.

## Assumptions and limits

The trusted boundary includes rustc, the Python MIR reader, standard Rust library and derived comparison semantics, valid Rust representations, and Linux ABI contracts. Clock reads use explicit syscall outcomes. Successful samples have signed 64-bit seconds and normalized nanoseconds. Sleep requests use seconds that fit a signed timespec. A finite response list models a completed sleep or an interrupted prefix. Termination requires an eventual response other than interruption. Condition samples are inputs. The checker does not establish that the operating system returned the right observation.

The filesystem model fixes responses for one operation. It assumes successful allocation, valid slice lengths, descriptor ownership and cleanup, prepared tables and Linux lookup results. `Slot::new` and selection from a supplied table are checked separately. `Files::prepare`, including anchors, descriptor duplication and collection of pins, remains outside the proof. The reader normalizes libc responses to success or an errno using the checked `raw` branch. It recognizes the exact `take` descriptor transfer. It trusts the target libc field layout, device encoding, metadata, descriptor name conversion, proc filesystem and syscall results. The reopening proof checks flags and results including reads from `/dev/null` and refusal to write to that device.

For a stable regular destination, Linux must reject lookup, exclusive creation and rename with a trailing slash. Requests using the bare name remain unconstrained. Under these premises `regularDestinationRefused` proves both an error return and failure of every attempted mutation for create and rename. `noSlotNoMutation` proves both traces empty on a selection failure. `regularOutputSafe` handles either selection result for non-Move jobs when every matching output has the regular-destination property. Inferring unchanged contents requires that failed requests preserve state. Concurrent directory changes and complete cp, mv and install control flow remain outside this proof.

The generated proofs cover selected decision logic up to MIR. Proof of the reader, unsafe memory operations, syscall implementations, compiler lowering, complete application control flow and the resulting machine code remain open. The two inventory files measure the scope of this check only. They cannot establish a percentage of system behavior proved.
