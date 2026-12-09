# Rustbox working contract

## Authority and scope

- Rustbox implements a **First-Principles Modern Linux Contract**: compact,
  idiomatic, zero-`unsafe` safe-Rust engines covering 99% of daily Linux
  administration plus the complete userland and build helpers needed to compile
  the **Linux kernel, glibc, GCC, and binutils** and fetch sources over HTTPS
  (`curl`, `wget`).
- Prefer clean first-principles designs and shared engines over bug-for-bug
  historical GNU museum parity, obsolete 1970s paper-printer/teletype applets,
  wrapper-script bloat, or legacy non-UTF-8 multibyte encodings.
- Rule 8. Package commands by working engine. An independent applet gets a
  standalone binary. Applets with a common engine share a small multicall ELF,
  installed under their command names. Shared formatting or syscall helpers
  alone do not constitute a common engine.
- Each release ELF must be fully static and self-contained, with no interpreter
  or `DT_NEEDED` entries. Bind dispatch to the engine's applets at link time.
  Apply the selected applet's policy before entering its implementation.
  Hard-linked names have one owner, mode, ACL and file capability set. Retire
  the suite-wide multicall from deployment as the replacements are verified.
- Support UTF-8 text and preserve raw Unix argument and filename bytes (`&[u8]`).
  Never insert panicking UTF-8 assumptions into byte-oriented filesystem or CLI
  paths.
- Enforce `#![forbid(unsafe_code)]` with zero raw pointers and zero `unsafe`
  tokens across `src/`, `crates/rustbox-core/src/`, and
  `crates/rustbox-applets/src/`; quarantine OS syscall and freestanding entry
  ABI boundaries strictly inside `crates/rustbox-sys/` and
  `crates/rustbox-multicall-abi/`.

## Engineering discipline

- Build shared, reusable core engines in `crates/rustbox-core/` and keep
  per-applet CLI surfaces thin and declarative.
- Keep `safe_fs` descriptor-pinned confinement, `ResourceBudget` decompression
  and archive amplification bounds, capability/UID privilege dropping, and
  seccomp/Landlock sandboxing enforced on all applicable applets.
- Preserve sorry-free Lean 4 formal proofs in `proofs/` and keep Rust core
  test vectors synchronized with them.
- Never edit extracted reference trees under `upstream/` if present.

## Correctness gates

- Compile the entire workspace and freestanding target with `-D warnings`.
- Verify status, stdout, stderr, errno, signals, filesystem effects, metadata,
  and resource budgets across unit, POSIX, build-workflow, fuzz, and isolated
  profile gates (`scripts/audit_safe_rust.py`,
  `scripts/gen_security_manifest.py --validate --check-release`,
  `scripts/test_security_manifest.py`, and
  `scripts/verify_profile_isolation.py`).
- Compilation is necessary but is never evidence of semantic correctness or
  security enforcement by itself.

## Adversarial self-audit and falsification

- After every security change or multi-step phase, run an independent
  red-team falsification pass (using a fresh subagent with zero implementation
  history whenever practical) whose goal is to break every claimed guarantee
  rather than confirm the happy path.
- Never treat symbol/type existence or unit-only tests as proof of runtime
  enforcement.  Every new security control, resource limit, or policy field
  must have verified non-test production callers and an integration test that
  fails if the control is removed.
- Maintain automated static cross-checks between policy manifests
  (`specs/applet-security-manifest.json`) and production callsites (child
  spawns, privilege transitions, filesystem/ioctl/syscall surfaces) so
  manifest/implementation drift fails CI immediately.
- Audit every degraded, `ENOSYS`, and `auto` fallback path explicitly.
  Fallbacks must preserve the claimed security invariant or fail closed; never
  convert partial enforcement into `Ok(())`.
- Require negative attacker tests for every security boundary (write-open or
  destructive ioctl in read-only profiles, ambient capability elevation,
  over-limit archives/decompression bombs, symlink/TOCTOU swaps, env-scrubbed
  bypass attempts) and end-to-end lifecycle tests across interacting applets
  (e.g., `mount` -> `umount`, `install -s`).
- Never hardcode verification booleans in attestation or evidence scripts.
  Compute static ELF, reproducibility, manifest-commit match, and evidence
  artifact bindings dynamically from a clean tracked source tree, report all
  mandatory and advisory suite results truthfully without omission, and test
  attestation scripts against a deliberately invalid or stale input to prove
  they fail closed.

## Commits

- Keep commits buildable, reviewable, and limited to one mechanical change or
  one verified function substitution.
- Commit and push verified progress frequently.  Never commit generated build
  directories, downloaded release trees, caches, or analyzer databases.

