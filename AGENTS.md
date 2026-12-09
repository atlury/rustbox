# Rustbox working contract

## Authority and scope

- GNU Coreutils and util-linux release sources pinned in
  `upstream/releases.json` are the primary semantic oracles.
- Work through all Coreutils applets before beginning the util-linux tranche,
  except for shared infrastructure needed by both.
- Rustbox is one multicall executable.  Do not introduce final per-applet
  executables or duplicate shared runtimes.
- The final multicall must be a fully static, self-contained ELF with no
  `DT_NEEDED` entries.  Canonical oracle builds may use host libraries, but
  integrated utilities must not require package shared libraries at runtime.
- Preserve raw Unix argument and filename bytes.  Do not insert UTF-8
  assumptions into canonical byte-oriented paths.
- Record raw-pointer and `unsafe` inventories during translation.  Their
  removal and the final move to a Rustbox-owned `no_std` runtime are later,
  separate behavior-preserving phases and do not block utility coverage.

## Transformation discipline

- Never edit extracted canonical source.
- Keep C normalization and C-to-Rust translation in separate commits.
- A normalization commit must compile both stages and prove canonical C versus
  normalized C equivalence before any Rust change.
- Prefer deterministic tools: Clang tooling, Coccinelle semantic patches,
  preprocessing, generated ABI adapters, and repeatable scripts.
- Run multiple translation backends where practical.  Select the candidate
  with the lowest repair score that clears every correctness gate.
- Do not hand-repair generated Rust when a further deterministic C
  normalization can eliminate the repair.
- Preserve public symbol names and C ABI during incremental substitution.
- Keep both implementations available until differential tests pass.

## Correctness gates

- Build canonical C, normalized C, and candidate Rust independently.
- Run canonical upstream tests against canonical and Rustbox implementations.
- Compare status, stdout, stderr, errno, signals, filesystem effects, metadata,
  resource ownership, locale behavior, and timing-sensitive state where
  applicable.
- Run compiler warnings, Clang Static Analyzer, GCC `-fanalyzer`, Cppcheck,
  sanitizers, and differential fuzzing in proportion to the utility surface.
- Compilation is necessary but is never evidence of semantic equivalence by
  itself.
- Record every generated-code repair in the repair ledger.  Zero repair is the
  preferred outcome.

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

