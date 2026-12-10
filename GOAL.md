# Rustbox goal

## Part 1 — Architecture and delivery

1. Build modern, lightweight Linux tools from first principles. Use an event-driven architecture to deliver BeOS-inspired responsiveness, reliable multitasking, and a clean interface.
2. Implement all required behavior with zero gaps and zero stubs. Use `no_std` and require zero unsafe code throughout each shipped executable, including its dependencies, startup, allocator, and Linux I/O runtime. Keep the code as small as possible while meeting these requirements.
3. Design for multithreaded execution, compact code, and high performance.
4. Support both ARM64 (AArch64) and x86_64 Linux.
5. Package applets according to the engine they use. Ship applets with different engines as standalone executables. Ship applets that share an engine together in a multicall binary.

## Part 2 — Formal verification and testing

1. Specify the intended behavior and prove in Lean that every line of implementation logic conforms to it. Require complete, executable logic and proofs without placeholders.
2. Use AFL++ for differential fuzzing against reference implementations. Model concurrent behavior in TLA+ and use TLC to check for invariant violations, deadlocks, and race conditions. Run AddressSanitizer, Valgrind, and UBSan checks to detect memory errors and undefined behavior.
