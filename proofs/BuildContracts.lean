import Std

/- Regular source, distinct destination or directory, writable parent, no concurrent changes, default
   options and no independent I/O errors. The observations cover status,
   existence and contents. A trailing slash or /. requires a directory. -/
namespace BuildContracts

inductive Tool | cp | mv | install deriving DecidableEq

structure Outcome (α : Type) where
  status : Nat
  source : Option α
  destination : α

def expected (tool : Tool) (needsDir : Bool) (src dst : α) : Outcome α :=
  if needsDir then ⟨1, some src, dst⟩
  else ⟨0, if tool == .mv then none else some src, src⟩

-- Even an otherwise perfect implementation cannot recover an erased distinction.
theorem collapsed_inputs_impossible (key : String → κ)
    (collapse : key "dest" = key "dest/") (run : κ → Outcome α)
    (tool : Tool) (src dst : α) :
    ¬ (run (key "dest") = expected tool false src dst ∧
       run (key "dest/") = expected tool true src dst) := by
  rintro ⟨plain, slash⟩
  rw [collapse, slash] at plain
  simp [expected] at plain

-- Byte lists are in reverse order. A final separator or a final "/."
-- requires directory resolution, independently of how a slot is indexed.
def requiresDir (rev : List UInt8) : Bool :=
  rev.head? == some 47 || rev.take 2 == [46, 47]

inductive Tail | plain | slash | dot deriving DecidableEq

-- Model files.rs::ending, which strips trailing slashes before testing for /.
def ending (rev : List UInt8) : Tail :=
  if (rev.dropWhile (· == 47)).take 2 == [46, 47] then .dot
  else if rev.head? == some 47 then .slash else .plain

theorem spelling_preserved (rev : List UInt8) :
    (ending rev != .plain) = requiresDir rev := by
  cases rev with
  | nil => rfl
  | cons b bs =>
    by_cases h : b = 47
    · subst b
      unfold ending
      split <;> rfl
    · have hb : (b == 47) = false := by simp [h]
      have hd : (b :: bs).dropWhile (· == 47) = b :: bs := by simp [List.dropWhile, hb]
      have hh : ((b :: bs).head? == some 47) = false := by simp [hb]
      unfold ending requiresDir
      rw [hd, hh]
      cases (b :: bs).take 2 == [46, 47] <;> rfl

-- For a directory destination the operand selects its child. Otherwise a
-- directory requirement cannot be met by either a missing or a regular file.
def entry (tool : Tool) (tail : Tail) (directory : Bool) (src dst : α) : Outcome α :=
  match directory, tail with
  | false, .dot | false, .slash => ⟨1, some src, dst⟩
  | _, _ => ⟨0, if tool == .mv then none else some src, src⟩

theorem entry_refines (tool : Tool) (rev : List UInt8) (directory : Bool)
    (src dst : α) : entry tool (ending rev) directory src dst =
      expected tool (requiresDir rev && !directory) src dst := by
  rw [← spelling_preserved]
  cases directory <;> cases ending rev <;> rfl

theorem reject_preserves_both (tool : Tool) (rev : List UInt8)
    (h : requiresDir rev) (src dst : α) :
    entry tool (ending rev) false src dst = ⟨1, some src, dst⟩ := by
  rw [entry_refines, h]
  rfl

-- A pipe jobserver requires both descriptors. Model exec after startup with
-- a set of inherited, non-close-on-exec descriptors and the two limit pairs.
structure Child where
  openFd : Nat → Prop
  cpu : Nat × Nat
  memory : Nat × Nat

def start (pass : Bool) (c : Child) : Child :=
  if pass then c else
    ⟨fun fd => fd < 3 ∧ c.openFd fd,
     (min c.cpu.1 120, min c.cpu.2 120),
     (min c.memory.1 (2^33), min c.memory.2 (2^33))⟩

def usable (c : Child) (r w : Nat) := c.openFd r ∧ c.openFd w

theorem jobserver_iff (c : Child) (r w : Nat) (hr : 3 ≤ r)
    (live : usable c r w) (pass : Bool) :
    usable (start pass c) r w ↔ pass = true := by
  cases pass <;> simp [start, usable, Nat.not_lt.mpr hr, show c.openFd r from live.1,
    show c.openFd w from live.2]

theorem limits_preserved (c : Child) :
    (start true c).cpu = c.cpu ∧ (start true c).memory = c.memory := by
  exact ⟨rfl, rfl⟩

-- The trace is an independent executable check. Missing or reordered trials fail.
def trace : List String := Id.run do
  let mut rows := []
  for route in ["link", "group"] do
    for (name, tool) in [("cp", Tool.cp), ("mv", .mv), ("install", .install)] do
      for kind in ["regular", "missing", "directory", "source"] do
        for suffix in ["", "/", "//", "/.", "/./", "//./.", "/.///"] do
          let path := (if kind == "source" then "src" else "dest") ++ suffix
          let reject := requiresDir path.toUTF8.data.toList.reverse && kind != "directory"
          let out := expected tool reject "new" (if kind == "missing" then "absent" else "old")
          rows := rows ++ [s!"{route} {name} {kind} [{suffix}] {out.status} {out.source.getD "absent"} {out.destination}"]
    for name in ["env", "nice", "nohup", "timeout"] do
      rows := rows ++ [s!"{route} {name} preserved", s!"{route} {name} capabilities preserved"]
  return rows ++ ["jobserver preserved"]

end BuildContracts

def main (args : List String) : IO Unit := do
  if args.isEmpty then throw (IO.userError "expected tests/build-contracts.sh trace files")
  for path in args do
    let rows ← IO.FS.lines path
    if rows.size != BuildContracts.trace.length then throw (IO.userError s!"{path}: incomplete or extra rows")
    for actual in rows, want in BuildContracts.trace do
      if actual != want then throw (IO.userError s!"{path}: expected {want}, got {actual}")
    IO.println s!"{path}: {rows.size} contract checks passed"
