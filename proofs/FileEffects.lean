import Std

/- Observable requests between a resolved slot and the Linux filesystem.
   Names are bytes, descriptors are abstract identities, and errors retain
   their Linux numbers. Each write attempt counts even when it returns an error. -/
namespace FileEffects
abbrev Bytes := List UInt8
abbrev Key := Nat × Bytes
abbrev R := Except Nat

inductive Action where
  | create (parent : Nat) (name : Bytes) (flags mode : Nat)
  | truncate (fd length : Nat)
  | rename (srcParent : Nat) (src : Bytes) (dstParent : Nat) (dst : Bytes) (flags : Nat)
  | link (srcParent : Nat) (src : Bytes) (dstParent : Nat) (dst : Bytes) (flags : Nat)
  | symlink (text : Bytes) (parent : Nat) (name : Bytes)
  | unlink (parent : Nat) (name : Bytes) (flags : Nat)
  | mkdir (parent : Nat) (name : Bytes) (mode : Nat)
  | node (parent : Nat) (name : Bytes) (mode device : Nat)
  deriving DecidableEq

structure Slot where
  path : Bytes
  base : Bytes
  dir : Nat
  rel : Bytes

structure Layout where
  sealed : Bool
  moving : Bool
  ancestors : Bool
  suffix : Bytes
  outputs : List Slot
  inputs : List Slot
  linkErrors : List (Bytes × Bool × Nat)

-- Canonical names are keys only. Keep ".." for the later component check.
def joinName (a b : Bytes) : Bytes :=
  if b = [] then a else
  if a = [] ∨ [47].isSuffixOf a then a ++ b else a ++ [47] ++ b

def canonical (p : Bytes) : Bytes :=
  let parts := (p.splitOn 47).filter fun part => part != [] && part != [46]
  let start : Bytes := if [47].isPrefixOf p then [47] else []
  let name := parts.foldl joinName start
  if name = [] ∧ p ≠ [] then [46] else name

def strip (p root : Bytes) : Option Bytes :=
  if root.isPrefixOf p then some (p.drop root.length) else none

def below (p root : Bytes) : Option Bytes :=
  if p = root then some []
  else if root = [46] ∧ ¬ [47].isPrefixOf p then some p
  else if root = [47] then strip p [47]
  else (strip p root).bind (strip · [47])

def childOK (p : Bytes) : Bool :=
  decide (¬ [47].isPrefixOf p ∧ [46,46] ∉ p.splitOn 47)

-- The transcript lists directories in the order they were tried.
-- split is the last-component operation on raw bytes.
inductive SlotTrace (split : Bytes → Bytes × Bytes) (pin : Bytes → R Nat)
    (name : Bytes) (parents : Bool) : Bytes → Bytes → List Bytes → R Slot → Prop where
  | hit {base rest fd} (ok : pin base = .ok fd) (valid : childOK rest = true) :
      SlotTrace split pin name parents base rest [base] (.ok ⟨name,base,fd,rest⟩)
  | invalid {base rest fd} (ok : pin base = .ok fd) (bad : childOK rest = false) :
      SlotTrace split pin name parents base rest [base] (.error 18)
  | fail {base rest e} (err : pin base = .error e)
      (stop : parents = false ∨ e ≠ 2 ∨ base = [47] ∨ base = [46]) :
      SlotTrace split pin name parents base rest [base] (.error e)
  | climb {base rest trace out} (missing : pin base = .error 2)
      (enabled : parents = true) (more : base ≠ [47] ∧ base ≠ [46])
      (next : SlotTrace split pin name parents (split base).1
        (joinName (split base).2 rest) trace out) :
      SlotTrace split pin name parents base rest (base :: trace) out

def startSlot (split : Bytes → Bytes × Bytes) (name : Bytes) : Bytes × Bytes :=
  if name = [46] ∨ name = [47] then (name, [46]) else split name

def numbered (s : Bytes) : Bool :=
  match strip s [46,126] with
  | some digits =>
    [126].isSuffixOf digits && digits.length > 1 &&
      digits.dropLast.all (fun c => 48 ≤ c && c ≤ 57)
  | none => false

def backupName (s suffix : Bytes) : Bool :=
  s != [] && !s.contains 47 && (s == suffix || numbered s)

def relative (s : Slot) (p suffix : Bytes) (parents : Bool) : Option Bytes :=
  match below p s.path with
  | some child => if childOK child then some (joinName s.rel child) else none
  | none =>
    let parent := if parents && (below s.path p).isSome then
        (below p s.base).filter (fun x => x != [] && childOK x)
      else none
    match strip p s.path with
    | some ext => if backupName ext suffix then some (s.rel ++ ext) else parent
    | none => parent

abbrev Pin := Bytes × Bytes × Nat

-- Candidates are ordered. Destination lookups can only use outputs, including for moves.
def candidates (t : Layout) (pins : List Pin) (p : Bytes) (write : Bool) : List Key :=
  let name := canonical p
  let outs := t.outputs.filterMap fun s =>
    (relative s name t.suffix t.ancestors).map (s.dir, ·)
  let pinned := pins.filterMap fun pin =>
    ((below name pin.2.1).filter (fun x => x != [] && childOK x)).map (pin.2.2, ·)
  let ins := t.inputs.filterMap fun s =>
    ((below name s.path).filter childOK).map (fun x => (s.dir, joinName s.rel x))
  if write then outs else outs ++ pinned ++ ins

def select (t : Layout) (pins : List Pin) (p : Bytes) (write : Bool) : R Key :=
  if !t.sealed then .error 1 else
  match (candidates t pins p write).head? with
  | some key => .ok key
  | none =>
      let failure := t.linkErrors.findSome? fun e =>
        if e.2.1 == write && e.1 == canonical p then some e.2.2 else none
      .error (failure.getD 13)

structure World where
  layout : Layout
  lookup : Nat → Bytes → Nat → R Nat
  target : Nat → R Bytes
  access : Nat → Nat → R Unit
  pins : List Pin
  metadata : Nat → R (Nat × Nat)
  procOpen : Nat → Nat → R Nat
  run : Action → R Nat

def World.slot (w : World) := select w.layout w.pins

-- The pair records st_mode and st_rdev. A read may accept /dev/null.
-- Only a regular-file write request selects O_WRONLY.
def reopen (w : World) (pin : Nat) (write regular : Bool) : R Nat :=
  match w.metadata pin with
  | .error e => .error e
  | .ok (mode, dev) =>
    let kind := mode &&& 0o170000
    if kind = 0o100000 ∨ (kind = 0o40000 ∧ regular = false) ∨
        (kind = 0o20000 ∧ dev = 259 ∧ write = false) then
      w.procOpen pin (524288 + 2048 + (if write && regular then 1 else 0))
    else .error (if kind = 0o40000 then 21 else 22)

abbrev Report := List Action × R Nat
def failed (e : Nat) : Report := ([], .error e)
def prepend (xs : List Action) (out : Report) : Report := (xs ++ out.1, out.2)
def unitStatus : R Nat → R Nat
  | .ok _ => .ok 0
  | .error e => .error e
def issue (w : World) (a : Action) : Report := ([a], unitStatus (w.run a))

def withKey (r : R Key) (k : Key → Report) : Report :=
  match r with
  | .error e => failed e
  | .ok key => k key

def pair (w : World) (src dst : R Key) (op : Key → Key → Action) : Report :=
  withKey src fun a => withKey dst fun b => issue w (op a b)

-- A truncation may operate only on the descriptor returned by a successful
-- write open. The descriptor is returned to the caller only after success.
def truncateExisting (w : World) (opened : R Nat) : Report :=
  match opened with
  | .error e => failed e
  | .ok fd =>
    let request := Action.truncate fd 0
    ([request], match w.run request with
      | .error e => .error e
      | .ok _ => .ok fd)

-- The initial request always uses O_CREAT, O_EXCL, O_CLOEXEC and O_WRONLY.
-- Reopening an existing file requires both EEXIST and explicit permission.
def create (w : World) (key : R Key) (opened : R Nat) (mode : Nat) (trunc excl : Bool) : Report :=
  withKey key fun k =>
    let request := Action.create k.1 k.2 (64 + 128 + 524288 + 1) (mode % 4096)
    match w.run request with
    | .ok fd => ([request], .ok fd)
    | .error e => prepend [request] (
        if e = 17 ∧ excl = false then
          if trunc then truncateExisting w opened else ([], opened)
        else failed e)

theorem noFallback (w : World) (key : Key) (opened : R Nat) (mode : Nat) (trunc : Bool) :
    (create w (.ok key) opened mode trunc true).1 =
      [.create key.1 key.2 524481 (mode % 4096)] := by
  simp [create, withKey, prepend, failed]
  split <;> rfl

theorem renameRequiresBoth (w : World) (src dst : R Key) (op : Key → Key → Action) :
    (pair w src dst op).1 ≠ [] ↔
      (∃ a, src = .ok a) ∧ (∃ b, dst = .ok b) := by
  cases src <;> cases dst <;> simp [pair, withKey, issue, failed]

theorem truncationRequiresOpen (w : World) (opened : R Nat) (fd : Nat) :
    (truncateExisting w opened).1 = [.truncate fd 0] ↔ opened = .ok fd := by
  unfold truncateExisting
  cases opened <;> simp [failed]

-- Status alone is insufficient. Every attempted mutation must have failed.
def refused (w : World) (out : Report) : Prop :=
  (∃ e, out.2 = .error e) ∧ ∀ a ∈ out.1, ∃ e, w.run a = .error e

theorem createRefused (w : World) (k : R Key) (opened : R Nat)
    (mode : Nat) (trunc excl : Bool)
    (bad : ∀ key, k = .ok key →
      (∃ e, opened = .error e) ∧
      (∃ e, w.run (.create key.1 key.2 524481 (mode % 4096)) = .error e)) :
    refused w (create w k opened mode trunc excl) := by
  cases k with
  | error => simp [refused, create, withKey, failed]
  | ok key =>
    obtain ⟨⟨e, he⟩, ⟨err, h⟩⟩ := bad key rfl
    simp only [create, withKey, he, show 64 + 128 + 524288 + 1 = (524481 : Nat) by decide, h]
    split <;> cases trunc <;> simp [refused, prepend, truncateExisting, failed, h]

theorem pairRefused (w : World) (src dst : R Key) (op : Key → Key → Action)
    (bad : ∀ a b, dst = .ok b → ∃ e, w.run (op a b) = .error e) :
    refused w (pair w src dst op) := by
  cases src with
  | error => simp [refused, pair, withKey, failed]
  | ok a =>
    cases dst with
    | error => simp [refused, pair, withKey, failed]
    | ok b =>
      obtain ⟨e, he⟩ := bad a b rfl
      simp [refused, pair, withKey, issue, he, unitStatus]
end FileEffects
