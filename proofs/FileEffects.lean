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

structure World where
  slot : Bytes → Bool → R Key
  lookup : Nat → Bytes → Nat → R Nat
  target : Nat → R Bytes
  access : Nat → Nat → R Unit
  pins : List (Bytes × Bytes × Nat)
  metadata : Nat → R (Nat × Nat)
  procOpen : Nat → Nat → R Nat
  run : Action → R Nat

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
