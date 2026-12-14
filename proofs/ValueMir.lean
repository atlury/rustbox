import Std

/- Values are opaque, including pointers and non-Copy fields. A constructor
   receives the original arguments in order. A formatter may fail and may
   produce arbitrary output. Its entire request and response are observable. -/
namespace ValueMir

inductive Style where
  | named | tuple | unit
  deriving DecidableEq

inductive Request (α : Type) where
  | fields (style : Style) (name : String) (items : List (String × α))
  | text (name : String)
  deriving DecidableEq

structure Input (α β : Type) where
  byte : UInt8
  receiver : α
  args : List α
  field : Nat → α
  tag : Bool → Nat
  fieldEqual : Nat → Bool
  format : Request α → β

inductive Output (α β : Type) where
  | value (a : α)
  | unit
  | make (name : String) (args : List α)
  | test (b : Bool)
  | write (request : Request α) (result : β)
  | invalid
  deriving DecidableEq

-- Required behavior from the declaration or trait, independent of MIR.
inductive Spec where
  | byteTest (same : Bool) (literal : UInt8)
  | digit
  | clone
  | marker
  | ctor (name : String) (arity : Nat)
  | recordEq (count : Nat)
  | tags
  | record (style : Style) (name : String) (labels : List String)
  | unitName (name : String)
  | variants (decl : List (Nat × String))
  deriving DecidableEq

-- Operations recognized by the reader. Constructor arguments are zero-based.
inductive Code where
  | cmpByte (same : Bool) (literal : UInt8)
  | asciiDigit
  | copySelf
  | retUnit
  | build (name : String) (positions : List Nat)
  | chain (positions : List Nat)
  | compare (left right : Bool)
  | debug (style : Style) (name : String) (fields : List (String × Nat))
  | literal (name : String)
  | dispatch (cases : List (Nat × String))
  deriving DecidableEq

variable {α β : Type}

def write (x : Input α β) (r : Request α) : Output α β := .write r (x.format r)

def label (x : Input α β) (cases : List (Nat × String)) : Output α β :=
  match cases.lookup (x.tag false) with
  | none => .invalid
  | some s => write x (.text s)

def run (x : Input α β) : Code → Output α β
  | .cmpByte same k => .test (if same then x.byte == k else x.byte != k)
  | .asciiDigit => .test (48 ≤ x.byte && x.byte ≤ 57)
  | .copySelf => .value x.receiver
  | .retUnit => .unit
  | .build n order =>
    match order.mapM (fun i => x.args[i]?) with
    | none => .invalid
    | some vs => .make n vs
  | .chain positions => .test (positions.all x.fieldEqual)
  | .compare a b => .test (x.tag a == x.tag b)
  | .debug style n fields =>
    write x (.fields style n (fields.map fun f => (f.1, x.field f.2)))
  | .literal name => write x (.text name)
  | .dispatch cases => label x cases

def expected (x : Input α β) : Spec → Output α β
  | .byteTest same k => .test (decide ((x.byte.toNat = k.toNat) ↔ same = true))
  | .digit => .test (decide (x.byte.toNat ∈ List.range' 48 10))
  | .clone => .value x.receiver
  | .marker => .unit
  | .ctor n _ => .make n x.args
  | .recordEq n => .test ((List.range n).all x.fieldEqual)
  | .tags => .test (decide (x.tag false = x.tag true))
  | .record style n names =>
    write x (.fields style n (names.zipIdx.map fun f => (f.1, x.field f.2)))
  | .unitName name => write x (.text name)
  | .variants decl => label x decl

def required : Spec → Code
  | .byteTest same k => .cmpByte same k
  | .digit => .asciiDigit
  | .clone => .copySelf
  | .marker => .retUnit
  | .ctor name n => .build name (List.range n)
  | .recordEq n => .chain (List.range n)
  | .tags => .compare false true
  | .record style name fields => .debug style name fields.zipIdx
  | .unitName name => .literal name
  | .variants decl => .dispatch decl

def wellFormed (x : Input α β) : Spec → Prop
  | .ctor _ n => x.args.length = n
  | _ => True

theorem positions (args : List α) :
    (List.range args.length).mapM (fun i => args[i]?) = some args := by
  induction args with
  | nil => rfl
  | cons a xs ih =>
    rw [List.length_cons, List.range_succ_eq_map, List.mapM_cons, List.mapM_map]
    simp [Function.comp_def, ih]

theorem sound (s : Spec) (c : Code) (h : c = required s) (x : Input α β)
    (arity : wellFormed x s) : run x c = expected x s := by
  subst c
  cases s with
  | ctor n k =>
    change x.args.length = k at arity
    subst k
    simp [run, required, positions, expected]
  | byteTest same k =>
    dsimp only [required, run, expected]
    congr 1
    apply Bool.eq_iff_iff.mpr
    cases same <;> simp [UInt8.toNat_inj]
  | digit =>
    dsimp only [required, run, expected]
    congr 1
    apply Bool.eq_iff_iff.mpr
    simp [List.mem_range', UInt8.le_iff_toNat_le]
    constructor
    · intro h
      exact ⟨x.byte.toNat - 48, by omega, by omega⟩
    · rintro ⟨i, hi, he⟩
      omega
  | _ => rfl

-- Field comparisons are pure and terminating. rustc may compare cheap
-- integer fields first. Every field must occur exactly once in the chain.
theorem compareAll (n : Nat) (order : List Nat) (h : order.Perm (List.range n))
    (x : Input α β) : run x (.chain order) = expected x (.recordEq n) :=
  congrArg Output.test h.all_eq

-- Fieldless enum discrimination assumes distinct tags for distinct values.
theorem tagEquality {γ : Type} (tag : γ → Nat) (unique : Function.Injective tag)
    (a b : γ) : (tag a == tag b) = true ↔ a = b := by
  simp [unique.eq_iff]

-- Wrong argument order, duplicate fields and discarded values cannot certify.
theorem swapped : Code.build "Pair" [1,0] ≠ required (.ctor "Pair" 2) := by decide
theorem repeated : Code.debug .named "Pair" [("a",0),("b",0)] ≠
    required (.record .named "Pair" ["a","b"]) := by decide
theorem missing : Code.build "Pair" [0] ≠ required (.ctor "Pair" 2) := by decide
end ValueMir
