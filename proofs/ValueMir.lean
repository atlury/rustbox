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
  index : UInt64
  initial : β
  hash : β → Sum Nat α → β
  order : Bool → Bool → Ordering
  rendered : String
  parsed : Except String α
  lhs : Nat
  rhs : Nat

inductive Output (α β : Type) where
  | value (a : α)
  | items (xs : List α)
  | updated (returnsSelf : Bool) (observed : α)
  | unit
  | make (name : String) (args : List α)
  | test (b : Bool)
  | write (request : Request α) (result : β)
  | number (result : Nat)
  | message (text : String)
  | hashed (state : β)
  | ordered (value : Option Ordering)
  | parsed (v : Option α)
  | sum (v : Option Nat)
  | invalid
  deriving DecidableEq

inductive Relation where
  | eq | ne | lt | le | gt | ge
  deriving DecidableEq

def accepts (r : Relation) (a b : Nat) : Prop :=
  match r with
  | .eq => a = b
  | .ne => a ≠ b
  | .lt => a < b
  | .le => a ≤ b
  | .gt => a > b
  | .ge => a ≥ b

instance (r : Relation) (a b : Nat) : Decidable (accepts r a b) := by
  cases r <;> simp only [accepts] <;> infer_instance

def testNat (r : Relation) (a b : Nat) : Bool :=
  match r with
  | .eq => a == b
  | .ne => a != b
  | .lt => decide (a < b)
  | .le => !(decide (b < a))
  | .gt => decide (b < a)
  | .ge => !(decide (a < b))

-- Required behavior from the declaration or trait, independent of MIR.
inductive Spec where
  | byteTest (same : Bool) (literal : UInt8)
  | digit
  | message (text : String)
  | field (index : Nat)
  | update (index : Nat) (returnsSelf : Bool)
  | copySlice
  | discard
  | nonempty
  | next
  | lower
  | clone
  | marker
  | ctor (name : String) (arity : Nat)
  | assemble (name : String) (fields : List String)
  | tagHash
  | byteSet (positive : Bool) (xs : List Nat)
  | fileKind (same : Bool) (tag : Nat)
  | related (r : Relation) (reverse : Bool)
  | threshold (r : Relation) (n : Nat)
  | partialOrder
  | display (before after : String)
  | parseInt
  | count
  | errno (n : Nat)
  | checkedSum (limit : Nat)
  | recordHash (count : Nat)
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
  | string (text : String)
  | project (index : Nat)
  | store (index : Nat) (returnsSelf : Bool)
  | toVec
  | notEmpty
  | add (n : UInt64)
  | asciiLower
  | copySelf
  | retUnit
  | build (name : String) (positions : List Nat)
  | construct (name : String) (slots : List (String × Nat))
  | hashTag
  | switchByte (positive : Bool) (xs : List Nat)
  | masked (same : Bool) (mask tag : Nat)
  | compareInt (r : Relation) (reverse : Bool)
  | intTest (r : Relation) (n : Nat)
  | formatArg (before after : String)
  | ok
  | len
  | constant (n : Nat)
  | checkedAdd (modulus : Nat)
  | delegateOrd (left right : Bool)
  | hashFields (order : List Nat)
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
  | .string msg => .message msg
  | .project i => .value (x.field i)
  -- Observe an arbitrary field x.lhs after storing the supplied value.
  | .store i ret => .updated ret (if i == x.lhs then x.receiver else x.field x.lhs)
  | .toVec => .items (x.args.map id)
  | .notEmpty => .test (!(x.args.isEmpty))
  | .add n => .number (x.index + n).toNat
  | .asciiLower => .number (if 65 ≤ x.byte && x.byte ≤ 90 then (x.byte + 32).toNat else x.byte.toNat)
  | .copySelf => .value x.receiver
  | .retUnit => .unit
  | .build n order =>
    match order.mapM (fun i => x.args[i]?) with
    | none => .invalid
    | some vs => .make n vs
  | .construct name slots => .make name (slots.map fun slot => x.field slot.2)
  | .switchByte positive xs => .test (xs.any (· == x.byte.toNat) == positive)
  | .masked same mask bits => .test (((x.lhs &&& mask) == bits) == same)
  | .compareInt r rev => .test (if rev then testNat r x.rhs x.lhs else testNat r x.lhs x.rhs)
  | .intTest r n => .test (testNat r x.lhs n)
  | .formatArg l r => .message ((l ++ x.rendered) ++ r)
  | .ok => .parsed x.parsed.toOption
  | .len => .number x.args.length
  | .constant n => .number n
  | .checkedAdd m =>
    let wrapped := (x.lhs + x.rhs) % m
    .sum (if wrapped < x.lhs then none else some wrapped)
  | .delegateOrd l r => .ordered (some (x.order l r))
  | .hashTag => .hashed (x.hash x.initial (.inl (x.tag false)))
  | .hashFields order => .hashed (order.foldl (fun h i => x.hash h (.inr (x.field i))) x.initial)
  | .chain positions => .test (positions.all x.fieldEqual)
  | .compare a b => .test (x.tag a == x.tag b)
  | .debug style n fields =>
    write x (.fields style n (fields.map fun f => (f.1, x.field f.2)))
  | .literal name => write x (.text name)
  | .dispatch cases => label x cases

def expected (x : Input α β) : Spec → Output α β
  | .byteTest same k => .test (decide ((x.byte.toNat = k.toNat) ↔ same = true))
  | .digit => .test (decide (x.byte.toNat ∈ List.range' 48 10))
  | .message msg => .message msg
  | .field i => .value (x.field i)
  | .update i ret => .updated ret (if x.lhs = i then x.receiver else x.field x.lhs)
  | .copySlice => .items x.args
  | .discard => .unit
  | .nonempty => .test (decide (0 < x.args.length))
  | .next => .number ((x.index.toNat + 1) % 2^64)
  | .lower => .number (if 65 ≤ x.byte.toNat ∧ x.byte.toNat < 91 then x.byte.toNat + 32 else x.byte.toNat)
  | .clone => .value x.receiver
  | .marker => .unit
  | .ctor n _ => .make n x.args
  -- For derived construction, field i denotes the i-th default or clone
  -- result, assuming terminating, pure calls and lawful direct copies.
  | .assemble name fields => .make name ((List.range fields.length).map x.field)
  | .byteSet positive xs => .test (decide (x.byte.toNat ∈ xs ↔ positive = true))
  | .fileKind same tag => .test (decide (x.lhs / 4096 % 16 = tag ↔ same = true))
  | .related r rev => .test (decide (accepts r (if rev then x.rhs else x.lhs) (if rev then x.lhs else x.rhs)))
  | .threshold r n => .test (decide (accepts r x.lhs n))
  | .display l r => .message (l ++ (x.rendered ++ r))
  | .parseInt => .parsed (match x.parsed with | .ok a => some a | .error _ => none)
  | .count => .number (x.args.map fun _ => 1).sum
  | .errno n => .number n
  | .checkedSum m => .sum (if x.lhs + x.rhs < m then some (x.lhs + x.rhs) else none)
  | .partialOrder => .ordered (some (x.order false true))
  | .tagHash => .hashed (x.hash x.initial (.inl (x.tag false)))
  | .recordHash n => .hashed (((List.range n).map x.field).foldl
      (fun h field => x.hash h (.inr field)) x.initial)
  | .recordEq n => .test ((List.range n).all x.fieldEqual)
  | .tags => .test (decide (x.tag false = x.tag true))
  | .record style n names =>
    write x (.fields style n (names.zipIdx.map fun f => (f.1, x.field f.2)))
  | .unitName name => write x (.text name)
  | .variants decl => label x decl

def required : Spec → Code
  | .byteTest same k => .cmpByte same k
  | .digit => .asciiDigit
  | .message msg => .string msg
  | .field i => .project i
  | .update i ret => .store i ret
  | .copySlice => .toVec
  | .discard => .retUnit
  | .nonempty => .notEmpty
  | .next => .add 1
  | .lower => .asciiLower
  | .clone => .copySelf
  | .marker => .retUnit
  | .ctor name n => .build name (List.range n)
  | .assemble name fields => .construct name fields.zipIdx
  | .byteSet positive xs => .switchByte positive xs
  | .fileKind same tag => .masked same 61440 (tag * 4096)
  | .related r rev => .compareInt r rev
  | .threshold r n => .intTest r n
  | .display l r => .formatArg l r
  | .parseInt => .ok
  | .count => .len
  | .errno n => .constant n
  | .checkedSum m => .checkedAdd m
  | .partialOrder => .delegateOrd false true
  | .tagHash => .hashTag
  | .recordHash n => .hashFields (List.range n)
  | .recordEq n => .chain (List.range n)
  | .tags => .compare false true
  | .record style name fields => .debug style name fields.zipIdx
  | .unitName name => .literal name
  | .variants decl => .dispatch decl

def wellFormed (x : Input α β) : Spec → Prop
  | .checkedSum m => x.lhs < m ∧ x.rhs < m
  | .ctor _ n => x.args.length = n
  | _ => True

theorem positions (args : List α) :
    (List.range args.length).mapM (fun i => args[i]?) = some args := by
  induction args with
  | nil => rfl
  | cons a xs ih =>
    rw [List.length_cons, List.range_succ_eq_map, List.mapM_cons, List.mapM_map]
    simp [Function.comp_def, ih]

theorem modeBits (x : Nat) : x &&& 61440 = x / 4096 % 16 * 4096 := by
  suffices x &&& 61440 = ((x >>> 12) &&& (2^4 - 1)) <<< 12 by
    rw [this, Nat.and_two_pow_sub_one_eq_mod, Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq]
  apply Nat.eq_of_testBit_eq
  intro i
  rw [show 61440 = (2^4 - 1) <<< 12 by decide, Nat.testBit_and, Nat.testBit_shiftLeft, Nat.testBit_shiftLeft,
      Nat.testBit_and, Nat.testBit_shiftRight]
  by_cases h : 12 ≤ i
  · simp [h, show 12 + (i - 12) = i by omega]
  · simp [h]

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
  | byteSet positive xs =>
    simp only [run, expected, required]
    congr 1
    apply Bool.eq_iff_iff.mpr
    cases positive <;> simp [List.any_eq_true, List.any_eq_false]
    exact ⟨fun h hx => h _ hx rfl, fun h _ hx e => h (e ▸ hx)⟩
  | fileKind same tag =>
    simp only [run, required, expected, modeBits]
    congr 1
    apply Bool.eq_iff_iff.mpr
    cases same <;> simp <;> omega
  | related r rev =>
    simp only [run, required, expected]
    congr 1
    apply Bool.eq_iff_iff.mpr
    cases rev <;> cases r <;> simp [testNat, accepts]
  | threshold r n =>
    simp only [run, required, expected]
    congr 1
    apply Bool.eq_iff_iff.mpr
    cases r <;> simp [testNat, accepts]
  | update i ret => simp only [required, run, expected, beq_iff_eq, (show i = x.lhs ↔ x.lhs = i from eq_comm)]
  | copySlice => simp [run, required, expected]
  | display => simp [run, required, expected, String.append_assoc]
  | parseInt => cases h : x.parsed <;> simp [required, run, expected, h, Except.toOption]
  | count =>
    simp only [required, run, expected]
    congr 1
    induction x.args with
    | nil => rfl
    | cons a xs ih => simp [ih, Nat.add_comm]
  | checkedSum m =>
    change x.lhs < m ∧ x.rhs < m at arity
    simp only [run, required, expected]
    by_cases h : x.lhs + x.rhs < m
    · rw [Nat.mod_eq_of_lt h, ite_eq_right (by omega), ite_eq_left h]
    · rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega), ite_eq_left (by omega), ite_eq_right h]
  | nonempty => cases h : x.args <;> simp [required, run, expected, h]
  | next => simp [required, run, expected, UInt64.toNat_add]
  | lower =>
    simp [required, run, expected, UInt8.le_iff_toNat_le, UInt8.toNat_add]
    split <;> split <;> first | rfl | contradiction | congr 1 <;> omega
  | assemble name fields =>
    simp only [run, expected, required]
    change Output.make (β := β) name (fields.zipIdx.map (x.field ∘ Prod.snd)) = _
    rw [← List.map_map, List.zipIdx_map_snd]
    rw [List.range_eq_range']
  | recordHash n => simp [run, expected, required, List.foldl_map]
  | _ => rfl

-- Each enum arm has a separate obligation. Only well-typed projections from
-- the active variant are admitted by the reader.
def allowed : Spec → Bool
  | .unitName _ | .record .. | .assemble .. => true
  | _ => false

def byTag {γ : Type} (x : Input α β) (step : Input α β → γ → Output α β)
    (arms : List (Nat × γ)) : Output α β :=
  match arms.lookup (x.tag false) with
  | some op => step x op
  | none => .invalid

theorem switchSound (decl : List (Nat × Spec)) (arms : List (Nat × Code))
    (h : arms = decl.map (fun p => (p.1, required p.2)))
    (valid : decl.all (fun p => allowed p.2) = true) (x : Input α β) :
    byTag x run arms = byTag x expected decl := by
  subst arms
  induction decl with
  | nil => rfl
  | cons p ps ih =>
    rcases p with ⟨tag, op⟩
    simp only [List.all_cons, Bool.and_eq_true] at valid
    by_cases e : x.tag false = tag
    · simp [byTag, e]
      apply sound op _ rfl
      cases op <;> simp_all [allowed, wellFormed]
    · simpa [byTag, List.lookup, beq_eq_false_iff_ne.mpr e] using ih valid.2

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
