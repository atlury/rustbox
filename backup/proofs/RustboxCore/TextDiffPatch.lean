import Std.Tactic.BVDecide

namespace RustboxCore.TextDiffPatch

/-- Extract top 2 octal digits (`0..3`) for `cmp -l` byte display. -/
def cmpOctalHi (b : BitVec 8) : BitVec 8 :=
  (b >>> 6) &&& 7#8

/-- Extract middle octal digit (`0..7`) for `cmp -l` byte display. -/
def cmpOctalMid (b : BitVec 8) : BitVec 8 :=
  (b >>> 3) &&& 7#8

/-- Extract lowest octal digit (`0..7`) for `cmp -l` byte display. -/
def cmpOctalLo (b : BitVec 8) : BitVec 8 :=
  b &&& 7#8

/-- Reconstruct an 8-bit byte from its three base-8 digits. -/
def cmpOctalPack (hi mid lo : BitVec 8) : BitVec 8 :=
  ((hi &&& 3#8) <<< 6) ||| ((mid &&& 7#8) <<< 3) ||| (lo &&& 7#8)

/-- Combine GNU diffutils comparison status codes (`0 = same`, `1 = differ`, `2 = trouble`). -/
def diffMergeStatus (a b : BitVec 8) : BitVec 8 :=
  if b ≤ a then a else b

/-- Fold ASCII uppercase `'A'..'Z'` to lowercase `'a'..'z'` (`65..90` -> `+32`). -/
def asciiFoldLower (b : BitVec 8) : BitVec 8 :=
  if 65#8 ≤ b && b ≤ 90#8 then b + 32#8 else b

/-- Evaluate GNU sed `first~step` step-address predicate on 32-bit line numbers. -/
def sedStepMatch (first step line : BitVec 32) : Bool :=
  if line < first then false
  else if step == 0#32 then line == first
  else (line - first) % step == 0#32

theorem cmpOctal_roundtrip (b : BitVec 8) :
    cmpOctalPack (cmpOctalHi b) (cmpOctalMid b) (cmpOctalLo b) = b := by
  unfold cmpOctalPack cmpOctalHi cmpOctalMid cmpOctalLo
  bv_decide

theorem cmpOctalHi_bound (b : BitVec 8) :
    cmpOctalHi b ≤ 3#8 := by
  unfold cmpOctalHi
  bv_decide

theorem cmpOctalMid_bound (b : BitVec 8) :
    cmpOctalMid b ≤ 7#8 := by
  unfold cmpOctalMid
  bv_decide

theorem cmpOctalLo_bound (b : BitVec 8) :
    cmpOctalLo b ≤ 7#8 := by
  unfold cmpOctalLo
  bv_decide

theorem diffMergeStatus_comm (a b : BitVec 8) :
    diffMergeStatus a b = diffMergeStatus b a := by
  unfold diffMergeStatus
  bv_decide

theorem diffMergeStatus_assoc (a b c : BitVec 8) :
    diffMergeStatus (diffMergeStatus a b) c = diffMergeStatus a (diffMergeStatus b c) := by
  unfold diffMergeStatus
  bv_decide

theorem diffMergeStatus_idem (a : BitVec 8) :
    diffMergeStatus a a = a := by
  unfold diffMergeStatus
  bv_decide

theorem diffMergeStatus_trouble_dom (a : BitVec 8) (ha : a ≤ 2#8) :
    diffMergeStatus a 2#8 = 2#8 := by
  unfold diffMergeStatus
  bv_decide

theorem asciiFoldLower_idem (b : BitVec 8) :
    asciiFoldLower (asciiFoldLower b) = asciiFoldLower b := by
  unfold asciiFoldLower
  bv_decide

theorem asciiFoldLower_non_upper (b : BitVec 8) :
    ¬ (65#8 ≤ asciiFoldLower b && asciiFoldLower b ≤ 90#8) := by
  unfold asciiFoldLower
  bv_decide

theorem sedStepMatch_at_first (first step : BitVec 32) :
    sedStepMatch first step first = true := by
  unfold sedStepMatch
  bv_decide

theorem sedStepMatch_step_one (first line : BitVec 32) :
    sedStepMatch first 1#32 line = decide (first ≤ line) := by
  unfold sedStepMatch
  bv_decide

/-- One in-place text-decoder write after consuming at least one source byte.
    The next output cursor stays within the consumed prefix, and every unread
    input byte retains its value. -/
theorem sedTextWrite_preserves_unread (text : Array UInt8) (byte : UInt8)
    (written read next : Nat) (hw : written ≤ read) (hr : read < next)
    (hn : next ≤ text.size) :
    written + 1 ≤ next ∧
    ∀ j, next ≤ j → (text.set written byte (by omega))[j]? = text[j]? := by
  constructor
  · omega
  · intro j hj
    exact Array.getElem?_set_ne (by omega) (by omega)

/-- The UTF-8 transliteration table keeps standalone invalid bytes distinct from scalars. -/
def sedTranslitKey : Char ⊕ UInt8 → Nat
  | .inl c => c.toNat
  | .inr b => 0x110000 + b.toNat

private theorem scalarKey_lt (c : Char) : c.toNat < 0x110000 := by
  have hv := c.valid
  simp [UInt32.isValidChar] at hv
  omega

theorem sedTranslitKey_inj {a b : Char ⊕ UInt8} (h : sedTranslitKey a = sedTranslitKey b) :
    a = b := by
  cases a with
  | inl c =>
    cases b with
    | inl d => exact congrArg Sum.inl (Char.toNat_inj.mp h)
    | inr d =>
      have := scalarKey_lt c
      simp [sedTranslitKey] at h
      omega
  | inr c =>
    cases b with
    | inl d =>
      have := scalarKey_lt d
      simp [sedTranslitKey] at h
      omega
    | inr d => exact congrArg Sum.inr (UInt8.toNat_inj.mp (Nat.add_left_cancel h))

end RustboxCore.TextDiffPatch
