namespace RustboxCore.LexerParserGen

def flexEquivClassId (raw nclasses : Nat) : Nat :=
  let c := min nclasses 256
  if c = 0 then 1
  else if raw = 0 then 1
  else if raw ≤ c then raw
  else c

theorem flex_equiv_class_bound (raw nclasses : Nat) :
    1 ≤ flexEquivClassId raw nclasses ∧
      flexEquivClassId raw nclasses ≤ max 1 (min nclasses 256) := by
  unfold flexEquivClassId
  dsimp only
  split
  · omega
  · split
    · omega
    · split <;> omega

def flexTblPad8 (n : Nat) : Nat :=
  ((n + 7) / 8) * 8

theorem flex_tbl_pad8_mod (n : Nat) : flexTblPad8 n % 8 = 0 := by
  unfold flexTblPad8
  omega

theorem flex_tbl_pad8_ge (n : Nat) : n ≤ flexTblPad8 n := by
  unfold flexTblPad8
  omega

theorem flex_tbl_pad8_slack (n : Nat) : flexTblPad8 n - n < 8 := by
  unfold flexTblPad8
  omega

def flexNxtSlot (base ec tblLen : Nat) : Option Nat :=
  if base + ec < tblLen then some (base + ec) else none

theorem flex_nxt_slot_in_bounds (base ec tblLen idx : Nat)
    (h : flexNxtSlot base ec tblLen = some idx) :
    idx < tblLen ∧ idx = base + ec := by
  unfold flexNxtSlot at h
  split at h
  · cases h
    exact ⟨‹_›, rfl⟩
  · cases h

def bisonPackSlot (disp : Int) (sym tblLen : Nat) : Option Nat :=
  let s : Int := disp + (sym : Int)
  if 0 ≤ s ∧ s < (tblLen : Int) then
    some s.toNat
  else
    none

theorem bison_pack_slot_in_bounds (disp : Int) (sym tblLen idx : Nat)
    (h : bisonPackSlot disp sym tblLen = some idx) :
    idx < tblLen := by
  unfold bisonPackSlot at h
  dsimp only at h
  split at h
  · next hcond =>
    cases h
    omega
  · cases h

def bisonConflictRange (head count total : Nat) : Option (Nat × Nat) :=
  if head + count ≤ total then some (head, head + count) else none

theorem bison_conflict_range_in_bounds (head count total lo hi : Nat)
    (h : bisonConflictRange head count total = some (lo, hi)) :
    lo ≤ hi ∧ hi ≤ total := by
  unfold bisonConflictRange at h
  split at h
  · cases h
    omega
  · cases h

end RustboxCore.LexerParserGen
