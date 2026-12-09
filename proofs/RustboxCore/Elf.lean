import Std.Tactic.BVDecide

namespace RustboxCore.Elf

/-- ELF64_R_INFO stores the symbol index above the 32-bit relocation type. -/
theorem relocation64 (symbol kind : BitVec 32) :
    (((symbol.zeroExtend 64 <<< 32) ||| kind.zeroExtend 64).truncate 32) = kind := by
  bv_decide

/-- ELF32_R_INFO uses an 8-bit relocation type below a 24-bit symbol index. -/
theorem relocation32 (symbol : BitVec 24) (kind : BitVec 8) :
    (((symbol.zeroExtend 32 <<< 8) ||| kind.zeroExtend 32).truncate 8) = kind := by
  bv_decide

/-- A retained symbol moves to the number of retained entries preceding it. -/
theorem retained_index {α : Type} (keep : α → Bool) (before suffix : List α)
    (symbol : α) (retained : keep symbol = true) :
    ((before ++ symbol :: suffix).filter keep)[(before.filter keep).length]? = some symbol := by
  simp [List.filter_append, retained]

theorem symbolType (binding kind : BitVec 4) :
    (((binding.zeroExtend 8 <<< 4) ||| kind.zeroExtend 8) &&& 15) = kind.zeroExtend 8 := by
  bv_decide

/-- Digits arrive least significant first when written backwards into the nm buffer. -/
def radixDigits (base value : Nat) : Nat → List Nat
  | 0 => []
  | fuel + 1 => value % base ::
      (if value / base = 0 then [] else radixDigits base (value / base) fuel)

def readDigits (base : Nat) : List Nat → Nat
  | [] => 0
  | d :: ds => d + base * readDigits base ds

theorem radixDigits_spec (base : Nat) (hb : 2 ≤ base) (value fuel : Nat)
    (fits : value < base ^ fuel) :
    readDigits base (radixDigits base value fuel) = value ∧
    (radixDigits base value fuel).length ≤ fuel ∧
    ∀ d ∈ radixDigits base value fuel, d < base := by
  induction fuel generalizing value with
  | zero =>
    have h : value = 0 := by simpa using fits
    simp [h, radixDigits, readDigits]
  | succ k ih =>
    have hp : 0 < base := by omega
    have tailFits : value / base < base ^ k :=
      (Nat.div_lt_iff_lt_mul hp).mpr (by simpa [Nat.pow_succ] using fits)
    have digit := Nat.mod_lt value hp
    have rebuild := Nat.div_add_mod value base
    by_cases last : value / base = 0
    · simp [radixDigits, last, readDigits, digit] at *
      omega
    · obtain ⟨read, len, valid⟩ := ih (value / base) tailFits
      simp [radixDigits, last, readDigits, read, digit]
      exact ⟨by omega, by omega, valid⟩

theorem u64_radix_buffer_fits (value : UInt64) (base : Nat) (hb : 8 ≤ base) :
    value.toNat < base ^ 22 :=
  Nat.lt_of_lt_of_le (Nat.lt_trans value.toNat_lt (by decide : 2 ^ 64 < 8 ^ 22))
    (Nat.pow_le_pow_left hb 22)

end RustboxCore.Elf
