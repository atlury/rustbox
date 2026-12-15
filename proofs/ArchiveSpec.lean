import Std

-- Numeric tags only identify the variants. 15 is an out-of-bounds probe.
namespace ArchiveSpec
-- The stream counter is a checked u64 sum. Saturating the budget product
-- must preserve the unbounded comparison even for the largest legal limit.
theorem expansion (packed prior chunk item ratio : Nat) (guarded : Bool) :
    let total := prior + chunk
    let cap := if guarded = true ∧ total > 1048576 then min ratio 100 else ratio
    (total ≤ item ∧ total ≤ min (2^64 - 1) (packed * cap)) ↔
    (total < 2^64 ∧ total ≤ item ∧ total ≤ packed * ratio ∧
      (guarded = true ∧ total > 1048576 → total ≤ packed * 100)) := by
  have distribute : packed * min ratio 100 = min (packed * ratio) (packed * 100) := by
    rcases Nat.le_total ratio 100 with h | h
    · rw [Nat.min_eq_left h, Nat.min_eq_left (Nat.mul_le_mul_left packed h)]
    · rw [Nat.min_eq_right h, Nat.min_eq_right (Nat.mul_le_mul_left packed h)]
  dsimp
  by_cases h : guarded = true ∧ prior + chunk > 1048576
  · simp only [h, and_true, ite_true, true_implies]
    rw [distribute]
    omega
  · simp only [h, ite_false, false_implies, and_true]
    omega

abbrev Byte := BitVec 8
abbrev Tag := BitVec 4

-- Independent wire signatures. Only the first six bytes can affect the result.
def signature (n : BitVec 64) (a b c d e f : Byte) : Tag :=
  if n >= 6 ∧ a = 0xfd ∧ b = 0x37 ∧ c = 0x7a ∧ d = 0x58 ∧ e = 0x5a ∧ f = 0 then 2
  else if n >= 4 ∧ a = 0x02 ∧ b = 0x21 ∧ c = 0x4c ∧ d = 0x18 then 6
  else if n >= 4 ∧ a = 0x04 ∧ b = 0x22 ∧ c = 0x4d ∧ d = 0x18 then 5
  else if n >= 4 ∧ a = 0x28 ∧ b = 0xb5 ∧ c = 0x2f ∧ d = 0xfd then 4
  else if n >= 3 ∧ a = 0x42 ∧ b = 0x5a ∧ c = 0x68 then 3
  else if n >= 2 ∧ a = 0x1f ∧ b = 0x8b then 1
  else 0

def aligned (size align : Nat) : Nat := ((size + align - 1) / align) * align
end ArchiveSpec

namespace ArchiveSpec
-- A tar end marker has two empty 512-byte records.
def tarEnd : List UInt8 := List.replicate (2 * 512) 0

-- newc magic, thirteen hexadecimal fields, terminated name, 4-byte alignment.
def newcEnd : List UInt8 :=
  let zero := "00000000"
  let fields := [zero, zero, zero, zero, "00000001", zero, zero,
                 zero, zero, zero, zero, "0000000B", zero]
  ("070701" ++ String.join fields ++ "TRAILER!!!").toUTF8.data.toList ++ [0,0,0,0]

-- A successful batched transfer associates one output with every input in
-- input order. Results are joined by index, independent of finish order.
def ordered {α : Type} : List (Option α) → Option (List α)
  | [] => some []
  | none :: _ => none
  | some x :: rest => (ordered rest).map (x :: ·)

theorem order_iff {α : Type} (xs : List (Option α)) (out : List α) :
    ordered xs = some out ↔ xs = out.map some := by
  induction xs generalizing out with
  | nil => cases out <;> simp [ordered]
  | cons head tail ih =>
    cases head with
    | none => cases out <;> simp [ordered]
    | some value =>
      cases out with
      | nil => simp [ordered]
      | cons x rest =>
        specialize ih rest
        cases h : ordered tail <;> simp_all [ordered]

theorem failure_preserves {α : Type} (xs : List (Option α)) (old : List α)
    (h : none ∈ xs) : (ordered xs).getD old = old := by
  cases he : ordered xs with
  | none => rfl
  | some ys =>
    rw [(order_iff xs ys).mp he] at h
    simp at h
end ArchiveSpec
