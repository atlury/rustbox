import Std

namespace Truncate

def down (size block : Nat) := size - size % block
def up (size block : Nat) :=
  if size % block = 0 then size else size + (block - size % block)

theorem down_bounds (size block : Nat) (h : 0 < block) :
    down size block ≤ size ∧ size < down size block + block := by
  have := Nat.mod_lt size h
  have := Nat.mod_le size block
  unfold down
  omega

theorem up_bounds (size block : Nat) (h : 0 < block) :
    size ≤ up size block ∧ up size block < size + block := by
  have := Nat.mod_lt size h
  unfold up
  split <;> omega

theorem down_multiple (size block : Nat) : down size block = block * (size / block) := by
  have := Nat.mod_add_div size block
  unfold down
  omega

theorem aligned (size block : Nat) (h : size % block = 0) :
    down size block = size ∧ up size block = size := by simp [down, up, h]

end Truncate
