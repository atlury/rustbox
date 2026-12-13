import Std

namespace ElfLayout

-- rank counts retained headers strictly before an old index.
def rank (keep : Nat → Bool) : Nat → Nat
  | 0 => 0
  | i+1 => rank keep i + if keep i then 1 else 0

theorem monotone (k : Nat → Bool) {i j : Nat} (h : i ≤ j) :
    rank k i ≤ rank k j := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih => simp only [rank]; omega

theorem distinctKept (k : Nat → Bool) {i j : Nat} (kept : k i = true) (later : i < j) :
    rank k i < rank k j := by
  have h := monotone k (i := i+1) (j := j) later
  simp [rank, kept] at h
  omega

-- Every copied byte in a selected section lies inside the raw output.
theorem rawImageBounds {first addr length last byte : Nat}
    (lo : first ≤ addr) (hi : addr + length ≤ last) (inSection : byte < length) :
    addr - first + byte < last - first := by omega

end ElfLayout

namespace ArLayout

-- Ordinary GNU members have a 60-byte header and newline padding for odd sizes.
structure Member where
  header : List UInt8
  payload : List UInt8
  width : header.length = 60

def pad (n : Nat) : List UInt8 := if n % 2 = 0 then [] else [10]

def record (m : Member) : List UInt8 := m.header ++ m.payload ++ pad m.payload.length

-- The writer sends each payload separately. The next header carries its padding.
def chunks (pending : List UInt8) : List Member → List (List UInt8)
  | [] => if pending.isEmpty then [] else [pending]
  | m :: rest => (pending ++ m.header) :: m.payload :: chunks (pad m.payload.length) rest

theorem sameBytes (ms : List Member) (prefixBytes : List UInt8) :
    (chunks prefixBytes ms).flatten = prefixBytes ++ ms.flatMap record := by
  induction ms generalizing prefixBytes with
  | nil => cases prefixBytes <;> simp [chunks]
  | cons m ms ih => simp [chunks, ih, record, List.append_assoc]

theorem span (m : Member) :
    (record m).length = 60 + m.payload.length + m.payload.length % 2 := by
  simp [record, m.width, pad]
  split <;> simp <;> omega

theorem nextHeader (m : Member) (offset : Nat) (even : offset % 2 = 0)
    (fits : offset + (record m).length ≤ 2^30) :
    (offset + (record m).length) % 2 = 0 ∧
    offset < offset + (record m).length ∧ offset + (record m).length < 2^32 := by
  rw [span] at *
  omega

end ArLayout
