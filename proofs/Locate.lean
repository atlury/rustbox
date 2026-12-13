import Std

namespace Locate

-- A LOCATE02 record reuses a prefix of the previous pathname. The delta
-- refers to the previous prefix length, not to the previous path length.
abbrev Path := List UInt8

def decode (previous : Path) (last : Nat) (delta : Int) (suffix : Path) :
    Option (Path × Nat) :=
  let n := (last : Int) + delta
  if 0 ≤ n ∧ n ≤ previous.length ∧ n.toNat + suffix.length ≤ 4095 then
    some (previous.take n.toNat ++ suffix, n.toNat)
  else none

theorem reconstruct (previous path : Path) (last common : Nat)
    (fits : path.length ≤ 4095) (short : common ≤ previous.length)
    (same : previous.take common = path.take common) :
    decode previous last ((common : Int) - last) (path.drop common) =
      some (path, common) := by
  have h : common ≤ path.length := by
    have e := congrArg List.length same
    simp only [List.length_take] at e
    omega
  have add : (last : Int) + ((common : Int) - last) = common := by omega
  simp [decode, add, short, same, List.take_append_drop, show common + (path.length - common) ≤ 4095 by omega]

theorem reject (previous suffix : Path) (last : Nat) (delta : Int)
    (bad : (last : Int) + delta < 0 ∨ previous.length < (last : Int) + delta) :
    decode previous last delta suffix = none := by
  simp only [decode]
  split <;> first | rfl | omega

-- A one-byte record has signed range [-127,127]. Reserve 128 for an escape.
def tag (d : Int) : Int := if -127 ≤ d ∧ d ≤ 127 then d % 256 else 128
def unpack (d : Int) : Int :=
  if tag d = 128 then
    let word := d % 65536 / 256 * 256 + d % 256
    if word < 32768 then word else word - 65536
  else if tag d < 128 then tag d else tag d - 256

theorem delta_roundtrip (last common : Nat) (a : last ≤ 4095) (b : common ≤ 4095) :
    unpack ((common : Int) - last) = (common : Int) - last := by
  unfold unpack tag
  simp only
  repeat' first | omega | split

end Locate
