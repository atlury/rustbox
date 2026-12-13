import Std

/- Compare actual logger assignments with a finite specification. With three
   vertices any reachable pair has a simple path of at most two edges. -/
namespace InitOrder

def rank (levels i : Nat) := levels / 3^i % 3
def active (mask i : Nat) : Bool := mask / 2^i % 2 == 0

def edge (edges mask i j : Nat) : Bool :=
  active mask i && active mask j && edges / 4^i % 4 == j

def reaches (edges mask i j : Nat) : Bool :=
  edge edges mask i j ||
    [0,1,2].any (fun k => edge edges mask i k && edge edges mask k j)

def inputRank (edges levels mask i j : Nat) :=
  if reaches edges mask i j then rank levels i else 2

def expected (edges levels mask j : Nat) :=
  min (rank levels j) (min (inputRank edges levels mask 0 j)
    (min (inputRank edges levels mask 1 j) (inputRank edges levels mask 2 j)))

theorem never_later (e l m j : Nat) : expected e l m j ≤ rank l j := by
  exact Nat.min_le_left _ _

theorem disabled_preserved (e l m j : Nat) (h : active m j = false) :
    expected e l m j = rank l j := by
  have bound : rank l j < 3 := Nat.mod_lt _ (by decide)
  simp [expected, inputRank, reaches, edge, h]
  omega

def check (trace : ByteArray) : IO Unit := do
  unless trace.size == 64 * 27 * 8 * 3 do throw (IO.userError "incomplete trace")
  for e in [:64] do
    for l in [:27] do
      for m in [:8] do
        for j in [:3] do
          let i := ((e*27+l)*8+m)*3+j
          unless trace[i]!.toNat == expected e l m j do
            throw (IO.userError s!"wrong rank with edges {e}, levels {l}, mask {m}, logger {j}")

end InitOrder

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw (IO.userError "expected a binary logger trace")
  for path in paths do
    InitOrder.check (← IO.FS.readBinFile path)
    IO.println s!"{path} passed all 13,824 graphs"
