namespace RustboxCore.Passwd

def isTrimByte (b : UInt8) : Bool :=
  b == 10 || b == 13 || b == 32 || b == 9

def dropTrailingSpaceRev : List UInt8 → List UInt8
  | [] => []
  | b :: rest => if isTrimByte b then dropTrailingSpaceRev rest else b :: rest

def trimTrailingSpace (bs : List UInt8) : List UInt8 :=
  (dropTrailingSpaceRev bs.reverse).reverse

def parseDecimalNat (bs : List UInt8) (acc : Nat) : Option Nat :=
  match bs with
  | [] => some acc
  | b :: rest =>
    if 48 ≤ b && b ≤ 57 then
      let next := acc * 10 + (b.toNat - 48)
      if next < 4294967296 then parseDecimalNat rest next else none
    else
      none

/-- Parse `/proc/self/loginuid`; returns `none` when unset (`4294967295`) or malformed. -/
def parseLoginuid (bs : List UInt8) : Option UInt32 :=
  let trimmed := trimTrailingSpace bs
  if trimmed.isEmpty then none
  else
    match parseDecimalNat trimmed 0 with
    | none => none
    | some n =>
      if _h : n < 4294967296 then
        let u := UInt32.ofNat n
        if u == 4294967295 then none else some u
      else none

theorem parseLoginuid_ne_sentinel (bs : List UInt8) (uid : UInt32) :
    parseLoginuid bs = some uid → uid ≠ 4294967295 := by
  unfold parseLoginuid
  dsimp only
  split
  · intro h; cases h
  · cases parseDecimalNat (trimTrailingSpace bs) 0 with
    | none => intro h; cases h
    | some n =>
      dsimp only
      split
      · split
        · intro h; cases h
        · rename_i hne
          intro h
          cases h
          intro heq
          apply hne
          simp [heq]
      · intro h; cases h

end RustboxCore.Passwd
