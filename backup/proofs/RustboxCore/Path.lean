namespace RustboxCore.Path

/-- Drop leading `47` ('/') bytes from a reversed list. -/
def dropLeadingSlashesRev : List UInt8 → List UInt8
  | [] => []
  | b :: rest => if b == 47 then dropLeadingSlashesRev rest else b :: rest

/-- Drop trailing `47` ('/') bytes from a byte path. -/
def dropTrailingSlashes (p : List UInt8) : List UInt8 :=
  (dropLeadingSlashesRev p.reverse).reverse

/-- Take bytes from a reversed list up to the first `47` ('/'). -/
def takeComponentRev : List UInt8 → List UInt8
  | [] => []
  | b :: rest => if b == 47 then [] else b :: takeComponentRev rest

/-- GNU `base_name` + `strip_trailing_slashes` on Linux (`DOUBLE_SLASH_IS_DISTINCT_ROOT = false`). -/
def baseName (p : List UInt8) : List UInt8 :=
  match p with
  | [] => []
  | _ =>
    let trimmed := dropTrailingSlashes p
    if trimmed.isEmpty then [47]
    else (takeComponentRev trimmed.reverse).reverse

/-- Strip `sfx` from `name` only if `sfx` is non-empty and strictly shorter than `name`. -/
def stripProperSuffix (name sfx : List UInt8) : List UInt8 :=
  if sfx.isEmpty then name
  else if sfx.length < name.length && name.drop (name.length - sfx.length) == sfx then
    name.take (name.length - sfx.length)
  else
    name

/-- GNU `basename` with optional suffix removal. -/
def basenameWithSuffix (p : List UInt8) (sfx : Option (List UInt8)) : List UInt8 :=
  let name := baseName p
  if name == [47] then [47]
  else match sfx with
  | none => name
  | some s => stripProperSuffix name s

/-- Drop trailing `b == 47` from a reversed list, keeping at least 1 byte if non-empty. -/
def dropLeadingSlashesKeepOneRev : List UInt8 → List UInt8
  | [] => []
  | [b] => [b]
  | b :: c :: rest =>
    if b == 47 then dropLeadingSlashesKeepOneRev (c :: rest) else b :: c :: rest

/-- Drop trailing non-`47` bytes from a reversed list. -/
def dropLeadingNonSlashesRev : List UInt8 → List UInt8
  | [] => []
  | b :: rest => if b == 47 then b :: rest else dropLeadingNonSlashesRev rest

/-- GNU `dir_len` + `dirname` semantics on raw byte paths. -/
def dirnameBytes (p : List UInt8) : List UInt8 :=
  let r1 := dropLeadingSlashesKeepOneRev p.reverse
  let r2 := dropLeadingNonSlashesRev r1
  let r3 := dropLeadingSlashesKeepOneRev r2
  if r3.isEmpty then [46] else r3.reverse

theorem baseName_nil : baseName [] = [] := rfl

theorem basenameWithSuffix_root (sfx : Option (List UInt8)) :
    basenameWithSuffix [47] sfx = [47] := by
  simp [basenameWithSuffix, baseName, dropTrailingSlashes, dropLeadingSlashesRev]

theorem stripProperSuffix_nonempty (name sfx : List UInt8) (h : name ≠ []) :
    stripProperSuffix name sfx ≠ [] := by
  unfold stripProperSuffix
  split
  · exact h
  · split
    · rename_i hcond
      have hlen : sfx.length < name.length := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
        exact hcond.1
      intro htake
      have hlen0 := congrArg List.length htake
      simp only [List.length_take, List.length_nil] at hlen0
      omega
    · exact h

theorem basenameWithSuffix_nonempty (p : List UInt8) (sfx : Option (List UInt8))
    (h : baseName p ≠ []) : basenameWithSuffix p sfx ≠ [] := by
  unfold basenameWithSuffix
  dsimp only
  split
  · simp
  · cases sfx with
    | none => exact h
    | some s => exact stripProperSuffix_nonempty (baseName p) s h

theorem dirnameBytes_nonempty (p : List UInt8) : dirnameBytes p ≠ [] := by
  unfold dirnameBytes
  dsimp only
  split
  · simp
  · rename_i hne
    intro hrev
    have hlen := congrArg List.length hrev
    simp only [List.length_reverse, List.length_nil] at hlen
    have hnil := List.eq_nil_of_length_eq_zero hlen
    simp [hnil] at hne

theorem dirnameBytes_nil : dirnameBytes [] = [46] := rfl

theorem dirnameBytes_root : dirnameBytes [47] = [47] := rfl

/-- A directory operand retains a single trailing slash for kernel lookup. -/
def rmOperand (p : List UInt8) : List UInt8 :=
  match p.reverse with
  | 47 :: rest => (dropLeadingSlashesRev rest).reverse ++ [47]
  | _ => p

private theorem dropSlashRun (n : Nat) (rest : List UInt8) :
    dropLeadingSlashesRev (List.replicate n 47 ++ rest) = dropLeadingSlashesRev rest := by
  induction n with
  | zero => simp
  | succ n ih => simpa [List.replicate_succ, dropLeadingSlashesRev] using ih

theorem rmOperand_slashRun (p : List UInt8) (n : Nat)
    (h : dropTrailingSlashes p = p) :
    rmOperand (p ++ List.replicate (n + 1) 47) = p ++ [47] := by
  unfold rmOperand
  rw [List.reverse_append, List.reverse_replicate, List.replicate_succ]
  simpa [dropSlashRun, dropTrailingSlashes] using congrArg (fun q => q ++ [47]) h

end RustboxCore.Path
