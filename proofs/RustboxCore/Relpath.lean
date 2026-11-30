namespace RustboxCore.Relpath

def catShowByte (showTabs : Bool) (b : UInt8) : List UInt8 :=
  if b.toNat >= 32 then
    if b.toNat < 127 then
      [b]
    else if b.toNat == 127 then
      [94, 63]
    else if b.toNat >= 160 then
      if b.toNat < 255 then
        [77, 45, UInt8.ofNat (b.toNat - 128)]
      else
        [77, 45, 94, 63]
    else
      [77, 45, 94, UInt8.ofNat (b.toNat - 64)]
  else if b == 9 && !showTabs then
    [9]
  else
    [94, UInt8.ofNat (b.toNat + 64)]

def pathPrefixGo : List UInt8 → List UInt8 → Bool
  | [], [] => true
  | [], 47 :: _ => true
  | [], _ => false
  | _, [] => false
  | x :: xs, y :: ys => if x == y then pathPrefixGo xs ys else false

def pathPrefix : List UInt8 → List UInt8 → Bool
  | 47 :: pRest, 47 :: pathRest =>
    match pRest with
    | [] =>
      match pathRest with
      | 47 :: _ => false
      | _ => true
    | [47] =>
      match pathRest with
      | 47 :: _ => true
      | _ => false
    | _ => pathPrefixGo pRest pathRest
  | _, _ => false

theorem catShowByte_length_bounds (st : Bool) (b : UInt8) :
    1 ≤ (catShowByte st b).length ∧ (catShowByte st b).length ≤ 4 := by
  unfold catShowByte
  split
  · split
    · simp
    · split
      · simp
      · split
        · split <;> simp
        · simp
  · split <;> simp

theorem catShowByte_printable_ascii (st : Bool) (b : UInt8)
    (h1 : 32 ≤ b.toNat) (h2 : b.toNat < 127) :
    catShowByte st b = [b] := by
  unfold catShowByte
  simp [h1, h2]

theorem pathPrefixGo_refl (xs : List UInt8) :
    pathPrefixGo xs xs = true := by
  induction xs with
  | nil => simp [pathPrefixGo]
  | cons x xs ih => simp [pathPrefixGo, ih]

theorem pathPrefix_refl (rest : List UInt8)
    (h : rest = [47] ∨ rest.head? ≠ some 47) :
    pathPrefix (47 :: rest) (47 :: rest) = true := by
  cases rest with
  | nil => simp [pathPrefix]
  | cons x xs =>
    cases h with
    | inl heq =>
      cases heq
      simp [pathPrefix]
    | inr hne =>
      cases xs with
      | nil =>
        have hx : x ≠ 47 := by
          intro hx47
          apply hne
          simp [hx47]
        simp [pathPrefix, pathPrefixGo, hx]
      | cons y ys =>
        simp only [pathPrefix]
        have hgo : pathPrefixGo (x :: y :: ys) (x :: y :: ys) = true := pathPrefixGo_refl _
        simpa [pathPrefix] using hgo

end RustboxCore.Relpath
