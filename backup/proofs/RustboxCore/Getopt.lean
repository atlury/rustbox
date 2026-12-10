namespace RustboxCore.Getopt

inductive Choice (α : Type) where
  | missing
  | one (opt : α)
  | ambiguous
  deriving DecidableEq

def unique : List α → Choice α
  | [] => .missing
  | [x] => .one x
  | _ => .ambiguous

/-- The input contains only options whose nonempty long name starts with the query. -/
def scan (exact : α → Bool) (seen : Choice α) : List α → Choice α
  | [] => seen
  | x :: xs =>
      if exact x then .one x
      else scan exact (match seen with | .missing => .one x | _ => .ambiguous) xs

/-- The first exact option wins, including duplicates. Without an exact option,
    the saved match and ambiguity bit distinguish zero, one and many prefixes. -/
theorem scan_spec (exact : α → Bool) (xs seen : List α) :
    scan exact (unique seen) xs =
      match xs.find? exact with
      | some x => .one x
      | none => unique (seen ++ xs) := by
  induction xs generalizing seen with
  | nil => simp [scan, List.find?]
  | cons x xs ih =>
    cases h : exact x with
    | true => simp [scan, List.find?, h]
    | false =>
      have step : (match unique seen with | .missing => .one x | _ => .ambiguous) =
          unique (seen ++ [x]) := by
        cases seen with
        | nil => rfl
        | cons y ys => cases ys <;> rfl
      simpa [scan, List.find?, h, step, List.append_assoc] using ih (seen ++ [x])

end RustboxCore.Getopt
