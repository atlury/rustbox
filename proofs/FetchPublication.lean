import Std

structure Exchange where
  trusted : Bool
  nameMatches : Bool
  goodStatus : Bool
  complete : Bool
  digestMatches : Bool
  deriving Inhabited

def success (x : Exchange) : Bool :=
  x.trusted && x.nameMatches && x.goodStatus && x.complete && x.digestMatches

def publish (x : Exchange) (old new : Option ByteArray) :=
  if success x then new else old

theorem unchanged (x : Exchange) (old new : Option ByteArray)
    (h : ¬ x.trusted ∨ ¬ x.nameMatches ∨ ¬ x.goodStatus ∨ ¬ x.complete ∨ ¬ x.digestMatches) :
    publish x old new = old := by
  have no : success x = false := by
    simp only [success, Bool.and_eq_false_iff]
    rcases h with a|a|a|a|a <;> simp_all
  simp [publish,no]

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing trace"
  let ok : Exchange := ⟨true,true,true,true,true⟩
  let batch := #[ok, {ok with digestMatches := false}, {ok with complete := false},
                 {ok with goodStatus := false}]
  let cases := batch ++ batch ++ #[{ok with nameMatches := false}, {ok with trusted := false}]
  for path in paths do
    let expected := cases.map fun x => if success x then "0 1" else "1 0"
    unless (← IO.FS.lines path) == expected do throw <| IO.userError s!"unexpected file state in {path}"
    IO.println s!"{path} matched ten publication observations"
