namespace RustboxCore.Expand

def nextUniformTab (col tabSize : Nat) : Nat :=
  if tabSize == 0 then col + 1 else col + (tabSize - col % tabSize)

def nextIncrementTab (col endTab incSize : Nat) : Nat :=
  if incSize == 0 then col + 1 else col + (incSize - (col - endTab) % incSize)

def findExplicitTab (col : Nat) : List Nat → Option Nat
  | [] => none
  | t :: ts => if col < t then some t else findExplicitTab col ts

def nextTabColumn (col tabSize extendSize incrementSize : Nat) (tabs : List Nat) : Nat :=
  if tabSize != 0 then
    nextUniformTab col tabSize
  else
    match findExplicitTab col tabs with
    | some t => t
    | none =>
      if extendSize != 0 then
        nextUniformTab col extendSize
      else if incrementSize != 0 then
        nextIncrementTab col (tabs.getLastD 0) incrementSize
      else
        col + 1

theorem nextUniformTab_gt (col tabSize : Nat) :
    col < nextUniformTab col tabSize := by
  unfold nextUniformTab
  by_cases h0 : tabSize == 0
  · simp [h0]
  · have hpos : 0 < tabSize := by
      have : tabSize ≠ 0 := by simpa using h0
      omega
    have hmod : col % tabSize < tabSize := Nat.mod_lt col hpos
    simp [h0]
    omega

theorem nextIncrementTab_gt (col endTab incSize : Nat) :
    col < nextIncrementTab col endTab incSize := by
  unfold nextIncrementTab
  by_cases h0 : incSize == 0
  · simp [h0]
  · have hpos : 0 < incSize := by
      have : incSize ≠ 0 := by simpa using h0
      omega
    have hmod : (col - endTab) % incSize < incSize := Nat.mod_lt (col - endTab) hpos
    simp [h0]
    omega

theorem findExplicitTab_gt (col t : Nat) (tabs : List Nat)
    (h : findExplicitTab col tabs = some t) :
    col < t := by
  induction tabs with
  | nil => simp [findExplicitTab] at h
  | cons x xs ih =>
    unfold findExplicitTab at h
    split at h
    · cases h
      assumption
    · exact ih h

theorem nextTabColumn_gt (col tabSize extendSize incrementSize : Nat) (tabs : List Nat) :
    col < nextTabColumn col tabSize extendSize incrementSize tabs := by
  unfold nextTabColumn
  split
  · exact nextUniformTab_gt col tabSize
  · cases hfind : findExplicitTab col tabs with
    | none =>
      simp only []
      split
      · exact nextUniformTab_gt col extendSize
      · split
        · exact nextIncrementTab_gt col (tabs.getLastD 0) incrementSize
        · omega
    | some t => exact findExplicitTab_gt col t tabs hfind

end RustboxCore.Expand
