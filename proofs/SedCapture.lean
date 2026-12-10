structure Capture where
  start : Nat
  stop : Option Nat
  deriving DecidableEq

abbrev Registers := Nat → Option Capture

def openGroup (descendant : Nat → Nat → Bool) (registers : Registers)
    (group position : Nat) : Registers :=
  fun candidate =>
    if candidate = group then
      some { start := position, stop := none }
    else if descendant group candidate then
      none
    else
      registers candidate

def closeGroup (registers : Registers) (group position : Nat) : Registers :=
  fun candidate =>
    if candidate = group then
      match registers group with
      | some capture => some { capture with stop := some position }
      | none => none
    else
      registers candidate

def validCapture : Option Capture → Prop
  | none => True
  | some capture => capture.stop.all (capture.start ≤ ·)

def captureKey (registers : Registers) : Registers := registers

theorem openGroup_self (descendant : Nat → Nat → Bool) (registers : Registers)
    (group position : Nat) :
    openGroup descendant registers group position group =
      some { start := position, stop := none } := by
  simp [openGroup]

theorem openGroup_clears_descendant (descendant : Nat → Nat → Bool)
    (registers : Registers) (group candidate position : Nat)
    (different : candidate ≠ group) (inside : descendant group candidate = true) :
    openGroup descendant registers group position candidate = none := by
  simp [openGroup, different, inside]

theorem openGroup_preserves_other (descendant : Nat → Nat → Bool)
    (registers : Registers) (group candidate position : Nat)
    (different : candidate ≠ group) (outside : descendant group candidate = false) :
    openGroup descendant registers group position candidate = registers candidate := by
  simp [openGroup, different, outside]

theorem closeGroup_self (registers : Registers) (group start position : Nat)
    (opened : registers group = some { start := start, stop := none }) :
    closeGroup registers group position group =
      some { start := start, stop := some position } := by
  simp [closeGroup, opened]

theorem closeGroup_preserves_other (registers : Registers)
    (group candidate position : Nat) (different : candidate ≠ group) :
    closeGroup registers group position candidate = registers candidate := by
  simp [closeGroup, different]

theorem closeGroup_valid (registers : Registers) (group start position : Nat)
    (opened : registers group = some { start := start, stop := none })
    (ordered : start ≤ position) :
    validCapture (closeGroup registers group position group) := by
  simp [closeGroup, opened, validCapture, ordered]

theorem captureKey_injective (left right : Registers)
    (same : captureKey left = captureKey right) : left = right := by
  exact same
