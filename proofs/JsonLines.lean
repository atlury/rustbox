-- Raw input before UTF-8 decoding. Only LF delimits records.
import Std

namespace JsonLines

structure Input where
  rows : List (List Char) := []
  tailChars : List Char := []

def step (s : Input) (c : Char) : Input :=
  if c = '\n' then ⟨s.rows ++ [s.tailChars], []⟩
  else {s with tailChars := s.tailChars ++ [c]}

def feed (s : Input) (xs : List Char) := xs.foldl step s

def restore (s : Input) := (s.rows.flatMap (· ++ ['\n'])) ++ s.tailChars

theorem chunks (s : Input) (a b : List Char) :
    feed (feed s a) b = feed s (a ++ b) := by
  simp [feed]

theorem lossless (s : Input) (xs : List Char) :
    restore (feed s xs) = restore s ++ xs := by
  induction xs generalizing s with
  | nil => simp [feed]
  | cons x xs ih =>
    change restore (feed (step s x) xs) = _
    rw [ih]
    by_cases h : x = '\n' <;> simp [step, restore, h, List.append_assoc]

def lengths (xs : List Char) :=
  let s := feed {} xs
  s.rows.map List.length ++ if s.tailChars.isEmpty then [] else [s.tailChars.length]

-- All 8-bit patterns of LF and x, followed by an unterminated line.
def exampleInput := ((List.range 256).flatMap fun m =>
  (List.range 8).map fun i => if m.testBit i then '\n' else 'x') ++ ['z']

end JsonLines

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing line trace"
  let expected := (JsonLines.lengths JsonLines.exampleInput).map toString
  for path in paths do
    let lines ← IO.FS.lines path
    unless lines.toList == expected do throw <| IO.userError s!"line mismatch in {path}"
    IO.println s!"{path} matched {lines.size} raw line lengths"
