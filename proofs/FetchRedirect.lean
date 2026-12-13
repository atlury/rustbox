import Std

namespace FetchRedirect

-- Count requests seen by the HTTP server. Failed TLS negotiation sends no GET.
inductive Response where
  | forward | reject | handshakeFailure | short | complete
deriving DecidableEq

open Response

def observe : Nat → List Response → Bool × Nat
  | _, [] | _, handshakeFailure :: _ => (false, 0)
  | _, complete :: _ => (true, 1)
  | n+1, forward :: rest =>
    let result := observe n rest
    (result.1, result.2 + 1)
  | _, _ => (false, 1)

theorem bounded (n : Nat) (xs : List Response) : (observe n xs).2 ≤ n + 1 := by
  induction n generalizing xs with
  | zero => cases xs with
    | nil => decide
    | cons r rs => cases r <;> simp [observe]
  | succ n ih => cases xs with
    | nil => simp [observe]
    | cons r rs => cases r <;> simp [observe, ih]

theorem refused (n : Nat) (xs : List Response) :
    observe n (reject :: xs) = (false, 1) := by cases n <;> rfl

theorem skipBody (n : Nat) (xs : List Response) :
    (observe (n+1) (forward :: xs)).1 = (observe n xs).1 := rfl

def batch : List (List Response) :=
  [List.replicate 10 forward ++ [complete], List.replicate 11 forward,
   List.replicate 11 forward ++ [complete], [reject], [reject], [forward, short]]

def expected := (batch ++ batch ++ [[forward, complete], [reject], [reject],
    [forward, handshakeFailure]]).map fun xs =>
  let (publish, count) := observe 10 xs
  s!"{(!publish).toNat} {publish.toNat} {count}"

end FetchRedirect

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing redirect observations"
  for path in paths do
    unless (← IO.FS.lines path).toList == FetchRedirect.expected do
      throw <| IO.userError s!"unexpected download state or request count in {path}"
    IO.println s!"{path} matched 16 redirect outcomes and request counts"
