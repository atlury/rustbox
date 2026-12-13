import Std

namespace M4

-- A successful wait distinguishes normal exit from signal termination.
inductive Child where
  | exited (code : Fin 256)
  | signaled (sig : Fin 65) (positive : 0 < sig.val)

def sysval : Child → Nat
  | .exited c => c.val
  | .signaled s _ => 256 * s.val

theorem distinguish (code : Fin 256) (sig : Fin 65) (h : 0 < sig.val) :
    sysval (.exited code) < sysval (.signaled sig h) := by
  simp only [sysval]
  omega

-- An empty match at each byte boundary inserts a marker and consumes
-- exactly one byte until the final boundary, where it stops.
def insert : List Char → List Char
  | [] => ['_']
  | c :: cs => '_' :: c :: insert cs

theorem insertLength (xs : List Char) :
    (insert xs).length = 2 * xs.length + 1 := by
  induction xs with
  | nil => rfl
  | cons c xs ih => simp [insert, ih]; omega

theorem preserve (xs : List Char) :
    (insert xs).filter (· != '_') = xs.filter (· != '_') := by
  induction xs with
  | nil => rfl
  | cons c xs ih => simp [insert, List.filter_cons, ih]

-- At EOF stdout is followed by positive diversions in increasing order.
-- Within each diversion the input order must be preserved.
def drain (a b : Nat) : String :=
  let events := [(a, 'A'), (b, 'B'), (0, 'C')]
  String.ofList ((List.range 4).flatMap fun d =>
    (events.filter (fun e => e.1 == d)).map Prod.snd)

theorem stable (a b : Fin 4) :
    drain a b = (if a = 0 then (if b = 0 then "ABC" else "ACB")
      else if b = 0 then "BCA" else if a ≤ b then "CAB" else "CBA") := by
  revert a b
  decide

def trace : List String := Id.run do
  let mut rows := []
  for name in ["syscmd", "esyscmd"] do
    for code in ([0, 1, 2, 126, 127, 128, 129, 137, 191, 255] : List (Fin 256)) do
      rows := s!"{name} {code.val} 0 {sysval (.exited code)}" :: rows
  for n in [:9] do
    for k in [:5] do
      -- The Emacs expression a\\{k\\} contains literal braces.
      rows := s!"interval {n} {k} 0 -1" :: rows
    let out := String.ofList (insert (List.replicate n 'a'))
    rows := s!"empty {n} 0 {out}" :: rows
  for a in [:4] do
    for b in [:4] do
      rows := s!"diversion {a} {b} 0 {drain a b}" :: rows
  return rows.reverse

end M4

def main (args : List String) : IO Unit := do
  if args.isEmpty then throw (IO.userError "expected tests/m4.py trace files")
  for path in args do
    let rows ← IO.FS.lines path
    if rows.size != M4.trace.length then throw (IO.userError s!"{path} has incorrect row count")
    for got in rows, expected in M4.trace do
      if got != expected then throw (IO.userError s!"expected {expected}, got {got}")
    IO.println s!"{path} passed {rows.size} executable checks"
