import Std

namespace PackageBoot

structure Disk where
  installed : Option Nat := none
  enabled : Bool := false
  hooks : Nat := 0
deriving DecidableEq, Repr

-- Model single-package updates with a pre-install availability check.
def update (d : Disk) (version : Nat) (available : Bool) : Disk :=
  if available then {d with installed := some version, hooks := d.hooks + 1} else d

def start (d : Disk) : Option Nat := if d.enabled then d.installed else none

theorem unavailable (d : Disk) (v : Nat) : update d v false = d := rfl
theorem preserveChoice (d : Disk) (v : Nat) (ok : Bool) :
    (update d v ok).enabled = d.enabled := by cases ok <;> rfl
theorem startsNew (d : Disk) (v : Nat) (h : d.enabled = true) :
    start (update d v true) = some v := by simp [start, update, h]

def row (d : Disk) :=
  s!"RBPKG {(d.installed.map toString).getD "-"} {d.enabled.toNat} {d.hooks}"

def expected : List (List String) :=
  let fresh := update {} 1 true
  let active := {fresh with enabled := true}
  let retry := update active 2 false
  let newer := update retry 2 true
  let removed : Disk := {hooks := newer.hooks}
  let service := fun d => ((start d).map fun v => s!"RUSTBOX_SERVICE_PASS {v}").toList
  [[row fresh] ++ service active ++ [row active],
   service active ++ [row active, row retry, row newer],
   service newer ++ [row newer, row removed],
   service removed ++ [row removed]]
end PackageBoot

def main (dirs : List String) : IO Unit := do
  if dirs.isEmpty then throw <| IO.userError "missing boot directory"
  for dir in dirs do
    for (i, expected) in PackageBoot.expected.zipIdx.map Prod.swap do
      let path := s!"{dir}/stage{i+1}.log"
      let lines := (← IO.FS.lines path).toList.map (·.trimAscii.toString)
      let actual := lines.filter fun s => s.startsWith "RBPKG " || s.startsWith "RUSTBOX_SERVICE_PASS "
      unless actual == expected do throw <| IO.userError s!"{path} unexpected transaction order {actual}"
    IO.println s!"{dir} matched four boot histories including unavailable archive and retry"
