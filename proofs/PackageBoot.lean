import Std

namespace PackageBoot

structure Disk where
  installed : Option Nat := none
  enabled : Bool := false
  hooks : Nat := 0
  admin : Option Nat := none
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

-- Only the administrator changes the local definition or its enablement.
def remove (d : Disk) : Disk := {d with installed := none}
def unit (d : Disk) : Option String :=
  if d.enabled then
    if d.admin.isSome then some "local" else d.installed.map toString
  else none

theorem localSurvives (d : Disk) (v : Nat) (ok : Bool) (i : Nat)
    (h : d.admin = some i) (on : d.enabled = true) :
    unit (update d v ok) = some "local" ∧
    (remove (update d v ok)).admin = some i ∧
    unit (remove {update d v ok with enabled := false}) = none := by
  cases ok <;> simp [unit, update, remove, h, on]

def row (d : Disk) :=
  [s!"RBPKG {(d.installed.map toString).getD "-"} {d.enabled.toNat} {d.hooks}"] ++
    (d.admin.map fun i => s!"RBCONFIG {i}").toList

theorem interrupted (d : Disk) (v : Nat) :
    start (update d v false) = start d ∧ (update d v false).hooks = d.hooks := ⟨rfl, rfl⟩

def service (d : Disk) : List String :=
  match unit d with
  | none => []
  | some "local" => [s!"RUSTBOX_SERVICE_PASS local-{(d.installed.map toString).getD "-"}"]
  | some v => [s!"RUSTBOX_SERVICE_PASS {v}"]

def expected (split : Bool) (admin : Option Nat) : List (String × List String) :=
  let fresh := update {} 1 true
  let enabled := {fresh with enabled := true}
  let active := {enabled with admin}
  let retry := update active 2 false
  let newer := update retry 2 true
  let removed := remove {newer with enabled := false}
  let upgrade := if split then
    [("interrupt", service active ++ row active ++ ["RBHTTP 2 1 0 0", "RBHTTP 2 0 1 0"] ++ row retry),
     ("stage2", service retry ++ row retry ++ ["RBHTTP 2 0 0 1"] ++ row newer)]
    else [("stage2", service active ++ row active ++ row retry ++ row newer)]
  let first := if split then ["RBHTTP 1 1 0 0", "RBHTTP 1 0 0 1"] else []
  [("stage1", first ++ row fresh ++ service enabled ++ row active)] ++ upgrade ++
    [("stage3", service newer ++ row newer ++ row removed),
     ("stage4", service removed ++ row removed)]
end PackageBoot

def main (dirs : List String) : IO Unit := do
  let checkAdmin := dirs.head? == some "--override"
  let dirs := if checkAdmin then dirs.drop 1 else dirs
  if dirs.isEmpty then throw <| IO.userError "missing boot directory"
  for dir in dirs do
    let split ← System.FilePath.pathExists s!"{dir}/interrupt.log"
    let mut admin := none
    if checkAdmin then
      let lines ← IO.FS.lines s!"{dir}/stage1.log"
      let some line := lines.find? (·.trimAscii.toString.startsWith "RBCONFIG ")
        | throw <| IO.userError s!"{dir} missing local definition"
      let some i := (line.trimAscii.toString.drop 9).toString.toNat?
        | throw <| IO.userError s!"{dir} invalid inode"
      if i == 0 then throw <| IO.userError "zero inode"
      admin := some i
    let history := PackageBoot.expected split admin
    for (stage, expected) in history do
      let path := s!"{dir}/{stage}.log"
      let lines := (← IO.FS.lines path).toList.map (·.trimAscii.toString)
      let actual := lines.filter fun s => (split && s.startsWith "RBHTTP ") || s.startsWith "RBCONFIG " || s.startsWith "RBPKG " || s.startsWith "RUSTBOX_SERVICE_PASS "
      unless actual == expected do throw <| IO.userError s!"{path} unexpected transaction order {actual}"
    IO.println s!"{dir} matched {history.length} boot stages including unavailable archive and retry"
