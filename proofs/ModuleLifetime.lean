import Std

namespace ModuleLifetime

-- One shared provider and two independently requested consumers.
structure Loaded where
  fat : Bool := false
  msdos : Bool := false
  vfat : Bool := false
deriving DecidableEq, Repr

inductive Action where
  | loadM | loadV | dropM | dropV | dropF
deriving DecidableEq, Repr

open Action

def closed (s : Loaded) := (s.msdos || s.vfat) → s.fat = true

def step (s : Loaded) : Action → Bool × Loaded
  | loadM => (true, {s with fat := true, msdos := true})
  | loadV => (true, {s with fat := true, vfat := true})
  | dropM => (s.msdos, {s with msdos := false})
  | dropV => (s.vfat, {s with vfat := false})
  | dropF => if s.msdos || s.vfat then (false, s) else (s.fat, {s with fat := false})

theorem preserves (s : Loaded) (a : Action) (h : closed s) :
    closed (step s a).2 := by
  rcases s with ⟨f,m,v⟩
  cases a <;> cases m <;> cases v <;> simp_all [closed, step]

theorem failed_unchanged (s : Loaded) (a : Action) (h : (step s a).1 = false) :
    (step s a).2 = s := by
  rcases s with ⟨f,m,v⟩
  cases a <;> cases m <;> cases v <;> simp_all [step]

theorem held (s : Loaded) (h : s.msdos || s.vfat) :
    step s dropF = (false, s) := by simp [step, h]

def command : Action → String
  | loadM => "modprobe msdos"
  | loadV => "modprobe vfat"
  | dropM => "rmmod msdos"
  | dropV => "rmmod vfat"
  | dropF => "rmmod fat"

def row (cmd : String) (ok : Bool) (s : Loaded) : String :=
  s!"RBMOD {cmd} {ok.toNat} {s.fat.toNat} {s.msdos.toNat} {s.vfat.toNat}"

def history (s : Loaded) : List Action → List String
  | [] => []
  | a :: rest =>
    let (ok, after) := step s a
    row (command a) ok after :: history after rest

def boot := (step (step {} loadV).2 loadM).2
def basic := [dropF, dropV, dropF, dropM, dropF, loadM, loadV, loadM, dropM, dropV, dropF]
def matrix := basic ++
  [dropF, dropM, dropV, loadV, loadV, dropF, dropM, loadM, loadV, dropV,
   loadM, dropV, dropM, dropM, dropV, loadM, dropM, loadV, dropV, dropF]

def visits (s : Loaded) : List Action → List (Loaded × Action)
  | [] => []
  | a :: rest => (s,a) :: visits (step s a).2 rest

theorem complete (f m v : Bool) (a : Action) :
    closed ⟨f,m,v⟩ → (⟨f,m,v⟩,a) ∈ visits boot matrix := by
  unfold closed
  cases f <;> cases m <;> cases v <;> cases a <;> decide +kernel

def expected (full : Bool) : List String :=
  row "init both" true boot :: history boot (if full then matrix else basic)
end ModuleLifetime

def main (paths : List String) : IO Unit := do
  let full := paths.head? == some "--matrix"
  let paths := if full then paths.drop 1 else paths
  if paths.isEmpty then throw (IO.userError "expected guest logs")
  for path in paths do
    let rows := (← IO.FS.lines path).toList.map (·.trimAscii.toString)
    let observed := rows.filter (·.startsWith "RBMOD ")
    unless observed == ModuleLifetime.expected full do
      throw (IO.userError s!"{path} unexpected module history {observed}")
    IO.println s!"{path} matched {observed.length} states and command results"
