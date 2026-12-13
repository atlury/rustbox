import Std

-- The pinned child was launched with all five namespaces distinct.
def joined (parent child : Nat) (selected : Bool) :=
  if selected then child else parent

theorem exactChange (parent child : Nat) (selected : Bool) (different : parent ≠ child) :
    joined parent child selected ≠ parent ↔ selected = true := by
  cases selected <;> simp [joined, Ne.symm different]

def unpack (s : String) : IO (Array Nat) := do
  let some ids := ((s.drop 1 |>.dropEnd 1).toString.splitOn ", ").mapM String.toNat?
    | throw <| IO.userError "invalid namespace inode"
  unless ids.length == 5 && ids.all (· != 0) do throw <| IO.userError "missing inode"
  return ids.toArray

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing serial log"
  for path in paths do
    let rows := (← IO.FS.lines path).filter (·.startsWith "RBNS ")
    unless rows.size == 64 do throw <| IO.userError s!"incomplete log {rows.size}"
    let parent ← unpack (rows[0]!.trimAscii.dropPrefix "RBNS parent ").toString
    let child ← unpack (rows[1]!.trimAscii.dropPrefix "RBNS child ").toString
    let flags := #["m","u","i","n","C"]
    for mask in [1:32] do
      let opts := "-" ++ String.join ((List.range 5).filterMap fun i => if mask.testBit i then some flags[i]! else none)
      for mode in ["join","create"] do
        let key := s!"RBNS {mode} {opts} "
        let #[row] := rows.filter (·.startsWith key)
          | throw <| IO.userError s!"expected exactly one {key}"
        let result ← unpack (row.trimAscii.dropPrefix key).toString
        for i in [0:5] do
          let a := parent[i]!
          let b := child[i]!
          let c := result[i]!
          let selected := mask.testBit i
          unless a != b && (c != a) == selected &&
              (mode != "join" || c == joined a b selected) do
            throw <| IO.userError s!"unexpected {flags[i]!} identity for {key}"
    IO.println s!"{path} passed 62 namespace selections"
