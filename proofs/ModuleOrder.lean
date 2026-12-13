import Std

/- Independent executable contract for a four-module diamond.
   a needs b and c. Both need d. Either sibling can be loaded first. -/
namespace ModuleOrder

def ready (done : List String) : String → Bool
  | "a" => done.contains "b" && done.contains "c"
  | "b" | "c" => done.contains "d"
  | "d" => true
  | _ => false

def valid (done : List String) : List String → Bool
  | [] => done.length == 4
  | x :: xs => !done.contains x && ready done x && valid (x :: done) xs

theorem first_provider (x : String) (xs : List String)
    (h : valid [] (x :: xs) = true) : x = "d" := by
  simp [valid] at h
  have head := h.1
  unfold ready at head
  split at head <;> simp_all

def check (rows : List String) : Bool :=
  match rows.map (·.splitOn " ") with
  | ("load" :: sequence) :: ("a" :: deps) :: ["b","d"] :: ["c","d"] :: ["d"] :: [] =>
      valid [] sequence && sequence == deps.reverse ++ ["a"]
  | _ => false

example : check ["load d b c a","a c b d","b d","c d","d"] := by native_decide
example : check ["load d c b a","a b c d","b d","c d","d"] := by native_decide
example : check ["load b d c a","a c d b","b d","c d","d"] = false := by native_decide
example : check ["load d b b a","a b b d","b d","c d","d"] = false := by native_decide
end ModuleOrder

def main (files : List String) : IO Unit := do
  if files.isEmpty then throw (IO.userError "expected installed module traces")
  for file in files do
    unless ModuleOrder.check (← IO.FS.lines file).toList do
      throw (IO.userError s!"{file} invalid dependency or load order")
    IO.println s!"{file} passed dependency closure and load order"
