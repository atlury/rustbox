-- cmp on equal-length byte streams with a shared prefix and unequal last bytes.
theorem cutoff (p : List UInt8) (x y : UInt8) (h : x ≠ y) (n : Nat) :
    (p ++ [x]).take n = (p ++ [y]).take n ↔ n ≤ p.length := by
  induction p generalizing n with
  | nil => cases n <;> simp [h]
  | cons a rest ih => cases n <;> simp [ih]

-- Independent byte counts for the spellings in tests/qualification/behavior.py.
def casesToCheck : List (String × Option Nat) :=
  [("1kB", some 1000), ("1023", some 1023), ("1K", some 1024), ("1KiB", some 1024),
   ("K", some 1024), ("0x400", some 1024), ("1w", none), ("18446744073709551616", none)]

def expected := casesToCheck.map fun (arg, bound) =>
  let rc := match bound with
    | some n => if n ≤ 1023 then 0 else 1
    | none => 2
  s!"CMP {arg} {rc}"

def main (logs : List String) : IO Unit := do
  unless logs.length == 2 do throw (IO.userError "expected two guest logs")
  for log in logs do
    let chunk := ((← IO.FS.readFile log).splitOn "SUITE_RC ").headD ""
    let lines := chunk.splitOn "\n" |>.map (·.trimAsciiEnd.toString)
    let trace := lines.filter fun l => l.startsWith "CMP " || l.startsWith "BEGIN /" || l.startsWith "END /"
    let profiles := ["full", "compact"].flatMap fun p =>
      [s!"BEGIN /{p}/usr/bin"] ++ expected ++ [s!"END /{p}/usr/bin"]
    unless trace == profiles do
      throw (IO.userError s!"unexpected cmp trace in {log}")
    IO.println s!"{log} matched both cmp traces"
