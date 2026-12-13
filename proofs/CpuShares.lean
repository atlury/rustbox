import Std

namespace CpuShares

-- The available CPU time already includes guest ticks.
theorem account (u n s i w irq soft st g gn : Nat) (h : g+gn ≤ u+n) :
    (u+n-(g+gn)) + (s+irq+soft) + i + w + st + (g+gn) =
    u+n+s+i+w+irq+soft+st := by omega

def pct (x total : Nat) := (100*x + total/2) / total

theorem nearest (x total : Nat) (h : 0 < total) :
    200*x ≤ 2*(total*pct x total) + total ∧
    2*(total*pct x total) ≤ 200*x + total := by
  unfold pct
  have := Nat.div_add_mod (100*x + total/2) total
  have := Nat.mod_lt (100*x + total/2) h
  omega

theorem six (a b c d e f t : Nat) (pos : 0 < t) (sum : a+b+c+d+e+f = t) :
    let n := pct a t + pct b t + pct c t + pct d t + pct e t + pct f t
    97 ≤ n ∧ n ≤ 103 := by
  intro n
  have ha := nearest a t pos
  have hb := nearest b t pos
  have hc := nearest c t pos
  have hd := nearest d t pos
  have he := nearest e t pos
  have hf := nearest f t pos
  have scaled : t*97 ≤ t*n ∧ t*n ≤ t*103 := by
    unfold n
    simp only [Nat.mul_add, Nat.mul_comm t 97, Nat.mul_comm t 103]
    omega
  exact ⟨Nat.le_of_mul_le_mul_left scaled.1 pos,Nat.le_of_mul_le_mul_left scaled.2 pos⟩

-- Counters are reset to the current snapshot even when a tick regresses.
theorem two_intervals (a b c : Nat) (ab : a ≤ b) (bc : b ≤ c) :
    (b - a) + (c - b) = c - a := by omega

theorem reset (a b c : Nat) (ab : b < a) :
    (b - a) + (c - b) = c - b := by omega

end CpuShares

-- Consume complete reports from the installed commands.
def main (paths : List String) : IO Unit := do
  let series := paths.head? == some "--series"
  let files := if series then paths.drop 1 else paths
  if files.isEmpty then throw <| IO.userError "missing vmstat output"
  for path in files do
    let lines := (← IO.FS.readFile path).trimAscii.toString.splitOn "\n"
    let rows ← if series then do
        unless lines.length == 4 do throw <| IO.userError "expected four samples"
        pure lines
      else do
        let [_,_,data] := lines | throw <| IO.userError "expected one report"
        pure [data]
    for data in rows do
      let some fields := ((data.splitOn " ").filter (· != "")).mapM String.toNat?
        | throw <| IO.userError "invalid counter"
      let p := fields.drop 12
      unless p.length == 6 && 97 ≤ p.sum && p.sum ≤ 103 && p.all (· ≤ 100) do
        throw <| IO.userError s!"invalid CPU shares in {path}"
    IO.println s!"{path} passed {rows.length} reports"
