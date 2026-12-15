open Checked

def main (args : List String) : IO Unit := do
  let [dest] := args | throw (IO.userError "expected destination")
  let mut cases := ByteArray.empty
  for a in [3:259] do
    for n in [1,49,50,51,199,200,599,600,1199,1200,2399,2400,2401,900001] do
      if n > 2401 && a != 3 && a != 258 then continue
      let mut f := Array.replicate a 0
      let mut x := a.toUInt32
      for _ in [1:n] do
        x := x*1664525+1013904223
        f := f.modify ((x.toNat/256)%(a-1)) (·+1)
      f := f.set! (a-1) 1
      let t := 2 + ([200,600,1200,2400].filter (· ≤ n)).length
      for row in seed t t 0 f.toList do
        for s in [:a] do cases := cases.push (row s).toUInt8
  IO.FS.writeBinFile dest cases
