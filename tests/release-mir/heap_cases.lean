-- Append to the generated Huffman model. Serialize the initial weights
-- and every final slot, including sentinel and stale tail after a pop.
open Checked

-- Cache intermediate heaps during replay. Evaluating a function-valued
-- heap separately at each slot would reconstruct all previous heaps.
def cache (h : Slots) (n : Nat) : Unit × Slots :=
  let a := Array.ofFn (fun i : Fin (n+1) => h i)
  ((), fun i => if e : i < a.size then a[i] else h i)

@[simp] theorem cache_eq (h : Slots) (n : Nat) : (cache h n).2 = h := by
  funext i; simp [cache]

def build (w h : Slots) : Nat → Unit × Slots
  | 0 => ((), h)
  | n+1 => cache (rise w (build w h n).2 (n+1) (n+1)) (n+1)

def tree (w h t : Slots) (p : Nat) : Nat → Nat × Slots
  | 0 => (w (h 1), t)
  | n+1 =>
    let r := (cache (pop w h (n+1)) (n+2)).2
    let s := (cache (pop w r n) (n+1)).2
    let v := write w p (pack (w (h 1)) (w (r 1)))
    let links := write (write t (h 1) p) (r 1) p
    tree v (cache (rise v s (n+1) p) (n+1)).2 links (p+1) n

theorem replay (w h t : Slots) (p n : Nat) :
    tree w (build w h (n+1)).2 t p n = finish w (seed w h (n+1)) t p n := by
  have init (k) : (build w h k).2 = seed w h k := by
    induction k with
    | zero => rfl
    | succ k ih => simp [build, seed, ih]
  simp only [init]
  clear init
  generalize seed w h (n+1) = slots
  induction n generalizing w slots t p with
  | zero => rfl
  | succ n ih => simp only [tree, finish, cache_eq, ih]

-- Avoid evaluating nested functional table updates during replay.
def replayTable (xs : List Nat) :=
  List.zipWith entry xs (emit (firstAt (fun l => xs.count l)) xs)

theorem replayTable_eq (xs : List Nat) : replayTable xs = codeTable xs := by
  have eq : histogram xs (fun _ => 0) = fun l => xs.count l := by
    funext l; simp [histCount]
  rw [codeTable, makeCodes, eq]; rfl

def main (args : List String) : IO Unit := do
  let [dest] := args | throw (IO.userError "expected output path")
  let mut cases := ByteArray.empty
  for n in [1:11] do
    for code in [:3^n] do
      let weight := fun i => if i = 0 then 0 else 1 + (code / 3^(i-1)) % 3
      for op in [:2] do
        let endSlot := n-1+op
        if (List.range endSlot).all (fun j => weight ((j+1)/2) ≤ weight (j+1)) then
          let out := if op = 0 then rise weight id n n else pop weight id (n-1)
          cases := (cases.push n.toUInt8).push op.toUInt8
          for i in [1:n+1] do cases := cases.push (weight i).toUInt8
          for i in [:n+1] do cases := cases.push (out i).toUInt8
  -- Test the full vector, including retries and the maximum alphabet.
  -- Poison all non-root links so a missing write cannot read a benign zero.
  for n in (List.range' 2 63 ++ [258]) do
    let f i := if n = 258 then 0 else 2^((i-1)%32)
    let init i := if i = 2*n-1 then 0 else 65535
    for k in [:33] do
      let w := leaves f k
      let (key, links) := tree w (build w (fun _ => 0) n).2 init (n+1) (n-1)
      if key%256 ≤ 17 then
        for word in replayTable (output links (n-1)) do
          for shift in [24, 16, 8, 0] do cases := cases.push (word >>> shift).toUInt8
        break
  IO.FS.writeBinFile dest cases
