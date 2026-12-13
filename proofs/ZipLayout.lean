import Std

-- For the writer's ZIP32 format, no local extras or comments, and a
-- signed data descriptor only for nonempty payloads.
def nextOffset (off name size descriptor : Nat) :=
  off + 30 + name + size + descriptor

theorem within (off name size descriptor central i : Nat)
    (fits : nextOffset off name size descriptor ≤ central) (member : i < size) :
    off ≤ off + 30 + name + i ∧ off + 30 + name + i < central := by
  unfold nextOffset at fits
  omega

def check (bytes : ByteArray) : Option Nat := do
  let get := fun (i n : Nat) => Id.run do
    let mut out := 0
    for j in [0:n] do
      out := out + (bytes[i+j]?.getD 0).toNat * 256^j
    return out
  let word := fun i => get i 2
  let long := fun i => get i 4
  let endPos := bytes.size - 22
  guard (bytes.size ≥ 22 && long endPos == 0x06054b50 && word (endPos+20) == 0)
  let first := long (endPos+16)
  let count := word (endPos+10)
  guard (first + long (endPos+12) == endPos && count > 0 && count == word (endPos+8))
  let mut c := first
  let mut p := 0
  for _ in [0:count] do
    guard (c+46 ≤ endPos && long c == 0x02014b50 && long (c+42) == p)
    let n := word (c+28)
    let size := long (c+20)
    let expanded := long (c+24)
    let desc := if expanded == 0 then 0 else 16
    let next := nextOffset p n size desc
    guard (n > 0 && next ≤ first && c+46+n ≤ endPos && long p == 0x04034b50)
    guard (bytes.extract (p+4) (p+14) == bytes.extract (c+6) (c+16))
    guard (word (p+26) == n && word (p+28) == 0 && long (c+30) == 0)
    guard (bytes.extract (p+30) (p+30+n) == bytes.extract (c+46) (c+46+n))
    guard ((word (p+6)).testBit 3 == (desc != 0))
    if desc != 0 then
      guard (long (next-16) == 0x08074b50)
      guard (bytes.extract (next-12) next == bytes.extract (c+16) (c+28))
    else
      guard (size == 0 && long (c+16) == 0)
    c := c + 46 + n
    p := next
  guard (p == first && c == endPos)
  return count

def main (paths : List String) : IO Unit := do
  if paths.isEmpty then throw <| IO.userError "missing ZIP files"
  for path in paths do
    let bytes ← IO.FS.readBinFile path
    let some count := check bytes | throw <| IO.userError s!"bad layout {path}"
    let changed := bytes.set! (bytes.size-6) (bytes[bytes.size-6]! ^^^ 1)
    unless (check changed).isNone do throw <| IO.userError "accepted altered directory offset"
    IO.println s!"{path} passed {count} records and refused changed directory offset"
