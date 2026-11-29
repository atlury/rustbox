namespace RustboxCore.Yes

def joinWithSpace : List (List UInt8) → List UInt8
  | [] => []
  | [x] => x
  | x :: rest => x ++ [32] ++ joinWithSpace rest

def buildYesLine (ops : List (List UInt8)) : List UInt8 :=
  match ops with
  | [] => [121, 10]
  | _ => joinWithSpace ops ++ [10]

def repeatList (xs : List UInt8) : Nat → List UInt8
  | 0 => []
  | n + 1 => xs ++ repeatList xs n

def buildYesBuffer (ops : List (List UInt8)) : List UInt8 :=
  let line := buildYesLine ops
  if line.length > 4096 then line
  else
    let repeats := 8192 / line.length
    repeatList line repeats

theorem buildYesLine_nonempty (ops : List (List UInt8)) :
    buildYesLine ops ≠ [] := by
  cases ops with
  | nil => simp [buildYesLine]
  | cons x xs =>
    unfold buildYesLine
    intro h
    have hlen := congrArg List.length h
    simp only [List.length_append, List.length_cons, List.length_nil] at hlen
    omega

theorem length_pos_of_ne_nil {α : Type} (xs : List α) (h : xs ≠ []) : xs.length > 0 := by
  cases xs with
  | nil => contradiction
  | cons _ _ => simp

theorem repeatList_nonempty (xs : List UInt8) (n : Nat) (hxs : xs ≠ []) (hn : n > 0) :
    repeatList xs n ≠ [] := by
  cases n with
  | zero => omega
  | succ k =>
    unfold repeatList
    intro h
    have hlen := congrArg List.length h
    have hxlen : xs.length > 0 := length_pos_of_ne_nil xs hxs
    simp only [List.length_append, List.length_nil] at hlen
    omega

theorem buildYesBuffer_nonempty (ops : List (List UInt8)) :
    buildYesBuffer ops ≠ [] := by
  unfold buildYesBuffer
  dsimp only
  split
  · exact buildYesLine_nonempty ops
  · rename_i hle
    have hpos : (buildYesLine ops).length > 0 :=
      length_pos_of_ne_nil (buildYesLine ops) (buildYesLine_nonempty ops)
    have hle' : (buildYesLine ops).length ≤ 4096 := by omega
    have hrep : 8192 / (buildYesLine ops).length > 0 := by
      exact Nat.div_pos (by omega) hpos
    exact repeatList_nonempty (buildYesLine ops) (8192 / (buildYesLine ops).length)
      (buildYesLine_nonempty ops) hrep

end RustboxCore.Yes
