namespace RustboxCore.ArchiveNetAwk

def ustarPadBlocks (n : Nat) : Nat :=
  ((n + 511) / 512) * 512

def httpRangeEnd (start stop len : Nat) : Nat :=
  if len == 0 || start >= len then 0 else Nat.min stop (len - 1)

def awkSubstrSpan (pos reqLen strLen : Nat) : Nat × Nat :=
  let off := if pos <= 1 then 0 else Nat.min (pos - 1) strLen
  let avail := strLen - off
  let take := Nat.min reqLen avail
  (off, take)

theorem ustar_pad_ge (n : Nat) : n ≤ ustarPadBlocks n := by
  unfold ustarPadBlocks
  have h1 : n + 511 < ((n + 511) / 512 + 1) * 512 := by
    have hmod := Nat.mod_lt (n + 511) (by decide : 0 < 512)
    have hdiv := Nat.div_add_mod (n + 511) 512
    omega
  omega

theorem ustar_pad_aligned (n : Nat) : ustarPadBlocks n % 512 = 0 := by
  unfold ustarPadBlocks
  exact Nat.mul_mod_left _ _

theorem ustar_padding_lt_block (n : Nat) : ustarPadBlocks n < n + 512 := by
  unfold ustarPadBlocks
  have h := Nat.div_mul_le_self (n + 511) 512
  omega

theorem ustar_pad_zero : ustarPadBlocks 0 = 0 := by
  decide

theorem http_range_end_lt_len (start stop len : Nat) (hlen : 0 < len) :
    httpRangeEnd start stop len < len := by
  unfold httpRangeEnd
  by_cases hcond : (len == 0 || decide (start ≥ len)) = true
  · simp [hcond, hlen]
  · simp [hcond]
    exact Nat.lt_of_le_of_lt (Nat.min_le_right _ _) (Nat.sub_lt hlen (by decide))

theorem http_range_count_le_len (start stop len : Nat) :
    (if len == 0 || start >= len || start > httpRangeEnd start stop len then 0
     else httpRangeEnd start stop len - start + 1) ≤ len := by
  unfold httpRangeEnd
  by_cases hzero : len = 0
  · subst hzero
    simp
  · have hlen : 0 < len := Nat.pos_of_ne_zero hzero
    by_cases hge : start ≥ len
    · simp [hge]
    · have hle : Nat.min stop (len - 1) ≤ len - 1 := Nat.min_le_right _ _
      simp [hzero, hge]
      split <;> omega

theorem awk_substr_in_bounds (pos reqLen strLen : Nat) :
    let (off, take) := awkSubstrSpan pos reqLen strLen
    off + take ≤ strLen := by
  unfold awkSubstrSpan
  dsimp only
  have hle : Nat.min reqLen (strLen - if pos ≤ 1 then 0 else Nat.min (pos - 1) strLen) ≤
      strLen - if pos ≤ 1 then 0 else Nat.min (pos - 1) strLen := Nat.min_le_right _ _
  by_cases hpos : pos ≤ 1
  · simp [hpos] at hle ⊢
    exact hle
  · have hmin : Nat.min (pos - 1) strLen ≤ strLen := Nat.min_le_right _ _
    simp [hpos] at hle ⊢
    omega

/-- In AWK's default array sort, numbers precede strings and strings precede
subarrays. Comparisons inside a class can include the original index as a tie-break. -/
def awkSortLE (rank : α → Nat) (within : α → α → Prop) (a b : α) : Prop :=
  rank a < rank b ∨ (rank a = rank b ∧ within a b)

theorem awkSortLE_trans (rank : α → Nat) (within : α → α → Prop)
    (h : ∀ a b c, rank a = rank b → rank b = rank c → within a b → within b c → within a c)
    {a b c : α} (ab : awkSortLE rank within a b) (bc : awkSortLE rank within b c) :
    awkSortLE rank within a c := by
  rcases ab with less | ⟨eq, same⟩ <;> rcases bc with less' | ⟨eq', same'⟩
  · exact Or.inl (Nat.lt_trans less less')
  · exact Or.inl (eq' ▸ less)
  · exact Or.inl (eq ▸ less')
  · exact Or.inr ⟨eq.trans eq', h _ _ _ eq eq' same same'⟩

theorem awkSortLE_total (rank : α → Nat) (within : α → α → Prop)
    (h : ∀ a b, rank a = rank b → within a b ∨ within b a) (a b : α) :
    awkSortLE rank within a b ∨ awkSortLE rank within b a := by
  rcases Nat.lt_trichotomy (rank a) (rank b) with less | eq | greater
  · exact Or.inl (Or.inl less)
  · rcases h a b eq with ab | ba
    · exact Or.inl (Or.inr ⟨eq, ab⟩)
    · exact Or.inr (Or.inr ⟨eq.symm, ba⟩)
  · exact Or.inr (Or.inl greater)

/-- Model ordinary AWK output followed by the output of synchronously closed pipes. -/
inductive AwkOutput where
  | print (bytes : List UInt8)
  | closePipe (childOutput : List UInt8)

private def awkOutputStep (state : List UInt8 × List UInt8) :
    AwkOutput → List UInt8 × List UInt8
  | .print bytes => (state.1, state.2 ++ bytes)
  | .closePipe bytes => (state.1 ++ state.2 ++ bytes, [])

private def awkOutputBytes : AwkOutput → List UInt8
  | .print bytes | .closePipe bytes => bytes

theorem awkOutput_preserves_order (events : List AwkOutput) (written pending : List UInt8) :
    let finalState := events.foldl awkOutputStep (written, pending)
    finalState.1 ++ finalState.2 = written ++ pending ++ events.flatMap awkOutputBytes := by
  induction events generalizing written pending with
  | nil => simp
  | cons event rest ih =>
    cases event <;> simp [awkOutputStep, awkOutputBytes, List.foldl, ih, List.append_assoc]

/-- The observable resume check uses the opened regular file's two 64-bit identifiers.
    An inode number can be reused after unlink. -/
def awkResumeOffset (savedDev savedIno dev ino : UInt64) (offset : Int64) : Option Int64 :=
  if savedDev == dev && savedIno == ino then some offset else none

theorem awk_resume_offset_iff (savedDev savedIno dev ino : UInt64) (saved result : Int64) :
    awkResumeOffset savedDev savedIno dev ino saved = some result ↔
      savedDev = dev ∧ savedIno = ino ∧ saved = result := by
  by_cases hd : savedDev = dev <;> by_cases hi : savedIno = ino <;>
    simp [awkResumeOffset, hd, hi]

/-- Count GCC-style first-use guards for one array key. An absent AWK element
    compares equal to numeric zero. The successful branch stores one. -/
def countFirstUse (key : Nat) : Option Nat → List Nat → Nat
  | _, [] => 0
  | value, x :: xs =>
    if x = key ∧ value.getD 0 = 0 then 1 + countFirstUse key (some 1) xs
    else countFirstUse key value xs

theorem countFirstUse_once (key : Nat) (value : Option Nat) (xs : List Nat) :
    countFirstUse key value xs = (if value.getD 0 = 0 ∧ key ∈ xs then 1 else 0) := by
  induction xs generalizing value with
  | nil => simp [countFirstUse]
  | cons x xs ih =>
    rw [countFirstUse]
    by_cases hit : x = key
    · subst x
      by_cases zero : value.getD 0 = 0 <;> simp [zero, ih]
    · simp [hit, Ne.symm hit, ih]

end RustboxCore.ArchiveNetAwk
