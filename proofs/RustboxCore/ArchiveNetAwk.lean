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

end RustboxCore.ArchiveNetAwk
