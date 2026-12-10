import Std.Tactic.BVDecide
import Init.Data.List.Sort.Lemmas

namespace RustboxCore.LexerParserGen

/-- Logical class numbers used by mkeccl. Number size denotes the NUL byte. -/
def flexClassKeys (size : Nat) (member : Nat → Bool) : List Nat :=
  (List.range' 1 size).filter fun k => member (if k = size then 0 else k)

theorem flexClassKeys_ordered (size : Nat) (member : Nat → Bool) :
    (flexClassKeys size member).Pairwise (· < ·) := by
  exact List.Pairwise.filter _ (List.pairwise_lt_range' 1)

theorem flexClassKeys_member (size k : Nat) (member : Nat → Bool) :
    k ∈ flexClassKeys size member ↔
      0 < k ∧ k ≤ size ∧ member (if k = size then 0 else k) = true := by
  simp only [flexClassKeys, List.mem_filter, List.mem_range'_1]
  constructor
  · rintro ⟨⟨lo, hi⟩, h⟩
    exact ⟨lo, by omega, h⟩
  · rintro ⟨lo, hi, h⟩
    exact ⟨⟨lo, by omega⟩, h⟩

example : flexClassKeys 256 (fun b => b == 0 || b == 10 || b == 65) = [10, 65, 256] := by decide

/-- Apply an explicit condition list to the active conditions of the enclosing rule block. -/
def flexScope (active : List Nat) : List Nat → List Nat
  | [] => active
  | c :: cs => flexScope (if c ∈ active then active else active ++ [c]) cs

theorem flexScope_mem (i : Nat) (active added : List Nat) :
    i ∈ flexScope active added ↔ i ∈ active ∨ i ∈ added := by
  induction added generalizing active with
  | nil => simp [flexScope]
  | cons c cs ih =>
    simp only [flexScope, ih, List.mem_cons]
    by_cases hc : c ∈ active <;> simp [hc] <;> grind

def flexEquivClassId (raw nclasses : Nat) : Nat :=
  let c := min nclasses 256
  if c = 0 then 1
  else if raw = 0 then 1
  else if raw ≤ c then raw
  else c

theorem flex_equiv_class_bound (raw nclasses : Nat) :
    1 ≤ flexEquivClassId raw nclasses ∧
      flexEquivClassId raw nclasses ≤ max 1 (min nclasses 256) := by
  unfold flexEquivClassId
  dsimp only
  split
  · omega
  · split
    · omega
    · split <;> omega

def flexTblPad8 (n : Nat) : Nat :=
  ((n + 7) / 8) * 8

theorem flex_tbl_pad8_mod (n : Nat) : flexTblPad8 n % 8 = 0 := by
  unfold flexTblPad8
  omega

theorem flex_tbl_pad8_ge (n : Nat) : n ≤ flexTblPad8 n := by
  unfold flexTblPad8
  omega

theorem flex_tbl_pad8_slack (n : Nat) : flexTblPad8 n - n < 8 := by
  unfold flexTblPad8
  omega

def flexNxtSlot (base ec tblLen : Nat) : Option Nat :=
  if base + ec < tblLen then some (base + ec) else none

theorem flex_nxt_slot_in_bounds (base ec tblLen idx : Nat)
    (h : flexNxtSlot base ec tblLen = some idx) :
    idx < tblLen ∧ idx = base + ec := by
  unfold flexNxtSlot at h
  split at h
  · cases h
    exact ⟨‹_›, rfl⟩
  · cases h

/-- Decode a bitmap key back to the signed displacement, including both endpoints. -/
theorem bison_displacement_key (d : BitVec 32) :
    let k := (d <<< 1) ^^^ (d.sshiftRight 31)
    ((k >>> 1) ^^^ -(k &&& 1)) = d := by bv_decide

/-- In an ordered sparse row, checking the first and last slots suffices for
    every intervening signed addition used by the packer. -/
theorem bison_row_extent (d first col last limit : Int)
    (lo : 0 ≤ d + first) (a : first ≤ col) (b : col ≤ last) (hi : d + last < limit) :
    0 ≤ d + col ∧ d + col < limit := by omega

def bisonPackSlot (disp : Int) (sym tblLen : Nat) : Option Nat :=
  let s : Int := disp + (sym : Int)
  if 0 ≤ s ∧ s < (tblLen : Int) then
    some s.toNat
  else
    none

theorem bison_pack_slot_in_bounds (disp : Int) (sym tblLen idx : Nat)
    (h : bisonPackSlot disp sym tblLen = some idx) :
    idx < tblLen := by
  unfold bisonPackSlot at h
  dsimp only at h
  split at h
  · next hcond =>
    cases h
    omega
  · cases h

def bisonConflictRange (head count total : Nat) : Option (Nat × Nat) :=
  if head + count ≤ total then some (head, head + count) else none

theorem bison_conflict_range_in_bounds (head count total lo hi : Nat)
    (h : bisonConflictRange head count total = some (lo, hi)) :
    lo ≤ hi ∧ hi ≤ total := by
  unfold bisonConflictRange at h
  split at h
  · cases h
    omega
  · cases h


/-- A range inside one ASCII case block and its opposite-case range. -/
def flexFoldedRange (lo hi b : BitVec 8) : Bool :=
  (lo ≤ b && b ≤ hi) || ((lo ^^^ 32) ≤ b && b ≤ (hi ^^^ 32))

theorem flexFoldedRange_swap (lo hi b : BitVec 8)
    (h : lo >>> 5 = hi >>> 5) :
    flexFoldedRange lo hi (b ^^^ 32) = flexFoldedRange lo hi b := by
  unfold flexFoldedRange
  bv_decide

example : flexFoldedRange 97 122 65 = true := by decide
example : flexFoldedRange 97 122 49 = false := by decide

/-- M4 attributes a newline to its current line until the next byte is read. -/
private def m4ReadByte (pos : Nat × Bool) (newline : Bool) : Nat × Bool :=
  (pos.1 + pos.2.toNat, newline)

private theorem m4_next_line (bytes : List Bool) (pos : Nat × Bool) :
    let q := bytes.foldl m4ReadByte pos
    q.1 + q.2.toNat = pos.1 + pos.2.toNat + bytes.count true := by
  induction bytes generalizing pos with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons]
    rw [ih]
    cases b <;> simp [m4ReadByte] <;> omega

/-- Bulk consumption defers exactly the last newline, as individual reads do. -/
theorem m4_bulk_line (initial : List Bool) (last : Bool) (pos : Nat × Bool) :
    (initial ++ [last]).foldl m4ReadByte pos =
      (pos.1 + pos.2.toNat + ((initial ++ [last]).count true - last.toNat), last) := by
  simp only [List.foldl_append, List.foldl_cons, List.foldl_nil, m4ReadByte]
  rw [m4_next_line]
  cases last <;> simp

/-- Matching across an expansion boundary can discard exactly the matched chunk.
    The remaining visible input ends at the next builtin token or EOF. -/
theorem m4_delimiter_step (delimiter chunk rest : List UInt8) :
    delimiter <+: chunk ++ rest ↔
      if delimiter.length ≤ chunk.length then delimiter <+: chunk
      else chunk <+: delimiter ∧ delimiter.drop chunk.length <+: rest := by
  split
  next shorter =>
    exact ⟨fun h => List.prefix_of_prefix_length_le h (List.prefix_append ..) shorter,
      List.prefix_append_of_prefix⟩
  next longer =>
    constructor
    · intro h
      have first := List.prefix_of_prefix_length_le (List.prefix_append chunk rest) h
        (Nat.le_of_lt (Nat.lt_of_not_ge longer))
      exact ⟨first, List.prefix_self_append_iff.mp
        ((List.prefix_iff_eq_append.mp first).symm ▸ h : chunk ++ delimiter.drop chunk.length <+: chunk ++ rest)⟩
    · rintro ⟨first, remaining⟩
      simpa only [List.prefix_iff_eq_append.mp first] using
        (List.prefix_self_append_iff.mpr remaining : chunk ++ delimiter.drop chunk.length <+: chunk ++ rest)

/-- M4 checks the direct name, then the command-line directories, then M4PATH.
    Searching the combined path preserves the first hit, even with duplicates. -/
theorem m4_include_search {Path Data : Type} (read : Path → Option Data)
    (direct : Path) (cli env : List Path) :
    (direct :: (cli ++ env)).findSome? read =
      (read direct).orElse (fun _ => (cli.findSome? read).orElse (fun _ => env.findSome? read)) := by
  cases h : read direct <;> simp [List.findSome?_append, h]

/-- M4 accumulates decimal parameter indices with saturating multiplication and addition. -/
theorem m4_parameter_digits (limit start : Nat) (digits : List Nat) :
    digits.foldl (fun n d => min limit (min limit (n * 10) + d)) (min limit start) =
      min limit (digits.foldl (fun n d => n * 10 + d) start) := by
  induction digits generalizing start with
  | nil => rfl
  | cons digit rest ih =>
    simp only [List.foldl_cons]
    have step : min limit (min limit (min limit start * 10) + digit) =
        min limit (start * 10 + digit) := by omega
    rw [step, ih]

/-- Bytes already written and bytes still buffered after appending a frozen-record field. -/
def m4FrozenAppend {α : Type} (limit : Nat) (written buf part : List α) : List α × List α :=
  if part.length > limit - buf.length then
    if part.length ≥ limit then (written ++ buf ++ part, [])
    else (written ++ buf, part)
  else (written, buf ++ part)

theorem m4_frozen_append_preserves_bytes {α : Type} (limit : Nat) (written buf part : List α)
    (bounded : buf.length ≤ limit) :
    let next := m4FrozenAppend limit written buf part
    next.1 ++ next.2 = written ++ buf ++ part ∧ next.2.length ≤ limit := by
  unfold m4FrozenAppend
  split
  · split <;> simp_all <;> omega
  · simp [List.append_assoc]
    omega

/-- A complete m4 dump skips empty stacks in an already name-ordered macro table. -/
theorem m4_dump_table_order {Name Def : Type} (le : Name → Name → Bool)
    (table : List (Name × List Def))
    (ordered : table.Pairwise (fun a b => le a.1 b.1 = true)) :
    let live := table.filter (fun entry => !entry.2.isEmpty)
    live.mergeSort (fun a b => le a.1 b.1) = live := by
  apply List.mergeSort_of_pairwise
  exact List.Pairwise.filter _ ordered

/-- None denotes a nonterminal and zero denotes a token without declared precedence. -/
def bisonDefaultPrec (rhs : List (Option Nat)) : Option Nat :=
  (rhs.reverse.findSome? id).filter (· != 0)

theorem bison_last_terminal (beforeTokens : List (Option Nat)) (prec trailing : Nat) :
    bisonDefaultPrec (beforeTokens ++ [some prec] ++ List.replicate trailing none) =
      (some prec).filter (· != 0) := by
  simp [bisonDefaultPrec, List.findSome?_append]

/-- In a group of canonical LR states with a common LR(0) core, looking up
    each kernel by state number selects the same first match as keeping copies
    of all kernels beside their state numbers. The lookup may also miss. -/
theorem bison_kernel_lookup {K : Type} (kernel : Nat → K) (accept : K → Bool)
    (ids : List Nat) :
    ((ids.map fun i => (kernel i, i)).find? (fun p => accept p.1)).map Prod.snd =
      ids.find? (fun i => accept (kernel i)) := by
  induction ids with
  | nil => rfl
  | cons i ids ih =>
    cases h : accept (kernel i) <;> simp only [List.map_cons, List.find?, h] <;> first | exact ih | rfl

/-- Prepending accept rules preserves the referenced user rule at the shifted index. -/
theorem bison_midrule_rebase {α : Type} (accepts rules : List α) (r : Nat) :
    (accepts ++ rules)[accepts.length + r]? = rules[r]? := by
  rw [List.getElem?_append_right (by omega)]
  simp

/-- At a query no greater than the next midrule key, the cursor agrees with lookup. -/
theorem bison_midrule_head {α : Type} (key : α → Nat) (next : α) (rest : List α)
    (q : Nat) (pending : q ≤ key next) (ordered : ∀ x ∈ rest, key next < key x) :
    (next :: rest).find? (fun x => key x == q) =
      (if key next = q then some next else none) := by
  by_cases hit : key next = q
  · simp [List.find?, hit]
  · have miss : rest.find? (fun x => key x == q) = none := by
      apply List.find?_eq_none.mpr
      intro x hx
      simpa using Nat.ne_of_gt (Nat.lt_of_le_of_lt pending (ordered x hx))
    simp [List.find?, hit, miss, beq_eq_false_iff_ne.mpr hit]

/-- Fix one nonterminal. Its enabled transition in each source row, if any,
    is placed at the front of its range as the rows are visited backwards. -/
theorem bison_goto_order {Row Edge : Type} (pick : Row → Option Edge) (rows : List Row) :
    rows.reverse.foldl (fun acc row =>
      match pick row with | none => acc | some edge => edge :: acc) [] = rows.filterMap pick := by
  rw [List.foldl_reverse]
  induction rows with
  | nil => rfl
  | cons row rest ih =>
    cases h : pick row <;> simp [List.foldr, h, ih]

/-- One edge consumes one free position in its symbol's allocated range. -/
theorem bison_goto_slot (base count free : Nat) (work : 0 < free) (fits : free ≤ count) :
    base ≤ base + free - 1 ∧ base + free - 1 < base + count ∧
    base + free - 1 = base + (free - 1) := by omega

/-- Indexing from a state's first lookahead selects exactly its local
    reduction row, including after any number of states with no lookaheads. -/
theorem bison_lookahead_index {A : Type} (before after : List (List A)) (row : List A)
    (i : Nat) (valid : i < row.length) :
    ((before ++ row :: after).flatten)[before.flatten.length + i]? = row[i]? := by
  rw [List.flatten_append, List.flatten_cons, List.getElem?_append_right (by omega)]
  simp only [Nat.add_sub_cancel_left]
  exact List.getElem?_append_left valid

/-- With a bounded buffer and machine-word saturation, an over-limit read
    consumes precisely the first excess byte. Every accepted read fits. -/
theorem bison_grammar_read (used limit wordMax chunk n : Nat) (ok : used ≤ limit)
    (read : n ≤ min chunk (min wordMax (limit - used + 1))) :
    (n ≤ limit - used → used + n ≤ limit) ∧
    (limit - used < n → used + n = limit + 1) := by
  have := Nat.le_trans read (Nat.min_le_right _ _)
  have := Nat.le_trans this (Nat.min_le_right _ _)
  omega

/-- Byte columns restart at one after LF, including in CRLF source files. -/
def fixitStep (p : Nat × Nat) (b : UInt8) : Nat × Nat :=
  if b = 10 then (p.1 + 1, 1) else (p.1, p.2 + 1)

def fixitBefore (p q : Nat × Nat) : Bool :=
  decide (p.1 < q.1 ∨ (p.1 = q.1 ∧ p.2 < q.2))

def skipFixit (stop pos : Nat × Nat) : List UInt8 → List UInt8
  | [] => []
  | b :: bs => if fixitBefore pos stop then skipFixit stop (fixitStep pos b) bs else b :: bs

private theorem before_fold (bs : List UInt8) (p q : Nat × Nat) (h : fixitBefore p q) :
    fixitBefore p (bs.foldl fixitStep q) := by
  induction bs generalizing q with
  | nil => exact h
  | cons b bs ih =>
    apply ih
    simp [fixitBefore] at h ⊢
    unfold fixitStep
    split <;> simp <;> omega

/-- The byte cursor removes precisely the half-open span, regardless of the
    final column's relation to the starting column. -/
theorem skipFixit_suffix (span suffix : List UInt8) (pos : Nat × Nat) :
    skipFixit (span.foldl fixitStep pos) pos (span ++ suffix) = suffix := by
  induction span generalizing pos with
  | nil => cases suffix <;> simp [skipFixit, fixitBefore]
  | cons b bs ih =>
    have h : fixitBefore pos (bs.foldl fixitStep (fixitStep pos b)) := by
      apply before_fold
      unfold fixitBefore fixitStep
      split <;> simp
    simpa [skipFixit, h] using ih (fixitStep pos b)

-- The installed-app regression in tests/bison_update.py starts at byte 9.
example : skipFixit (2, 4) (1, 9) ("%name-prefix\n\"x\" %token A".toUTF8.data.toList) =
    " %token A".toUTF8.data.toList := by decide

end RustboxCore.LexerParserGen
