import Init.Data.List.Sort.Lemmas

namespace RustboxCore.IndexSort

private def leKey (key : Nat → Nat) (a b : Nat) := decide (key a ≤ key b)

def sortIndices (key : Nat → Nat) (xs : List Nat) := xs.mergeSort (leKey key)

private theorem trans (key : Nat → Nat) (a b c : Nat) :
    leKey key a b → leKey key b c → leKey key a c := by
  simpa [leKey] using (Nat.le_trans (n := key a) (m := key b) (k := key c))

private theorem total (key : Nat → Nat) (a b : Nat) : leKey key a b || leKey key b a := by
  simpa [leKey] using Nat.le_total (key a) (key b)

theorem permutation (key : Nat → Nat) (xs : List Nat) : (sortIndices key xs).Perm xs :=
  List.mergeSort_perm _ _

theorem ordered (key : Nat → Nat) (xs : List Nat) :
    (sortIndices key xs).Pairwise (fun a b => key a ≤ key b) := by
  simpa [sortIndices, leKey] using List.pairwise_mergeSort (trans key) (total key) xs

/-- Every input subsequence of equal-key indices keeps its relative order. -/
theorem stable (key : Nat → Nat) {xs ys : List Nat}
    (h : ys.Pairwise (fun a b => key a = key b)) (sub : ys.Sublist xs) :
    ys.Sublist (sortIndices key xs) :=
  List.sublist_mergeSort (trans key) (total key)
    (h.imp (fun eq => by simpa [leKey] using Nat.le_of_eq eq)) sub

/-- With archive indices supplied newest first, the first sorted occurrence for a
    directory is exactly its last occurrence in the original archive. -/
theorem reverse_sort_first (key : Nat → Nat) (xs : List Nat) (k : Nat) :
    (sortIndices key xs.reverse).find? (fun i => key i == k) =
      xs.reverse.find? (fun i => key i == k) := by
  let hasKey := fun i => key i == k
  have same : (xs.reverse.filter hasKey).Pairwise (fun a b => key a = key b) := by
    apply List.pairwise_of_forall_mem_list
    intro a ha b hb
    exact (beq_iff_eq.mp (List.mem_filter.mp ha).2).trans
      (beq_iff_eq.mp (List.mem_filter.mp hb).2).symm
  have sub := (stable key same List.filter_sublist).filter hasKey
  have len := ((permutation key xs.reverse).filter hasKey).length_eq
  have h : xs.reverse.filter hasKey = (sortIndices key xs.reverse).filter hasKey := by
    apply List.Sublist.eq_of_length _ len.symm
    simpa using sub
  simpa [hasKey] using congrArg List.head? h.symm

private def swapAt (read : Nat → α) (i j k : Nat) : α :=
  if k = i then read j else if k = j then read i else read k

/-- The swaps along one cycle stop at its last vertex, which now holds the start value. -/
def walkCycle (read : Nat → α) (start : Nat) : List Nat → Nat → α
  | [] => read
  | next :: rest => walkCycle (swapAt read start next) next rest

theorem walkCycle_records (read : Nat → α) (start : Nat) (tail : List Nat)
    (distinct : (start :: tail).Nodup) :
    (start :: tail).map (walkCycle read start tail) = tail.map read ++ [read start] ∧
    ∀ k, k ∉ start :: tail → walkCycle read start tail k = read k := by
  induction tail generalizing start read with
  | nil => simp [walkCycle]
  | cons next rest ih =>
    obtain ⟨fresh, tailDistinct⟩ := List.nodup_cons.mp distinct
    obtain ⟨nextFresh, _⟩ := List.nodup_cons.mp tailDistinct
    have ne : start ≠ next := fun eq => fresh (List.mem_cons.mpr (Or.inl eq))
    have startFresh : start ∉ rest := fun h => fresh (List.mem_cons.mpr (Or.inr h))
    obtain ⟨rotated, outside⟩ := ih (swapAt read start next) next tailDistinct
    have restUnchanged : rest.map (swapAt read start next) = rest.map read := by
      apply List.map_congr_left
      intro k hk
      have hs : k ≠ start := fun eq => startFresh (eq ▸ hk)
      have hn : k ≠ next := fun eq => nextFresh (eq ▸ hk)
      simp [swapAt, hs, hn]
    constructor
    · change walkCycle (swapAt read start next) next rest start ::
          (next :: rest).map (walkCycle (swapAt read start next) next rest) = _
      rw [outside start fresh, rotated, restUnchanged]
      simp [swapAt, ne.symm]
    · intro k hk
      have hn : k ∉ next :: rest := fun h => hk (List.mem_cons.mpr (Or.inr h))
      have ks : k ≠ start := fun eq => hk (List.mem_cons.mpr (Or.inl eq))
      have kn : k ≠ next := fun eq => hn (List.mem_cons.mpr (Or.inl eq))
      simp [walkCycle, outside k hn, swapAt, ks, kn]

/-- Reordering a partition array keeps every active record and fills exactly
    the remaining slots with zero records, even when several start sectors coincide. -/
theorem partition_slots {α : Type} (record : Nat → α) (zero : α)
    (keep : Nat → Bool) (start : Nat → Nat) (slots : Nat) :
    let used := (List.range slots).filter keep
    let records := (sortIndices start used).map record
    records.Perm (used.map record) ∧
    (records ++ List.replicate (slots - used.length) zero).length = slots := by
  dsimp only
  let used := (List.range slots).filter keep
  have perm := permutation start used
  have fits : used.length ≤ slots := by
    simpa [used] using List.length_filter_le keep (List.range slots)
  constructor
  · exact perm.map record
  · change ((sortIndices start used).map record ++ List.replicate (slots - used.length) zero).length = slots
    simp only [List.length_append, List.length_map, List.length_replicate, perm.length_eq]
    omega

private theorem take_parent (parent : α → Nat) (p : Nat) (xs : List α)
    (ordered : xs.Pairwise (fun a b => parent a ≤ parent b))
    (lower : ∀ a ∈ xs, p ≤ parent a) :
    xs.takeWhile (fun a => parent a == p) = xs.filter (fun a => parent a == p) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨head, tail⟩ := List.pairwise_cons.mp ordered
    by_cases eq : parent x = p
    · simp [eq, ih tail (fun a ha => lower a (List.mem_cons_of_mem _ ha))]
    · have gt : p < parent x := by
        have := lower x (List.mem_cons_self ..)
        omega
      have empty : xs.filter (fun a => parent a == p) = [] := by
        apply List.filter_eq_nil_iff.mpr
        intro a ha
        have := head a ha
        simp; omega
      simp [eq, empty]

/-- In a mount index ordered by parent, the contiguous equal-parent range
    contains exactly the requested children in their original index order. -/
theorem parent_range (parent : α → Nat) (p : Nat) (xs : List α)
    (ordered : xs.Pairwise (fun a b => parent a ≤ parent b)) :
    ((xs.dropWhile (fun a => decide (parent a < p))).takeWhile (fun a => parent a == p)) =
      xs.filter (fun a => parent a == p) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    obtain ⟨head, tail⟩ := List.pairwise_cons.mp ordered
    by_cases lt : parent x < p
    · have ne := Nat.ne_of_lt lt
      simp [lt, ne, ih tail]
    · have lower : ∀ a ∈ x :: xs, p ≤ parent a := by
        intro a ha
        rcases List.mem_cons.mp ha with rfl | mem
        · omega
        · have := head a mem
          omega
      simpa [List.dropWhile_cons, lt] using
        take_parent parent p (x :: xs) ordered lower

end RustboxCore.IndexSort
