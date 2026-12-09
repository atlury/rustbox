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

end RustboxCore.IndexSort
