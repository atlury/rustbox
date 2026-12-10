-- Language of a concatenation of k copies of the same scanner expression.
namespace GeneratorRepetition

abbrev Language (α : Type) := List α → Prop

def cat (p q : Language α) (w : List α) : Prop :=
  ∃ u v, w = u ++ v ∧ p u ∧ q v

def copies (p : Language α) : Nat → Language α
  | 0 => fun w => w = []
  | k + 1 => cat p (copies p k)

-- The emitted regex uses one choice between epsilon and p for each optional slot.
def slots (p : Language α) : Nat → Language α
  | 0 => fun w => w = []
  | k + 1 => cat (fun u => u = [] ∨ p u) (slots p k)

theorem slots_spec (p : Language α) (k : Nat) (w : List α) :
    slots p k w ↔ ∃ n, n ≤ k ∧ copies p n w := by
  induction k generalizing w with
  | zero => simp [slots, copies]
  | succ k ih =>
    constructor
    · rintro ⟨u, v, rfl, hu, hv⟩
      obtain ⟨n, hn, h⟩ := (ih v).mp hv
      rcases hu with rfl | hp
      · simpa using (show ∃ i, i ≤ k + 1 ∧ copies p i v from
          ⟨n, Nat.le_trans hn (Nat.le_succ k), h⟩)
      · exact ⟨n + 1, Nat.succ_le_succ hn, u, v, rfl, hp, h⟩
    · rintro ⟨n, hn, h⟩
      cases n with
      | zero =>
        exact ⟨[], w, by simp, Or.inl rfl, (ih w).mpr ⟨0, Nat.zero_le _, h⟩⟩
      | succ n =>
        obtain ⟨u, v, eq, hp, hv⟩ := h
        exact ⟨u, v, eq, Or.inr hp, (ih v).mpr ⟨n, Nat.le_of_succ_le_succ hn, hv⟩⟩

theorem copies_cat (p : Language α) (m n : Nat) (w : List α) :
    cat (copies p m) (copies p n) w ↔ copies p (m + n) w := by
  induction m generalizing w with
  | zero =>
    rw [Nat.zero_add]
    constructor
    · rintro ⟨_, v, rfl, rfl, hv⟩
      simpa using hv
    · intro hw
      exact ⟨[], w, by simp, rfl, hw⟩
  | succ m ih =>
    rw [Nat.succ_add]
    constructor
    · rintro ⟨_, v, rfl, ⟨x, u, rfl, hx, hu⟩, hv⟩
      exact ⟨x, u ++ v, List.append_assoc .., hx, (ih _).mp ⟨u, v, rfl, hu, hv⟩⟩
    · rintro ⟨x, _, rfl, hx, h⟩
      obtain ⟨u, v, rfl, hu, hv⟩ := (ih _).mpr h
      exact ⟨x ++ u, v, (List.append_assoc ..).symm, ⟨x, u, rfl, hx, hu⟩, hv⟩

-- Flex repeat emits lo required copies followed by hi-lo optional slots.
theorem bounded_spec (p : Language α) {lo hi : Nat} (valid : lo ≤ hi) (w : List α) :
    cat (copies p lo) (slots p (hi - lo)) w ↔
      ∃ n, lo ≤ n ∧ n ≤ hi ∧ copies p n w := by
  constructor
  · rintro ⟨u, v, rfl, hu, hv⟩
    obtain ⟨k, hk, h⟩ := (slots_spec p _ _).mp hv
    exact ⟨lo + k, by omega, by omega, (copies_cat p lo k _).mp ⟨u, v, rfl, hu, h⟩⟩
  · rintro ⟨n, h₁, h₂, h⟩
    have sum : lo + (n - lo) = n := by omega
    obtain ⟨u, v, eq, hu, hv⟩ := (copies_cat p lo (n-lo) w).mpr (sum.symm ▸ h)
    exact ⟨u, v, eq, hu, (slots_spec p _ _).mpr ⟨n-lo, by omega, hv⟩⟩

end GeneratorRepetition
