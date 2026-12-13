import Std

namespace HashStream

-- Model the inner loop of digest::blocks. Retain an exact last block until
-- another read or EOF, since BLAKE2b needs a last-block flag.
abbrev Bytes := List UInt8

def drain (width : Nat) (pos : 0 < width) (buf : List α) : List (List α) × List α :=
  if width < buf.length then
    let (rest, pending) := drain width pos (buf.drop width)
    (buf.take width :: rest, pending)
  else ([], buf)
termination_by buf.length
decreasing_by simp; omega

theorem drain_spec (width : Nat) (pos : 0 < width) (buf : List α) :
    let (out, tail) := drain width pos buf
    out.flatten ++ tail = buf ∧ (∀ b ∈ out, b.length = width) ∧
      tail.length ≤ width ∧ (buf ≠ [] → tail ≠ []) := by
  induction buf using drain.induct width pos with
  | case1 buf h out tail eq ih =>
    rw [drain, ite_eq_left h]
    rw [eq] at ih ⊢
    obtain ⟨same, full, bound, nonempty⟩ := ih
    have ne : buf.drop width ≠ [] := by
      intro e
      have := congrArg List.length e
      simp at this
      omega
    refine ⟨?_, ?_, bound, fun _ => nonempty ne⟩
    · simp [same]
    · simp [Nat.min_eq_left (Nat.le_of_lt h)]
      exact full
  | case2 buf h =>
    rw [drain, ite_eq_right h]
    simp [Nat.le_of_not_gt h]

-- The next read always has room. No application-level limit on file length
-- is implied by the size of the read buffer.
theorem read_space (width : Nat) (pos : 0 < width) (max : width ≤ 144) (buf : Bytes) :
    (drain width pos buf).2.length + 8048 ≤ 8192 := by
  have bound := drain_spec width pos buf
  simp only at bound
  omega

-- SHA-1/SM3 append a marker and an eight-byte bit count. The extra block
-- branch is necessary exactly when the remaining bytes cannot fit both.
theorem length_padding (used : Nat) (h : used < 64) :
    (used ≥ 56 ↔ 64 < used + 1 + 8) ∧
    used + 1 + 8 ≤ (if used ≥ 56 then 128 else 64) := by
  split <;> omega

-- Workers run sequentially. Given each operand's stdout and failure flag,
-- batching preserves their order and any failure, even in an early worker.
def capacity (limit : Nat) := min 512 (max 1 (limit / 2))

theorem capacity_bounds (limit : Nat) :
    0 < capacity limit ∧ capacity limit ≤ 512 ∧
    (2 ≤ limit → 2 * capacity limit ≤ limit) := by
  unfold capacity
  omega

theorem checksum_reports (limit : Nat) (xs : List (Bytes × Bool)) :
    let width := capacity limit
    let (full, last) := drain width (capacity_bounds limit).1 xs
    let groups := full ++ [last]
    (∀ group ∈ groups, group.length ≤ width) ∧
    groups.flatMap (fun g => g.flatMap Prod.fst) = xs.flatMap Prod.fst ∧
    groups.any (fun g => g.any Prod.snd) = xs.any Prod.snd := by
  have h := drain_spec (capacity limit) (capacity_bounds limit).1 xs
  simp only at h ⊢
  obtain ⟨same, full, bound, _⟩ := h
  refine ⟨?_, ?_, ?_⟩
  · intro g hg
    simp at hg
    rcases hg with hg | rfl
    · exact Nat.le_of_eq (full g hg)
    · exact bound
  · have concat (gs : List (List (Bytes × Bool))) :
        gs.flatten.flatMap Prod.fst = gs.flatMap (fun g => g.flatMap Prod.fst) := by
      induction gs with
      | nil => rfl
      | cons g gs ih => simp [ih]
    simpa [concat] using congrArg (List.flatMap Prod.fst) same
  · simpa using congrArg (fun l => l.any Prod.snd) same

end HashStream
