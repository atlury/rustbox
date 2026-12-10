-- The emitted parser saves a frame for each symbol. A midrule action becomes
-- an empty production evaluated after its prefix and before its suffix.
namespace GeneratorActions

-- $i in an action with k preceding symbols refers to the same value as
-- indexing i symbols above that production's base. This includes the frame
-- pushed by any earlier midrule action in the same outer production.
theorem stack_reference (base k i : Nat) (within : i ≤ k) :
    (base + k) - (k - i) = base + i := by omega

-- A typed backward reference $-j is k+j frames below top; the emitted
-- guard rejects the access when the enclosing stack has fewer than j frames.
theorem guarded_history (base k j : Nat) :
    (k + j ≤ base + k ↔ j ≤ base) ∧
    (j ≤ base → (base + k) - (k + j) = base - j) := by omega

end GeneratorActions
