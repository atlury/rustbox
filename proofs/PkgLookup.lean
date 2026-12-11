import Std

namespace PkgLookup

-- Layout within each openat2 or getdents64 seccomp block, measured in BPF instructions:
-- 0 syscall check, 1 descriptor load, 2..(n+1) descriptor comparisons,
-- n+2 deny, n+3 allow. BPF jumps are relative to the following instruction.
theorem match_lands_on_allow {n i : Nat} (h : i < n) :
    (2 + i) + 1 + (n - i) = n + 3 := by omega

theorem mismatch_lands_on_deny (n : Nat) : 2 + n = n + 2 := by omega

theorem other_syscall_skips_decisions (n : Nat) : 1 + (n + 3) = n + 4 := by omega

theorem offsets_fit {n i : Nat} (limit : n ≤ 64) (inside : i < n) :
    n - i < 256 ∧ n + 3 < 256 := by omega

-- Each failed comparison falls through to the next descriptor. The final
-- fallthrough returns deny. The successful jump target is established above.
def accepts (fd : Nat) : List Nat → Bool
  | [] => false
  | head :: tail => if fd = head then true else accepts fd tail

theorem accepts_iff_pinned (fd : Nat) (pins : List Nat) :
    accepts fd pins = true ↔ fd ∈ pins := by
  induction pins with
  | nil => simp [accepts]
  | cons head tail ih =>
    by_cases h : fd = head <;> simp [accepts, h, ih]

-- Each decoded linux_dirent64 contains a 19-byte prefix and a terminating
-- NUL. Splitting off the validated record strictly decreases the buffer.
theorem directory_record_progress {remaining reclen : Nat}
    (header_and_nul : 20 ≤ reclen) (within : reclen ≤ remaining) :
    remaining - reclen < remaining ∧ reclen + (remaining - reclen) = remaining := by
  omega


-- The dirless seccomp write block starts at relative instruction zero.
-- The optional audit descriptor adds one comparison before deny and allow.
theorem ordinary_write_jumps (extra : Nat) (h : extra ≤ 1) :
    2 + 1 + (2 + extra) = 5 + extra ∧
    3 + 1 + (1 + extra) = 5 + extra ∧
    0 + 1 + (5 + extra) = 6 + extra ∧ 5 + extra < 256 := by omega

theorem audit_fd_jumps : 4 + 1 + 1 = 6 ∧ 4 + 1 = 5 := by decide

end PkgLookup
