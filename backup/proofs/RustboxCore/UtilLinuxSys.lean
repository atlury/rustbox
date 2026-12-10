import Std.Tactic.BVDecide
import Init.Data.List.Sort.Lemmas

namespace RustboxCore.UtilLinuxSys

def modeFileType (m : BitVec 32) : BitVec 32 :=
  m &&& 0xF000#32

/-- Translate a single requested dd open flag into its Linux ABI bits. -/
private def openBit (f request native : BitVec 32) : BitVec 32 :=
  if (f &&& request) = 0 then 0 else native

def linuxOpenFlags (arm : Bool) (f : BitVec 32) : BitVec 32 :=
  openBit f 1 1024 ||| openBit f 2 (if arm then 65536 else 16384) |||
  openBit f 4 (if arm then 16384 else 65536) ||| openBit f 8 4096 |||
  openBit f 16 262144 ||| openBit f 32 256 |||
  openBit f 64 (if arm then 32768 else 131072) ||| openBit f 128 2048 |||
  openBit f 256 1052672 ||| openBit f 512 64 ||| openBit f 1024 128 ||| openBit f 2048 512

/-- No other flag can enable or suppress either directory-confinement flag.
    Access mode, close-on-exec, and the architecture-specific largefile bit stay clear. -/
theorem linuxOpenFlags_confinement (arm : Bool) (f : BitVec 32) :
    let native := linuxOpenFlags arm f
    (native &&& (if arm then 32768 else 131072) != 0) = (f &&& 64 != 0) ∧
    (native &&& (if arm then 16384 else 65536) != 0) = (f &&& 4 != 0) ∧
    native &&& (if arm then 655363 else 557059) = 0 := by
  cases arm <;> simp only [linuxOpenFlags, openBit] <;> bv_decide

/-- A kernel write of n bytes consumes the next n bytes of the requested suffix. -/
theorem partialWrite_prefix (data : List UInt8) (off n : Nat) :
    data.take off ++ (data.drop off).take n = data.take (off + n) :=
  List.take_add.symm

/-- A positive syscall result bounded by its request advances within the buffer.
    Consequently the addition also fits a machine word whenever the length does. -/
theorem partialWrite_progress (off n len limit : Nat) (cursor : off ≤ len)
    (positive : 0 < n) (returned : n ≤ len - off) (fits : len ≤ limit) :
    off < off + n ∧ off + n ≤ len ∧ off + n ≤ limit := by omega

/-- Successful traces of the Linux entropy fill loop. A retry contributes no
    bytes. Each positive read consumes only the suffix passed to the kernel. -/
inductive EntropyFill : Nat → List (Option Nat) → Prop where
  | done : EntropyFill 0 []
  | retry {remaining trace} : 0 < remaining → EntropyFill remaining trace →
      EntropyFill remaining (none :: trace)
  | read {remaining n trace} : 0 < n → n ≤ remaining → EntropyFill (remaining - n) trace →
      EntropyFill remaining (some n :: trace)

/-- A successful return accounts for every requested byte, even when a
    sequence of positive short reads is interspersed with interruptions. -/
theorem entropyFill_exact {size trace} (filled : EntropyFill size trace) :
    (trace.filterMap id).sum = size := by
  induction filled with
  | done => rfl
  | retry _ _ ih => exact ih
  | read _ _ _ ih =>
    simp only [List.filterMap_cons, id_eq, List.sum_cons]
    omega

def bswap32 (x : BitVec 32) : BitVec 32 :=
  ((x &&& 0xff#32) <<< 24) |||
  ((x &&& 0xff00#32) <<< 8) |||
  ((x >>> 8) &&& 0xff00#32) |||
  ((x >>> 24) &&& 0xff#32)

def profileUpperHalf (x : BitVec 32) : Bool :=
  (x &&& 0xffff0000#32) != 0#32

def profileLowerHalf (x : BitVec 32) : Bool :=
  (x &&& 0x0000ffff#32) != 0#32

def ctrlCaretChar (b : BitVec 8) : BitVec 8 :=
  b ^^^ 0x40#8

theorem modeFileType_idempotent (m : BitVec 32) :
    modeFileType (modeFileType m) = modeFileType m := by
  unfold modeFileType
  bv_decide

theorem modeFileType_bounds (m : BitVec 32) :
    modeFileType m ≤ 0xF000#32 := by
  unfold modeFileType
  bv_decide

theorem bswap32_involution (x : BitVec 32) :
    bswap32 (bswap32 x) = x := by
  unfold bswap32
  bv_decide

theorem profileZero_neither :
    profileUpperHalf 0#32 = false ∧ profileLowerHalf 0#32 = false := by
  unfold profileUpperHalf profileLowerHalf
  decide

theorem ctrlCaretChar_involution (b : BitVec 8) :
    ctrlCaretChar (ctrlCaretChar b) = b := by
  unfold ctrlCaretChar
  bv_decide

theorem ctrlCaretChar_printable_c0 (b : BitVec 8) (h : b < 0x20#8) :
    0x40#8 ≤ ctrlCaretChar b ∧ ctrlCaretChar b ≤ 0x5f#8 := by
  unfold ctrlCaretChar
  bv_decide

theorem ctrlCaretChar_del :
    ctrlCaretChar 0x7f#8 = 0x3f#8 := by
  unfold ctrlCaretChar
  bv_decide

/-- Filtering the ordered (inode, type) keys preserves the exact rows and tie order
    of lsns's former stable sort by inode. -/
theorem lsns_filtered_order {rows : List (Nat × String)} (keep : Nat × String → Bool)
    (ordered : rows.Pairwise (fun a b => a.1 < b.1 ∨ (a.1 = b.1 ∧ a.2 ≤ b.2))) :
    (rows.filter keep).mergeSort (fun a b => decide (a.1 ≤ b.1)) = rows.filter keep := by
  apply List.mergeSort_of_pairwise
  apply List.Pairwise.filter
  exact ordered.imp (fun h => by
    simp only [decide_eq_true_eq]
    exact h.elim Nat.le_of_lt (fun tie => Nat.le_of_eq tie.1))

end RustboxCore.UtilLinuxSys
