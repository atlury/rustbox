import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxFsCol

def bfsDefaultInodes (totalBlocks : Nat) : Nat :=
  min 512 (max 48 (8 * (totalBlocks / 800)))

def bfsInodeBlocks (inodes : Nat) : Nat :=
  (inodes * 64 + 511) / 512

def colTabAdvance (col : BitVec 64) : BitVec 64 :=
  (col ||| 7#64) + 1#64

def colTabCount (lastCol thisCol : Nat) : Nat :=
  thisCol / 8 - lastCol / 8

def colTabRemSpaces (thisCol : Nat) : Nat :=
  thisCol % 8

def mincoreResidentBit (b : BitVec 8) : Bool :=
  (b &&& 1#8) != 0#8

theorem bfsDefaultInodes_bounds (n : Nat) :
    48 ≤ bfsDefaultInodes n ∧ bfsDefaultInodes n ≤ 512 := by
  unfold bfsDefaultInodes
  omega

theorem bfsInodeBlocks_covers (inodes : Nat) :
    inodes * 64 ≤ bfsInodeBlocks inodes * 512 := by
  unfold bfsInodeBlocks
  omega

theorem bfsInodeBlocks_pos (inodes : Nat) (h : 0 < inodes) :
    1 ≤ bfsInodeBlocks inodes := by
  unfold bfsInodeBlocks
  omega

theorem colTabAdvance_aligned (col : BitVec 64) :
    (colTabAdvance col) &&& 7#64 = 0#64 := by
  unfold colTabAdvance
  bv_decide

theorem colTabAdvance_step_bounds (col : BitVec 64) (h : col ≤ 0x7ffffffffffffff0#64) :
    col < colTabAdvance col ∧ colTabAdvance col - col ≤ 8#64 := by
  unfold colTabAdvance
  bv_decide

theorem col_tab_compression_reaches_target
    (lastCol thisCol : Nat) (_h1 : lastCol < thisCol) (h2 : lastCol / 8 < thisCol / 8) :
    (lastCol / 8 + colTabCount lastCol thisCol) * 8 + colTabRemSpaces thisCol = thisCol := by
  unfold colTabCount colTabRemSpaces
  omega

theorem mincoreResidentBit_even_false (b : BitVec 8) (h : b &&& 1#8 = 0#8) :
    mincoreResidentBit b = false := by
  unfold mincoreResidentBit
  bv_decide

end RustboxCore.UtilLinuxFsCol
