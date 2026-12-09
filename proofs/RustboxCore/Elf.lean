import Std.Tactic.BVDecide

namespace RustboxCore.Elf

/-- ELF64_R_INFO stores the symbol index above the 32-bit relocation type. -/
theorem relocation64 (symbol kind : BitVec 32) :
    (((symbol.zeroExtend 64 <<< 32) ||| kind.zeroExtend 64).truncate 32) = kind := by
  bv_decide

/-- ELF32_R_INFO uses an 8-bit relocation type below a 24-bit symbol index. -/
theorem relocation32 (symbol : BitVec 24) (kind : BitVec 8) :
    (((symbol.zeroExtend 32 <<< 8) ||| kind.zeroExtend 32).truncate 8) = kind := by
  bv_decide

theorem symbolType (binding kind : BitVec 4) :
    (((binding.zeroExtend 8 <<< 4) ||| kind.zeroExtend 8) &&& 15) = kind.zeroExtend 8 := by
  bv_decide

end RustboxCore.Elf
