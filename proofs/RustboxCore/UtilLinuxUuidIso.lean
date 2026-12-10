import Std.Tactic.BVDecide

namespace RustboxCore.UtilLinuxUuidIso

/-- GPT reverses the four-byte time-low field and the next two two-byte fields. -/
def gptGuidIndex (i : Fin 16) : Fin 16 :=
  if i.val < 4 then ⟨3 - i.val, by omega⟩
  else if i.val < 6 then ⟨9 - i.val, by omega⟩
  else if i.val < 8 then ⟨13 - i.val, by omega⟩
  else i

theorem gptGuid_roundtrip (bytes : Fin 16 → UInt8) (i : Fin 16) :
    bytes (gptGuidIndex (gptGuidIndex i)) = bytes i := by
  have h : ∀ j : Fin 16, gptGuidIndex (gptGuidIndex j) = j := by decide
  rw [h]

def uuidStampVer (b6 ver : BitVec 8) : BitVec 8 :=
  (b6 &&& 0x0f#8) ||| ((ver &&& 0x0f#8) <<< 4)

def uuidStampVar (b8 : BitVec 8) : BitVec 8 :=
  (b8 &&& 0x3f#8) ||| 0x80#8

theorem uuidStampVer_nibble (b6 ver : BitVec 8) :
    (uuidStampVer b6 ver) >>> 4 = ver &&& 0x0f#8 := by
  unfold uuidStampVer
  bv_decide

theorem uuidStampVer_low (b6 ver : BitVec 8) :
    (uuidStampVer b6 ver) &&& 0x0f#8 = b6 &&& 0x0f#8 := by
  unfold uuidStampVer
  bv_decide

theorem uuidStampVar_top2 (b8 : BitVec 8) :
    (uuidStampVar b8) >>> 6 = 0x02#8 := by
  unfold uuidStampVar
  bv_decide

theorem uuidStampVer_idem (b6 ver : BitVec 8) :
    uuidStampVer (uuidStampVer b6 ver) ver = uuidStampVer b6 ver := by
  unfold uuidStampVer
  bv_decide

theorem uuidStampVar_idem (b8 : BitVec 8) :
    uuidStampVar (uuidStampVar b8) = uuidStampVar b8 := by
  unfold uuidStampVar
  bv_decide

def isoLe32 (b0 b1 b2 b3 : BitVec 8) : BitVec 32 :=
  b0.zeroExtend 32 |||
    (b1.zeroExtend 32 <<< 8) |||
    (b2.zeroExtend 32 <<< 16) |||
    (b3.zeroExtend 32 <<< 24)

theorem isoLe32_b0 (b0 b1 b2 b3 : BitVec 8) :
    ((isoLe32 b0 b1 b2 b3) &&& 0xff#32) = b0.zeroExtend 32 := by
  unfold isoLe32
  bv_decide

theorem isoLe32_b1 (b0 b1 b2 b3 : BitVec 8) :
    (((isoLe32 b0 b1 b2 b3) >>> 8) &&& 0xff#32) = b1.zeroExtend 32 := by
  unfold isoLe32
  bv_decide

theorem isoLe32_b2 (b0 b1 b2 b3 : BitVec 8) :
    (((isoLe32 b0 b1 b2 b3) >>> 16) &&& 0xff#32) = b2.zeroExtend 32 := by
  unfold isoLe32
  bv_decide

theorem isoLe32_b3 (b0 b1 b2 b3 : BitVec 8) :
    (((isoLe32 b0 b1 b2 b3) >>> 24) &&& 0xff#32) = b3.zeroExtend 32 := by
  unfold isoLe32
  bv_decide

def ioprioValue (cls data : BitVec 32) : BitVec 32 :=
  ((cls &&& 0x7#32) <<< 13) ||| (data &&& 0x1fff#32)

def ioprioClass (p : BitVec 32) : BitVec 32 :=
  (p >>> 13) &&& 0x7#32

def ioprioData (p : BitVec 32) : BitVec 32 :=
  p &&& 0x1fff#32

theorem ioprio_roundtrip (cls data : BitVec 32)
    (hcls : cls < 8#32) (hdata : data < 8192#32) :
    ioprioClass (ioprioValue cls data) = cls ∧
    ioprioData (ioprioValue cls data) = data := by
  unfold ioprioClass ioprioData ioprioValue
  bv_decide

end RustboxCore.UtilLinuxUuidIso
