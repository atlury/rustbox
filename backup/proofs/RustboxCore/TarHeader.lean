namespace RustboxCore.TarHeader

def ustarChecksumWithSpaces (nonChkSum : Nat) : Nat :=
  (min nonChkSum (504 * 255)) + 8 * 32

def tarIsBase256Tag (firstByte : Nat) : Bool :=
  firstByte == 0x80 || firstByte == 0xff

def tarRecordBlocks (payloadBytes : Nat) : Nat :=
  (payloadBytes + 511) / 512

theorem ustar_checksum_bounds (nonChkSum : Nat) :
    256 ≤ ustarChecksumWithSpaces nonChkSum ∧
    ustarChecksumWithSpaces nonChkSum ≤ 128776 ∧
    ustarChecksumWithSpaces nonChkSum < 8 ^ 6 := by
  unfold ustarChecksumWithSpaces
  have h6 : (8 : Nat) ^ 6 = 262144 := by decide
  omega

theorem tar_record_blocks_cover (payloadBytes : Nat) :
    payloadBytes ≤ tarRecordBlocks payloadBytes * 512 := by
  unfold tarRecordBlocks
  have hdiv := Nat.div_add_mod (payloadBytes + 511) 512
  have hmod : (payloadBytes + 511) % 512 < 512 := Nat.mod_lt _ (by omega)
  have hmul : 512 * ((payloadBytes + 511) / 512) = ((payloadBytes + 511) / 512) * 512 :=
    Nat.mul_comm _ _
  omega

theorem tar_base256_disjoint_ascii_octal (b : Nat)
    (h : tarIsBase256Tag b = true) :
    ¬(48 ≤ b ∧ b ≤ 55) := by
  unfold tarIsBase256Tag at h
  intro ⟨hlo, hhi⟩
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  rcases h with rfl | rfl <;> omega

end RustboxCore.TarHeader
