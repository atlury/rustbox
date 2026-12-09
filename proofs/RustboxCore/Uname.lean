namespace RustboxCore.Uname

/-- Decode one bounded utsname field up to its first NUL. -/
def field (bytes : List UInt8) : List UInt8 := bytes.takeWhile (· != 0)

theorem field_terminated (front tail : List UInt8) (h : 0 ∉ front) :
    field (front ++ 0 :: tail) = front := by
  induction front with
  | nil => simp [field]
  | cons b rest ih =>
    simp only [List.mem_cons, not_or] at h
    simpa [field, Ne.symm h.1] using congrArg (List.cons b) (ih h.2)

theorem field_unterminated (bytes : List UInt8) (h : 0 ∉ bytes) : field bytes = bytes := by
  induction bytes with
  | nil => rfl
  | cons b rest ih =>
    simp only [List.mem_cons, not_or] at h
    simpa [field, Ne.symm h.1] using congrArg (List.cons b) (ih h.2)

theorem field_bounded (bytes : List UInt8) : (field bytes).length ≤ bytes.length := by
  have h := List.takeWhile_append_dropWhile (p := fun b : UInt8 => b != 0) (l := bytes)
  have := congrArg List.length h
  simp only [List.length_append] at this
  unfold field
  omega

example : field [255, 0, 128] = [255] := by decide
example : field [0, 255] = [] := by decide
example : field [254, 128, 32] = [254, 128, 32] := by decide

end RustboxCore.Uname
