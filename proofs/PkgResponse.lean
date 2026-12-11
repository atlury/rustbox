import Std

namespace PkgResponse

private def slashes (n : Nat) := List.replicate n '\\'
private def separator (c : Char) := " \t\r\n".toList.contains c

/-- Read a Windows response-file argument at a known quote boundary. A run
of backslashes is literal unless a quote follows it. Even parity toggles
quoting and odd parity emits a literal quote. -/
def read (quoted : Bool) (pending : Nat) : List Char → Option (List Char)
  | [] => if quoted then none else some (slashes pending)
  | c :: cs =>
    if c = '\\' then read quoted (pending + 1) cs
    else if c = '"' then
      let odd := pending % 2 == 1
      (read (if odd then quoted else !quoted) 0 cs).map fun rest =>
        slashes (pending / 2) ++ (if odd then ['"'] else []) ++ rest
    else if !quoted && separator c then none
    else (read quoted 0 cs).map (slashes pending ++ c :: ·)

/-- Encode the part after the optional opening quote. For a library name the
caller appends .lib to the data before encoding. The dot flushes pending
backslashes as ordinary data. -/
def payload (quoted : Bool) (pending : Nat) : List Char → List Char
  | [] => if quoted then slashes (2 * pending) ++ ['"'] else slashes pending
  | c :: cs =>
    if c = '\\' then payload quoted (pending + 1) cs
    else if c = '"' then slashes (2 * pending + 1) ++ '"' :: payload quoted 0 cs
    else slashes pending ++ c :: payload quoted 0 cs

private theorem read_slashes (q : Bool) (n m : Nat) (rest : List Char) :
    read q m (slashes n ++ rest) = read q (m + n) rest := by
  induction n generalizing m with
  | zero => simp [slashes]
  | succ n ih =>
    simp only [slashes, List.replicate_succ, List.cons_append, read, ↓reduceIte]
    simpa [slashes, Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ih (m + 1)

private theorem read_payload (q : Bool) (n : Nat) (cs : List Char)
    (spaces : ∀ c ∈ cs, separator c = true → q = true) :
    read q 0 (payload q n cs) = some (slashes n ++ cs) := by
  induction cs generalizing n with
  | nil =>
    cases q with
    | false =>
      simp only [payload, Bool.false_eq_true, ↓reduceIte, List.append_nil]
      simpa [read] using read_slashes false n 0 []
    | true =>
      simp only [payload, ↓reduceIte, read_slashes, Nat.zero_add]
      simp [read, slashes]
  | cons c cs ih =>
    have rest : ∀ d ∈ cs, separator d = true → q = true :=
      fun d hd => spaces d (List.mem_cons_of_mem _ hd)
    by_cases back : c = '\\'
    · subst c
      simp only [payload, ↓reduceIte, ih (n + 1) rest, Option.some.injEq]
      simp [slashes, List.replicate_succ', List.append_assoc]
    · by_cases quote : c = '"'
      · subst c
        simp only [payload, back, ↓reduceIte, read_slashes, Nat.zero_add]
        simp [read, ih 0 rest, slashes, Nat.add_div]
      · have ok : (!q && separator c) = false := by
          cases hs : separator c <;> simp [hs, fun h => spaces c (by simp) h]
        simp only [payload, back, quote, ↓reduceIte, read_slashes, Nat.zero_add]
        simp [read, back, quote, ok, ih 0 rest, slashes]

def render (q : Bool) (cs : List Char) := (if q then ['"'] else []) ++ payload q 0 cs

theorem response_word_roundtrip (q : Bool) (cs : List Char)
    (spaces : ∀ c ∈ cs, separator c = true → q = true) :
    read false 0 (render q cs) = some cs := by
  cases q <;> simpa [render, read, slashes] using read_payload _ 0 cs spaces

/-- The type prefix sits outside the quoted value. The library suffix sits inside. -/
private def plain (c : Char) := c.isAlphanum || "_+-=.,/:@$()^~".toList.contains c
private def flagPrefix (ty : Char) :=
  if ty = 'I' then "/I" else if ty = 'L' then "/libpath:" else if ty = 'D' then "/D" else ""
private def suffix (ty : Char) := if ty = 'l' then ".lib".toList else []

def word (ty : Char) (value : List Char) : List Char :=
  (flagPrefix ty).toList ++ render (value.any (fun c => !plain c)) (value ++ suffix ty)

private theorem space_special (c : Char) (h : separator c = true) : plain c = false := by
  simp [separator] at h
  rcases h with h | h | h | h <;> subst c <;> decide

private theorem read_prefix (pre data : List Char)
    (ok : pre.all (fun c => c != '\\' && c != '"' && !separator c)) :
    read false 0 (pre ++ data) = (read false 0 data).map (pre ++ ·) := by
  induction pre with
  | nil => simp
  | cons c cs ih =>
    simp at ok
    obtain ⟨⟨⟨hb,hq⟩,hs⟩,ht⟩ := ok
    simp [read, hb, hq, hs, slashes, ih (by simpa using ht), Function.comp_def]

theorem flag_roundtrip (ty : Char) (value : List Char) :
    read false 0 (word ty value) = some ((flagPrefix ty).toList ++ value ++ suffix ty) := by
  have spaces : ∀ c ∈ value ++ suffix ty, separator c = true → value.any (fun c => !plain c) = true := by
    intro c hc h
    rcases List.mem_append.mp hc with hv | hs
    · exact List.any_eq_true.mpr ⟨c,hv,by simp [space_special c h]⟩
    · unfold suffix at hs
      split at hs <;> simp at hs
      rcases hs with hs | hs | hs | hs <;> subst c <;> contradiction
  have round := response_word_roundtrip _ _ spaces
  have valid : (flagPrefix ty).toList.all (fun c => c != '\\' && c != '"' && !separator c) := by
    unfold flagPrefix
    split <;> first | decide | split <;> first | decide | split <;> decide
  simp [word, read_prefix _ _ valid, round, List.append_assoc]

/-- The runtime flushes trailing backslashes before writing the optional
library suffix. This is equivalent to putting the suffix in the value before
escaping, including when the last character is itself a quotation mark. -/
private def flushValue (quoted library : Bool) (pending : Nat) : List Char → List Char
  | [] => slashes (if quoted && !library then 2 * pending else pending) ++
      (if library then ".lib".toList else []) ++ (if quoted then ['"'] else [])
  | c :: cs =>
    if c = '\\' then flushValue quoted library (pending + 1) cs
    else slashes (if c = '"' then 2 * pending + 1 else pending) ++
      c :: flushValue quoted library 0 cs

private theorem flush_eq (q lib : Bool) (n : Nat) (value : List Char) :
    flushValue q lib n value = payload q n (value ++ (if lib then ".lib".toList else [])) := by
  induction value generalizing n with
  | nil =>
    cases lib <;> cases q <;> simp [flushValue, payload, String.toList, slashes]
    all_goals rfl
  | cons c cs ih =>
    by_cases back : c = '\\' <;> by_cases quote : c = '"' <;>
      simp [flushValue, payload, back, quote, ih]

private def runtimeWord (ty : Char) (value : List Char) :=
  let q := value.any fun c => !plain c
  (flagPrefix ty).toList ++ (if q then ['"'] else []) ++ flushValue q (ty == 'l') 0 value

theorem runtime_response_roundtrip (ty : Char) (value : List Char) :
    read false 0 (runtimeWord ty value) = some ((flagPrefix ty).toList ++ value ++ suffix ty) := by
  have eq : runtimeWord ty value = word ty value := by
    simp [runtimeWord, word, render, suffix, flush_eq, List.append_assoc]
  rw [eq, flag_roundtrip]

-- Pin the Rust pending-run transitions, including the library suffix exception.
#guard (include_str "../applets/pkgconf/src/fragment.rs").contains r#"let mut slashes = 0;
    for ch in value.chars() {
        if ch == '\\' {
            slashes += 1;
        } else {
            let count = if ch == '"' { 2 * slashes + 1 } else { slashes };
            out.extend(core::iter::repeat_n('\\', count));
            out.push(ch);
            slashes = 0;
        }
    }
    let count = if quoted && ty != b'l' {
        2 * slashes
    } else {
        slashes
    };
    out.extend(core::iter::repeat_n('\\', count));
    if ty == b'l' {
        out.push_str(".lib");
    }
    if quoted {
        out.push('"');
    }"#

end PkgResponse
