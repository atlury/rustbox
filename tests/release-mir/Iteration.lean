import Std
namespace Checked
set_option autoImplicit false
variable {A B K V H : Type}

-- A consumer can stop after any number of successful next calls.
def pull (f : A → B) : Nat → List A → List B × List A
  | 0, xs => ([], xs)
  | _+1, [] => ([], [])
  | n+1, x::xs =>
    let (ys,rest) := pull f n xs
    (f x :: ys,rest)

theorem steps (f : A → B) (xs : List A) (n : Nat) :
    pull f n xs = ((xs.take n).map f, xs.drop n) := by
  induction n generalizing xs with
  | zero => simp [pull]
  | succ n ih => cases xs <;> simp [pull,ih]
#print axioms steps

variable (xs : List (H × K × V)) (n : Nat)

theorem pairs : (pull Prod.snd n xs).1 =
    ((xs.map fun t => t.2.1).take n).zip ((xs.map fun t => t.2.2).take n) := by
  rw [steps]
  induction xs generalizing n with
  | nil => simp
  | cons x xs ih => cases n <;> simp_all
#print axioms pairs

theorem keys : (pull (fun t => t.2.1) n xs).1 =
    ((pull Prod.snd n xs).1.map Prod.fst) := by simp [steps, List.map_map,Function.comp_def]
#print axioms keys

theorem vals : (pull (fun t => t.2.2) n xs).1 =
    ((pull Prod.snd n xs).1.map Prod.snd) := by simp [steps, List.map_map,Function.comp_def]
#print axioms vals

-- Write back through the first n mutable values. All hashes and keys survive.
theorem edits (change : K → V → V) :
    let ys := (pull (fun t => (t.1,t.2.1,change t.2.1 t.2.2)) n xs).1 ++ xs.drop n
    ys.map (fun t => (t.1,t.2.1)) = xs.map (fun t => (t.1,t.2.1)) ∧
    ys.drop n = xs.drop n := by
  simp only [steps]
  induction xs generalizing n with
  | nil => simp
  | cons x xs ih => cases n <;> simp_all
#print axioms edits

theorem byteValues (entries : List (K × V)) :
    (pull Prod.snd n entries).1 = (entries.map Prod.snd).take n := by
  simp [steps]
#print axioms byteValues

theorem clients (fd : A → Int) (entries : List (A × B)) :
    (pull (fun c => fd c.1) n entries).1 = ((entries.map Prod.fst).take n).map fd := by
  simp [steps, Function.comp_def]
#print axioms clients

theorem sockets (fd : A → Int) (entries : List (String × A × B)) :
    (pull (fun c => (c.1,fd c.2.1)) n entries).1 =
      ((entries.take n).map Prod.fst).zip ((entries.take n).map fun c => fd c.2.1) := by
  rw [steps]
  induction entries generalizing n with
  | nil => simp
  | cons x xs ih => cases n <;> simp_all
#print axioms sockets

theorem partitions (a b c d : A) :
    (pull (fun p : A × Nat => ((p.2+1)%2^64,p.1)) n [a,b,c,d].zipIdx).1 =
      [(1,a),(2,b),(3,c),(4,d)].take n := by
  rw [steps]
  simp only [List.map_take]
  rfl
#print axioms partitions
